'use strict';

const { accountDataKey } = require('./redis-keys');
const logger = require('./logger');
const Boom = require('@hapi/boom');
const msgpack = require('./msgpack');
const {
    normalizePath,
    formatAccountListingResponse,
    mergeObjects,
    resolveCredentials,
    useAuthServerForOAuth2,
    isEmail,
    resolveDelegatedAccount,
    escapeRedisGlob,
    getMailboxStatusKey,
    getDateBuckets
} = require('./tools');
const { MessageChannel } = require('worker_threads');
const { MessagePortReadable } = require('./message-port-stream');
const { isDeepStrictEqual } = require('util');
const { encrypt, decrypt, decryptAsync, decryptField } = require('./encrypt');
const { oauth2Apps, SERVICE_ACCOUNT_PROVIDERS, isApiBasedApp } = require('./oauth2-apps');
const settings = require('./settings');
const redisScanDelete = require('./redis-scan-delete');
const { ownAccountKeyFilter } = require('./account/own-account-key');
const { PimIndex } = require('./pim/index-store');
const { extractMultiValues, createTransaction } = require('./redis-operations');
const outbox = require('./outbox');
const tokens = require('./tokens');
const { Export } = require('./export');
const { webhooks: Webhooks } = require('./webhooks');
const { publishRevocation } = require('./revocation-events');
const { randomId } = require('./utils/random-id');
const { applyPimSyncDefaults } = require('./pim/account-fields');
const {
    REDIS_PREFIX,
    AUTH_FAILURE_DISABLED_FIELD,
    THROTTLED_UNTIL_FIELD,
    AUTH_FAILURE_DISABLED_LEGACY_DESCRIPTION,
    OAUTH_TOKEN_MIN_VALIDITY,
    DISPATCH_RETRY_DELAY,
    IDEMPOTENCY_WINDOW
} = require('./consts');

// Which mailbox an OAuth2 account opens, and with whose credential. A running API client resolves
// this once, so a change needs a new client (cmd 'reconnect'), not an in-place cmd 'update'
function oauth2Identity(oauth2) {
    const { user, delegatedUser, delegatedAccount } = oauth2?.auth || {};
    return JSON.stringify([oauth2?.provider || null, user?.toLowerCase() || null, delegatedUser?.toLowerCase() || null, delegatedAccount || null]);
}

// Worker commands notifyWorker() sends a second time when the first dispatch fails
const RETRIED_WORKER_COMMANDS = new Set(['update', 'reconnect']);
const { webSafeTextResponse, applyWebSafeHtmlOptions, expandBodyFormat } = require('./web-safe-html');
const { checkAccountScopes: checkScopes } = require('./oauth/scope-checker');
const { appKindEntries, stateFilterList, normalizeDomainFilter } = require('./account/listing-filters');
const { ACCOUNT_STATES, ERROR_STATES, calculateEffectiveState, validateAccountState, getDisplayState, formatLastError } = require('./account/account-state');
const { decodeStoredMailboxEntry } = require('./email-client/imap/listing-diff');
const { SYNC_STATE_FIELDS } = require('./email-client/sync-state-fields');
const { runLocked, refuseUnavailableLock, getSharedLock } = require('./lock-run');
const { readImapData } = require('./account/imap-data');
const { FIELD_DECODERS, FIELD_ENCODERS, TLS_SECRETS, decodePlain, encodePlain } = require('./account/field-codec');
const { isTransientCredentialError, credentialErrorStatus } = require('./email-client/credential-errors');
const { getAccountHttpRoute } = require('./utils/network');
const { isUnsafeKey } = require('./utils/unsafe-key');
const { accountCap, accountLimitMessage, UPGRADE_URL } = require('./license-limits');
const { accountCapView, markHeldAccounts, heldRefusal } = require('./account-cap');
const { PAUSED_STATE, HOLD_KEY, pausedRefusal } = require('./account-hold');

// Every Account takes its locks from the one shared instance (lib/lock-run.js getSharedLock()): each
// ioredfour Lock opens a subscriber connection, and a Lock per Account once meant ~30k connections
// with 30k accounts

// Serialization window for Account.update(). The critical section is a few Redis round trips, so
// the TTL only has to cover a stalled writer, and the wait only has to outlast a normal one.
const ACCOUNT_UPDATE_LOCK_TTL = 10 * 1000;
const ACCOUNT_UPDATE_LOCK_WAIT = 5 * 1000;

// Account fields that carry a credential without being one: the webhook URL and the proxy URL may
// embed `user:pass@`, and the custom webhook headers typically hold an Authorization value. The
// global settings of the same name are encrypted at rest (settings.js CREDENTIAL_BEARING_KEYS), so
// these are too. A value written before that is cleartext, which decrypt() passes through, so old
// records keep reading until their next save or `emailengine encrypt` run. `emailengine encrypt`
// re-encrypts exactly this list.
const ENCRYPTED_ACCOUNT_FIELDS = ['webhooks', 'webhooksCustomHeaders', 'proxy'];

// The account fields whose configuration holds encrypted credentials. dav is the CalDAV and CardDAV
// login of an IMAP account (lib/pim). `emailengine encrypt` goes through the same list
const CREDENTIAL_SECTIONS = ['imap', 'smtp', 'oauth2', 'dav'];

// Revocation outcomes that leave no grant EmailEngine could revoke, so revoke: 'required' lets the
// deletion go ahead: not an OAuth2 account, a Workspace service account, or a token the provider
// already considers revoked or expired
const NO_GRANT_REASONS = new Set(['NotOAuth2', 'ServiceAccount', 'TokenInvalid']);

function grantRemains(revocation) {
    return !revocation.revoked && !NO_GRANT_REASONS.has(revocation.reason);
}

// The error a deletion with revoke: 'required' fails with. 502 when the provider was asked and did
// not confirm, which a retry can fix; 409 when there was nothing it could be asked with
function revocationNotConfirmed(revocation) {
    let err = new Error('The OAuth2 grant was not revoked, so the account was not deleted');
    err.code = 'RevocationNotConfirmed';
    err.statusCode = revocation.attempted ? 502 : 409;
    err.info = { revocation };
    return err;
}

/**
 * The encrypted credential fields of an unserialized account, as [holder, key] pairs: a credential
 * is under `auth` when the configuration has one, otherwise on the configuration itself, and the
 * client certificate of a server is under `tls`
 * @param {Object} accountData
 * @returns {Array<[Object, string]>}
 */
function credentialFields(accountData) {
    const fields = [];
    for (const type of CREDENTIAL_SECTIONS) {
        const config = accountData[type];
        // the private key of a TLS client certificate is a credential like the password
        for (const key of TLS_SECRETS) {
            if (config && config.tls && typeof config.tls === 'object' && config.tls[key]) {
                fields.push([config.tls, key]);
            }
        }
        if (!config || !config.auth) {
            continue;
        }
        for (const key of ['pass', 'accessToken', 'refreshToken']) {
            if (key in config.auth) {
                fields.push([config.auth, key]);
            } else if (key in config) {
                fields.push([config, key]);
            }
        }
    }
    return fields;
}

// Per-account message counters, stored as `stats:count:<type>:<counter>` fields of the account hash
const STATS_COUNT_KEY = /^stats:count:([^:]+):([^:]+)/;

// Sync positions the Gmail API and Graph clients keep in the account hash, cleared by a flush
const FLUSHED_SYNC_FIELDS = Object.values(SYNC_STATE_FIELDS).flat();

/**
 * What an incoming account payload asks of `imap.disabled`.
 *
 * Must be read before persistUpdate() merges a `partial` payload into the stored object, which
 * would otherwise pull `disabled` in from the old blob and make every partial update look like a
 * decision about the flag.
 *
 * @param {Object} accountData - Account fields about to be written
 * @returns {Boolean|null} What the payload sets the flag to, or null when it says nothing about it
 */
function imapDisabledIntent(accountData) {
    if (!accountData.imap || typeof accountData.imap !== 'object' || !('disabled' in accountData.imap)) {
        return null;
    }
    return !!accountData.imap.disabled;
}

/**
 * Whether syncing was switched off for an account, by either route.
 *
 * @param {Object} accountData - An unserialized account
 * @returns {Boolean} True when `imap.disabled` is set
 */
function isImapDisabled(accountData) {
    return !!(accountData && accountData.imap && accountData.imap.disabled);
}

/**
 * When the auth-failure safety net switched an account off, as opposed to the operator doing it.
 *
 * The single answer to "is this account parked", used by every surface that reports one: the API
 * field, the admin state badge, the page alert, and the reconnect dispatches in create()/update().
 *
 * Both halves of the test matter. The marker can outlive the flag - an operator re-enables the
 * account by hand and the stale marker is only retired on the next recovery pass - so reading it
 * alone would report a healthy, syncing account as switched off. And re-authorizing a healthy
 * account must not trigger the reconnect that un-parking one does.
 *
 * @param {Object} accountData - An unserialized account, carrying `_authFailureDisabledAt`
 * @returns {String|null} ISO timestamp of the disable, or null when the safety net did not park it
 */
function authFailureDisabledAt(accountData) {
    if (!accountData || !accountData._authFailureDisabledAt || !isImapDisabled(accountData)) {
        return null;
    }
    return accountData._authFailureDisabledAt;
}

/**
 * Whether the safety net switched an account off, counting parks recorded before the marker
 * existed: those left `imap.disabled` plus the threshold description in `lastErrorState`, and
 * nothing but the park writes that description (why only the OAuth2 ones were stamped with a
 * marker is in lib/account/auth-failure-backfill.js). Display only - the reconnect refusal, the API
 * field and "Resume syncing" stay keyed on the marker.
 *
 * @param {Object} accountData - An unserialized account
 * @returns {Boolean} True when either generation of the safety net parked the account
 */
function isAuthFailureDisabled(accountData) {
    return (
        !!authFailureDisabledAt(accountData) ||
        (isImapDisabled(accountData) && accountData.lastErrorState?.description === AUTH_FAILURE_DISABLED_LEGACY_DESCRIPTION)
    );
}

/**
 * Whether the operator switched IMAP off - the send-only switch - as opposed to the safety net
 * parking the account. Send-only is a configuration, a park is a fault, and the surfaces that
 * present one must not present the other.
 *
 * @param {Object} accountData - An unserialized account
 * @returns {Boolean} True when `imap.disabled` is set and the safety net did not set it
 */
function isOperatorDisabled(accountData) {
    return isImapDisabled(accountData) && !authFailureDisabledAt(accountData);
}

// The API error for a worker listing that came back as an error object
function listingError(mailboxListing) {
    let error = Boom.boomify(new Error(mailboxListing.error), { statusCode: mailboxListing.statusCode || 500 });
    if (mailboxListing.code) {
        error.output.payload.code = mailboxListing.code;
    }
    return error;
}

// The 503 for an account whose listing cannot be served yet
function notReadyError(message, code, state) {
    let error = Boom.boomify(new Error(message), { statusCode: 503 });
    if (state) {
        error.output.payload.state = state;
    }
    error.output.payload.code = code;
    return error;
}

// A live LIST result keyed the way the stored listing is keyed, its redundant status paths
// removed. Undefined when there is no live result to merge.
function indexLiveListing(mailboxListing) {
    if (!mailboxListing) {
        return undefined;
    }

    let mailboxListingMap = new Map();
    for (let entry of mailboxListing) {
        if (entry.status) {
            delete entry.status.path;
        }
        // Keyed the way the stored listing is keyed, because that is what the lookup
        // below uses. A server that spells the inbox "Inbox" reports it that way in
        // every LIST response while the stored hash holds the case-folded "INBOX", so
        // an unnormalized key silently dropped the live counters for the one folder
        // every account has.
        mailboxListingMap.set(normalizePath(entry.path), entry);
    }
    return mailboxListingMap;
}

// How many messages one conversation read returns at most
const THREAD_MAX_MESSAGES = 100;

// What decides where the DAV login is sent: the two set URLs and, for a service without one, what
// discovery starts from (the email domain and the IMAP host)
function davTarget({ dav, email, imapHost }) {
    const urls = ['caldavUrl', 'carddavUrl'].map(key => (dav && dav[key]) || null);
    const domain = String(email || '')
        .split('@')
        .pop()
        .toLowerCase();
    return JSON.stringify(urls.every(Boolean) ? urls : [...urls, domain, String(imapHost || '').toLowerCase()]);
}

// A DAV login sent back without its password, or with the mask the account API returns in its
// place, keeps the stored password (the account page and API clients echo what they read), as
// long as it would still be sent to the servers it was given for. A request that moves them has to
// send the password again, or it could have the stored one sent to a host of its choice
function keepStoredDavPassword(accountData, oldAccountData) {
    const oldDav = oldAccountData.dav;
    const stored = oldDav && oldDav.auth;
    if (!stored || !stored.pass) {
        return;
    }

    const { imap } = accountData;
    const oldImapHost = oldAccountData.imap && oldAccountData.imap.host;
    const imapHost = 'imap' in accountData ? (imap && (imap.host || (imap.partial && oldImapHost))) || null : oldImapHost;
    const next = {
        dav: 'dav' in accountData ? accountData.dav : oldDav,
        email: 'email' in accountData ? accountData.email : oldAccountData.email,
        imapHost
    };
    const moved = davTarget(next) !== davTarget({ dav: oldDav, email: oldAccountData.email, imapHost: oldImapHost });

    if (!('dav' in accountData)) {
        if (moved) {
            // discovery would now lead elsewhere: the login stays, its password has to be sent again
            accountData.dav = Object.assign({}, oldDav, { auth: { user: stored.user } });
        }
        return;
    }

    const auth = accountData.dav && accountData.dav.auth;
    if (!auth || (auth.pass !== undefined && auth.pass !== '******')) {
        return;
    }
    if (!moved && auth.user === stored.user) {
        auth.pass = stored.pass;
    } else {
        // the mask is not a password
        delete auth.pass;
    }
}

class Account {
    constructor(options) {
        this.redis = options.redis;
        this.account = options.account || false;

        this.secret = options.secret;

        this.timeout = options.timeout ? Number(options.timeout) : 0;

        this.call = options.call; // async method to request data from parent
        this.dispatchRetryDelay = options.dispatchRetryDelay ?? DISPATCH_RETRY_DELAY;

        this.logger = options.logger || logger;
    }

    /**
     * Refuses to bind an OAuth2 user that another live account of the same app already holds.
     *
     * The binding (`oapp:h:<app>`, user to account) is how Pub/Sub notifications for a Gmail user
     * find their account, so claiming another account's user re-routes that account's notifications.
     * The check used to load the other account through this instance's loadAccountData(), which only
     * ever loads its own record and refused the other id, so it never found a conflict and the binding
     * was overwritten. A binding whose account is gone, or now holds a different user, is stale and
     * may be taken over.
     *
     * @param {string} provider - OAuth2 app id
     * @param {string} user - OAuth2 user (the login)
     * @throws {Boom} 400 AccountAlreadyExists
     */
    async assertOAuth2UserUnbound(provider, user, { nameHolder = true } = {}) {
        const userKey = user.toLowerCase();
        const bound = await this.redis.hget(`${REDIS_PREFIX}oapp:h:${provider}`, userKey);
        if (!bound || bound === this.account) {
            return;
        }

        // Only the oauth2 field, which is all the comparison needs and which is not decrypted here
        const existing = await new Account({ redis: this.redis, account: bound, logger: this.logger }).getStoredField('oauth2');

        if (existing?.provider === provider && existing.auth?.user?.toLowerCase() === userKey) {
            let error = Boom.boomify(new Error('Another account for the same OAuth2 user already exists'), { statusCode: 400 });
            error.output.payload.code = 'AccountAlreadyExists';
            if (nameHolder) {
                error.output.payload.existingAccount = bound;
            } else {
                this.logger.warn({ msg: 'Refused an OAuth2 user another account holds', account: this.account, existingAccount: bound });
            }
            throw error;
        }
    }

    /**
     * Whether the notification binding of an OAuth2 user names this account. Only then may this
     * account remove it: the user in a record is no proof of holding the binding.
     */
    async holdsOAuth2Binding(provider, user) {
        return !!provider && !!user && (await this.redis.hget(`${REDIS_PREFIX}oapp:h:${provider}`, user.toLowerCase())) === this.account;
    }

    /**
     * Which user binding of the OAuth2 apps an update takes and which one it gives up. Reads the merged
     * record: a partial payload may name the user and leave the provider out
     * @returns {Promise<{bindUser: string|null, releaseUser: string|null}>}
     * @throws 400 when another account holds the user
     */
    async planOAuth2Binding(oauth2, stored, { addProvider, removeProvider, restrictedCredential, verifiedUser }) {
        const user = oauth2?.auth?.user;
        const oldUser = stored?.auth?.user;
        const userChanged = !!oauth2?.provider && !!user && user.toLowerCase() !== oldUser?.toLowerCase();
        // A client correcting the user from the provider's profile is not refused, and leaves the
        // binding to ensurePubSubBinding()
        const claimUser = !!user && (!!addProvider || (userChanged && !verifiedUser));
        if (claimUser) {
            await this.assertOAuth2UserUnbound(oauth2.provider, user, { nameHolder: !restrictedCredential });
        }
        // A user that a bound or narrowed credential only declared reserves nothing, or it could keep the
        // real mailbox of that address from being set up
        const binds = claimUser && !restrictedCredential && (userChanged || !stored?.provider || !!removeProvider);
        const releases = !!oauth2 && (userChanged || !!removeProvider) && (await this.holdsOAuth2Binding(stored?.provider, oldUser));
        return { bindUser: binds ? user.toLowerCase() : null, releaseUser: releases ? oldUser.toLowerCase() : null };
    }

    /**
     * Refuses an update that would put the account on an application-credentials app, take it off
     * one, or change the mailbox it opens there, and one that keeps the stored grant but names another
     * user: Microsoft 365 opens any mailbox the holder of a token has access to under the name given.
     * Compares the stored record with the merged one, so the result is the same however the change is
     * split over requests.
     */
    async assertServiceIdentityKept(stored, next) {
        const identity = oauth2 =>
            JSON.stringify([oauth2?.provider || null, ...['user', 'delegatedUser', 'delegatedAccount'].map(key => oauth2?.auth?.[key] || null)]);
        if (identity(stored) === identity(next)) {
            return;
        }
        const keepsGrant = ['refreshToken', 'accessToken'].some(key => next?.[key] && next[key] === stored?.[key]);
        if (keepsGrant && next.auth?.user?.toLowerCase() !== stored.auth?.user?.toLowerCase()) {
            throw Boom.forbidden('A token with restricted permissions can not change the OAuth2 user of an account that keeps its stored grant');
        }
        for (const provider of new Set([stored?.provider, next?.provider])) {
            const app = provider ? await oauth2Apps.get(provider) : null;
            if (app && SERVICE_ACCOUNT_PROVIDERS.has(app.provider)) {
                throw Boom.forbidden(
                    'A token with restricted permissions can not change the mailbox or the application of an account that authenticates with application credentials'
                );
            }
        }
    }

    getLock() {
        return this.lock || getSharedLock();
    }

    /**
     * Checks OAuth2 scopes to determine account capabilities.
     * Delegates to centralized scope-checker module.
     *
     * @param {string} provider - OAuth2 provider name ('gmail' or 'outlook')
     * @param {Array<string>} scopes - Array of OAuth2 scope strings
     * @returns {{hasSendScope: boolean, hasReadScope: boolean}} Object indicating send and read capabilities
     */
    checkAccountScopes(provider, scopes) {
        return checkScopes(provider, scopes, this.logger);
    }

    /**
     * Determines if an account is configured for send-only mode
     *
     * This method handles ALL types of send-only accounts:
     * 1. OAuth2 API accounts (Gmail/Outlook) with only send scopes
     * 2. Traditional SMTP-only accounts (IMAP disabled or missing)
     * 3. Delegated accounts (checks the parent account)
     *
     * @param {Object} accountData - Account configuration object
     * @param {Object} [app] - OAuth2 app configuration object (optional, for OAuth2 accounts)
     * @returns {boolean} True if account is send-only (can send but not read)
     *
     * @example
     * // Send-only Gmail API account (has gmail.send scope only)
     * isSendOnlyAccount(accountData, { provider: 'gmail' })
     * // Returns: true
     *
     * @example
     * // Send-only Outlook Graph API account (has Mail.Send scope only)
     * isSendOnlyAccount(accountData, { provider: 'outlook' })
     * // Returns: true
     *
     * @example
     * // SMTP-only account (IMAP disabled)
     * isSendOnlyAccount({ smtp: {...}, imap: { disabled: true } })
     * // Returns: true
     *
     * @example
     * // SMTP-only account (no IMAP configured)
     * isSendOnlyAccount({ smtp: {...} })
     * // Returns: true
     *
     * @example
     * // Full access IMAP account
     * isSendOnlyAccount({ smtp: {...}, imap: { host: 'imap.example.com' } })
     * // Returns: false
     */
    /**
     * Checks if an OAuth2 account has send-only scope configuration
     * @private
     * @param {Object} accountData - Account configuration object
     * @param {string} provider - OAuth2 provider ('gmail' or 'outlook')
     * @returns {boolean} True if account has send scope but not read scope
     */
    _hasOAuth2SendOnlyScopes(accountData, provider) {
        const scopes = accountData.oauth2?.accessToken?.scope || accountData.oauth2?.scope || [];
        const { hasSendScope, hasReadScope } = this.checkAccountScopes(provider, scopes);
        return hasSendScope && !hasReadScope;
    }

    isSendOnlyAccount(accountData, app) {
        // Check OAuth2 API accounts (Gmail, Outlook Graph API)
        if (app && ['gmail', 'outlook'].includes(app.provider)) {
            return this._hasOAuth2SendOnlyScopes(accountData, app.provider);
        }

        // Check traditional SMTP-only accounts
        // An account is send-only if:
        // - IMAP is explicitly disabled, OR
        // - IMAP is not configured (missing or empty)
        if (accountData.imap) {
            // IMAP exists - check if the operator switched it off. A park by the safety net is not
            // send-only: reporting it as such hid the IMAP card, and the stored error with it,
            // behind the "API Send-only" presentation.
            return isOperatorDisabled(accountData);
        }

        // No IMAP configuration at all
        // Check if this is an OAuth2 account without an app parameter
        // (delegated accounts or OAuth2 accounts where app lookup failed)
        if (accountData.oauth2 && !app) {
            // For OAuth2 without app info, we can't determine scope-based send-only
            // Default to false (assume full access) unless IMAP is explicitly disabled
            return false;
        }

        // No IMAP, no OAuth2 - this is a traditional SMTP-only account
        // Return true only if SMTP is configured (otherwise it's an invalid config)
        return !!accountData.smtp;
    }

    /**
     * Lists accounts, filtered by state and by a substring search.
     *
     * The provider enrichment below is not optional, however little of it a caller reads: it
     * resolves each account's OAuth2 app, and `isApi` falls out of that. getDisplayState() reads
     * `isApi` to decide whether a stored state can be trusted when the run index is behind, so an
     * API account listed without it reports `init` rather than what it is actually doing. A "lean"
     * listing that skipped the loop was tried and reverted for exactly that: it made the cheap
     * fields cheaper and the one field every caller renders wrong.
     *
     * @param {String|Array} state - state filter, 'errors' for every attention state, falsy for all
     * @param {String} query - substring matched against account id, name and address
     * @param {Number} page - zero-based page
     * @param {Number} limit - page size
     * @param {Object} [filters]
     * @param {String} [filters.domain] - email domain, matching its subdomains too
     * @param {String|Array} [filters.type] - account kinds, see lib/account/listing-filters.js
     * @param {Array} [filters.apps] - the OAuth2 apps, when the caller has them loaded already
     * @returns {Promise<Object>} `{ total, pages, page, query, state, accounts }`
     */
    async listAccounts(state, query, page, limit, filters) {
        limit = Number(limit) || 20;
        page = Math.max(Number(page) || 0, 0);
        let skip = page * limit;

        const runIndex = await this.call({
            cmd: 'runIndex'
        });

        // 'errors' is a virtual filter value covering every error state; the Lua script
        // takes a comma-separated state list, which stays a private detail of this boundary
        let filterState = stateFilterList(state);
        let domain = normalizeDomainFilter(filters && filters.domain);
        let kinds = [].concat((filters && filters.type) || []);

        // The script classifies OAuth2 accounts by their app, and only needs the map when asked to
        let appKinds = kinds.length ? appKindEntries((filters && filters.apps) || (await oauth2Apps.list(0, 1000)).apps) : '';

        // The search is a plain substring match against the lowercased fields, and two things about
        // that were left to the caller to get right:
        //
        //   - the needle was passed through as typed, so anything with a capital in it matched
        //     nothing at all - on a search box, the account you can see is the one you cannot find.
        //     The script folds the needle too, so any caller gets a case-insensitive search; this
        //     fold is the one that also covers non-ASCII, which string.lower() leaves alone.
        //   - "no search" was spelled `false` by some callers, and ioredis sends that as the string
        //     "false", which the script then dutifully searched for. Anything that is not a string
        //     is one of those, and means no search.
        let search = typeof query === 'string' ? query.toLowerCase() : '';

        let result = await this.redis.sListAccounts(
            `${REDIS_PREFIX}ia:accounts`,
            filterState,
            skip,
            limit,
            `${REDIS_PREFIX}`,
            search,
            domain,
            kinds.join(','),
            appKinds
        );

        // No decryption here: the listing outputs none of the credentials, and the two
        // credential-bearing URLs it does output are decrypted below, only for rows that set them
        let accounts = result[2].map(formatAccountListingResponse).map(row => this.unserializeAccountData(row, { skipDecrypt: true }));
        let oauthApps = new Map();

        for (let accountData of accounts) {
            if (accountData.oauth2 && accountData.oauth2.provider) {
                let app;
                if (oauthApps.has(accountData.oauth2.provider)) {
                    app = oauthApps.get(accountData.oauth2.provider);
                } else {
                    app = await oauth2Apps.get(accountData.oauth2.provider);
                }
                oauthApps.set(accountData.oauth2.provider, app || null);
                if (app) {
                    accountData.type = app.provider;
                    if (isApiBasedApp(app)) {
                        accountData.isApi = true;
                    }

                    // Check if this is a send-only OAuth2 API account (Gmail or Outlook, regardless of baseScopes setting)
                    if (this.isSendOnlyAccount(accountData, app)) {
                        accountData.isApi = true;
                        accountData.sendOnly = true;
                    }
                } else {
                    accountData.type = 'oauth2';
                }
            } else if (accountData.oauth2 && accountData.oauth2.auth && accountData.oauth2.auth.delegatedAccount) {
                accountData.type = 'delegated';
                try {
                    let delegatedAccount = await resolveDelegatedAccount(this.redis, accountData.account);
                    if (delegatedAccount) {
                        accountData.delegatedAccount = delegatedAccount;
                        let delegatedAccountRow = await this.redis.hgetall(accountDataKey(delegatedAccount));
                        let delegatedAccountData = this.unserializeAccountData(delegatedAccountRow, { skipDecrypt: true });
                        if (delegatedAccountData.oauth2 && delegatedAccountData.oauth2.provider) {
                            let app;
                            if (oauthApps.has(delegatedAccountData.oauth2.provider)) {
                                app = oauthApps.get(delegatedAccountData.oauth2.provider);
                            } else {
                                app = await oauth2Apps.get(delegatedAccountData.oauth2.provider);
                            }
                            oauthApps.set(delegatedAccountData.oauth2.provider, app || null);
                            if (isApiBasedApp(app)) {
                                accountData.isApi = true;
                            }
                        }
                    }
                } catch (err) {
                    this.logger.warn({
                        msg: 'Failed to resolve delegated account',
                        account: accountData.account,
                        delegatedAccount: accountData.oauth2.auth.delegatedAccount,
                        err
                    });
                    accountData.type = 'invalid';
                    accountData.delegationError = err.message;
                }
            } else if (accountData.imap && !isOperatorDisabled(accountData)) {
                // A parked account is still an IMAP account, only switched off
                accountData.type = 'imap';
            } else {
                // Default to 'sending' type for accounts without IMAP
                // Use unified detection to determine if truly send-only
                accountData.type = 'sending';
                accountData.sendOnly = this.isSendOnlyAccount(accountData);
            }
        }

        let list = {
            total: result[0],
            pages: Math.ceil(result[0] / limit),
            page,
            query: query || false,
            state: filterState,
            accounts: accounts.map(accountData => ({
                account: accountData.account,
                name: accountData.name,
                email: accountData.email,
                type: accountData.type,
                app:
                    accountData.oauth2 && accountData.oauth2.provider && accountData.oauth2.provider !== accountData.type
                        ? accountData.oauth2.provider
                        : undefined,
                state: getDisplayState(accountData, runIndex),

                webhooks: this.decryptAccountField('webhooks', accountData.webhooks, accountData.account) || undefined,
                proxy: this.decryptAccountField('proxy', accountData.proxy, accountData.account) || undefined,
                smtpEhloName: accountData.smtpEhloName || undefined,

                counters: accountData.counters,

                syncTime: accountData.sync,

                // Lets a caller find every account the safety net parked without opening each one.
                // Omitted rather than null when it did not, like the optional fields above.
                authFailureDisabledAt: authFailureDisabledAt(accountData) || undefined,

                lastError: formatLastError(accountData),

                delegationError: accountData.delegationError || undefined
            }))
        };

        return list;
    }

    getAccountKey() {
        return accountDataKey(this.account);
    }

    getMailboxListKey() {
        return `${REDIS_PREFIX}ial:${this.account}`;
    }

    getMailboxHashKey() {
        return `${REDIS_PREFIX}iah:${this.account}`;
    }

    getLogKey() {
        // this format ensures that the key is deleted when user is removed
        return `${REDIS_PREFIX}iam:${this.account}:g`;
    }

    getExternalQueueKey() {
        return `${REDIS_PREFIX}iap:${this.account}`;
    }

    // Mailbox changes waiting for a retry (Gmail and MS Graph), scored by the time they are due
    getDeferredQueueKey() {
        return `${REDIS_PREFIX}iap:${this.account}:r`;
    }

    // Shared log entry for unserializeAccountData() failures. The raw value is withheld on
    // purpose: imap/smtp/oauth2 payloads may carry cleartext credentials when no EENGINE_SECRET is
    // set, so only its length is logged. `ownerAccount` is the row's own marker when available -
    // listAccounts() unserializes other accounts' rows on an instance whose own account id is false.
    logUnserializeFailure(msg, key, rawValue, ownerAccount, err) {
        this.logger.error({
            msg,
            key,
            valueLength: (rawValue || '').toString().length,
            account: ownerAccount || this.account || undefined,
            err
        });
    }

    /**
     * Turns a stored account hash into the account object.
     *
     * @param {Object} accountData - The hash as read from Redis
     * @param {Object} [opts]
     * @param {boolean} [opts.skipDecrypt] - Leave every encrypted value as stored. A value written
     *   by another process, or before the salt was per process, carries a salt this process has not
     *   derived a key for, so a cold decrypt is a synchronous key derivation; a listing that decrypted
     *   the IMAP/SMTP passwords and OAuth2 tokens of every row blocked the API worker for tens of
     *   seconds on a 1000-account page, for fields it never outputs. For callers that read only
     *   the non-secret structure (listings, delegated-row lookups): the credentials and the
     *   ENCRYPTED_ACCOUNT_FIELDS stay ciphertext, and an encrypted custom header list is left out
     *   rather than failing to parse. decryptAccountField() opens the few such values a caller needs.
     * @param {boolean} [opts.deferCredentials] - Leave only the credentials (passwords, tokens) as
     *   stored, for a caller that decrypts them with decryptCredentials()
     * @returns {Object} The unserialized account
     */
    unserializeAccountData(accountData, opts) {
        const skipDecrypt = !!(opts && opts.skipDecrypt);
        const deferCredentials = !!(opts && opts.deferCredentials);
        const result = {};

        // The loop below drops every `_`-prefixed field, which is what keeps the auth-failure marker
        // out of API responses - but the state label and the recovery paths both need it, and it is
        // already in every hash read. Carry it across explicitly, under a name that is NOT the
        // stored field's: a loaded account fed back through serializeAccountData then cannot
        // resurrect a marker that has since been retired.
        if (accountData[AUTH_FAILURE_DISABLED_FIELD]) {
            result._authFailureDisabledAt = accountData[AUTH_FAILURE_DISABLED_FIELD];
        }

        const counters = {};

        for (const key of Object.keys(accountData)) {
            if (key.startsWith('_')) {
                continue;
            }

            const countMatch = key.match(STATS_COUNT_KEY);
            if (countMatch) {
                const [, type, counter] = countMatch;
                // The names come from hash field names, so a field like `stats:count:__proto__:x`
                // must not reach Object.prototype, nor `toString` an inherited method
                if (isUnsafeKey(type) || isUnsafeKey(counter)) {
                    continue;
                }
                if (!Object.hasOwn(counters, type)) {
                    counters[type] = {};
                }
                counters[type][counter] = Number(accountData[key]);
                continue;
            }

            (FIELD_DECODERS.get(key) || decodePlain)(this, key, accountData, result, skipDecrypt);
        }

        // decrypt secrets
        if (this.secret && !skipDecrypt && !deferCredentials) {
            for (const [holder, key] of credentialFields(result)) {
                try {
                    holder[key] = decrypt(holder[key], this.secret);
                } catch (err) {
                    // ignore??
                    this.logUnserializeFailure('Failed to decrypt value', key, holder[key], result.account, err);
                }
            }
        }

        if (!result.path) {
            // by default listen changes on all folders
            result.path = '*';
        }

        if (typeof result.account === 'undefined') {
            result.account = null;
        }

        // falls back to oauth2 username as the email address if email address is not set
        if (!result.email && result?.oauth2?.auth?.user && isEmail(result?.oauth2?.auth?.user)) {
            result.email = result.oauth2.auth.user;
        }

        result.counters = counters;

        return result;
    }

    /**
     * Decrypts the stored credentials of an unserialized account in place, the asynchronous
     * counterpart of the decrypt step in unserializeAccountData(). A value that does not decrypt is
     * logged and left as it is, as the synchronous path does
     * @param {Object} accountData - From unserializeAccountData() with deferCredentials
     */
    async decryptCredentials(accountData) {
        if (!this.secret) {
            return;
        }
        await Promise.all(
            credentialFields(accountData).map(async ([holder, key]) => {
                try {
                    holder[key] = await decryptAsync(holder[key], this.secret);
                } catch (err) {
                    this.logUnserializeFailure('Failed to decrypt value', key, holder[key], accountData.account, err);
                }
            })
        );
    }

    /**
     * Decrypts one of ENCRYPTED_ACCOUNT_FIELDS. Cleartext (a value stored before the field was
     * encrypted, or written without a secret) passes through unchanged.
     *
     * @returns {String|undefined} The cleartext, or undefined when the value does not decrypt with
     *   the current secret; the field then reads as unset rather than failing the whole account
     */
    decryptAccountField(key, value, ownerAccount) {
        return decryptField(value, this.secret, err => this.logUnserializeFailure('Failed to decrypt value', key, value, ownerAccount, err));
    }

    // Encrypts one of ENCRYPTED_ACCOUNT_FIELDS for storage. The empty string is a marker (a cleared
    // value) and is stored as is.
    encryptAccountField(key, value) {
        if (!this.secret || !value) {
            return value;
        }
        try {
            return encrypt(value, this.secret);
        } catch (err) {
            this.logger.error({ msg: 'Failed to encrypt value', key, account: this.account, err });
            return value;
        }
    }

    serializeAccountData(accountData) {
        let result = {};

        for (const key of Object.keys(accountData)) {
            // A key holding undefined was not given: hmset would store it as '', which reads back as
            // "every folder" for `path` and as unparseable JSON for the JSON fields
            if (!key.startsWith('_') && accountData[key] !== undefined) {
                (FIELD_ENCODERS.get(key) || encodePlain)(this, key, accountData, result);
            }
        }

        return result;
    }

    /**
     * Reads one stored field of the account, decoded the way loadAccountData() decodes it, without
     * loading the rest of the record. Not for credential fields, which stay encrypted here
     * @param {string} field
     * @returns {Promise<*>} The value, undefined when the field is not stored or holds nothing
     */
    async getStoredField(field) {
        const stored = await this.redis.hget(this.getAccountKey(), field);
        if (stored === null) {
            return undefined;
        }
        return this.unserializeAccountData({ [field]: stored }, { skipDecrypt: true })[field];
    }

    async loadAccountData(account, requireValid, runIndex) {
        if (!this.account || (account && account !== this.account)) {
            let message = 'Invalid account ID';
            let error = Boom.boomify(new Error(message), { statusCode: 400 });
            throw error;
        }

        let result = await this.redis.hgetall(this.getAccountKey());

        if (!result || !result.account) {
            let message = 'Account record was not found for requested ID';
            let error = Boom.boomify(new Error(message), { statusCode: 404 });
            throw error;
        }

        // Decrypted asynchronously, see decryptAsync(): a key that is not cached yet is a 600000
        // iteration PBKDF2, and the synchronous decrypt blocked the worker's event loop for it once
        // per account loaded at startup
        let accountData = this.unserializeAccountData(result, { deferCredentials: true });
        await this.decryptCredentials(accountData);

        if (accountData.oauth2 && accountData.oauth2.provider) {
            let app = await oauth2Apps.get(accountData.oauth2.provider);
            if (app) {
                if (isApiBasedApp(app)) {
                    accountData.isApi = true;
                }

                // Check if this is a send-only OAuth2 API account (Gmail or Outlook, regardless of baseScopes setting)
                if (this.isSendOnlyAccount(accountData, app)) {
                    accountData.isApi = true;
                    accountData.sendOnly = true;
                }

                accountData._app = app;
            }
        } else if (accountData.oauth2 && accountData.oauth2.auth && accountData.oauth2.auth.delegatedAccount) {
            try {
                let delegatedAccount = await resolveDelegatedAccount(this.redis, accountData.account);
                if (delegatedAccount) {
                    accountData.delegatedAccount = delegatedAccount;
                    let delegatedAccountRow = await this.redis.hgetall(accountDataKey(delegatedAccount));
                    let delegatedAccountData = this.unserializeAccountData(delegatedAccountRow, { skipDecrypt: true });
                    if (delegatedAccountData.oauth2 && delegatedAccountData.oauth2.provider) {
                        let app = await oauth2Apps.get(delegatedAccountData.oauth2.provider);
                        if (app) {
                            accountData._app = app;
                            if (isApiBasedApp(app)) {
                                accountData.isApi = true;
                            }
                        }
                    }
                }
            } catch (err) {
                this.logger.warn({
                    msg: 'Failed to resolve delegated account',
                    account: accountData.account,
                    delegatedAccount: accountData.oauth2.auth.delegatedAccount,
                    err
                });
                accountData.delegationError = err.message;
            }
        }

        accountData.state = calculateEffectiveState(accountData, runIndex);

        if (requireValid) {
            if (accountData.state === PAUSED_STATE) {
                // Paused in the admin UI is the same state without a hold, and has the general answer
                await this.assertNotPaused();
            }
            validateAccountState(accountData, result[THROTTLED_UNTIL_FIELD]);
        }

        return accountData;
    }

    /**
     * Applies an account update, serialized per account.
     *
     * persistUpdate() is a read-modify-write: it loads the stored account, merges partial
     * `imap`/`smtp`/`oauth2` objects into what it read, and writes the result back. Two writers
     * interleaving there silently lose one of the merges - the case that matters is an unattended
     * OAuth2 token refresh landing between an admin update's read and its write, which puts the
     * stale refreshToken back and leaves the account unable to authenticate until someone
     * reauthorizes it by hand. The same check-then-set applies to the OAuth2 user uniqueness
     * check inside. The lock covers that half only; see dispatchPostUpdateCommands().
     *
     * Lock acquisition failing is not treated as an error. The critical section is a handful of
     * Redis round trips, so a timeout here means Redis is already in trouble; refusing the write
     * would take out token refreshes for every account rather than losing a rare merge.
     *
     * @param {Object} accountData - Account fields to write
     * @param {Object} [opts]
     * @param {boolean} [opts.reauthorized] - Marks an update carrying credentials supplied by an
     *   external caller, i.e. possible operator re-authorization. Only the public account-update
     *   API route sets it; every unattended writer (token renewal, client initialize(),
     *   invalidateAccessToken) leaves it false and can therefore never trigger the reconnect gate.
     * @param {boolean} [opts.restrictedCredential] - The caller holds a bound or narrowed token: it can
     *   not move an application-credentials account to another mailbox, the user it names reserves no
     *   notification binding, and it is not told which account holds one
     * @param {boolean} [opts.verifiedUser] - The user comes from the provider's profile, so it is taken
     *   over although another account may hold it
     * @param {String} [opts.expectedRefreshToken] - Write only while the stored OAuth2 refresh token
     *   is still this one. Token renewal reads the account, then waits on the provider without the
     *   update lock; a re-authorization landing in that window must not be overwritten with the
     *   renewal's older grant. Checked under the lock, against the stored value.
     * @returns {Promise<Object>} `{ account }`, plus `skipped: true` when expectedRefreshToken no
     *   longer matched and nothing was written
     */
    async update(accountData, { reauthorized = false, expectedRefreshToken, restrictedCredential = false, verifiedUser = false } = {}) {
        // Captured before persistUpdate() merges a `partial` payload into the stored object
        const disabledIntent = imapDisabledIntent(accountData);

        let current = null;
        let oldAccountData = await this.withUpdateLock(accountData.account, async () => {
            let stored;
            if (typeof expectedRefreshToken === 'string') {
                stored = await this.loadAccountData(accountData.account);
                // A grant without a refresh token (a service account) is spelled ''
                if (((stored.oauth2 && stored.oauth2.refreshToken) || '') !== expectedRefreshToken) {
                    current = stored;
                    return null;
                }
            }
            // The record just read is handed on, so the write does not load and decrypt it again
            return await this.persistUpdate(accountData, stored, { restrictedCredential, verifiedUser });
        });

        if (!oldAccountData) {
            this.logger.info({ msg: 'Skipped a token write, the stored OAuth2 grant changed meanwhile', account: this.account });
            // `current` is the account as stored now, so the caller need not read it a third time
            return {
                account: this.account,
                skipped: true,
                current
            };
        }

        await this.dispatchPostUpdateCommands(accountData, oldAccountData, reauthorized, disabledIntent);

        if (disabledIntent === true && !isImapDisabled(oldAccountData)) {
            // IMAP was switched off, which ends the account's proxied IMAP sessions
            await publishRevocation({ type: 'account', account: this.account });
        }

        return {
            account: this.account
        };
    }

    /**
     * Runs `fn` holding the per-account update lock that serializes account writes.
     *
     * Lock acquisition failing is not treated as an error, see update() for why.
     *
     * @param {String} account - Account ID
     * @param {Function} fn - Async critical section
     * @returns {Promise<*>} Whatever `fn` resolves to
     */
    async withUpdateLock(account, fn) {
        const lockKey = `account:update:${account}`;
        return await runLocked(this.getLock(), lockKey, { ttl: ACCOUNT_UPDATE_LOCK_TTL, wait: ACCOUNT_UPDATE_LOCK_WAIT }, fn, async err => {
            this.logger.warn({ msg: 'Failed to get account update lock, proceeding unserialized', account, lockKey, err });
            return await fn();
        });
    }

    /**
     * Asks the worker holding the account to remove what the provider keeps for it, and waits.
     * Best effort: a deletion must not fail because a provider or the worker did not answer
     * @returns {Promise<boolean>} True when something was removed
     */
    async releaseRemoteResources() {
        if (typeof this.call !== 'function') {
            return false;
        }
        try {
            return !!(await this.call({ cmd: 'teardown', account: this.account, timeout: this.timeout }));
        } catch (err) {
            this.logger.warn({ msg: 'Failed to release provider resources before account delete', account: this.account, err });
            return false;
        }
    }

    /**
     * Sends a command to the worker that owns the account after a change was already written.
     * The write stands either way, so a dispatch that fails (an RPC timeout, no worker yet) is
     * logged rather than thrown: an error response for a saved change made a retried create report
     * the account as existing and a retried delete answer 404.
     *
     * A failed `update` or `reconnect` is sent once more after DISPATCH_RETRY_DELAY, in the
     * background, since a short main-thread stall would otherwise leave the worker on the old
     * settings until its next reconnect; both are safe to repeat. `new` and `delete` are not
     * retried: a lost `new` is picked up by the main thread's orphaned-account sweep, which also
     * announces it, while a repeated one could announce the account twice, and a `delete` sent late
     * could tear down an account re-created under the same id in the meantime.
     *
     * @returns {Promise<Boolean>} Whether the worker acknowledged the command
     */
    async notifyWorker(cmd) {
        if (typeof this.call !== 'function') {
            // This Account instance has no parent RPC channel (constructed without `call`)
            this.logger.warn({ msg: 'Skipping worker command dispatch, no parent RPC channel', account: this.account, cmd });
            return false;
        }
        try {
            await this.dispatchToWorker(cmd);
            return true;
        } catch (err) {
            const retry = RETRIED_WORKER_COMMANDS.has(cmd);
            this.logger.error({ msg: 'Failed to notify the worker after a saved account change', account: this.account, cmd, retry, err });
            if (retry) {
                setTimeout(() => {
                    this.dispatchToWorker(cmd).then(
                        () => this.logger.info({ msg: 'Notified the worker on retry', account: this.account, cmd }),
                        err => this.logger.error({ msg: 'Failed to notify the worker on retry', account: this.account, cmd, err })
                    );
                }, this.dispatchRetryDelay).unref();
            }
            return false;
        }
    }

    async dispatchToWorker(cmd) {
        await this.call({
            cmd,
            account: this.account,
            timeout: this.timeout
        });
    }

    /**
     * The read-modify-write half of update(): loads the stored account, merges partial credential
     * objects into it and writes the result back. Runs under the update lock.
     *
     * @param {Object} accountData - Account fields to write
     * @returns {Promise<Object>} The account as it was before the write
     */
    async persistUpdate(accountData, oldAccountData, { restrictedCredential = false, verifiedUser = false } = {}) {
        // update() hands over the record it already loaded under the lock, when it loaded one
        oldAccountData = oldAccountData || (await this.loadAccountData(accountData.account));

        if (accountData.oauth2?.provider) {
            // check if this OAuth2 provider exists
            let oauth2App = await oauth2Apps.get(accountData.oauth2.provider);
            if (!oauth2App) {
                let message = 'Invalid or missing OAuth2 provider';
                let error = Boom.boomify(new Error(message), { statusCode: 400 });
                throw error;
            }
        }

        let removeProvider;
        let addProvider;

        if (accountData.oauth2?.provider) {
            addProvider = accountData.oauth2.provider;
            if (oldAccountData.oauth2?.provider && oldAccountData.oauth2.provider !== accountData.oauth2.provider) {
                removeProvider = oldAccountData.oauth2.provider;
            }
        }

        keepStoredDavPassword(accountData, oldAccountData);

        for (let subKey of ['imap', 'smtp', 'oauth2']) {
            if (!accountData[subKey] || typeof accountData[subKey] !== 'object') {
                continue;
            }
            let partial = accountData[subKey].partial;
            delete accountData[subKey].partial;
            if (!partial) {
                continue;
            }

            // merge old and new values
            if (!oldAccountData[subKey]) {
                // nothing to merge
                continue;
            }

            mergeObjects(accountData[subKey], oldAccountData[subKey]);
        }

        if (restrictedCredential && 'oauth2' in accountData) {
            await this.assertServiceIdentityKept(oldAccountData.oauth2, accountData.oauth2);
        }

        const { bindUser, releaseUser } = await this.planOAuth2Binding(accountData.oauth2, oldAccountData.oauth2, {
            addProvider,
            removeProvider,
            restrictedCredential,
            verifiedUser
        });

        // An update whose payload serializes to nothing - an empty request, say - must not reach hmset:
        // Redis rejects a write with no field/value pairs outright ("wrong number of arguments"), which
        // surfaced as a 500 on a perfectly valid request.
        const updatedFields = this.serializeAccountData(accountData);

        let pipeline = this.redis.multi();
        if (Object.keys(updatedFields).length) {
            pipeline = pipeline.hmset(this.getAccountKey(), updatedFields);
        }

        if (addProvider) {
            pipeline = pipeline.sadd(`${REDIS_PREFIX}oapp:a:${addProvider}`, this.account);
        }
        if (releaseUser) {
            pipeline = pipeline.hdel(`${REDIS_PREFIX}oapp:h:${oldAccountData.oauth2.provider}`, releaseUser);
        }
        if (bindUser) {
            pipeline = pipeline.hset(`${REDIS_PREFIX}oapp:h:${accountData.oauth2.provider}`, bindUser, this.account);
        }

        if (removeProvider) {
            pipeline = pipeline.srem(`${REDIS_PREFIX}oapp:a:${removeProvider}`, this.account);
        }

        // Surface the first failing reply. Checked by scanning rather than by reading a fixed index: the
        // hmset is now conditional, so a positional read would silently start asserting against whichever
        // command happened to be queued first.
        for (let [err] of (await pipeline.exec()) || []) {
            if (err) {
                throw err;
            }
        }

        return oldAccountData;
    }

    /**
     * Dispatches the reconnect/update commands a persisted change implies.
     *
     * Deliberately runs outside the update lock. These are RPCs into the IMAP worker, and the
     * connection setup they trigger can itself persist an account change (a token renewal during
     * connect), so holding the lock across them would make a writer wait on its own dispatch.
     * Nothing here writes account data; it only compares what was read against what was written.
     *
     * @param {Object} accountData - The fields that were just written
     * @param {Object} oldAccountData - The account as it was before the write
     * @param {boolean} reauthorized - Whether the caller supplied fresh operator credentials
     * @param {Boolean|null} disabledIntent - What the payload asked of `imap.disabled`, read before
     *   persistUpdate() merged it
     * @returns {Promise<void>} Resolves once the dispatch has been attempted
     */
    async dispatchPostUpdateCommands(accountData, oldAccountData, reauthorized, disabledIntent) {
        const reconnectRequested =
            ('imap' in accountData && !isDeepStrictEqual(oldAccountData.imap, accountData.imap)) ||
            ('path' in accountData && JSON.stringify(oldAccountData.path || '*') !== JSON.stringify(accountData.path || '*')) ||
            ('subconnections' in accountData && !isDeepStrictEqual(oldAccountData.subconnections, accountData.subconnections));

        // Whether this update carries OAuth2 credentials the operator just re-authorized. The
        // `reauthorized` intent has to be explicit: account state cannot be used to infer it,
        // because unattended token renewal persists through update() as well, and it runs while
        // the stored state is still the error state. A state-only gate re-fired on every renewal
        // and dispatched cmd:'reconnect'. That rebuilt the client, discarding its backoff, and
        // invalidateAccessToken() forced the next cycle to renew again - latching a reconnect
        // loop that pinned the CPU at ~100%.
        // An operator running their own OAuth2 flow may send the new refresh token alone; the
        // account then renews its access token on the reconnect, so that counts as well
        const newOAuth2 = accountData.oauth2;
        const oauth2Reauthorized =
            reauthorized &&
            !!(newOAuth2?.accessToken || newOAuth2?.refreshToken) &&
            ((!!newOAuth2.accessToken && newOAuth2.accessToken !== oldAccountData.oauth2?.accessToken) ||
                (!!newOAuth2.refreshToken && newOAuth2.refreshToken !== oldAccountData.oauth2?.refreshToken));

        // The password-account counterpart: new IMAP credentials from the same flagged route. The
        // API documents that saving new IMAP settings resumes a switched-off account, and the
        // documented way to save them is a `partial` write of `imap.auth` - which persistUpdate()
        // has by now merged the stored `disabled: true` into, so the intent captured before the
        // merge says nothing and this is what carries the lift.
        const imapReauthorized = reauthorized && !!accountData.imap?.auth && !isDeepStrictEqual(accountData.imap.auth, oldAccountData.imap?.auth);

        // A reconnect cannot resume an account the auth-failure safety net has switched off, so
        // settle that first, before any dispatch: the worker acts on the stored flag, so an update
        // sent ahead of the lift finds the account still switched off and reports `unset`. For a
        // password account the operator clears the flag by saving new IMAP settings, but an OAuth2
        // account has none to save - the re-authorization IS the fix, and without this the account
        // stays off until somebody hand-edits it through the API.
        //
        // The lift is deliberately NOT gated on the account state, unlike the reconnect below: a
        // parked account does not sit in an error state, it reports `unset` (persisted on every
        // init for Gmail API and Outlook accounts), so by the time the operator re-authorizes, the
        // error state the old gate required is long gone.
        await this.resolveAuthFailureDisable(disabledIntent, oldAccountData, oauth2Reauthorized || imapReauthorized);

        // Re-authorization for an account that is currently non-operational triggers a full
        // reconnect so syncing resumes without a manual "Reconnect". Being switched off is such a
        // state, and one the account cannot leave on its own. Read off the account as it stood
        // before the write, for the same reason as in create().
        const wasParked = !!authFailureDisabledAt(oldAccountData);

        if (oauth2Reauthorized && (ERROR_STATES.includes(oldAccountData.state) || wasParked)) {
            this.logger.info({
                msg: 'OAuth2 credentials re-authorized for non-operational account, requesting reconnect',
                account: this.account,
                state: oldAccountData.state,
                wasParked
            });

            if (typeof this.call === 'function') {
                try {
                    await this.call({
                        cmd: 'reconnect',
                        account: this.account,
                        timeout: this.timeout
                    });
                } catch (err) {
                    // Credentials are already persisted; a failed reconnect dispatch must not turn a
                    // saved credential update into an error response. The next periodic reconnect
                    // recovers. Log and continue.
                    this.logger.error({ msg: 'Failed to request reconnect after credential update', account: this.account, state: oldAccountData.state, err });
                }
            } else {
                // This Account instance has no parent RPC channel (constructed without `call`).
                // Skip the dispatch instead of throwing - credentials are already persisted and the
                // next periodic reconnect recovers. Warn rather than error so this is not reported
                // as a handled crash.
                this.logger.warn({
                    msg: 'Skipping reconnect request after credential update, no parent RPC channel',
                    account: this.account,
                    state: oldAccountData.state
                });
            }
        } else if (reauthorized && newOAuth2 && oauth2Identity(oldAccountData.oauth2) !== oauth2Identity(newOAuth2)) {
            this.logger.info({ msg: 'OAuth2 identity changed for account, requesting reconnect', account: this.account });
            await this.notifyWorker('reconnect');
        } else if (reconnectRequested) {
            // Changes detected. The full reconnect above supersedes this: it assigns a fresh
            // client, which reads the changed settings on its way in.
            this.logger.info({ msg: 'IMAP configuration changed for account', account: this.account });
            await this.notifyWorker('update');
        }

        await this.restartPimAfterChange(accountData, oldAccountData);
    }

    // A change to the calendar and contacts settings (the sync switches, the DAV settings) restarts
    // the account's sync rounds; the mail connection is left alone. So does a changed IMAP login,
    // which CalDAV and CardDAV use when the account has no DAV login of its own: the restart drops
    // the login the backend holds and the discovery result found with it
    async restartPimAfterChange(accountData, oldAccountData) {
        // the IMAP login matters only to an account that syncs calendars or contacts, or has DAV settings
        const usesPim = [accountData, oldAccountData].some(data => data && (data.calendarSync || data.contactSync || data.taskSync || data.dav));
        const keys = usesPim ? ['calendarSync', 'contactSync', 'taskSync', 'dav', 'imap'] : ['calendarSync', 'contactSync', 'taskSync', 'dav'];
        const changed = keys.some(key => key in accountData && !isDeepStrictEqual(oldAccountData[key], accountData[key]));
        if (!changed || typeof this.call !== 'function') {
            return;
        }
        try {
            await this.call({ cmd: 'pimCall', account: this.account, op: 'restart', args: {}, timeout: this.timeout });
        } catch (err) {
            // the settings are saved; the next connection start picks them up
            this.logger.warn({ msg: 'Failed to restart calendar and contacts sync after an update', account: this.account, err });
        }
    }

    async genId() {
        let id;
        let retries = 0;
        while (retries++ < 20) {
            id = randomId();
            let alreadyExists = await this.redis.hexists(accountDataKey(id), 'account');
            if (alreadyExists) {
                id = false;
            } else {
                break;
            }
        }
        return id;
    }

    /**
     * Resolves the auth-failure disable against an account write that has just been persisted.
     *
     * @param {Boolean|null} disabledIntent - What the write asked of `imap.disabled`, from
     *   imapDisabledIntent(), read before any partial merge
     * @param {Object} oldAccountData - The account as it stood before the write
     * @param {Boolean} mayLift - Whether this write is an explicit re-authorization, the only kind
     *   that may resume a parked account on its own
     * @returns {Promise<Boolean>} True when this call re-enabled the account
     */
    async resolveAuthFailureDisable(disabledIntent, oldAccountData, mayLift) {
        if (disabledIntent === true) {
            // The write asks for IMAP to stay off, so there is nothing to lift. It takes ownership
            // of the flag only when it is what turned it on: the admin edit form submits its
            // "Disable IMAP" checkbox on every save, pre-checked from the stored flag, so treating
            // that restatement as a decision would let an unrelated save silently convert an
            // automatic park into a deliberate one - taking the page alert, the state badge and
            // "Resume syncing" with it, and leaving the account unrecoverable by re-authorization.
            if (!isImapDisabled(oldAccountData)) {
                await this.redis.hdel(this.getAccountKey(), AUTH_FAILURE_DISABLED_FIELD);
            }
            return false;
        }

        // An explicit `disabled: false` has already re-enabled the account by itself, and the call
        // below retires the marker it leaves behind. Anything else may only lift a park when the
        // operator actually re-authorized.
        if (disabledIntent === false || mayLift) {
            return await this.clearAuthFailureDisable();
        }

        return false;
    }

    /**
     * Re-enables an account that setErrorState() switched off after a run of authentication
     * failures. Called whenever fresh credentials arrive for the account, and by the admin UI's
     * "Resume syncing" action.
     *
     * Only ever lifts the safety net's own disable, never the operator's send-only switch - see
     * AUTH_FAILURE_DISABLED_FIELD for why the two need telling apart.
     *
     * Reads the stored values rather than trusting the copy loaded before the update, because the
     * same update may have rewritten the `imap` field.
     *
     * @returns {Promise<Boolean>} True when a disable flag was actually lifted
     */
    async clearAuthFailureDisable(trigger) {
        const accountKey = this.getAccountKey();

        const [disabledAt, imapInfo] = await this.redis.hmget(accountKey, AUTH_FAILURE_DISABLED_FIELD, 'imap');
        if (!disabledAt) {
            // Either never parked, or an operator has already dealt with it. Not ours to lift.
            return false;
        }

        const { imapData, invalid } = await readImapData(this.redis, accountKey, this.logger, imapInfo);
        if (invalid) {
            // Leave an unreadable configuration alone rather than replacing it with a bare flag.
            return false;
        }

        if (!imapData || !imapData.disabled) {
            // The flag is already gone - an operator re-enabled the account by hand, or a full
            // `imap` rewrite dropped it. Retire the marker so it cannot authorize lifting a
            // later, deliberate disable.
            await this.redis.hdel(accountKey, AUTH_FAILURE_DISABLED_FIELD);
            return false;
        }

        imapData.disabled = false;

        // hSetExists rather than hset, so a concurrent account delete cannot be resurrected as a
        // hash holding nothing but this flag. Same reason disableAfterAuthFailures() writes it
        // that way.
        const clearTxn = createTransaction(this.redis, { logger: this.logger });
        clearTxn.add('hSetExists', accountKey, 'imap', JSON.stringify(imapData));
        clearTxn.add('hdel', accountKey, AUTH_FAILURE_DISABLED_FIELD);
        const { error } = await clearTxn.exec();

        if (error) {
            // Report what happened rather than a lifted flag the caller would follow with a
            // reconnect into an account that is still switched off.
            this.logger.error({ msg: 'Failed to re-enable IMAP for account', account: this.account, err: error });
            return false;
        }

        // `trigger` is 'resume' for the "Resume syncing" action, which retries the stored credentials
        this.logger.info({
            msg:
                trigger === 'resume'
                    ? 'Resumed an account that was switched off after authentication failures'
                    : 'Re-enabled IMAP for account after re-authorization',
            account: this.account,
            disabledAt
        });

        return true;
    }

    /**
     * "Resume syncing": turns an account back on after the auth-failure safety net switched it
     * off, and asks its worker to connect it again. The one implementation behind the admin UI
     * action and PUT /v1/account/{account}/resume.
     *
     * Lifts nothing but the safety net's own disable (see clearAuthFailureDisable), so it cannot
     * be used to undo an operator's deliberate send-only switch.
     *
     * @returns {Promise<Boolean>} True when the account was switched off and has been resumed,
     *   false when there was no such disable to lift
     */
    async resumeAfterAuthFailure() {
        if (!(await this.clearAuthFailureDisable('resume'))) {
            return false;
        }

        // The flag is already lifted, so the account is no longer parked whatever the dispatch
        // does. Losing it only delays the connection until the next periodic reconnect, which is
        // why notifyWorker() logs a failure rather than throwing it.
        await this.notifyWorker('reconnect');

        return true;
    }

    async create(accountData) {
        this.account = accountData.account;
        if (this.account === null) {
            // auogenerate ID
            this.account = accountData.account = await this.genId();
        }

        if (!this.account) {
            let message = 'Invalid account ID';
            let error = Boom.boomify(new Error(message), { statusCode: 400 });
            throw error;
        }

        let oauth2App;
        if (accountData.oauth2 && accountData.oauth2.provider) {
            // check if this OAuth2 provider exists
            oauth2App = await oauth2Apps.get(accountData.oauth2.provider);
            if (!oauth2App) {
                let message = 'Invalid or missing OAuth2 provider';
                let error = Boom.boomify(new Error(message), { statusCode: 400 });
                throw error;
            }
        }

        if (!accountData.imapIndexer && (accountData.imap || (oauth2App && (!oauth2App.baseScopes || oauth2App.baseScopes === 'imap')))) {
            accountData.imapIndexer = (await settings.get('imapIndexer')) || 'full';
        }

        // calendar and contacts sync the account does not set itself follow the instance defaults
        await applyPimSyncDefaults(accountData, settings);

        await this.assertAccountCap();

        const runIndex = await this.call({
            cmd: 'runIndex'
        });

        // Under the same lock as update(): the OAuth2 user uniqueness check below is a
        // check-then-set, and a re-registration racing an update or a token renewal of the same
        // account would otherwise interleave its write with theirs
        let result = await this.withUpdateLock(this.account, async () => await this.writeCreatedAccount(accountData, runIndex));

        if (!result || !result[1] || result[1][0] || result[1][1] !== 'OK') {
            let message = 'Something went wrong';
            let error = Boom.boomify(new Error(message), { statusCode: 500 });
            throw error;
        }

        return await this.finishCreate(accountData, result);
    }

    /**
     * Refuses a new account once a limited license's account cap is reached (lib/license-limits.js).
     * Re-saving an account that already exists is always allowed. Every way an account is added (the
     * API, the hosted form, the OAuth2 callback, service accounts) passes through create()
     */
    async assertAccountCap() {
        let licenseInfo;
        try {
            licenseInfo = await this.call({ cmd: 'license' });
        } catch (err) {
            // the main thread holds any account above the cap when it assigns them (enforceAccountCap
            // in server.js), so a license read that fails does not have to fail the create
            this.logger.warn({ msg: 'Could not read the license for the account cap', account: this.account, err });
            return;
        }
        const cap = accountCap(licenseInfo && licenseInfo.details);
        if (cap === null) {
            return;
        }

        const [[, exists], [, total]] = await this.redis
            .multi()
            .sismember(`${REDIS_PREFIX}ia:accounts`, this.account)
            .scard(`${REDIS_PREFIX}ia:accounts`)
            .exec();
        if (exists || total < cap) {
            return;
        }

        let error = Boom.boomify(new Error(accountLimitMessage(cap)), { statusCode: 403 });
        error.output.payload.code = 'EAccountLimit';
        error.output.payload.upgradeUrl = UPGRADE_URL;
        throw error;
    }

    /**
     * Refuses an account with a stored hold (lib/account-hold.js)
     * @returns {Promise<void>}
     */
    async assertNotPaused() {
        const paused = await pausedRefusal(this.redis, this.account);
        if (paused) {
            let error = Boom.boomify(paused, { statusCode: paused.statusCode });
            error.output.payload.code = paused.code;
            throw error;
        }
    }

    /**
     * Refuses a paused account and one the account cap of a limited license holds back, for the paths
     * that hand out what the main thread would otherwise refuse for it (the OAuth2 access token)
     * @returns {Promise<void>}
     */
    async assertNotHeld() {
        await this.assertNotPaused();

        const refusal = await heldRefusal(this.redis, this.account, this.call);
        if (refusal) {
            let error = Boom.boomify(refusal, { statusCode: 403 });
            error.output.payload.code = refusal.code;
            error.output.payload.upgradeUrl = UPGRADE_URL;
            throw error;
        }
    }

    // The write half of create(), run under the account update lock
    async writeCreatedAccount(accountData, runIndex) {
        // Registering an existing account again keeps the stored fields the payload leaves out, the DAV
        // login among them, so the rule of update() applies here as well
        const stored = await this.redis.hgetall(this.getAccountKey());
        if (stored && stored.account && stored.dav) {
            const oldAccountData = this.unserializeAccountData(stored, { deferCredentials: true });
            await this.decryptCredentials(oldAccountData);
            keepStoredDavPassword(accountData, oldAccountData);
        }

        let pipeline = this.redis
            .multi()
            .hgetall(this.getAccountKey())
            .hmset(this.getAccountKey(), this.serializeAccountData(accountData))
            .hsetnx(this.getAccountKey(), 'state', ACCOUNT_STATES.INIT)
            .hsetnx(this.getAccountKey(), 'runIndex', runIndex.toString())
            .hsetnx(this.getAccountKey(), `state:count:${ACCOUNT_STATES.CONNECTED}`, '0')
            .sadd(`${REDIS_PREFIX}ia:accounts`, this.account)
            // when the account was first created: the oldest ones keep syncing under an account cap
            .zadd(`${REDIS_PREFIX}ia:created`, 'NX', Date.now(), this.account);

        if (accountData.oauth2 && accountData.oauth2.provider) {
            pipeline = pipeline.sadd(`${REDIS_PREFIX}oapp:a:${accountData.oauth2.provider}`, this.account);
            if (accountData.oauth2.auth?.user) {
                await this.assertOAuth2UserUnbound(accountData.oauth2.provider, accountData.oauth2.auth.user);

                pipeline = pipeline.hset(`${REDIS_PREFIX}oapp:h:${accountData.oauth2.provider}`, accountData.oauth2.auth?.user?.toLowerCase(), this.account);
            }
        }

        return await pipeline.exec();
    }

    // The post-write half of create(): provider rebinding, auth-failure recovery and the worker dispatch
    async finishCreate(accountData, result) {
        let state;
        if (result[0][1] && result[0][1].account) {
            // existing user
            state = 'existing';

            // The account as it stood before the hmset above, from the snapshot the same pipeline
            // took. Read twice below - for the provider rebinding and for the recovery dispatch -
            // so it is unserialized once, outside the guard that only covers the rebinding.
            let oldAccountData = {};
            try {
                oldAccountData = this.unserializeAccountData(result[0][1]);
            } catch (err) {
                this.logger.error({ msg: 'Failed to read the stored account', account: this.account, err });
            }

            try {
                if (
                    oldAccountData?.oauth2?.provider &&
                    oldAccountData?.oauth2?.auth?.user &&
                    oldAccountData.oauth2.provider !== accountData.oauth2?.provider &&
                    (await this.holdsOAuth2Binding(oldAccountData.oauth2.provider, oldAccountData.oauth2.auth.user))
                ) {
                    // remove previous entry if provider was updated
                    await this.redis.hdel(`${REDIS_PREFIX}oapp:h:${oldAccountData.oauth2.provider}`, oldAccountData.oauth2.auth?.user?.toLowerCase());
                }
            } catch (err) {
                // ignore
            }

            // Re-registration is the operator supplying fresh credentials, and for an account the
            // auth-failure safety net has switched off it is the whole fix: the hosted
            // authentication form and POST /v1/account both land here, and neither has any other
            // way to reach the flag. Without this an OAuth2 account stayed parked no matter how
            // many times it was re-authorized, because create() writes no `imap` field of its own
            // and the synthesized `{"disabled":true}` blob survived untouched.
            //
            // The reconnect is decided by what was stored BEFORE this write, not by whether the
            // flag ended up lifted: a payload asking for IMAP to stay off lifts nothing, and either
            // way the account was not connecting and this write is what changed that.
            const wasParked = !!authFailureDisabledAt(oldAccountData);

            // A password configuration means nothing on an OAuth2 account: getImapConfig() builds
            // the connection from the provider table and reads `imap` only when there is no OAuth2
            // credential. So when a re-registration switches the account to OAuth2, the stored one
            // is left over from the account's previous life, and left in place its `disabled` flag
            // switches the new account off - the API clients honor the flag since the safety net
            // started writing it - with no marker, no badge, and no IMAP card to clear it from. A
            // password account the safety net parked, then re-registered with OAuth2 under the same
            // id, is exactly that account.
            const credentialTypeChanged = !!(accountData.oauth2 && !('imap' in accountData) && oldAccountData.imap?.host);
            if (credentialTypeChanged) {
                // The marker goes with the blob: a dropped configuration carries no park to lift
                await this.redis.hdel(this.getAccountKey(), 'imap', AUTH_FAILURE_DISABLED_FIELD);
                this.logger.info({ msg: 'Dropped the stored IMAP configuration of an account re-registered with OAuth2', account: this.account });
            } else {
                await this.resolveAuthFailureDisable(imapDisabledIntent(accountData), oldAccountData, true);
            }

            const oldState = result[0][1].state;
            // The credential type changing is a reason of its own for the full reconnect: the
            // assigned client is of the old type, and cmd:'update' cannot switch it.
            if (ERROR_STATES.includes(oldState) || wasParked || credentialTypeChanged) {
                // Re-registration of an account that is not operational (the interactive OAuth
                // re-auth redirect and the IMAP re-credentials form both land here).
                // cmd:'update' only calls reconnect() on the existing client instance, which cannot
                // switch client type (IMAP to API or back) and is a no-op against a torn-down
                // connection, so syncing would not resume without a manual "Reconnect". cmd:'reconnect'
                // closes and re-assigns a fresh client of the correct provider type. assignConnection
                // sets the state to "connecting" before any network work, so this cannot loop.
                // Needs no credential-change check (unlike update()): create() runs only on explicit
                // re-registration, never on routine token renewal, so there is no healthy-account
                // churn to suppress here.
                this.logger.info({
                    msg: 'Account re-created while not operational, requesting full reconnect',
                    account: this.account,
                    state: oldState,
                    wasParked
                });
                try {
                    await this.call({
                        cmd: 'reconnect',
                        account: this.account,
                        timeout: this.timeout
                    });
                } catch (err) {
                    // Credentials are already persisted (the hmset above returned OK). A failed
                    // reconnect dispatch must not fail the re-auth or surface a 500; the next periodic
                    // reconnect or a manual Reconnect will recover. Log and continue.
                    this.logger.error({ msg: 'Failed to request reconnect after re-auth', account: this.account, state: oldState, err });
                }
            } else {
                const identityChanged = !!accountData.oauth2 && oauth2Identity(oldAccountData.oauth2) !== oauth2Identity(accountData.oauth2);
                await this.notifyWorker(identityChanged ? 'reconnect' : 'update');
            }
        } else {
            state = 'new';
            // a deleted account under this id may have left an index behind, e.g. a sync round that outlived it
            await new PimIndex(this.redis, this.account)
                .clear()
                .catch(err => this.logger.error({ msg: 'Failed to clear the calendar and contacts index', account: this.account, err }));
            await this.notifyWorker('new');
        }

        return { account: this.account, state };
    }

    async delete(opts) {
        opts = opts || {};

        let accountData = await this.loadAccountData(this.account);

        // revoke: 'required' keeps the account unless the grant is gone. A grant that cannot even be
        // attempted is refused before anything is torn down
        let required = opts.revoke === 'required';
        let grant = opts.revoke ? await this.findRevocableGrant(accountData) : null;
        let revocation = grant?.reason ? { attempted: false, revoked: false, reason: grant.reason } : undefined;
        if (required && revocation && grantRemains(revocation)) {
            throw revocationNotConfirmed(revocation);
        }

        // First, while the record and its token still exist: the worker's own teardown after the
        // unlink below has no token left, so the Graph subscription and the Gmail watch used to
        // outlive the account. Ahead of the revoke for the same reason
        await this.releaseRemoteResources();

        if (grant) {
            if (!revocation) {
                revocation = Object.assign({ attempted: true }, await grant.client.revokeToken(grant.token));
            }

            this.logger[revocation.revoked ? 'info' : 'warn']({ msg: 'OAuth2 grant revocation before account delete', account: this.account, revocation });

            if (required && grantRemains(revocation)) {
                // The teardown above stopped the Gmail watch of an account that now stays. A
                // reconnect sets it up again; not awaited, the refusal does not depend on it and
                // notifyWorker() logs its own failure
                this.notifyWorker('reconnect');
                throw revocationNotConfirmed(revocation);
            }
        }

        // UNLINK rather than DEL throughout: none of these need the memory reclaimed synchronously,
        // and the outbox and the message ID index can hold enough entries that freeing them inline
        // would block Redis for every other worker.
        //
        // The outbox is read and unlinked in the same transaction, because that hash is the only
        // mapping from an account to the submit queue jobs of the messages it has not delivered
        // yet, and those jobs outlive the account otherwise. Reading it here means the ID list is
        // exactly what was unlinked, and costs no extra round trip.
        let pipeline = this.redis
            .multi()
            .hkeys(`${REDIS_PREFIX}iaq:${this.account}`) // queued message IDs, removed from the submit queue below
            .unlink(this.getAccountKey())
            .srem(`${REDIS_PREFIX}ia:accounts`, this.account)
            .zrem(`${REDIS_PREFIX}ia:created`, this.account) // creation time, for the account cap
            .srem(`${REDIS_PREFIX}ia:capheld`, this.account) // held back by the account cap
            .hdel(HOLD_KEY, this.account) // paused, see lib/account-hold.js
            .unlink(this.getMailboxListKey()) // mailbox list
            .unlink(this.getMailboxHashKey()) // mailbox list for ID references
            .unlink(`${REDIS_PREFIX}iar:b:${this.account}`) // retired bounce store, an older version sharing this Redis may still write it
            .unlink(`${REDIS_PREFIX}iar:s:${this.account}`) // seen messages list
            .unlink(`${REDIS_PREFIX}iaq:${this.account}`) // delayed message queue
            .unlink(`${REDIS_PREFIX}iac:${this.account}`) // cache hash
            .unlink(`${REDIS_PREFIX}iap:${this.account}`) // external event notification queue
            .unlink(this.getDeferredQueueKey()) // mailbox changes waiting for a retry

            .unlink(`${REDIS_PREFIX}tpl:${this.account}:i`) // stored templates index
            .unlink(`${REDIS_PREFIX}tpl:${this.account}:c`); // stored templates index

        if (accountData.oauth2?.provider) {
            pipeline = pipeline.srem(`${REDIS_PREFIX}oapp:a:${accountData.oauth2.provider}`, this.account);
            if (await this.holdsOAuth2Binding(accountData.oauth2.provider, accountData.oauth2.auth?.user)) {
                pipeline = pipeline.hdel(`${REDIS_PREFIX}oapp:h:${accountData.oauth2.provider}`, accountData.oauth2.auth?.user?.toLowerCase());
            }
        }

        let result = await pipeline.exec();

        // The account's access tokens go with it - see tokens.deleteForAccount(), which owns the
        // account's token index too. Deliberately on this side of the transaction: while the account
        // record exists a token can still be minted against it, and both mint paths check that
        // record first, so revoking once it is unlinked closes all but a vanishing window. Best
        // effort, like the queued messages below - the account still has to go, and anything left
        // behind stays on the access token listing, marked as bound to a deleted account.
        try {
            await tokens.deleteForAccount(this.account);
        } catch (err) {
            this.logger.error({ msg: 'Failed to delete the access tokens of an account', account: this.account, err });
        }

        // Sessions the account or its tokens opened end now
        await publishRevocation({ type: 'account', account: this.account });

        // Its exports go with it, best effort like the tokens above: the account has to go anyway
        try {
            const exports = await Export.deleteForAccount(this.account);
            if (exports) {
                this.logger.info({ msg: 'Removed exports of a deleted account', account: this.account, exports });
            }
        } catch (err) {
            this.logger.error({ msg: 'Failed to remove the exports of a deleted account', account: this.account, err });
        }

        // So do the webhook routes bound to it, best effort as well
        try {
            const routes = await Webhooks.deleteForAccount(this.account);
            if (routes) {
                this.logger.info({ msg: 'Removed webhook routes of a deleted account', account: this.account, routes });
            }
        } catch (err) {
            this.logger.error({ msg: 'Failed to remove the webhook routes of a deleted account', account: this.account, err });
        }

        // The remembered answers to submissions: a later account under this id could otherwise be told that
        // its message was queued already
        try {
            await this.deleteIdempotencyRecords();
        } catch (err) {
            this.logger.error({ msg: 'Failed to remove the idempotency records of a deleted account', account: this.account, err });
        }

        // Results are positional: [0] is the outbox HKEYS, [1] the account key UNLINK. Both indexes
        // move if a command is inserted ahead of them.
        let queuedMessageIds = (result && result[0] && result[0][1]) || [];
        if (queuedMessageIds.length) {
            // Best effort: the account is already gone, so a queue that will not cooperate must not
            // turn a completed deletion into an error.
            try {
                let removed = await outbox.removeJobs(queuedMessageIds, { account: this.account, logger: this.logger });
                this.logger.info({ msg: 'Removed queued messages of a deleted account', account: this.account, queued: queuedMessageIds.length, removed });
            } catch (err) {
                this.logger.error({ msg: 'Failed to remove queued messages of a deleted account', account: this.account, err });
            }
        }

        // scan and delete keys
        // should we wait though? might take a lot of time
        // Best effort like the cleanups above: the account record is already gone
        try {
            await this.deleteOwnAccountKeys({ pim: true });
        } catch (err) {
            this.logger.error({ msg: 'Failed to delete the log keys of a deleted account', account: this.account, err });
        }

        let deleted = !!(result && result[1] && result[1][1]);
        if (deleted) {
            await this.notifyWorker('delete');
        }

        let response = { account: this.account, deleted };
        if (revocation) {
            // Only when revoke was requested, so a plain delete answers exactly as it always has
            response.revocation = revocation;
        }
        return response;
    }

    /**
     * Finds the grant a deletion with `revoke` should revoke.
     *
     * @returns {Promise<{client: Object, token: string}|{reason: string}>} The client and token to
     *   revoke with, or the reason there is nothing EmailEngine can revoke
     */
    async findRevocableGrant(accountData) {
        if (!accountData.oauth2?.provider) {
            return { reason: 'NotOAuth2' };
        }

        // Prefer refresh token over access token: revoking either invalidates the grant per Google's docs,
        // but the stored access token may be expired (a 400 from the provider would leave the grant intact),
        // while the refresh token is long-lived.
        let token = accountData.oauth2.refreshToken || accountData.oauth2.accessToken;
        if (!token) {
            return { reason: 'NoToken' };
        }

        try {
            let oauth2App = await oauth2Apps.get(accountData.oauth2.provider);
            if (!oauth2App) {
                return { reason: 'AppNotFound' };
            }
            // Workspace service accounts have no per-user grant to revoke
            if (oauth2App.provider === 'gmailService') {
                return { reason: 'ServiceAccount' };
            }
            let client = await oauth2Apps.getClient(accountData.oauth2.provider, {
                logger: this.logger,
                route: await this.getHttpRoute(accountData)
            });
            // GmailOauth and MailRuOauth implement it. Microsoft offers no endpoint that revokes one grant
            if (typeof client?.revokeToken !== 'function') {
                return { reason: 'Unsupported' };
            }
            return { client, token };
        } catch (err) {
            this.logger.warn({ msg: 'Failed to load the OAuth2 application to revoke a grant', account: this.account, err });
            return { reason: 'AppError' };
        }
    }

    // Creates the consumer side of a cross-thread download stream, with a guard listener:
    // the producer can post {error} before Hapi attaches its own 'error' listeners (or
    // while the setup call is still pending). Without a listener that emission is an
    // uncaught exception that kills the API worker.
    createDownloadStream(failureLogMessage) {
        const { port1, port2 } = new MessageChannel();
        const stream = new MessagePortReadable(port1);

        stream.on('error', err => {
            this.logger.error({ msg: failureLogMessage, account: this.account, err });
        });

        return { stream, port2 };
    }

    async getRawMessage(message) {
        await this.loadAccountData(this.account, true);

        const { stream, port2 } = this.createDownloadStream('Message source stream failed');

        let streamCreated;
        try {
            streamCreated = await this.call(
                {
                    cmd: 'getRawMessage',
                    account: this.account,
                    message,
                    timeout: this.timeout,
                    port: port2
                },
                [port2]
            );
        } catch (err) {
            // The setup call failed (timeout, worker gone, 404). Destroy the reader so
            // its MessagePort + listener are released instead of leaking, and so any
            // late producer data is not buffered forever.
            stream.destroy();
            throw err;
        }

        if (streamCreated && streamCreated.headers) {
            stream.headers = streamCreated.headers;
        }

        return stream;
    }

    async getAttachment(attachment) {
        await this.loadAccountData(this.account, true);

        const { stream, port2 } = this.createDownloadStream('Attachment stream failed');

        let streamCreated;
        try {
            streamCreated = await this.call(
                {
                    cmd: 'getAttachment',
                    account: this.account,
                    attachment,
                    timeout: this.timeout,
                    port: port2
                },
                [port2]
            );
        } catch (err) {
            // The setup call failed (timeout, worker gone, 404). Destroy the reader so
            // its MessagePort + listener are released instead of leaking, and so any
            // late producer data is not buffered forever.
            stream.destroy();
            throw err;
        }

        if (streamCreated && streamCreated.headers) {
            stream.headers = streamCreated.headers;
        }

        return stream;
    }

    async getMailboxListing(query) {
        let accountData = await this.loadAccountData(this.account, false);

        if (await this.isApiClient(accountData)) {
            let mailboxListing = await this.listMailboxes(query);

            if (mailboxListing && mailboxListing.error) {
                throw listingError(mailboxListing);
            }

            // just pass through, do nothing
            return mailboxListing;
        }

        let mailboxListing = await this.fetchLiveListing(accountData, query);

        let mailboxes = [];
        let storedListing = await this.redis.hgetallBuffer(this.getMailboxListKey());

        let mailboxListingMap = indexLiveListing(mailboxListing);

        let paths = Object.keys(storedListing || {});
        let pipelineResults = await this.readMailboxStatuses(paths);

        for (let i = 0; i < paths.length; i++) {
            let path = paths[i];
            try {
                let mailbox = this.mergeMailboxEntry(path, storedListing[path], mailboxListingMap, pipelineResults[i]);
                if (mailbox) {
                    mailboxes.push(mailbox);
                }
            } catch (err) {
                // should not happen
                if (logger.notifyError) {
                    logger.notifyError(err, { user: this.account, meta: { path, mailboxListing: typeof mailboxListing } });
                }

                let message = 'Failed to process stored mailbox listing';
                this.logger.error({ msg: message, path, mailboxListing: typeof mailboxListing, account: this.account, err });
                let error = Boom.boomify(new Error(message), { statusCode: 503 });
                error.output.payload.code = err.code;
                throw error;
            }
        }

        return mailboxes;
    }

    /**
     * Runs a live LIST for an IMAP account that is connected or asked for counters, and refuses
     * an account that has nothing stored to list yet. Resolves to the live listing, or undefined
     * when the stored listing is served on its own.
     */
    async fetchLiveListing(accountData, query) {
        if (accountData.state === ACCOUNT_STATES.CONNECTED || query.counters) {
            // run LIST
            let mailboxListing = await this.listMailboxes(query);
            if (mailboxListing && mailboxListing.error) {
                throw listingError(mailboxListing);
            }
            return mailboxListing;
        }

        if (accountData.state === ACCOUNT_STATES.UNSET) {
            // account has not been set up yet
            throw notReadyError('Syncing is disabled for the requested account', 'NotSyncing', accountData.state);
        }

        if (accountData.state === ACCOUNT_STATES.INIT || !(await this.redis.exists(this.getMailboxListKey()))) {
            // account has not been set up yet
            throw notReadyError('Requested account is not yet initialized', 'NotYetConnected', accountData.state);
        }

        return undefined;
    }

    /**
     * The status hash of every listed folder, in one round trip rather than one per folder
     */
    async readMailboxStatuses(paths) {
        let pipeline = this.redis.pipeline();
        for (let path of paths) {
            pipeline.hgetall(getMailboxStatusKey(this.account, path));
        }
        return await pipeline.exec();
    }

    /**
     * One folder of the listing: the stored entry, its status counters and the live LIST status.
     * Null for a corrupt stored entry.
     */
    mergeMailboxEntry(path, storedEntry, mailboxListingMap, pipelineResult) {
        // Returns false for a corrupt value. Skipping the folder (rather than pushing a
        // boxed primitive into the response) keeps the rest of the listing usable; the
        // IMAP sync purges the entry on its next pass (see getCurrentListing), which is
        // also where the corruption is escalated to the error tracker - once, with every
        // affected folder, instead of once per request from here. Until that pass runs
        // the folder is simply missing from a 200 response, which a client reconciling
        // its own state against this endpoint reads as a deletion.
        let decoded = decodeStoredMailboxEntry(storedEntry);
        if (!decoded) {
            this.logger.warn({ msg: 'Skipping corrupt stored mailbox listing entry', path, account: this.account });
            return null;
        }

        if (decoded.path && decoded.delimiter && decoded.path.indexOf(decoded.delimiter) >= 0) {
            decoded.parentPath = decoded.path.substring(0, decoded.path.lastIndexOf(decoded.delimiter));
        }

        let listedMailboxInfo = mailboxListingMap ? mailboxListingMap.get(path) : undefined;

        let mailboxInfo = {};
        let [pipelineErr, data] = pipelineResult || [];
        if (!pipelineErr && data && Object.keys(data).length) {
            mailboxInfo = {
                path: data.path || path,
                messages: data.messages && !isNaN(data.messages) ? Number(data.messages) : false,
                uidNext: data.uidNext && !isNaN(data.uidNext) ? Number(data.uidNext) : false
            };
        }

        return Object.assign(
            decoded,
            mailboxInfo,
            listedMailboxInfo && listedMailboxInfo.status
                ? {
                      status: listedMailboxInfo.status
                  }
                : {}
        );
    }

    // Worker backends return false for entities they can not find (e.g. an unknown mailbox path
    // or message ID on IMAP). Convert such results into a 404 error for the API.
    assertFound(result, message, code) {
        if (!result) {
            let error = Boom.boomify(new Error(message), { statusCode: 404 });
            error.output.payload.code = code;
            throw error;
        }
        return result;
    }

    assertMessageFound(result) {
        return this.assertFound(result, 'Requested message was not found', 'MessageNotFound');
    }

    assertFolderFound(result) {
        return this.assertFound(result, 'Requested mailbox folder was not found', 'FolderNotFound');
    }

    async updateMessage(message, updates) {
        await this.loadAccountData(this.account, true);

        let result = await this.call({
            cmd: 'updateMessage',
            account: this.account,
            message,
            updates,
            timeout: this.timeout
        });

        // IMAP backend returns false for unknown messages and folders
        return this.assertMessageFound(result);
    }

    async updateMessages(path, search, updates) {
        await this.loadAccountData(this.account, true);

        let result = await this.call({
            cmd: 'updateMessages',
            account: this.account,
            path,
            search,
            updates,
            timeout: this.timeout
        });

        // IMAP backend returns false for unknown folders
        return this.assertFolderFound(result);
    }

    async listMailboxes(query) {
        let options = {};
        if (query && query.counters) {
            options.statusQuery = {
                messages: true,
                unseen: true
            };
        }
        let x = await this.call({
            cmd: 'listMailboxes',
            account: this.account,
            options,
            timeout: this.timeout
        });

        return x;
    }

    async moveMessage(message, target, options) {
        await this.loadAccountData(this.account, true);

        let result = await this.call({
            cmd: 'moveMessage',
            account: this.account,
            message,
            target,
            options,
            timeout: this.timeout
        });

        // IMAP backend returns false for unknown messages and folders
        return this.assertMessageFound(result);
    }

    async moveMessages(source, search, target) {
        await this.loadAccountData(this.account, true);

        let result = await this.call({
            cmd: 'moveMessages',
            account: this.account,
            source,
            search,
            target,
            timeout: this.timeout
        });

        // IMAP backend returns false for unknown folders
        return this.assertFolderFound(result);
    }

    async deleteMessage(message, force) {
        await this.loadAccountData(this.account, true);

        let result = await this.call({
            cmd: 'deleteMessage',
            account: this.account,
            message,
            force,
            timeout: this.timeout
        });

        // IMAP backend returns false for unknown messages and folders
        return this.assertMessageFound(result);
    }

    async deleteMessages(path, search, force) {
        await this.loadAccountData(this.account, true);

        let result = await this.call({
            cmd: 'deleteMessages',
            account: this.account,
            path,
            search,
            force,
            timeout: this.timeout
        });

        // IMAP backend returns false for unknown folders
        return this.assertFolderFound(result);
    }

    async getQuota() {
        await this.loadAccountData(this.account, true);

        return await this.call({
            cmd: 'getQuota',
            account: this.account,
            timeout: this.timeout
        });
    }

    async createMailbox(path) {
        await this.loadAccountData(this.account, true);

        return await this.call({
            cmd: 'createMailbox',
            account: this.account,
            path,
            timeout: this.timeout
        });
    }

    async modifyMailbox(path, newPath, subscribed) {
        await this.loadAccountData(this.account, true);

        return await this.call({
            cmd: 'modifyMailbox',
            account: this.account,
            path,
            newPath,
            subscribed,
            timeout: this.timeout
        });
    }

    async deleteMailbox(path) {
        await this.loadAccountData(this.account, true);

        return await this.call({
            cmd: 'deleteMailbox',
            account: this.account,
            path,
            timeout: this.timeout
        });
    }

    async getText(text, options) {
        // Markdown is made from the web-safe rendering
        options = expandBodyFormat(Object.assign({}, options));
        if (options.webSafeHtml) {
            // Both bodies are needed to build the web-safe rendering: the generator falls back to
            // the plaintext part when the message carries no HTML one, and the thread-collapse
            // analysis reads whichever of the two the extractor picks.
            options = Object.assign({}, options, { textType: '*' });
        }

        await this.loadAccountData(this.account, true);

        let textData = await this.call({
            cmd: 'getText',
            account: this.account,
            text,
            options,
            timeout: this.timeout
        });

        // IMAP backend returns false for unknown messages and folders
        textData = this.assertMessageFound(textData);
        return options.webSafeHtml ? webSafeTextResponse(textData, options) : textData;
    }

    async getMessage(message, options) {
        applyWebSafeHtmlOptions(options);

        await this.loadAccountData(this.account, true);

        let messageData = await this.call({
            cmd: 'getMessage',
            account: this.account,
            message,
            options,
            timeout: this.timeout
        });

        return this.assertMessageFound(messageData);
    }

    async getMessages(messageIds, options) {
        await this.loadAccountData(this.account, true);
        return await this.call({
            cmd: 'getMessages',
            account: this.account,
            messageIds,
            options,
            timeout: this.timeout
        });
    }

    async listMessages(query) {
        await this.loadAccountData(this.account, true);

        let listing = await this.call(
            Object.assign(
                {
                    cmd: 'listMessages',
                    account: this.account
                },
                query,
                { timeout: this.timeout }
            )
        );

        // IMAP and Gmail backends return false for unknown folders
        return this.assertFolderFound(listing);
    }

    // A search is a listing with a `search` query; the same worker command answers both
    async searchMessages(query) {
        return await this.listMessages(query);
    }

    /**
     * The messages of one conversation, oldest first.
     *
     * Searched by thread id over the whole account ("\\All") unless a folder is named. An IMAP
     * account without an All Mail folder has no whole-account view, so its Inbox and Sent folders
     * are searched instead, where a conversation's two sides normally are.
     *
     * @param {String} threadId - the thread id the listings report
     * @param {Object} [opts]
     * @param {String} [opts.path] - search only this folder
     * @param {Number} [opts.limit] - at most this many messages
     * @param {Boolean} [opts.compact] - only what the short listing form needs
     * @returns {Promise<{threadId: String, total: Number, messages: Array}>}
     */
    async getThread(threadId, opts = {}) {
        const limit = opts.limit || THREAD_MAX_MESSAGES;
        const searchFolder = path => this.searchMessages({ path, search: { threadId }, pageSize: limit, page: 0, compact: opts.compact });

        let listings;
        if (opts.path) {
            listings = [await searchFolder(opts.path)];
        } else {
            try {
                listings = [await searchFolder('\\All')];
            } catch (err) {
                if (err.code !== 'AllMailNotAvailable') {
                    throw err;
                }
                listings = await Promise.all(['\\Inbox', '\\Sent'].map(path => searchFolder(path).catch(() => null)));
            }
        }

        // One message can turn up in more than one folder (IMAP); its emailId says so when the
        // server reports one, its Message-ID otherwise
        const byKey = new Map();
        for (const listing of listings) {
            for (const message of (listing && listing.messages) || []) {
                const key = message.emailId || message.messageId || `${message.path}:${message.id}`;
                if (!byKey.has(key)) {
                    byKey.set(key, { message, time: Date.parse(message.date) || 0 });
                }
            }
        }
        const messages = [...byKey.values()].sort((a, b) => a.time - b.time).map(entry => entry.message);

        return { threadId, total: messages.length, messages: messages.slice(0, limit) };
    }

    async uploadMessage(data) {
        await this.loadAccountData(this.account, true);

        let messageData = await this.call({
            cmd: 'uploadMessage',
            account: this.account,
            data,
            timeout: this.timeout
        });
        return messageData;
    }

    async submitMessage(data) {
        await this.loadAccountData(this.account, false);

        let messageData = await this.call(
            {
                cmd: 'submitMessage',
                account: this.account,
                data,
                // extended wait period when sending emails
                timeout: Math.max(this.timeout, 10 * 60 * 1000)
            }
            //typeof data.raw === 'object' ? [data.raw] : []
        );

        return messageData;
    }

    async queueMessage(data, meta) {
        await this.loadAccountData(this.account, false);

        let messageData = await this.call(
            {
                cmd: 'queueMessage',
                account: this.account,
                data,
                meta,
                timeout: this.timeout
            }
            //typeof data.raw === 'object' ? [data.raw] : []
        );
        return messageData;
    }

    /**
     * Runs one calendar or contacts operation in the worker that holds the account (see
     * lib/pim/service.js for the operations)
     * @param {string} op
     * @param {Object} [args]
     */
    async pimCall(op, args) {
        await this.loadAccountData(this.account, true);

        return await this.call({
            cmd: 'pimCall',
            account: this.account,
            op,
            args: args || {},
            timeout: this.timeout
        });
    }

    // The records live in day buckets shared by all accounts, see BaseClient.checkIdempotencyKey()
    async deleteIdempotencyRecords() {
        const pattern = `${escapeRedisGlob(encodeURIComponent(`mq/${this.account}`))}/*`;
        for (const bucket of getDateBuckets(IDEMPOTENCY_WINDOW).bucketKeys) {
            const key = `${REDIS_PREFIX}idempotency:bucket:${bucket}`;
            let cursor = '0';
            do {
                const [next, entries] = await this.redis.hscan(key, cursor, 'MATCH', pattern, 'COUNT', 1000);
                cursor = next;
                const fields = entries.filter((entry, i) => i % 2 === 0);
                if (fields.length) {
                    await this.redis.hdel(key, ...fields);
                }
            } while (cursor !== '0');
        }
    }

    // Deletes the per-account keys, `iam:<account>:*`. The glob also matches the keys of an
    // account whose id begins with this one and a colon, so the scan is filtered down to the keys
    // this account writes
    async deleteOwnAccountKeys(opts) {
        await redisScanDelete(
            this.redis,
            this.logger,
            `${escapeRedisGlob(REDIS_PREFIX)}iam:${escapeRedisGlob(this.account)}:*`,
            ownAccountKeyFilter(REDIS_PREFIX, this.account, opts)
        );
    }

    // Takes no caller input on purpose. The message is built from the account this object was
    // constructed for and nothing else: a query object merged over it used to let the caller
    // replace `cmd` and `account`, which turned a read on one account into any main-thread
    // command against any account.
    async listSignatures() {
        await this.loadAccountData(this.account, true);

        return await this.call({
            cmd: 'listSignatures',
            account: this.account,
            timeout: this.timeout
        });
    }

    /**
     * Requests a fresh connection for the account.
     *
     * Answers false rather than reporting a reconnect it knows will not happen. A reconnect
     * rebuilds the client, but init() checks the auth-failure disable before it dials out and
     * returns without connecting, so for a parked account the dispatch is a no-op - and saying
     * "reconnecting" to a caller whose account then stays offline is worse than saying no.
     * Recovering it takes fresh credentials, or the admin UI's "Resume syncing".
     *
     * @param {Object} data
     * @param {Boolean} data.reconnect - Only reconnect when true
     * @returns {Promise<Boolean>} Whether a reconnect was actually requested
     */
    async requestReconnect(data) {
        const accountData = await this.loadAccountData(this.account, false);

        if (!data.reconnect) {
            return false;
        }

        const disabledAt = authFailureDisabledAt(accountData);
        if (disabledAt) {
            this.logger.info({ msg: 'Skipped reconnect request for an account that is switched off', account: this.account, disabledAt });
            return false;
        }

        await this.call({
            cmd: 'reconnect',
            account: this.account,
            timeout: this.timeout
        });
        return true;
    }

    async requestSync(data) {
        await this.loadAccountData(this.account, true);

        if (data.sync) {
            await this.call({
                cmd: 'sync',
                account: this.account,
                // epoch ms, as it is stored with the recovery request
                since: data.since ? new Date(data.since).getTime() : undefined,
                timeout: this.timeout
            });
            return true;
        }
        return false;
    }

    async flush(data) {
        await this.loadAccountData(this.account);

        if (!data.flush) {
            return false;
        }

        // use a global lock to decrease Redis scanning operations
        let lockKey = ['flush' /*, this.account*/].join(':');

        // One flush at a time across the instance, and no waiting for it
        return await runLocked(
            this.getLock(),
            lockKey,
            // extended while the flush runs, so a stalled process frees it in minutes rather than half an hour
            { ttl: 2 * 60 * 1000, wait: false, extend: true },
            () => this.flushLocked(data),
            refuseUnavailableLock(
                this.logger,
                'Failed to get flush lock',
                { account: this.account, lockKey },
                {
                    statusCode: 429,
                    code: 'LockFail',
                    message: 'One flush operation at a time allowed, try again later',
                    logMessage: 'Failed to get flush lock, another flush is already running',
                    failureMessage: 'Failed to get flush lock, try again later'
                }
            )
        );
    }

    /**
     * The part of flush() that runs under the flush lock: pauses the account, clears its sync
     * state and resumes it a few seconds later
     * @param {Object} data - The flush request
     */
    async flushLocked(data) {
        await this.call({
            cmd: 'pause',
            account: this.account,
            timeout: this.timeout
        });

        let notifyFrom = data.notifyFrom && data.notifyFrom !== 'now' ? data.notifyFrom : new Date();
        let imapIndexer = data.imapIndexer;

        try {
            let pipeline = this.redis
                .multi()
                // start syncing new messages from current time
                .hset(this.getAccountKey(), 'notifyFrom', notifyFrom.toISOString())
                // mark connection count to 0 to trigger `accountInitialized` event
                .hset(this.getAccountKey(), `state:count:${ACCOUNT_STATES.CONNECTED}`, '0')
                // The Gmail API and Graph clients keep their sync position in the account hash
                // rather than in the keys removed below. Without these a flushed Gmail account
                // went on from its old history ID, and a flushed Graph account kept the point
                // its announced set started from while the set itself was removed, so the next
                // recovery pass took every message since then for unannounced and announced it
                // again. Each client sets a fresh value when it starts.
                .hdel(this.getAccountKey(), ...FLUSHED_SYNC_FIELDS)
                .del(this.getMailboxListKey()) // mailbox list
                // Note: mailbox ID hash (iah:) and listRegistry are intentionally NOT deleted
                // to preserve message ID stability across reconnections. Message IDs depend on
                // the specific mailbox ID entries, so deleting them would invalidate existing IDs.
                .del(`${REDIS_PREFIX}iar:b:${this.account}`) // retired bounce store, an older version sharing this Redis may still write it
                .del(`${REDIS_PREFIX}iar:s:${this.account}`); // seen messages list

            if (imapIndexer) {
                pipeline = pipeline.hset(this.getAccountKey(), 'imapIndexer', imapIndexer);
            }

            await pipeline.exec();

            // scan and delete keys
            await this.deleteOwnAccountKeys();

            return true;
        } finally {
            let finalize = async () => {
                // Wait a bit before resuming. Just to be sure all pending processes have been completed.
                await new Promise(r => setTimeout(r, 5 * 1000));
                await this.call({
                    cmd: 'resume',
                    account: this.account,
                    timeout: this.timeout
                });
            };
            finalize().catch(err => {
                this.logger.error({ msg: 'Failed to finish flushing', account: this.account, err });
            });
        }
    }

    /**
     * Renews the stored OAuth2 access token unless it is valid for at least `minValidity`
     * @param {Object} [oauth2Opts] - Options for the OAuth2 client
     * @param {Object} [opts]
     * @param {number} [opts.minValidity=OAUTH_TOKEN_MIN_VALIDITY] - Lifetime in milliseconds the stored token must have left to be kept
     */
    async renewAccessToken(oauth2Opts, opts) {
        const minValidity = opts?.minValidity || OAUTH_TOKEN_MIN_VALIDITY;
        let lockKey = ['oauth', this.account].join(':');

        let accountData = await this.loadAccountData(this.account, false);
        if (accountData.oauth2?.expires > new Date(Date.now() + minValidity)) {
            return accountData;
        }

        return await runLocked(
            this.getLock(),
            lockKey,
            { ttl: 5 * 60 * 1000, wait: 1 * 60 * 1000 },
            () => this.renewAccessTokenLocked(oauth2Opts, minValidity),
            refuseUnavailableLock(this.logger, 'Failed to get renewal lock', { account: this.account, lockKey })
        );
    }

    /**
     * The part of renewAccessToken() that runs under the renewal lock: renews unless another
     * holder renewed meanwhile
     * @param {Object} oauth2Opts
     * @param {number} [minValidity=OAUTH_TOKEN_MIN_VALIDITY] - Lifetime in milliseconds a token renewed meanwhile must have left
     */
    async renewAccessTokenLocked(oauth2Opts, minValidity = OAUTH_TOKEN_MIN_VALIDITY) {
        try {
            let accountData = await this.loadAccountData(this.account, false);

            // check if the token was already renewed
            if (
                accountData.oauth2 &&
                accountData.oauth2.accessToken &&
                accountData.oauth2.expires &&
                accountData.oauth2.expires > new Date(Date.now() + minValidity)
            ) {
                this.logger.info({
                    msg: 'OAuth2 access token renewed while locked',
                    action: 'ensureAccessToken',
                    account: this.account,
                    user: accountData.oauth2.auth.user,
                    expires: accountData.oauth2.expires,
                    scopes: accountData.oauth2.scope,
                    oauth2App: accountData.oauth2.provider
                });
                return accountData;
            }

            const oAuth2Client = await oauth2Apps.getClient(
                accountData.oauth2.provider,
                Object.assign({}, oauth2Opts, { route: await this.getHttpRoute(accountData) })
            );

            let r = await oAuth2Client.refreshToken({
                refreshToken: accountData.oauth2.refreshToken,
                // user is needed if it's a service account
                user: accountData.oauth2.auth.user
            });

            if (r.tokenRequest?.userFlag) {
                await this.update({ account: accountData.account, oauth2: { partial: true, userFlag: r.tokenRequest?.userFlag } });
            }

            if (!r.access_token) {
                throw new Error('Failed to renew token');
            }

            let now = new Date();

            let updates = {
                accessToken: r.access_token,
                expires: new Date(now.getTime() + r.expires_in * 1000).toISOString(),
                generated: now.toISOString()
            };

            if (r.refresh_token) {
                updates.refreshToken = r.refresh_token;
                updates.refreshTokenGenerated = now.toISOString();
            }

            if (r.scope) {
                updates.scope = r.scope.split(/\s+/);
            }

            // Only the token fields are written, merged into whatever is stored at write time, and
            // only while the stored grant is still the one this renewal used. The account was read
            // before the provider round trip and without the update lock, so writing that whole
            // snapshot back put an older refresh token and scope list over a re-authorization that
            // landed meanwhile. userFlag is cleared by a null, which unserialize drops.
            let usedRefreshToken = accountData.oauth2.refreshToken;
            let writeResult = await this.update(
                { account: accountData.account, oauth2: Object.assign({ partial: true, userFlag: null }, updates) },
                { expectedRefreshToken: usedRefreshToken || '' }
            );

            if (writeResult && writeResult.skipped) {
                this.logger.info({
                    msg: 'Discarded a renewed OAuth2 access token, the account was re-authorized during the renewal',
                    action: 'ensureAccessToken',
                    account: this.account,
                    oauth2App: accountData.oauth2.provider
                });
                // The skipped write read the account as stored now, so that read is reused
                return writeResult.current || (await this.loadAccountData(this.account, false));
            }

            accountData.oauth2 = Object.assign(accountData.oauth2 || {}, updates);
            delete accountData.oauth2.userFlag;

            this.logger.info({
                msg: 'Renewed OAuth2 access token',
                action: 'ensureAccessToken',
                account: this.account,
                user: accountData.oauth2.auth.user,
                expires: updates.expires,
                scopes: updates.scope,
                oauth2App: accountData.oauth2.provider
            });

            return accountData;
        } catch (err) {
            this.logger.warn({
                msg: 'Failed to renew OAuth2 access token',
                action: 'ensureAccessToken',
                account: this.account,
                err
            });

            if (err.tokenRequest?.userFlag) {
                await this.update({ account: this.account, oauth2: { partial: true, userFlag: err.tokenRequest?.userFlag } });
            }

            throw err;
        }
    }

    async invalidateAccessToken() {
        let accountData = await this.loadAccountData(this.account, false);
        if (accountData.oauth2) {
            // Rewinding the expiry is the whole encoding of "invalidated", and isAccessTokenInvalidated()
            // below is its decoder: change one and change the other
            accountData.oauth2.expires = new Date(Date.now() - 24 * 3600 * 1000).toISOString();
            await this.update({ account: accountData.account, oauth2: { partial: true, expires: accountData.oauth2.expires } });
            this.logger.info({ msg: 'Invalidated the OAuth2 access token', account: this.account, expires: accountData.oauth2.expires });
        }
        return accountData;
    }

    async getActiveAccessTokenData(accountData) {
        // throws if account does not exist; a caller that just loaded the account passes it in
        accountData = accountData || (await this.loadAccountData(this.account));
        if (!accountData.oauth2 || !accountData.oauth2.auth || !accountData.oauth2.auth.user || !accountData.oauth2.provider) {
            let error = Boom.boomify(new Error('Not an OAuth2 account'), { statusCode: 403 });
            error.output.payload.code = 'AccountNotOAuth2';
            throw error;
        }

        if (await useAuthServerForOAuth2(accountData.oauth2, this.logger, { account: this.account, target: 'api' })) {
            // resolve credentials

            let authData;
            try {
                authData = await resolveCredentials(this.account, 'api');
            } catch (err) {
                // The authentication server's own HTTP status must not become EmailEngine's, which
                // is why resolveCredentials() keeps it in an `authRequest` record rather than on
                // err.statusCode. It is translated into a status of EmailEngine's own here:
                // returning it verbatim told an API client holding a perfectly valid EmailEngine
                // token that its token was rejected (401) or that the account does not exist (404).
                let transient = isTransientCredentialError(err);

                this.logger.error({
                    msg: 'Failed to resolve credentials from the authentication server',
                    account: this.account,
                    target: 'api',
                    status: credentialErrorStatus(err) || undefined,
                    transient,
                    err
                });

                let error = Boom.boomify(err, { statusCode: transient ? 503 : 403 });
                error.output.payload.code = transient ? 'AuthServerUnavailable' : 'AuthServerError';
                if (!transient) {
                    error.output.payload.authenticationFailed = true;
                }
                throw error;
            }

            return {
                account: accountData.account,
                user: authData.user,
                accessToken: authData.accessToken,
                provider: accountData.oauth2.provider,
                registeredScopes: accountData.oauth2.scope,
                cached: false
            };
        }

        let now = Date.now();
        let accessToken;
        let cached = false;

        if (!accountData.oauth2.accessToken || !accountData.oauth2.expires || accountData.oauth2.expires < new Date(now + OAUTH_TOKEN_MIN_VALIDITY)) {
            // renew access token
            try {
                await this.renewAccessToken();
                accountData = await this.loadAccountData(this.account);
                accessToken = accountData.oauth2.accessToken;
            } catch (err) {
                // The same line the authentication-server branch above draws, and for the same reason:
                // a token endpoint that could not be reached, or that answered 429 or a 5xx, has not
                // refused the refresh token, so it is the service being unavailable rather than the
                // credential being rejected. Reporting every renewal failure as 403
                // authenticationFailed told an API client to re-authorize an account whose credential
                // is fine, which is what the connection path has avoided since 2.79.
                const transient = isTransientCredentialError(err);

                let error = Boom.boomify(err, { statusCode: transient ? 503 : 403 });
                error.output.payload.code = transient ? 'OauthRenewUnavailable' : 'OauthRenewError';
                if (!transient) {
                    error.output.payload.authenticationFailed = true;
                }
                if (err.tokenRequest) {
                    error.output.payload.tokenRequest = err.tokenRequest;
                }
                throw error;
            }
        } else {
            accessToken = accountData.oauth2.accessToken;
            cached = true;
        }

        return {
            account: accountData.account,
            user: accountData.oauth2.auth.user,
            accessToken,
            provider: accountData.oauth2.provider,
            registeredScopes: accountData.oauth2.scope,
            expires:
                accountData.oauth2.expires && typeof accountData.oauth2.expires.toISOString === 'function'
                    ? accountData.oauth2.expires.toISOString()
                    : accountData.oauth2.expires,
            cached
        };
    }

    async isApiClient(accountData) {
        if (accountData.oauth2?.auth?.delegatedAccount) {
            try {
                let delegatedAccount = await resolveDelegatedAccount(this.redis, accountData.account);
                if (delegatedAccount) {
                    accountData.delegatedAccount = delegatedAccount;
                    let delegatedAccountRow = await this.redis.hgetall(accountDataKey(delegatedAccount));
                    let delegatedAccountData = this.unserializeAccountData(delegatedAccountRow, { skipDecrypt: true });
                    if (delegatedAccountData?.oauth2?.provider) {
                        let app = await oauth2Apps.get(delegatedAccountData.oauth2.provider);
                        return isApiBasedApp(app);
                    } else {
                        return false;
                    }
                }
            } catch (err) {
                // Invalid delegation config - treat as non-API client
                return false;
            }
        }

        if (accountData.oauth2?.provider) {
            let app = await oauth2Apps.get(accountData.oauth2.provider);
            return isApiBasedApp(app);
        }
        return false;
    }

    // The network route for this account's HTTP traffic, see getAccountHttpRoute()
    getHttpRoute(accountData) {
        return getAccountHttpRoute(this.redis, accountData);
    }

    async oauth2Request(url, method, payload, options) {
        let accountData = await this.loadAccountData(this.account);
        if (!accountData.oauth2 || !accountData.oauth2.auth || !accountData.oauth2.auth.user || !accountData.oauth2.provider) {
            let error = Boom.boomify(new Error('Not an OAuth2 account'), { statusCode: 403 });
            error.output.payload.code = 'AccountNotOAuth2';
            throw error;
        }

        let oAuth2Client = await oauth2Apps.getClient(accountData.oauth2.provider, {
            logger: this.logger,
            route: await this.getHttpRoute(accountData)
        });

        const tokenData = await this.getActiveAccessTokenData();
        if (!tokenData?.accessToken) {
            let error = Boom.boomify(new Error('Can not provide access token'), { statusCode: 403 });
            error.output.payload.code = 'MissingAccessToken';
            throw error;
        }

        if (oAuth2Client.apiBase) {
            let urlObj = new URL(url, oAuth2Client.apiBase);
            url = urlObj.href;
        }

        return await oAuth2Client.request(tokenData?.accessToken, url, method, payload, options);
    }

    /**
     * Queues the events of one Graph notification delivery, encoded as the envelope
     * pullQueueEvent() decodes. One write, so it is all or nothing, and not caught: the webhook
     * route has to answer with an error for Graph to deliver the notification again - a 202 after
     * a failed write lost it for good, and a partial write would repeat the events already queued
     * @param {Object[]} events - Queue events
     */
    async pushQueueEvents(events) {
        const t = new Date();
        let res = await this.redis.lpush(this.getExternalQueueKey(), ...events.map(e => msgpack.encode({ t, e })));

        this.logger.debug({
            msg: 'MS Graph subscription event',
            type: 'event',
            account: this.account,
            events,
            res
        });

        // Not awaited: the webhook route answers once this returns, and Graph marks an endpoint
        // slow, and then drops notifications it cannot recover, when more than a few of its
        // answers take over 3 seconds. The events are already stored, so a worker that is busy or
        // missing only delays them until its next drain
        Promise.resolve()
            .then(() => this.call({ cmd: 'externalNotify', accounts: [this.account] }))
            .catch(err => {
                this.logger.error({ msg: 'Failed to notify about queue changes', account: this.account, err });
            });
    }

    async pullQueueEvent() {
        let event;
        try {
            let evBuf = await this.redis.rpopBuffer(this.getExternalQueueKey());
            if (evBuf) {
                let { t, e } = msgpack.decode(evBuf);
                event = e;
                this.logger.debug({ msg: 'Processing event from the account queue', event, queueTime: t, queueDelay: (Date.now() - t.getTime()) / 1000 });
            }
        } catch (err) {
            this.logger.error({ msg: 'Failed to pull event from the account queue', err });
        }

        return event || null;
    }

    /**
     * Parks a mailbox change until `dueTime`. Kept in Redis rather than a timer so a restart in
     * between does not lose it
     * @param {Object} event - Any JSON-serializable description of the change
     * @param {number} dueTime - Epoch milliseconds
     */
    async deferChangeEvent(event, dueTime) {
        await this.redis.zadd(this.getDeferredQueueKey(), dueTime, JSON.stringify(event));
    }

    /**
     * Lists the deferred changes that are due, a bounded batch per call. Nothing is removed here:
     * each is swapped for its next attempt by leaseChangeEvent() only when it is processed, so a
     * worker that dies mid-batch loses none of them
     * @returns {Promise<{due: {event: Object, member: string}[], next: number|null}>} The due
     *   changes, and when the next one is due (epoch ms, null when none is left)
     */
    async listDueChangeEvents() {
        const deferredKey = this.getDeferredQueueKey();
        const now = Date.now();
        const [[, members], [, nextDue]] = await this.redis
            .multi()
            .zrangebyscore(deferredKey, '-inf', now, 'LIMIT', 0, DEFERRED_CHANGE_BATCH)
            .zrangebyscore(deferredKey, `(${now}`, '+inf', 'WITHSCORES', 'LIMIT', 0, 1)
            .exec();

        const due = [];
        for (const member of members) {
            try {
                due.push({ event: JSON.parse(member), member });
            } catch (err) {
                // one unreadable entry must not block every deferred change of the account
                this.logger.error({ msg: 'Dropping unreadable deferred mailbox change', account: this.account, member, err });
                await this.redis.zrem(deferredKey, member);
            }
        }

        let next = nextDue.length ? Number(nextDue[1]) : null;
        if (members.length === DEFERRED_CHANGE_BATCH) {
            // a full batch was due, there may be more behind it
            next = now;
        }

        return { due, next };
    }

    /**
     * Stores a request to recover missed MS Graph change notifications as a deferred change that
     * is due now, so it survives a worker that is not running, is retried when it fails, and
     * several requests are served by one recovery pass (see OutlookClient.syncMissedMessages())
     * @param {Object} [opts]
     * @param {string} [opts.reason='missed'] - What asks for it: 'missed' (the Graph lifecycle
     *   event) or 'manual' (Run sync)
     * @param {number} [opts.since] - Epoch ms the pass has to look back to, overriding its window
     */
    async queueMissedRecovery({ reason = 'missed', since } = {}) {
        const now = Date.now();
        const event = { type: 'missedRecovery', receivedAt: now, reason };
        if (since) {
            event.since = since;
        }
        await this.deferChangeEvent(event, now);
    }

    /**
     * Swaps a deferred change for its next attempt before it is processed, see
     * BaseClient.processDueDeferredEvents()
     * @param {string} member - As listDueChangeEvents() returned it
     * @param {Object|null} next - The next attempt, null when the attempts are used up
     * @param {number} dueTime - When the next attempt is due
     * @returns {Promise<string|null>} The stored member of the next attempt
     */
    async leaseChangeEvent(member, next, dueTime) {
        const deferredKey = this.getDeferredQueueKey();
        let pipeline = this.redis.multi().zrem(deferredKey, member);
        const nextMember = next ? JSON.stringify(next) : null;
        if (nextMember) {
            pipeline = pipeline.zadd(deferredKey, dueTime, nextMember);
        }
        await pipeline.exec();
        return nextMember;
    }

    /**
     * Moves a stored change to a new due time, when the change is already stored as the attempt
     * that is being deferred
     * @param {string} member - As leaseChangeEvent() returned it
     * @param {number} dueTime - Epoch milliseconds
     */
    async rescheduleChangeEvent(member, dueTime) {
        await this.redis.zadd(this.getDeferredQueueKey(), 'XX', dueTime, member);
    }

    /**
     * Drops a leased change once it was processed or given up on
     * @param {string} member - As listDueChangeEvents() returned it
     */
    async completeChangeEvent(member) {
        await this.redis.zrem(this.getDeferredQueueKey(), member);
    }
}

const DEFERRED_CHANGE_BATCH = 100;

// Cheap existence probe that does not load or decrypt account data. The `account` field is
// the mandatory marker field of the account hash (the same idiom the notify worker and
// genId() rely on), so its presence is the canonical "this account exists" signal.
async function accountExists(redis, account) {
    return (await redis.hexists(accountDataKey(account), 'account')) === 1;
}

/**
 * Same question as accountExists(), asked about a list of accounts in one round trip.
 *
 * lib/db.js enables no auto-pipelining, so probing a listing page's accounts one at a time is a
 * socket write each - up to 250 on the admin listings that call this.
 *
 * @param {Object} redis - Redis client
 * @param {Array} accounts - Account IDs to probe
 * @returns {Promise<Map<String, Boolean>>} keyed by account ID, in the order given
 */
async function accountsExist(redis, accounts) {
    if (!accounts || !accounts.length) {
        return new Map();
    }

    let pipeline = redis.pipeline();
    for (let account of accounts) {
        pipeline = pipeline.hexists(accountDataKey(account), 'account');
    }

    // A pipeline reports a per-command failure in its results rather than rejecting, and
    // extractMultiValues() reads such an entry as undefined - an account that could not be probed is
    // not an account that is known to exist
    let values = extractMultiValues(await pipeline.exec());

    return new Map(accounts.map((account, i) => [account, values[i] === 1]));
}

/**
 * The display fields of one account, without loading or decrypting anything.
 *
 * What a form that already holds an account id needs in order to show it back as something a
 * person recognises: a name, an address and a connection state. loadAccountData() answers the same
 * question by reading and decrypting the whole record, which is a lot of work for three strings on
 * a page that is not about that account.
 *
 * @param {Object} redis - Redis client
 * @param {String} account - Account ID
 * @returns {Promise<Object|null>} `{ account, name, email, state }`, or null when no such account exists
 */
async function accountSummary(redis, account) {
    if (!account) {
        return null;
    }

    // `account` is the existence marker (see accountExists); the rest are optional on a record
    let [exists, name, email, state] = await redis.hmget(accountDataKey(account), 'account', 'name', 'email', 'state');
    if (!exists) {
        return null;
    }

    return { account, name: name || '', email: email || '', state: state || 'init' };
}

/**
 * Tells whether an account's access token was invalidated by Account#invalidateAccessToken().
 *
 * The invalidation rewinds `expires` by a day and leaves `generated` alone, so the token reads
 * as a validity window that ends before it starts. A live token can never have that shape (a
 * renewal writes both fields from the same clock), which makes the inversion the marker.
 *
 * @param {Object} oauth2 - The parsed oauth2 record of an account (dates as Date objects)
 * @returns {boolean}
 */
function isAccessTokenInvalidated(oauth2) {
    return !!(oauth2 && oauth2.expires && oauth2.generated && oauth2.expires < oauth2.generated);
}

module.exports = {
    // the account cap of a limited license, as the account pages show it
    accountCapView,
    markHeldAccounts,
    THREAD_MAX_MESSAGES,
    keepStoredDavPassword,
    ENCRYPTED_ACCOUNT_FIELDS,
    CREDENTIAL_SECTIONS,
    TLS_SECRETS,
    FLUSHED_SYNC_FIELDS,
    Account,
    accountExists,
    accountsExist,
    accountSummary,
    authFailureDisabledAt,
    isAuthFailureDisabled,
    isImapDisabled,
    isOperatorDisabled,
    isAccessTokenInvalidated
};
