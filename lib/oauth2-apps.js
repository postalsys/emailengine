'use strict';

const { accountDataKey } = require('./redis-keys');
const { redis } = require('./db');
const msgpack = require('./msgpack');
const logger = require('./logger');
const {
    REDIS_PREFIX,
    TRANSIENT_NETWORK_CODES,
    GMAIL_PUBSUB_DEFAULT_EXPIRATION_TTL,
    GMAIL_PUBSUB_ACK_DEADLINE_SECONDS,
    ENCRYPTED_APP_KEYS
} = require('./consts');
const { encrypt, decrypt } = require('./encrypt');
const Boom = require('@hapi/boom');
const settings = require('./settings');
const { runLocked, refuseUnavailableLock, rethrowUnavailableLock, getSharedLock } = require('./lock-run');
const getSecret = require('./get-secret');
const { parentPort } = require('worker_threads');
const { matchesListQuery } = require('./tools');

/**
 * Record metrics for OAuth2 token operations
 * Works in both main thread and worker threads
 */
function recordTokenMetric(status, provider, statusCode) {
    const metricData = {
        cmd: 'metrics',
        key: 'oauth2TokenRefresh',
        method: 'inc',
        args: [{ status, provider, statusCode: String(statusCode) }],
        meta: {}
    };

    // If running in a worker thread, send to main thread
    if (parentPort) {
        try {
            parentPort.postMessage(metricData);
        } catch (err) {
            logger.warn({ msg: 'Failed to post metrics to parent', err });
        }
    }
    // If running in main thread, metrics will be handled by direct access
    // (main thread has direct access to the metrics object)
}

const { OutlookOauth } = require('./oauth/outlook');
const { GmailOauth, GMAIL_PROVIDERS, parseExternalAccountConfig, normalizeAuthMethod, SERVICE_AUTH_CREDENTIALS } = require('./oauth/gmail');
const { ExternalAccountSigner } = require('./oauth/external-account-signer');
const { formatExtraScopes } = require('./oauth/scope-list');
const { requestedScopes } = require('./oauth/requested-scopes');
const { assertPubSubLink } = require('./oauth/pubsub-link');
const crypto = require('crypto');
const { MailRuOauth, assertRequiredScopes: assertMailRuScopes } = require('./oauth/mail-ru');
const { SECRET_EXPIRY_PROVIDERS } = require('./oauth/secret-expiry');
const { checkAfterSave } = require('./oauth/secret-expiry-scheduler');

// Historical app IDs of the retired settings-based OAuth2 configuration. Only used by
// migrateLegacyApps(); migrated apps keep these IDs, but are otherwise regular apps.
const LEGACY_KEYS = ['gmail', 'gmailService', 'outlook', 'mailRu'];

// Full per-app settings key suffixes ever used by the legacy configuration
const LEGACY_FIELDS = [
    'Enabled',
    'RedirectUrl',
    'Client',
    'ClientId',
    'ClientSecret',
    'Authority',
    'ExtraScopes',
    'SkipScopes',
    'Key',
    'AuthFlag',
    'AuthMethod',
    'ExternalAccount'
];

// Even older generic service-account keys with no reader left anywhere; dropped without migration
const LEGACY_ORPHAN_KEYS = ['serviceClient', 'serviceKey', 'serviceExtraScopes'];

const LEGACY_CANDIDATE_KEYS = LEGACY_KEYS.flatMap(id => LEGACY_FIELDS.map(field => `${id}${field}`)).concat(LEGACY_ORPHAN_KEYS);

// One batched read for every legacy key; settings.getMulti() also decrypts stored secrets
const readLegacyValues = async () => await settings.getMulti(...LEGACY_CANDIDATE_KEYS);
const hasLegacyValues = values => Object.values(values).some(value => value !== null);

// A successful API request clears the app's auth flag. Checking for one costs a Redis read, so a
// client checks at most this often; setting a flag is never throttled
const AUTH_FLAG_CLEAR_INTERVAL = 60 * 1000;

// When each app's auth flag was last checked for clearing, keyed by app id. Kept here rather
// than in the client's closure because a token renewal builds a new client every time, and the
// first successful request of every one of them then read the meta blob again. Entries are
// dropped when the app is deleted
const authFlagClearChecks = new Map();

// Used when a token response carries no usable expires_in (Google's service tokens live an hour)
const DEFAULT_SERVICE_TOKEN_TTL = 3600;

// The service account fields the attached service account never reads: the metadata server alone
// decides which account the tokens belong to, so a stored address would name a principal the app
// does not act as, and operators granting roles to it would grant them to the wrong one
const SERVICE_ACCOUNT_IDENTITY_FIELDS = ['serviceClient', 'serviceClientEmail'];

// Drops the credentials a gmailService app's method does not use, so nothing is stored that the app
// would never present
function withoutOtherCredentials(data, authMethod) {
    let result = Object.assign({}, data);
    for (let field of Object.values(SERVICE_AUTH_CREDENTIALS)) {
        if (field && field !== SERVICE_AUTH_CREDENTIALS[authMethod]) {
            delete result[field];
        }
    }
    if (authMethod === 'metadataServer') {
        for (let field of SERVICE_ACCOUNT_IDENTITY_FIELDS) {
            delete result[field];
        }
    }
    return result;
}

// The Pub/Sub topic and subscription a Pub/Sub app uses, by name within its project
function pubSubResourceNames(appData) {
    return {
        topic: appData.googleTopicName || `ee-pub-${appData.id}`,
        subscription: appData.googleSubscriptionName || `ee-sub-${appData.id}`
    };
}

// Whether a stored app's authentication method can no longer change: every saved gmailService app
function isAuthMethodLocked(appData) {
    return !!appData && appData.provider === 'gmailService';
}

// Workload Identity Federation signers, per app id. The signer caches the federated token and
// deduplicates concurrent refreshes, which only helps when it outlives the GmailOauth client
// built for each token renewal: without this every account ran its own STS exchange every hour.
// Keyed on a hash of the configuration so a changed one is never served from the cache, and
// dropped on app update and delete
const externalAccountSigners = new Map();

function getExternalAccountSigner(id, externalAccount) {
    let source = typeof externalAccount === 'string' ? externalAccount : JSON.stringify(externalAccount);
    let hash = crypto.createHash('sha256').update(source).digest('hex');

    let cached = externalAccountSigners.get(id);
    if (cached && cached.hash === hash) {
        return cached.signer;
    }

    let signer = new ExternalAccountSigner({
        config: parseExternalAccountConfig(externalAccount),
        logger: logger.child({ component: 'external-account-signer', app: id })
    });
    externalAccountSigners.set(id, { hash, signer });
    return signer;
}

const PUBSUB_PERM_MANAGE = 'Service client does not have permission to manage Pub/Sub topics. Grant the service user the "Pub/Sub Admin" role.';
const PUBSUB_PERM_VIEW = 'Service client does not have permission to view Pub/Sub topics. Grant the service user the "Pub/Sub Admin" role.';

// The binding Gmail push needs on the topic: Gmail's own service account as a publisher
const GMAIL_PUSH_MEMBER = 'serviceAccount:gmail-api-push@system.gserviceaccount.com';
const GMAIL_PUBLISHER_ROLE = 'roles/pubsub.publisher';

// A new object every time: the binding is sent to Google, stored on the app and returned
const gmailPublisherBinding = () => ({ members: [GMAIL_PUSH_MEMBER], role: GMAIL_PUBLISHER_ROLE });

// A Pub/Sub duration such as "2678400s" in seconds, null when absent or unparseable
function ttlSeconds(ttl) {
    let n = ttl ? parseInt(ttl, 10) : NaN;
    return Number.isFinite(n) ? n : null;
}

// The auth flag for a 403 on the topic lookup, the first request a new project sees: a project
// that never enabled the Pub/Sub API gets told so, with Google's own explanation
function topicLookupAuthFlag(err) {
    if (/Cloud Pub\/Sub API has not been used in project/.test(err?.oauthRequest?.response?.error?.message)) {
        return {
            message: 'Enable the Cloud Pub/Sub API for your project before using the service client. Check the server response below for details.',
            description: err?.oauthRequest?.response?.error?.message
        };
    }
    return { message: PUBSUB_PERM_MANAGE };
}

const OAUTH_PROVIDERS = {
    gmail: 'Gmail',
    gmailService: 'Gmail service accounts',
    outlook: 'Outlook (delegated)',
    outlookService: 'Outlook (application)',
    mailRu: 'Mail.ru'
};

// Providers that use app-only credentials (no interactive user login)
const SERVICE_ACCOUNT_PROVIDERS = new Set(['gmailService', 'outlookService']);

function oauth2ProviderData(provider, selector) {
    let caseName = provider.replace(/^./, c => c.toUpperCase());

    // Tabler icon name for the provider; rendered as the iconify class (admin UI) and the
    // framework-free ee-icon-* twin (public provider chooser) below the switch. When a provider
    // case introduces a new icon, add a matching .ee-icon-* definition to static/css/public.css.
    let iconName = 'mail';

    let providerData = {
        name: 'OAuth2',
        provider,
        caseName,
        comment: OAUTH_PROVIDERS[provider] || caseName,
        // Whether this provider can reach Gmail over the HTTP API instead of IMAP, which is what
        // `baseScopes: 'api'` selects. True of both Gmail providers: isApiBasedApp() keys on that
        // field and not on the provider, so a service account delegated gmail.modify is as API-based
        // as an interactive app. The form guards the controls that only make sense in that mode - the
        // scope presets, the Pub/Sub service account - on this rather than on one provider name.
        gmailApi: GMAIL_PROVIDERS.has(provider),
        // The two Microsoft providers share their fields (client ID label, Azure cloud), and the two
        // app-only providers share their account rules; the admin form reads these instead of
        // repeating each provider name
        microsoft: provider === 'outlook' || provider === 'outlookService',
        serviceAccount: SERVICE_ACCOUNT_PROVIDERS.has(provider)
    };

    switch (provider) {
        case 'gmail':
            iconName = 'brand-google';
            providerData.tutorialUrl = 'https://learn.emailengine.app/docs/accounts/gmail/gmail-imap';
            providerData.linkImage = '/static/providers/google_dark_edited.png';
            providerData.imap = {
                host: 'imap.gmail.com',
                port: 993,
                secure: true
            };
            providerData.smtp = {
                host: 'smtp.gmail.com',
                port: 465,
                secure: true
            };
            break;

        case 'gmailService':
            iconName = 'brand-google';
            providerData.tutorialUrl = 'https://learn.emailengine.app/docs/accounts/gmail/google-service-accounts';
            providerData.imap = {
                host: 'imap.gmail.com',
                port: 993,
                secure: true
            };
            providerData.smtp = {
                host: 'smtp.gmail.com',
                port: 465,
                secure: true
            };
            break;

        case 'outlookService':
        case 'outlook':
            {
                let imapHost = 'outlook.office365.com';
                let smtpHost = 'smtp.office365.com';

                switch (selector) {
                    case 'gcc-high':
                        imapHost = 'outlook.office365.us';
                        smtpHost = 'smtp.office365.us';
                        break;
                    case 'dod':
                        imapHost = 'outlook-dod.office365.us';
                        smtpHost = 'outlook-dod.office365.us';
                        break;
                    case 'china':
                        imapHost = 'partner.outlook.cn';
                        smtpHost = 'partner.outlook.cn';
                        break;
                }

                iconName = 'brand-windows';
                if (provider === 'outlook') {
                    providerData.tutorialUrl = 'https://learn.emailengine.app/docs/accounts/microsoft-365/outlook-365';
                    providerData.linkImage = '/static/providers/ms_light.svg';
                } else {
                    providerData.tutorialUrl = 'https://learn.emailengine.app/docs/accounts/microsoft-365/outlook-client-credentials';
                }
                providerData.imap = {
                    host: imapHost,
                    port: 993,
                    secure: true
                };
                providerData.smtp = {
                    host: smtpHost,
                    port: 587,
                    secure: false
                };
            }
            break;

        case 'mailRu':
            providerData.tutorialUrl = 'https://learn.emailengine.app/docs/accounts/mail-ru';
            providerData.imap = {
                host: 'imap.mail.ru',
                port: 993,
                secure: true
            };
            providerData.smtp = {
                host: 'smtp.mail.ru',
                port: 465,
                secure: true
            };
            break;

        default:
        // iconName keeps its 'mail' default
    }

    providerData.icon = `icon-[tabler--${iconName}]`;
    providerData.publicIcon = `ee-icon-${iconName}`;

    return providerData;
}

// Refuses to build a client from an app whose credentials are not set up
function assertCredentials(ready, providerLabel) {
    if (!ready) {
        let error = Boom.boomify(new Error(`OAuth2 credentials not set up for ${providerLabel}`), { statusCode: 400 });
        throw error;
    }
}

// How getClient() builds the client of each provider from its app record: the client class and
// the options read from the record. getClient() adds the flag setter and the caller's options,
// which win the merge.
const CLIENT_BUILDERS = {
    async gmail(apps, appData) {
        let clientId = appData.clientId;
        let clientSecret = appData.clientSecret ? await apps.decrypt(appData.clientSecret) : null;
        let redirectUrl = appData.redirectUrl;
        let scopes = requestedScopes(appData);

        assertCredentials(clientId && clientSecret && redirectUrl, 'Gmail');

        return {
            Client: GmailOauth,
            opts: {
                clientId,
                clientSecret,
                redirectUrl,
                scopes,
                googleProjectId: appData.googleProjectId,
                workspaceAccounts: appData.googleWorkspaceAccounts
            }
        };
    },

    async gmailService(apps, appData, id) {
        let serviceClient = appData.serviceClient;
        let authMethod = normalizeAuthMethod(appData.authMethod);
        let serviceKey = appData.serviceKey ? await apps.decrypt(appData.serviceKey) : null;
        let externalAccount = appData.externalAccount ? await apps.decrypt(appData.externalAccount) : null;

        let scopes = requestedScopes(appData);

        // A method with no stored credential (the attached service account) is always ready
        let credential = SERVICE_AUTH_CREDENTIALS[authMethod];
        assertCredentials(!credential || (serviceClient && !!{ serviceKey, externalAccount }[credential]), 'Gmail');

        return {
            Client: GmailOauth,
            opts: {
                serviceClient,
                authMethod,
                serviceKey,
                externalAccount,
                externalAccountSigner: authMethod === 'externalAccount' ? getExternalAccountSigner(id, externalAccount) : undefined,
                googleProjectId: appData.googleProjectId,
                serviceClientEmail: appData.serviceClientEmail,
                scopes,
                workspaceAccounts: appData.googleWorkspaceAccounts
            }
        };
    },

    async outlook(apps, appData) {
        let authority = await appData.authority;
        let clientId = appData.clientId;
        let clientSecret = appData.clientSecret ? await apps.decrypt(appData.clientSecret) : null;
        let redirectUrl = appData.redirectUrl;

        let cloud = appData.cloud || 'global';

        let scopes = requestedScopes(appData);

        assertCredentials(clientId && clientSecret && authority && redirectUrl, 'Outlook (delegated)');

        return {
            Client: OutlookOauth,
            opts: { authority, clientId, clientSecret, redirectUrl, scopes, cloud }
        };
    },

    async outlookService(apps, appData) {
        let authority = appData.authority;
        let clientId = appData.clientId;
        let clientSecret = appData.clientSecret ? await apps.decrypt(appData.clientSecret) : null;

        let cloud = appData.cloud || 'global';

        assertCredentials(clientId && clientSecret && authority, 'Outlook (application)');

        // Client credentials use {apiBase}/.default scope; per-scope config is not applicable
        return {
            Client: OutlookOauth,
            opts: { authority, clientId, clientSecret, cloud, provider: 'outlookService', useClientCredentials: true }
        };
    },

    async mailRu(apps, appData) {
        let clientId = appData.clientId;
        let clientSecret = appData.clientSecret ? await apps.decrypt(appData.clientSecret) : null;
        let redirectUrl = appData.redirectUrl;
        let scopes = requestedScopes(appData);

        assertCredentials(clientId && clientSecret && redirectUrl, 'Mail.ru');

        return {
            Client: MailRuOauth,
            opts: { clientId, clientSecret, redirectUrl, scopes }
        };
    }
};

// A manual client secret expiry is stored as an ISO string, or null when cleared ('' from a form)
function normalizeSecretExpiryDate(data) {
    if (data && typeof data === 'object' && 'clientSecretExpiresAt' in data) {
        let value = data.clientSecretExpiresAt;
        let time = value ? new Date(value).getTime() : NaN;
        data.clientSecretExpiresAt = Number.isFinite(time) ? new Date(time).toISOString() : null;
    }
    return data;
}

class OAuth2AppsHandler {
    constructor(options) {
        this.options = options || {};
        this.redis = this.options.redis;

        this.secret = null;

        this._pubSubBackfillDone = false;
        this._pubSubBackfillPromise = null;
    }

    async encrypt(value) {
        if (this.secret === null) {
            this.secret = await getSecret();
        }
        return encrypt(value, this.secret);
    }

    async decrypt(value) {
        if (this.secret === null) {
            this.secret = await getSecret();
        }
        return decrypt(value, this.secret);
    }

    getIndexKey() {
        return `${REDIS_PREFIX}oapp:i`;
    }

    getDataKey() {
        return `${REDIS_PREFIX}oapp:c`;
    }

    getSubscribersKey() {
        return `${REDIS_PREFIX}oapp:sub`;
    }

    getPubsubAppKey(pubsubApp) {
        return `${REDIS_PREFIX}oapp:pub:${pubsubApp}`;
    }

    getSettingsKey() {
        return `${REDIS_PREFIX}settings`;
    }

    async backfillPubSubApps() {
        if (this._pubSubBackfillDone) {
            return await this.redis.smembers(this.getSubscribersKey());
        }

        if (this._pubSubBackfillPromise) {
            return await this._pubSubBackfillPromise;
        }

        this._pubSubBackfillPromise = this._doBackfillPubSubApps();
        try {
            return await this._pubSubBackfillPromise;
        } finally {
            this._pubSubBackfillPromise = null;
        }
    }

    async _doBackfillPubSubApps() {
        let [subscriberIds, allIds] = await Promise.all([this.redis.smembers(this.getSubscribersKey()), this.redis.smembers(this.getIndexKey())]);
        let subscriberSet = new Set(subscriberIds);
        let missingIds = allIds.filter(id => !subscriberSet.has(id));
        if (!missingIds.length) {
            this._pubSubBackfillDone = true;
            return subscriberIds;
        }
        let bufKeys = missingIds.map(id => `${id}:data`);
        let entries = await this.redis.hmgetBuffer(this.getDataKey(), bufKeys);
        let toAdd = [];
        for (let i = 0; i < entries.length; i++) {
            if (!entries[i]) {
                continue;
            }
            try {
                let data = msgpack.decode(entries[i]);
                if (data.baseScopes === 'pubsub') {
                    toAdd.push(missingIds[i]);
                    logger.info({ msg: 'Backfilled pubsub app to subscribers set', app: missingIds[i] });
                }
            } catch (err) {
                logger.warn({ msg: 'Failed to decode app data during backfill', app: missingIds[i], err });
            }
        }
        if (toAdd.length) {
            await this.redis.sadd(this.getSubscribersKey(), ...toAdd);
            subscriberIds.push(...toAdd);
        }
        this._pubSubBackfillDone = true;
        return subscriberIds;
    }

    async list(page, pageSize, opts) {
        opts = opts || {};
        page = Math.max(Number(page) || 0, 0);
        pageSize = Math.max(Number(pageSize) || 20, 1);

        let startPos = page * pageSize;

        let idList;
        if (opts.pubsub) {
            idList = await this.backfillPubSubApps();
        } else {
            idList = await this.redis.smembers(this.getIndexKey());
        }
        idList = [].concat(idList || []).sort((a, b) => -a.localeCompare(b));

        let response = {
            total: idList.length,
            pages: Math.ceil(idList.length / pageSize),
            page,
            apps: []
        };

        //let keys = idList.slice(startPos, startPos + pageSize);
        let keys = idList;

        if (keys.length) {
            let bufKeys = keys.flatMap(id => [`${id}:data`, `${id}:meta`]);
            let list = await this.redis.hmgetBuffer(this.getDataKey(), bufKeys);
            for (let i = 0; i < list.length; i += 2) {
                let dataEntry = list[i];
                let metaEntry = list[i + 1];
                try {
                    let data = msgpack.decode(dataEntry);
                    if (metaEntry) {
                        try {
                            data.meta = msgpack.decode(metaEntry);
                        } catch (metaErr) {
                            logger.error({ msg: 'Failed to process app meta', app: keys[i / 2], entryLength: metaEntry?.length || 0, err: metaErr });
                        }
                    }
                    response.apps.push(data);
                } catch (err) {
                    logger.error({ msg: 'Failed to process app', app: keys[i / 2], entryLength: dataEntry?.length || 0, err });
                }
            }
        }

        if (opts.query) {
            response.apps = response.apps.filter(appData =>
                matchesListQuery(
                    appData,
                    [
                        'id',
                        'name',
                        'description',
                        'title',
                        'googleProjectId',
                        'clientId',
                        'serviceClientEmail',
                        'serviceClient',
                        'googleTopicName',
                        'googleSubscriptionName'
                    ],
                    opts.query
                )
            );
        }

        if (opts.provider && opts.provider.length) {
            const providers = [].concat(opts.provider);
            response.apps = response.apps.filter(appData => providers.includes(appData.provider));
        }

        // Recount after undecodable entries were skipped and query filters were applied
        response.total = response.apps.length;
        response.pages = Math.ceil(response.apps.length / pageSize);
        response.apps = response.apps.slice(startPos, startPos + pageSize);

        response.apps.forEach(app => {
            app.includeInListing = !!app.enabled;
            if (SERVICE_ACCOUNT_PROVIDERS.has(app.provider)) {
                // service accounts are always enabled
                app.enabled = true;
                app.includeInListing = false;
            }
        });

        return response;
    }

    async generateId() {
        let idNum = await this.redis.hincrby(this.getSettingsKey(), 'idcount', 1);

        let idBuf = Buffer.alloc(12);
        idBuf.writeBigUInt64BE(BigInt(Date.now()), 0);
        idBuf.writeUInt32BE(idNum, 8);

        return idBuf.toString('base64url');
    }

    // One-time startup migration: converts settings-based OAuth2 configuration ("legacy apps")
    // into regular app-store records. The historical app IDs (gmail, gmailService, outlook,
    // mailRu) are kept, so account references (accountData.oauth2.provider) keep resolving
    // without touching account data. The source settings keys are deleted last, after the app
    // records and the account backfill, which is what makes the migration both idempotent and
    // crash-safe: as long as any source key remains, the next startup re-enters and repeats
    // whichever steps are missing (create() is guarded by an existence check and the backfill
    // is an idempotent SADD). A Redis lock guards against parallel instances sharing one
    // Redis. Returns the list of migrated app IDs.
    async migrateLegacyApps() {
        // cheap presence probe before taking the lock
        if (!hasLegacyValues(await readLegacyValues())) {
            return [];
        }

        return await runLocked(
            getSharedLock(),
            'oauth:legacy:migrate',
            { ttl: 5 * 60 * 1000, wait: 2 * 60 * 1000 },
            () => this.migrateLegacyAppsLocked(),
            rethrowUnavailableLock(logger, 'Failed to get lock for the legacy OAuth2 app migration', {})
        );
    }

    // migrateLegacyApps() under the migration lock
    async migrateLegacyAppsLocked() {
        let migrated = [];
        // re-read inside the lock: another instance may have finished the migration already
        let values = await readLegacyValues();
        if (!hasLegacyValues(values)) {
            return [];
        }

        const normalizeScopes = value => {
            if (!Array.isArray(value)) {
                value = (value || '').toString().split(/[\s,]+/);
            }
            return value.filter(entry => entry);
        };

        // A stored secret whose decryption failed (a rotated or missing service secret) reads
        // back as null through settings.getMulti(), exactly like an absent key. Deleting the
        // source keys in that state would destroy the only copy of the ciphertext, so probe
        // the raw hash to tell the two apart and leave such an app entirely untouched - the
        // migration retries on the next startup, and restoring the correct service secret
        // makes it whole again.
        const encryptedCandidates = LEGACY_CANDIDATE_KEYS.filter(key => settings.encryptedKeys.includes(key));
        const rawEncryptedValues = await this.redis.hmget(this.getSettingsKey(), encryptedCandidates);
        const undecryptable = new Set(encryptedCandidates.filter((key, i) => rawEncryptedValues[i] !== null && values[key] === null));

        // Apps whose accounts should be (re-)linked, and apps whose source keys may be dropped
        let backfillable = [];
        let clearable = [];

        for (let legacyKey of LEGACY_KEYS) {
            const v = field => values[`${legacyKey}${field}`];

            let failedKeys = LEGACY_FIELDS.map(field => `${legacyKey}${field}`).filter(key => undecryptable.has(key));
            if (failedKeys.length) {
                logger.error({
                    msg: 'Skipped legacy OAuth2 app migration: stored credentials could not be decrypted. Restore the original service secret and restart',
                    app: legacyKey,
                    keys: failedKeys
                });
                continue;
            }

            // Same visibility rule the legacy listing applied: an app existed when it was
            // enabled or had a client configured. Stray keys without either (e.g. only a
            // redirect URL) never surfaced an app and are just cleaned up.
            let visible = !!(v('Enabled') || v('Client') || v('ClientId'));

            let exists = await this.redis.hexists(this.getDataKey(), `${legacyKey}:data`);

            if (visible && !exists) {
                let entry = {
                    provider: legacyKey,
                    // legacy apps never separated IMAP and API access; they always used IMAP scopes
                    baseScopes: 'imap',
                    description: 'Migrated from the deprecated settings-based OAuth2 configuration',
                    enabled: !!v('Enabled'),
                    extraScopes: normalizeScopes(v('ExtraScopes')),
                    skipScopes: normalizeScopes(v('SkipScopes'))
                };

                switch (legacyKey) {
                    case 'gmail':
                        entry.name = 'Gmail';
                        entry.clientId = v('ClientId');
                        entry.clientSecret = v('ClientSecret');
                        entry.redirectUrl = v('RedirectUrl');
                        break;

                    case 'gmailService':
                        entry.name = 'Gmail service';
                        entry.authMethod = normalizeAuthMethod(v('AuthMethod'));
                        entry.serviceClient = v('Client');
                        entry.serviceKey = v('Key');
                        entry.externalAccount = v('ExternalAccount');
                        // service apps are always treated as enabled
                        entry.enabled = true;
                        break;

                    case 'outlook':
                        entry.name = 'Outlook (delegated)';
                        entry.clientId = v('ClientId');
                        entry.clientSecret = v('ClientSecret');
                        entry.redirectUrl = v('RedirectUrl');
                        entry.authority = v('Authority');
                        // legacy config predates sovereign cloud support
                        entry.cloud = 'global';
                        break;

                    case 'mailRu':
                        entry.name = 'Mail.ru';
                        entry.clientId = v('ClientId');
                        entry.clientSecret = v('ClientSecret');
                        entry.redirectUrl = v('RedirectUrl');
                        break;
                }

                // Absent legacy keys read as nulls; drop them so the stored record looks like a
                // regular app entry (joi does the equivalent stripping for created apps)
                for (let key of Object.keys(entry)) {
                    if (entry[key] === null || typeof entry[key] === 'undefined' || entry[key] === '') {
                        delete entry[key];
                    }
                }

                // create() owns the record shape: it encrypts secret fields and stamps `created`
                await this.create(entry, { id: legacyKey });

                if (v('AuthFlag')) {
                    await this.setMeta(legacyKey, { authFlag: v('AuthFlag') });
                }

                migrated.push(legacyKey);
                logger.info({ msg: 'Migrated legacy OAuth2 app to the app registry', app: legacyKey, enabled: entry.enabled });
            }

            if (visible) {
                // Whether the record was created now or by an earlier interrupted run: as long
                // as the source keys are still around the backfill below has not been confirmed
                // done, and repeating it is a no-op
                backfillable.push(legacyKey);
            }

            clearable.push(legacyKey);
        }

        // Backfill the per-app account membership sets that the legacy code never maintained,
        // so account counts and app deletion safety checks see the existing accounts. The
        // per-user binding hash (oapp:h:*) is left to repopulate on the next account update.
        if (backfillable.length) {
            let backfillableSet = new Set(backfillable);
            let accounts = await this.redis.smembers(`${REDIS_PREFIX}ia:accounts`);
            let backfillReq = this.redis.multi();
            let backfillCount = 0;

            // read account data in pipelined chunks; large legacy installs can hold tens of
            // thousands of accounts and sequential reads would stall startup
            const CHUNK_SIZE = 500;
            for (let i = 0; i < accounts.length; i += CHUNK_SIZE) {
                let chunk = accounts.slice(i, i + CHUNK_SIZE);
                let readReq = this.redis.pipeline();
                for (let account of chunk) {
                    readReq = readReq.hget(accountDataKey(account), 'oauth2');
                }
                let rows = await readReq.exec();

                for (let j = 0; j < chunk.length; j++) {
                    let [err, oauth2Json] = rows[j];
                    if (err || !oauth2Json) {
                        continue;
                    }
                    let oauth2Data;
                    try {
                        oauth2Data = JSON.parse(oauth2Json);
                    } catch (parseErr) {
                        continue;
                    }
                    if (oauth2Data && oauth2Data.provider && backfillableSet.has(oauth2Data.provider)) {
                        backfillReq = backfillReq.sadd(`${REDIS_PREFIX}oapp:a:${oauth2Data.provider}`, chunk[j]);
                        backfillCount++;
                    }
                }
            }

            if (backfillCount) {
                await backfillReq.exec();
                logger.info({ msg: 'Linked existing accounts to migrated OAuth2 apps', accounts: backfillCount });
            }
        }

        // The copy is complete, drop the source settings keys (no-op when unset)
        if (clearable.length) {
            await this.redis.hdel(this.getSettingsKey(), ...clearable.flatMap(legacyKey => LEGACY_FIELDS.map(field => `${legacyKey}${field}`)));
        }

        let removedOrphans = await this.redis.hdel(this.getSettingsKey(), ...LEGACY_ORPHAN_KEYS);
        if (removedOrphans) {
            logger.info({ msg: 'Removed orphaned legacy OAuth2 service settings', keys: LEGACY_ORPHAN_KEYS });
        }

        return migrated;
    }

    async get(id) {
        let [getDataBuf, getMetaBuf] = await this.redis.hmgetBuffer(this.getDataKey(), [`${id}:data`, `${id}:meta`]);
        if (!getDataBuf) {
            return false;
        }

        let data;
        try {
            data = msgpack.decode(getDataBuf);
        } catch (err) {
            logger.error({ msg: 'Failed to process app', app: id, entryLength: getDataBuf?.length || 0, err });
            throw err;
        }

        if (getMetaBuf) {
            try {
                data.meta = msgpack.decode(getMetaBuf);
            } catch (err) {
                logger.error({ msg: 'Failed to process app meta', app: id, entryLength: getMetaBuf?.length || 0, err });
            }
        }

        data.includeInListing = !!data.enabled;
        if (SERVICE_ACCOUNT_PROVIDERS.has(data.provider)) {
            // service account are always enabled
            data.enabled = true;
            data.includeInListing = false;
        }

        data.accounts = await this.redis.scard(`${REDIS_PREFIX}oapp:a:${id}`);

        return data;
    }

    async create(data, opts) {
        // opts.id is internal-only: migrateLegacyApps() preserves the historical legacy app IDs
        const id = (opts && opts.id) || (await this.generateId());

        if (data && data.provider === 'gmailService') {
            data = withoutOtherCredentials(data, normalizeAuthMethod(data.authMethod));
        }
        normalizeSecretExpiryDate(data);
        assertMailRuScopes(data);

        // a Pub/Sub app from another project could never deliver to this one
        if (data && data.pubSubApp) {
            assertPubSubLink(data, await this.get(data.pubSubApp));
        }

        let encryptedValues = {};
        for (let key of ENCRYPTED_APP_KEYS) {
            if (data[key]) {
                encryptedValues[key] = await this.encrypt(data[key]);
            }
        }

        let entry = Object.assign({ id: null }, data || {}, encryptedValues, {
            id,
            created: new Date().toISOString()
        });

        let insertResultReq = this.redis
            .multi()
            .sadd(this.getIndexKey(), id)
            .hmset(this.getDataKey(), {
                [`${id}:data`]: msgpack.encode(entry)
            });

        if (data.pubSubSubscription || entry.baseScopes === 'pubsub') {
            insertResultReq = insertResultReq.sadd(this.getSubscribersKey(), id);
        }

        if (data.pubSubApp) {
            insertResultReq = insertResultReq.sadd(this.getPubsubAppKey(data.pubSubApp), id);
        }

        let insertResult = await insertResultReq.exec();

        let errorEntry = insertResult.find(entry => entry && entry[0]);
        if (errorEntry) {
            throw errorEntry[0];
        }

        const result = {
            id,
            created: true
        };

        if (SECRET_EXPIRY_PROVIDERS.has(entry.provider)) {
            checkAfterSave(id);
        }

        await this.tryEnsurePubsub(id, result);

        return result;
    }

    async update(id, data, opts) {
        opts = opts || {};

        // `tenant` is a UI-style alias for an Outlook directory tenant ID. Only honor it when
        // the caller explicitly selected it via authority='tenant' (the UI form convention) -
        // a stray tenant value alone must not overwrite the stored authority.
        if (data && typeof data === 'object' && 'tenant' in data) {
            if (data.tenant && data.authority === 'tenant') {
                data.authority = data.tenant;
            }
            delete data.tenant;
        }

        let existingDataBuf = await this.redis.hgetBuffer(this.getDataKey(), `${id}:data`);
        if (!existingDataBuf) {
            let err = new Error('Document was not found');
            err.code = 'NotFound';
            err.statusCode = 404;
            throw err;
        }

        let existingData = msgpack.decode(existingDataBuf);
        normalizeSecretExpiryDate(data);
        if (data && 'skipScopes' in data) {
            assertMailRuScopes(Object.assign({}, existingData, data));
        }

        // The next client is built from the updated configuration. Not on the partial writes that
        // store a renewed service token: the cache key already covers a changed configuration
        if (!opts.partial || (data && 'externalAccount' in data)) {
            externalAccountSigners.delete(id);
        }

        // The authentication method is fixed once an app is saved: pin the stored one, and drop the
        // other methods' credentials from the merged record below. The admin form's update schema defaults an omitted authMethod
        // to serviceKey, which would otherwise turn an attached service account app into a keyless
        // key-signed one
        let lockedAuthMethod = isAuthMethodLocked(existingData) ? normalizeAuthMethod(existingData.authMethod) : null;
        if (lockedAuthMethod) {
            data = Object.assign({}, data || {}, { authMethod: lockedAuthMethod });
        }

        let oldPubSubApp = existingData.pubSubApp || null;

        // Checked when the link or the project changes, on the record as it will be stored. A pair
        // stored before the check existed keeps working as it did (polled) until one of them changes
        if (data && ('pubSubApp' in data || 'googleProjectId' in data)) {
            let merged = Object.assign({}, existingData, data);
            if (merged.pubSubApp) {
                assertPubSubLink(merged, await this.get(merged.pubSubApp));
            }
        }

        let secretExpiryReset = await this.secretExpiryReset(existingData, data);

        let encryptedValues = {};
        for (let key of ENCRYPTED_APP_KEYS) {
            if (data[key]) {
                encryptedValues[key] = await this.encrypt(data[key]);
            }
        }

        let entry = Object.assign(existingData, data || {}, encryptedValues, {
            id: existingData.id,
            created: existingData.created,
            updated: new Date().toISOString()
        });
        if (secretExpiryReset.secretChanged && !(data && 'clientSecretExpiresAt' in data)) {
            // a date entered for the old secret says nothing about the new one
            entry.clientSecretExpiresAt = null;
        }
        if (lockedAuthMethod) {
            // on the merged record rather than the update alone, so a field saved before the method's
            // rules were this strict is cleared by the next write instead of kept forever
            entry = withoutOtherCredentials(entry, lockedAuthMethod);
        }

        let updates = {
            [`${id}:data`]: msgpack.encode(entry)
        };

        let insertResultReq = this.redis.multi().sadd(this.getIndexKey(), id).hmset(this.getDataKey(), updates);

        if (data.pubSubSubscription || entry.baseScopes === 'pubsub') {
            insertResultReq = insertResultReq.sadd(this.getSubscribersKey(), id);
        }

        if (data.pubSubApp) {
            if (oldPubSubApp && oldPubSubApp !== data.pubSubApp) {
                insertResultReq = insertResultReq.srem(this.getPubsubAppKey(oldPubSubApp), id);
            }
            insertResultReq = insertResultReq.sadd(this.getPubsubAppKey(data.pubSubApp), id);
        } else if (oldPubSubApp && 'pubSubApp' in data) {
            // pubSubApp was explicitly cleared
            insertResultReq = insertResultReq.srem(this.getPubsubAppKey(oldPubSubApp), id);
        }

        let insertResult = await insertResultReq.exec();

        let errorEntry = insertResult.find(entry => entry && entry[0]);
        if (errorEntry) {
            throw errorEntry[0];
        }

        if (opts.partial) {
            return {
                id,
                updated: true
            };
        }

        // clear auth flag, and forget a secret expiry read for another secret or registration
        await this.setMeta(id, secretExpiryReset.reset ? { authFlag: null, secretExpiry: null } : { authFlag: null });
        if (secretExpiryReset.reset) {
            checkAfterSave(id);
        }

        const result = {
            id,
            updated: true
        };

        await this.tryEnsurePubsub(id, result);

        return result;
    }

    async del(id) {
        externalAccountSigners.delete(id);
        authFlagClearChecks.delete(id);

        let appData = await this.get(id);

        if (!appData) {
            return { id, deleted: false, accounts: 0 };
        }

        // Acquire the same lock used by ensurePubsub to prevent racing with recovery. Mirror the
        // deletion gate below (pubSubTopic || pubSubSubscription) so an app that only has a
        // subscription recorded is still locked before its resources are deleted.
        let needsPubSubLock = appData.pubSubTopic || appData.pubSubSubscription || appData.baseScopes === 'pubsub';
        if (!needsPubSubLock) {
            return await this.removeApp(id, appData);
        }

        let lockKey = ['oauth', 'pubsub', appData.id].join(':');
        return await runLocked(
            getSharedLock(),
            lockKey,
            { ttl: 5 * 60 * 1000, wait: 2 * 60 * 1000 },
            async () => {
                // Re-read under the lock so the ownership-flag deletion decision below acts on the
                // current record, not the snapshot taken before the lock - a concurrent ensurePubsub /
                // recovery run may have adopted or created a resource in the meantime. Keep the pre-lock
                // snapshot if the app was deleted while waiting, so best-effort GCP cleanup still runs.
                let lockedData = await this.get(id);
                return await this.removeApp(id, lockedData || appData);
            },
            rethrowUnavailableLock(logger, 'Failed to get lock for pubsub app deletion', { lockKey })
        );
    }

    /**
     * Removes an app's Pub/Sub resources (the ones EmailEngine created) and its records, see del()
     * @param {string} id - App ID
     * @param {Object} appData - The app, as read under the Pub/Sub lock when one is needed
     * @returns {Promise<Object>} `{ id, deleted, accounts }`
     */
    async removeApp(id, appData) {
        if (appData.pubSubTopic || appData.pubSubSubscription) {
            // try to delete the Pub/Sub resources EmailEngine created (deleteTopic skips any
            // resource marked unmanaged, i.e. adopted from a pre-existing GCP setup)
            try {
                await this.deleteTopic(appData);
            } catch (err) {
                logger.error({
                    msg: 'Failed to delete existing pubsub topic',
                    app: appData.id,
                    topic: appData.pubSubTopic,
                    subscription: appData.pubSubSubscription,
                    err
                });
            }
        }

        let pipeline = this.redis
            .multi()
            .srem(this.getIndexKey(), id)
            .hdel(this.getDataKey(), [`${id}:data`, `${id}:meta`])
            .scard(`${REDIS_PREFIX}oapp:a:${id}`)
            .del(`${REDIS_PREFIX}oapp:a:${id}`)
            .del(`${REDIS_PREFIX}oapp:h:${id}`)
            .srem(this.getSubscribersKey(), id);

        if (appData.pubSubApp) {
            pipeline = pipeline.srem(this.getPubsubAppKey(appData.pubSubApp), id);
        }

        if (appData.baseScopes === 'pubsub') {
            pipeline = pipeline.del(this.getPubsubAppKey(id));
        }

        let deleteResult = await pipeline.exec();

        let errorEntry = deleteResult.find(entry => entry && entry[0]);
        if (errorEntry) {
            throw errorEntry[0];
        }

        let deletedDocs = ((deleteResult[0] && deleteResult[0][1]) || 0) + ((deleteResult[1] && deleteResult[1][1]) || 0);

        return {
            id,
            deleted: deletedDocs >= 2,
            accounts: Number(deleteResult[2] && deleteResult[2][1]) || 0
        };
    }

    // Auth-failure flags of every registered app, for the site-wide admin alert (see the view
    // context in workers/api.js). Reads only the meta entries - one SMEMBERS plus one HMGET
    // however many apps exist - because it runs on every admin page render.
    /**
     * Whether an update makes the stored client secret expiry stale: a new secret, or another
     * registration (client ID, authority, cloud) the date was read from
     * @param {Object} existingData - the stored record, secrets still encrypted
     * @param {Object} data - the update
     * @returns {Promise<{reset: boolean, secretChanged: boolean}>}
     */
    async secretExpiryReset(existingData, data) {
        if (!data || !SECRET_EXPIRY_PROVIDERS.has(existingData.provider)) {
            return { reset: false, secretChanged: false };
        }
        let secretChanged = false;
        if (data.clientSecret) {
            let stored = existingData.clientSecret ? await this.decrypt(existingData.clientSecret) : null;
            secretChanged = data.clientSecret !== stored;
        }
        let registrationChanged = ['clientId', 'authority', 'cloud'].some(key => key in data && data[key] !== existingData[key]);
        return { reset: secretChanged || registrationChanged, secretChanged };
    }

    async listAuthFlags() {
        // sorted only so the alert order is stable across renders
        let idList = (await this.redis.smembers(this.getIndexKey())).sort();
        if (!idList.length) {
            return [];
        }

        let metaEntries = await this.redis.hmgetBuffer(
            this.getDataKey(),
            idList.map(id => `${id}:meta`)
        );

        let flags = [];
        for (let i = 0; i < idList.length; i++) {
            if (!metaEntries[i]) {
                continue;
            }
            let meta;
            try {
                meta = msgpack.decode(metaEntries[i]);
            } catch (err) {
                logger.error({ msg: 'Failed to process app meta', app: idList[i], entryLength: metaEntries[i].length, err });
                continue;
            }
            if (meta && meta.authFlag && meta.authFlag.message) {
                flags.push({ app: idList[i], authFlag: meta.authFlag });
            }
        }

        return flags;
    }

    /**
     * The setFlag callback handed to a provider client. The client calls it with no flag after
     * every successful request, which used to read and rewrite the whole shared meta blob each
     * time: two extra round trips per API call on one hot key, and a window for losing a
     * concurrent pubSubFlag or ttlWarning write. Clearing now happens only when a flag is actually
     * set, and is checked at most once per AUTH_FLAG_CLEAR_INTERVAL per app
     * @param {string} id - App ID
     * @param {string} provider - Provider name for logging
     * @returns {Function} async flag => void, never throws
     */
    createFlagSetter(id, provider) {
        return async flag => {
            try {
                if (flag) {
                    authFlagClearChecks.delete(id);
                    await this.setMeta(id, { authFlag: flag });
                    return;
                }
                let now = Date.now();
                if (now - (authFlagClearChecks.get(id) || 0) < AUTH_FLAG_CLEAR_INTERVAL) {
                    return;
                }
                authFlagClearChecks.set(id, now);
                await this.clearAuthFlag(id);
            } catch (err) {
                // Log but don't throw - flag setting is non-critical
                logger.error({ msg: 'Failed to set OAuth flag', app: id, provider, err });
            }
        };
    }

    /**
     * Reads the meta blob of an app (auth flag, pubsub flag, ttl warning)
     * @param {string} id - App ID
     * @returns {Promise<Object|null>} the decoded meta, an empty object when there is none, null
     *     when the stored blob cannot be decoded
     */
    /**
     * The Microsoft apps with their meta, for the client secret expiry alerts and the scheduled
     * evaluation (lib/oauth/secret-expiry-scheduler.js)
     * @returns {Promise<Array<Object>>} app records with meta; secrets still encrypted
     */
    async listSecretExpiryApps() {
        return (await this.list(0, 1000, { provider: [...SECRET_EXPIRY_PROVIDERS] })).apps;
    }

    /**
     * A random sample of the accounts signed in through an app
     * @param {string} id - App ID
     * @param {number} count
     * @returns {Promise<string[]>} account IDs
     */
    async sampleAccounts(id, count) {
        return (await this.redis.srandmember(`${REDIS_PREFIX}oapp:a:${id}`, count)) || [];
    }

    async readMeta(id) {
        let existingMetaBuf = await this.redis.hgetBuffer(this.getDataKey(), `${id}:meta`);
        if (!existingMetaBuf) {
            return {};
        }
        try {
            return msgpack.decode(existingMetaBuf) || {};
        } catch (err) {
            // an unreadable blob is replaced by the next write rather than blocking every later flag update
            logger.error({ msg: 'Failed to process app meta, replacing it', app: id, entryLength: existingMetaBuf.length, err });
            return null;
        }
    }

    /**
     * Clears the auth flag of an app, writing only when one is set
     * @param {string} id - App ID
     * @returns {Promise<boolean>} true if a flag was cleared
     */
    async clearAuthFlag(id) {
        let existingMeta = await this.readMeta(id);
        if (existingMeta && !existingMeta.authFlag) {
            return false;
        }
        await this.setMeta(id, { authFlag: null }, existingMeta);
        return true;
    }

    // Drops the cached service access token of an app, so the next request fetches a new one.
    // Used when the API refused the cached token before its recorded expiry
    async invalidateServiceAccessToken(id) {
        await this.update(id, { accessToken: null, accessTokenExpires: null }, { partial: true });
    }

    // Note: not atomic (read-modify-write). Concurrent callers use last-write-wins,
    // which is acceptable for self-correcting informational metadata.
    // @param {Object} [existingMeta] - The meta as readMeta() returned it, when the caller has
    //     just read it; otherwise it is read here
    async setMeta(id, meta, existingMeta) {
        if (existingMeta === undefined) {
            existingMeta = await this.readMeta(id);
        }

        let entry = Object.assign(existingMeta || {}, meta || {});

        await this.redis.hmset(this.getDataKey(), {
            [`${id}:meta`]: msgpack.encode(entry)
        });

        return { id, updated: true };
    }

    /**
     * Fire-and-forget setMeta call that logs errors instead of throwing.
     * Used in ensurePubsub error handlers where we want to record a flag
     * but must not block or alter the original error flow.
     */
    setMetaFireAndForget(appId, meta) {
        this.setMeta(appId, meta).catch(metaErr => {
            logger.error({ msg: 'Failed to set metadata', app: appId, err: metaErr });
        });
    }

    /**
     * Try to set up Pub/Sub for the given app and attach results to the result object.
     * Errors are logged but not thrown so they do not prevent create/update from succeeding.
     */
    async tryEnsurePubsub(id, result) {
        try {
            let appData = await this.get(id);
            if (appData.baseScopes === 'pubsub') {
                let pubsubUpdates = await this.ensurePubsub(appData);
                result.pubsubUpdates = pubsubUpdates || {};
            }
        } catch (err) {
            logger.error({ msg: 'Failed to set up pubsub', app: id, err });
        }
    }

    async _retryDeleteOnce(doDelete, appData, resourceType, resourceName, delay, reason) {
        logger.warn({
            msg: 'Failed to delete Pub/Sub resource, retrying',
            app: appData.id,
            resourceType,
            resource: resourceName,
            delay,
            reason
        });
        await new Promise(resolve => setTimeout(resolve, delay));
        try {
            await doDelete();
        } catch (retryErr) {
            if (retryErr?.oauthRequest?.response?.error?.code === 404) {
                logger.info({
                    msg: 'Pub/Sub resource no longer exists after retry',
                    app: appData.id,
                    resourceType,
                    resource: resourceName
                });
                return;
            }
            // warn only: the rethrown error is logged once at error level by the del() caller
            logger.warn({
                msg: 'Failed to delete Pub/Sub resource on retry, resource may need manual cleanup',
                app: appData.id,
                resourceType,
                resource: resourceName,
                err: retryErr
            });
            throw retryErr;
        }
    }

    async _deletePubSubResource(client, accessToken, appData, resourceType, resourceName) {
        if (!resourceName) {
            return;
        }
        let url = `https://pubsub.googleapis.com/v1/${resourceName}`;
        const doDelete = () => client.request(accessToken, url, 'DELETE', Buffer.alloc(0), { returnText: true });
        try {
            await doDelete();
        } catch (err) {
            switch (err?.oauthRequest?.response?.error?.code) {
                case 403:
                    // warn only: the rethrown error is logged once at error level by the del() caller
                    logger.warn({
                        msg: 'Service client does not have permission to delete Pub/Sub resource',
                        app: appData.id,
                        resourceType,
                        resource: resourceName,
                        requiredRole: 'Pub/Sub Admin'
                    });
                    throw err;
                case 404:
                    logger.info({ msg: 'Pub/Sub resource does not exist', app: appData.id, resourceType, resource: resourceName });
                    break;
                case 429: {
                    let retryAfter = err.retryAfter || err.oauthRequest?.retryAfter;
                    let delay = retryAfter ? Math.min(retryAfter * 1000, 30000) : 2000;
                    await this._retryDeleteOnce(doDelete, appData, resourceType, resourceName, delay, 'Rate limited');
                    break;
                }
                default:
                    if (TRANSIENT_NETWORK_CODES.has(err.code)) {
                        await this._retryDeleteOnce(doDelete, appData, resourceType, resourceName, 2000, 'Transient network error');
                        break;
                    }
                    throw err;
            }
        }
    }

    async deleteTopic(appData) {
        let client = await this.getClient(appData.id);

        let accessToken = await this.getServiceAccessToken(appData, client);
        if (!accessToken) {
            throw new Error('Failed to get access token');
        }

        // Only delete resources EmailEngine provisioned. A `false` managed flag means the resource
        // was adopted from a pre-existing GCP setup and must be left in place. Legacy apps created
        // before ownership tracking have the flag undefined and are treated as managed (deleted),
        // preserving the prior behavior.
        if (appData.pubSubSubscriptionManaged !== false) {
            await this._deletePubSubResource(client, accessToken, appData, 'subscription', appData.pubSubSubscription);
        }
        if (appData.pubSubTopicManaged !== false) {
            await this._deletePubSubResource(client, accessToken, appData, 'topic', appData.pubSubTopic);
        }
    }

    async ensurePubsub(appData) {
        let project = appData.googleProjectId;

        let { topic, subscription } = pubSubResourceNames(appData);

        // Determine desired expirationPolicy from setting
        let gmailSubscriptionTtl = await settings.get('gmailSubscriptionTtl');
        let desiredExpirationPolicy;
        if (gmailSubscriptionTtl === 0) {
            // Indefinite (no expiration)
            desiredExpirationPolicy = {};
        } else if (typeof gmailSubscriptionTtl === 'number' && gmailSubscriptionTtl > 0) {
            // Convert days to seconds for Google API
            desiredExpirationPolicy = { ttl: `${gmailSubscriptionTtl * 86400}s` };
        } else {
            // Not set - let Google apply its default 31-day TTL
            desiredExpirationPolicy = null;
        }

        if (!project) {
            logger.warn({ msg: 'googleProjectId is required for Pub/Sub setup', app: appData.id });
            return {};
        }

        let topicName = `projects/${project}/topics/${topic}`;
        let subscriptionName = `projects/${project}/subscriptions/${subscription}`;

        // Acquire per-app lock to prevent concurrent ensurePubsub races (e.g., user update + background recovery)
        let lockKey = ['oauth', 'pubsub', appData.id].join(':');
        return await runLocked(
            getSharedLock(),
            lockKey,
            { ttl: 5 * 60 * 1000, wait: 2 * 60 * 1000 },
            () => this.ensurePubsubLocked({ appData, topicName, subscriptionName, desiredExpirationPolicy }),
            rethrowUnavailableLock(logger, 'Failed to get ensurePubsub lock', { app: appData.id, lockKey })
        );
    }

    // ensurePubsub() under the per-app Pub/Sub lock
    async ensurePubsubLocked({ appData, topicName, subscriptionName, desiredExpirationPolicy }) {
        // The state of one run, shared by its steps
        const run = {
            appData,
            topicName,
            subscriptionName,
            desiredExpirationPolicy,
            topicUrl: `https://pubsub.googleapis.com/v1/${topicName}`,
            subscriptionUrl: `https://pubsub.googleapis.com/v1/${subscriptionName}`,
            results: {},
            ttlPatchFailed: null
        };

        // Re-read inside the lock so the "persist only if absent" guards below act on the
        // current state, not the caller's pre-lock snapshot (which can be stale after a
        // concurrent ensurePubsub run). Falls back to the passed-in data if the app was
        // deleted while waiting for the lock (preserves the prior proceed-anyway behavior).
        // Read once, before any adoption: a resource adopted in this same run still counts as
        // unmanaged further down.
        run.current = (await this.get(appData.id)) || appData;

        run.client = await this.getClient(appData.id);

        // Step 1. Get access token for service client
        run.accessToken = await this.getServiceAccessToken(appData, run.client);
        if (!run.accessToken) {
            throw new Error('Failed to get access token');
        }

        // Step 2. Ensure topic
        await this.ensurePubsubTopic(run);

        // Step 3. Set up subscriber
        await this.ensurePubsubSubscription(run);

        // Step 4. Grant access to Gmail publisher
        await this.ensurePublisherBinding(run);

        await this.finalizePubsubMeta(run);

        return run.results;
    }

    /**
     * The one classification of a failed Pub/Sub request every step of ensurePubsub() shares. A
     * transient network error is logged with the step's own message and rethrown, a 403 records
     * the step's auth flag (fire-and-forget, so the original error flow is unchanged) and is
     * rethrown, and a 404 or 409 is handed to the step when it has a way to continue. Anything
     * else is rethrown.
     *
     * @param {Object} appData
     * @param {Error} err - the failed request
     * @param {Object} opts
     * @param {String} opts.networkMsg - log message for a transient network error
     * @param {Object} opts.authFlag - auth flag to record on a 403
     * @param {Function} [opts.onNotFound] - async continuation for a 404
     * @param {Function} [opts.onConflict] - async continuation for a 409
     */
    async handlePubsubError(appData, err, { networkMsg, authFlag, onNotFound, onConflict }) {
        if (TRANSIENT_NETWORK_CODES.has(err.code)) {
            logger.warn({ msg: networkMsg, app: appData.id, code: err.code });
            throw err;
        }

        switch (err?.oauthRequest?.response?.error?.code) {
            case 403:
                // no permissions
                this.setMetaFireAndForget(appData.id, { authFlag, ttlWarning: null });
                throw err;
            case 404:
                if (onNotFound) {
                    return await onNotFound();
                }
                throw err;
            case 409:
                if (onConflict) {
                    return await onConflict();
                }
                throw err;
            default:
                throw err;
        }
    }

    // Record a marker for a Pub/Sub resource that already existed in GCP (adopted, not
    // created by us): mark it unmanaged so deletion never removes it, and surface it in
    // results on first adoption so the create/update route restarts the pull worker. The
    // !current guard keeps re-runs no-ops (no redundant writes or restarts).
    async adoptPubsubResource(run, key, value) {
        if (!run.current[key]) {
            await this.update(run.appData.id, { [key]: value, [`${key}Managed`]: false }, { partial: true });
            run.results[key] = value;
        }
    }

    async ensurePubsubTopic(run) {
        const { appData, client, accessToken, topicUrl, topicName } = run;
        try {
            // fails if topic does not exist
            await client.request(accessToken, topicUrl, 'GET');
            logger.debug({ msg: 'Topic already exists', app: appData.id, topic: topicName });
            /*
        {name: 'projects/...'}
    */

            // Adopt a pre-existing topic so the Gmail watch can arm (kept unmanaged - we did not create it).
            await this.adoptPubsubResource(run, 'pubSubTopic', topicName);
        } catch (err) {
            await this.handlePubsubError(appData, err, {
                networkMsg: 'Network error checking Pub/Sub topic',
                authFlag: topicLookupAuthFlag(err),
                onNotFound: () => this.createPubsubTopic(run, err)
            });
        }
    }

    async createPubsubTopic(run, lookupErr) {
        const { appData, client, accessToken, topicUrl, topicName } = run;

        // does not exist
        logger.info({ msg: 'Topic does not exist', app: appData.id, topic: topicName });
        try {
            let topicCreateRes = await client.request(accessToken, topicUrl, 'PUT', Buffer.alloc(0));
            /*
        {name: 'projects/...'}
    */
            if (!topicCreateRes?.name) {
                throw new Error('Topic was not created', { cause: lookupErr });
            }

            await this.update(
                appData.id,
                {
                    pubSubTopic: topicName,
                    // EmailEngine created this topic, so it may delete it on app removal.
                    pubSubTopicManaged: true
                },
                { partial: true }
            );

            run.results.pubSubTopic = topicName;
        } catch (err) {
            await this.handlePubsubError(appData, err, {
                networkMsg: 'Network error creating Pub/Sub topic',
                authFlag: { message: PUBSUB_PERM_MANAGE },
                onConflict: async () => {
                    // already exists (raced) - adopt it; mark unmanaged to be safe against deletion.
                    logger.info({ msg: 'Topic already exists', app: appData.id, topic: topicName });
                    await this.adoptPubsubResource(run, 'pubSubTopic', topicName);
                }
            });
        }
    }

    async ensurePubsubSubscription(run) {
        const { appData, client, accessToken, subscriptionUrl, subscriptionName } = run;
        try {
            // fails if topic does not exist
            let subscriptionData = await client.request(accessToken, subscriptionUrl, 'GET');
            logger.debug({ msg: 'Subscription already exists', app: appData.id, subscription: subscriptionName });
            /*
        {name: 'projects/...'}
    */

            // Adopt a pre-existing subscription so the pull worker recognizes it (also stops the
            // recovery loop in lib/oauth/pubsub/google.js); kept unmanaged - we did not create it.
            await this.adoptPubsubResource(run, 'pubSubSubscription', subscriptionName);

            await this.reconcileSubscriptionTtl(run, subscriptionData);

            // Store current expiration info in meta
            await this.setMeta(appData.id, {
                subscriptionExpiration: subscriptionData?.expirationPolicy?.ttl || null
            });
        } catch (err) {
            await this.handlePubsubError(appData, err, {
                networkMsg: 'Network error checking Pub/Sub subscription',
                authFlag: { message: PUBSUB_PERM_VIEW },
                onNotFound: () => this.createPubsubSubscription(run, err)
            });
        }
    }

    // Patch an existing subscription's expiration policy if it differs from desired. A failed
    // PATCH does not fail the run, it is kept on run.ttlPatchFailed for finalizePubsubMeta().
    async reconcileSubscriptionTtl(run, subscriptionData) {
        const { appData, client, accessToken, subscriptionUrl, subscriptionName, desiredExpirationPolicy, current } = run;

        // When no explicit TTL is configured, use Google's default (31 days) for comparison
        let effectivePolicy = desiredExpirationPolicy ?? { ttl: GMAIL_PUBSUB_DEFAULT_EXPIRATION_TTL };
        let currentTtl = subscriptionData?.expirationPolicy?.ttl || null;
        let desiredTtl = effectivePolicy.ttl || null;

        // Adopted (pre-existing, unmanaged) subscriptions belong to the customer - never
        // rewrite their lifecycle policy. A subscription is ours to manage only when it is
        // already recorded as managed (true) or predates ownership tracking (undefined);
        // a freshly adopted one (marker absent in the pre-lock snapshot) or an explicit
        // `false` flag is hands-off.
        let subscriptionManagedByUs = !!current.pubSubSubscription && current.pubSubSubscriptionManaged !== false;

        if (!subscriptionManagedByUs && desiredExpirationPolicy !== null) {
            // Do not mutate the customer's subscription, but warn when an explicitly
            // configured expiration is longer than theirs: the subscription may expire on
            // its own and silently disable Gmail push.
            let currentSeconds = ttlSeconds(currentTtl);
            let desiredSeconds = ttlSeconds(desiredTtl);
            // desiredSeconds === null means EmailEngine wants an indefinite subscription
            if (currentSeconds !== null && (desiredSeconds === null || currentSeconds < desiredSeconds)) {
                logger.warn({
                    msg: 'Adopted Pub/Sub subscription expires sooner than the configured expiration; leaving it unchanged',
                    app: appData.id,
                    subscription: subscriptionName,
                    currentTtl,
                    desiredTtl
                });
            }
            return;
        }

        if (!subscriptionManagedByUs || currentTtl === desiredTtl) {
            return;
        }

        try {
            await client.request(accessToken, subscriptionUrl, 'PATCH', {
                subscription: { expirationPolicy: effectivePolicy },
                updateMask: 'expirationPolicy'
            });
            logger.info({
                msg: 'Updated expiration policy on subscription',
                app: appData.id,
                subscription: subscriptionName,
                desiredTtl
            });
            // Update stored TTL after successful patch
            subscriptionData.expirationPolicy = effectivePolicy;
        } catch (patchErr) {
            run.ttlPatchFailed = patchErr;
            logger.warn({
                msg: 'Failed to update expiration policy on subscription',
                app: appData.id,
                subscription: subscriptionName,
                err: patchErr
            });
        }
    }

    async createPubsubSubscription(run, lookupErr) {
        const { appData, client, accessToken, subscriptionUrl, subscriptionName, topicName, desiredExpirationPolicy } = run;

        // does not exist
        logger.info({ msg: 'Subscription does not exist', app: appData.id, subscription: subscriptionName });
        try {
            let createPayload = {
                topic: topicName,
                ackDeadlineSeconds: GMAIL_PUBSUB_ACK_DEADLINE_SECONDS
            };
            if (desiredExpirationPolicy !== null) {
                createPayload.expirationPolicy = desiredExpirationPolicy;
            }
            let subscriptionCreateRes = await client.request(accessToken, subscriptionUrl, 'PUT', createPayload);
            /*
        {
        name: 'projects/webhooks-425411/subscriptions/ee-sub-AAABkE9_uNMAAAAH',
        topic: 'projects/webhooks-425411/topics/ee-pub-AAABkE9_uNMAAAAH',
        pushConfig: {},
        ackDeadlineSeconds: 10,
        messageRetentionDuration: '604800s',
        expirationPolicy: { ttl: '2678400s' },
        state: 'ACTIVE'
        }
    */

            if (!subscriptionCreateRes?.name) {
                throw new Error('Subscription was not created', { cause: lookupErr });
            }

            await this.update(
                appData.id,
                {
                    pubSubSubscription: subscriptionName,
                    // EmailEngine created this subscription, so it may delete it on app removal.
                    pubSubSubscriptionManaged: true
                },
                { partial: true }
            );

            run.results.pubSubSubscription = subscriptionName;

            // Store expiration info from the created subscription
            await this.setMeta(appData.id, {
                subscriptionExpiration: subscriptionCreateRes?.expirationPolicy?.ttl || null
            });
        } catch (err) {
            await this.handlePubsubError(appData, err, {
                networkMsg: 'Network error creating Pub/Sub subscription',
                authFlag: { message: PUBSUB_PERM_MANAGE },
                onConflict: async () => {
                    // already exists (raced) - adopt it; mark unmanaged to be safe against deletion.
                    logger.info({ msg: 'Subscription already exists', app: appData.id, subscription: subscriptionName });
                    await this.adoptPubsubResource(run, 'pubSubSubscription', subscriptionName);
                }
            });
        }
    }

    async ensurePublisherBinding(run) {
        const { appData, client, accessToken, topicUrl, topicName, current } = run;

        let existingPolicy;
        let getIamPolicyRes;
        try {
            // Check for an existing policy grant
            getIamPolicyRes = await client.request(accessToken, `${topicUrl}:getIamPolicy`, 'GET');
            existingPolicy = getIamPolicyRes?.bindings?.find(
                binding => binding?.role === GMAIL_PUBLISHER_ROLE && binding?.members?.includes(GMAIL_PUSH_MEMBER)
            );
            /*
        {
        version: 1,
        etag: 'BwYbtWmb5c0=',
        bindings: [
            {
            role: 'roles/pubsub.publisher',
            members: [ 'serviceAccount:gmail-api-push@system.gserviceaccount.com' ]
            }
        ]
        }
    */
        } catch (err) {
            await this.handlePubsubError(appData, err, {
                networkMsg: 'Network error checking Pub/Sub IAM policy',
                authFlag: { message: PUBSUB_PERM_VIEW }
            });
        }

        if (existingPolicy) {
            logger.debug({ msg: 'Gmail publisher policy already exists', app: appData.id, topic: topicName });

            // The required publisher binding is already in place (granted manually or by a
            // prior run). Record the marker so the Gmail watch can arm - it gates on this being
            // truthy. Store the same {members, role} object shape the create path uses. No
            // ownership flag: this marker has no deletion side effect (only read at the watch
            // gate). Only populate results (and write) on first adoption, so a re-run is a no-op
            // and does not trigger a redundant pull-worker restart.
            if (!current.pubSubIamPolicy) {
                run.results.iamPolicy = gmailPublisherBinding();
                await this.update(appData.id, { pubSubIamPolicy: run.results.iamPolicy }, { partial: true });
            }
            return;
        }

        logger.debug({ msg: 'Granting access to Gmail publisher', app: appData.id, topic: topicName });
        let existingBindings = (getIamPolicyRes && getIamPolicyRes.bindings) || [];
        const policyPayload = {
            policy: {
                bindings: existingBindings.concat([gmailPublisherBinding()])
            }
        };
        if (getIamPolicyRes && getIamPolicyRes.etag) {
            policyPayload.policy.etag = getIamPolicyRes.etag;
        }
        try {
            await client.request(accessToken, `${topicUrl}:setIamPolicy`, 'POST', policyPayload);
            run.results.iamPolicy = gmailPublisherBinding();

            await this.update(
                appData.id,
                {
                    pubSubIamPolicy: run.results.iamPolicy
                },
                { partial: true }
            );
        } catch (err) {
            await this.handlePubsubError(appData, err, {
                networkMsg: 'Network error setting Pub/Sub IAM policy',
                authFlag: { message: PUBSUB_PERM_MANAGE }
            });
        }
    }

    // clear auth flag if everything worked; set or clear TTL warning
    async finalizePubsubMeta(run) {
        let metaUpdate = { authFlag: null };
        if (run.ttlPatchFailed) {
            metaUpdate.ttlWarning = {
                message: 'Failed to update expiration policy on subscription',
                description: [run.ttlPatchFailed.message, run.ttlPatchFailed.code].filter(Boolean).join('; ')
            };
        } else {
            metaUpdate.ttlWarning = null;
        }
        await this.setMeta(run.appData.id, metaUpdate);
    }

    async getClient(id, extraOpts) {
        extraOpts = extraOpts || {};

        let appData = await this.get(id);
        if (!appData) {
            let error = Boom.boomify(new Error('Missing or disabled OAuth2 app'), { statusCode: 404 });
            throw error;
        }

        if (!Object.prototype.hasOwnProperty.call(CLIENT_BUILDERS, appData.provider)) {
            let error = Boom.boomify(new Error('Unknown OAuth provider'), { statusCode: 400 });
            throw error;
        }

        let { Client, opts } = await CLIENT_BUILDERS[appData.provider](this, appData, id);

        return new Client(Object.assign(opts, { setFlag: this.createFlagSetter(id, appData.provider) }, extraOpts));
    }

    async getServiceAccessToken(appData, client) {
        let accessToken = appData.accessToken ? await this.decrypt(appData.accessToken) : null;
        let accessTokenExpires = appData.accessTokenExpires ? new Date(appData.accessTokenExpires) : null;
        let now = Date.now();

        if (accessToken && accessTokenExpires && accessTokenExpires > new Date(now + 30 * 1000)) {
            // return cached value
            return accessToken;
        }

        let lockKey = ['oauth', 'service', appData.id].join(':');

        return await runLocked(
            getSharedLock(),
            lockKey,
            { ttl: 5 * 60 * 1000, wait: 1 * 60 * 1000 },
            () => this.renewServiceAccessToken(appData, client, { accessToken, accessTokenExpires, now }),
            refuseUnavailableLock(logger, 'Failed to get renewal lock', { app: appData.id, lockKey })
        );
    }

    /**
     * The part of getServiceAccessToken() that runs under the renewal lock
     * @param {Object} appData - The service account app
     * @param {Object} client - Its OAuth2 client
     * @param {Object} cached - The cached token as read before the lock, `{ accessToken, accessTokenExpires, now }`
     */
    async renewServiceAccessToken(appData, client, { accessToken, accessTokenExpires, now }) {
        try {
            // check if already renewed
            appData = await this.get(appData.id);

            accessToken = appData.accessToken ? await this.decrypt(appData.accessToken) : null;
            accessTokenExpires = appData.accessTokenExpires ? new Date(appData.accessTokenExpires) : null;
            now = Date.now();

            if (accessToken && accessTokenExpires && accessTokenExpires > new Date(now + 30 * 1000)) {
                // return cached value
                return accessToken;
            } else {
                // create new
                let isPrincipal = true;
                let { access_token: accessToken, expires_in: expiresIn } = await client.refreshToken({ isPrincipal });
                // A response without a numeric expires_in made the expiry an Invalid Date, and
                // toISOString() below threw a RangeError after a successful renewal
                expiresIn = Number(expiresIn);
                if (!Number.isFinite(expiresIn) || expiresIn <= 0) {
                    expiresIn = DEFAULT_SERVICE_TOKEN_TTL;
                }
                let expires = new Date(now + expiresIn * 1000);
                if (!accessToken) {
                    recordTokenMetric('failure', appData.provider || 'unknown', '0');
                    return null;
                }

                logger.debug({ msg: 'Renewed access token for service account', app: appData.id, isPrincipal });

                // Record successful token refresh
                recordTokenMetric('success', appData.provider || 'unknown', '200');

                await this.update(
                    appData.id,
                    {
                        accessToken,
                        accessTokenExpires: expires.toISOString()
                    },
                    { partial: true }
                );

                return accessToken;
            }
        } catch (err) {
            // Record failed token refresh
            const statusCode = err.statusCode || err.tokenRequest?.status || 0;
            recordTokenMetric('failure', appData.provider || 'unknown', statusCode);

            logger.warn({
                msg: 'Failed to renew OAuth2 access token',
                action: 'getServiceAccessToken',
                app: appData.id,
                err
            });
            throw err;
        }
    }
}

// Whether an app's accounts connect through a provider API rather than IMAP.
//
// Being a service-account provider does not decide it: a gmailService app with the default
// `baseScopes: 'imap'` exchanges its JWT for an IMAP XOAUTH2 credential, which is why the provider
// name alone is not on this list. `baseScopes: 'api'` is what makes one API-based, for gmailService as
// much as for the interactive gmail app - the schema accepts it, verifyGmailService() probes the Gmail
// API for exactly that combination, and these accounts get the Gmail API client.
function isApiBasedApp(app) {
    return app && (app.baseScopes === 'api' || app.provider === 'outlookService');
}

module.exports = {
    oauth2Apps: new OAuth2AppsHandler({ redis }),
    OAUTH_PROVIDERS,
    SERVICE_ACCOUNT_PROVIDERS,
    oauth2ProviderData,
    formatExtraScopes,
    isApiBasedApp,
    isAuthMethodLocked,
    pubSubResourceNames
};
