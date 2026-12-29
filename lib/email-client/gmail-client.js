'use strict';

const { duration } = require('../duration-overrides');
const { accountDataKey } = require('../redis-keys');
const { isOwnSent } = require('./new-message-steps');
const { Account } = require('../account');
const { oauth2Apps } = require('../oauth2-apps');
const { checkAccountScopes, isSendOnlyByScopes } = require('../oauth/scope-checker');
const getSecret = require('../get-secret');
const msgpack = require('../msgpack');
const addressparser = require('nodemailer/lib/addressparser');
const libmime = require('libmime');
const he = require('he');
const { BaseClient, metricsMeta } = require('./base-client');
const { isSafePathSegment } = require('../utils/provider-id');
const { isTransientCredentialError } = require('./credential-errors');
const { renderRequestedBody, applyWebSafeHtmlOptions } = require('../web-safe-html');
const { emitChangeEvent, toCamelCase, collectCidReferences, embedCidImages, truncateTextContents } = require('../tools');

const {
    MESSAGE_UPDATED_NOTIFY,
    MESSAGE_DELETED_NOTIFY,
    MESSAGE_MISSING_NOTIFY,
    EMAIL_SENT_NOTIFY,
    REDIS_PREFIX,
    DEFAULT_GMAIL_EXPORT_BATCH_SIZE,
    GMAIL_MAX_HISTORY_ENTRY_ATTEMPTS
} = require('../consts');

const settings = require('../settings');

const { GMAIL_API_BASE, LIST_BATCH_SIZE, GMAIL_MAX_PAGE_SIZE, request: gmailApiRequest, executeBatchRequests } = require('./gmail/gmail-api');

/**
 * Whether a Gmail API request failed because the resource does not exist
 * @param {Error} err - Error thrown by request()
 * @returns {boolean}
 */
function isGmailNotFound(err) {
    return err?.oauthRequest?.status === 404 || err?.oauthRequest?.response?.error?.code === 404;
}
const { buildSendRequest, buildDraftSendRequest } = require('./gmail/send-request');
const { pushHeaderValue } = require('../utils/header-map');

const MAX_GMAIL_BATCH_SIZE = 50;

// Matches asked for when a compact listing looks up attachments, the most Gmail lists at once
const ATTACHMENT_LOOKUP_SIZE = 500;

// Gmail rejects batchModify calls carrying more ids than this
const BATCH_MODIFY_MAX_IDS = 1000;

// System labels that act as folders and that the API lets a client remove: SENT and DRAFT can
// not be, and the remaining system labels are markers (STARRED, IMPORTANT) or Inbox tabs
const FOLDER_SYSTEM_LABELS = new Set(['INBOX', 'SPAM', 'TRASH']);

// Labels to exclude from folder listings
const SKIP_LABELS = ['UNREAD', 'STARRED', 'IMPORTANT', 'CHAT', 'CATEGORY_PERSONAL'];

// Maps Gmail system labels to IMAP special-use flags
const SYSTEM_LABELS = {
    SENT: '\\Sent',
    INBOX: '\\Inbox',
    TRASH: '\\Trash',
    DRAFT: '\\Drafts',
    SPAM: '\\Junk',
    IMPORTANT: '\\Important'
};

// User-friendly names for system labels
const SYSTEM_NAMES = {
    SENT: 'Sent',
    INBOX: 'Inbox',
    TRASH: 'Trash',
    DRAFT: 'Drafts',
    SPAM: 'Spam',
    CATEGORY_FORUMS: 'Forums',
    CATEGORY_UPDATES: 'Updates',
    CATEGORY_SOCIAL: 'Social',
    CATEGORY_PROMOTIONS: 'Promotions'
};

// Reverse mapping for IMAP special-use to Gmail labels
const SYSTEM_LABELS_REV = {};
for (let label of Object.keys(SYSTEM_LABELS)) {
    SYSTEM_LABELS_REV[SYSTEM_LABELS[label]] = label;
}

// Convert an IMAP special-use label (e.g. '\Important') to its Gmail system label ID, pass every
// other value through as-is
function toGmailLabelId(label) {
    return SYSTEM_LABELS_REV.hasOwnProperty(label) ? SYSTEM_LABELS_REV[label] : label;
}

// Special-use labels in the order they win when a message carries several: Junk over Inbox
const SPECIAL_USE_LABELS = ['\\Junk', '\\Sent', '\\Trash', '\\Inbox', '\\Drafts'];

// Sets the special use of the folder a formatted message is in, from its labels, when it has one
function setLabelSpecialUse(result) {
    if (!result.labels) {
        return;
    }
    for (const specialUseTag of SPECIAL_USE_LABELS) {
        if (result.labels.includes(specialUseTag)) {
            result.messageSpecialUse = specialUseTag;
            return;
        }
    }
}

// internalDate is a string of epoch milliseconds; anything that is not a valid date reads as none
function gmailMessageDate(messageData) {
    const date = messageData.internalDate && !isNaN(messageData.internalDate) ? new Date(Number(messageData.internalDate)) : undefined;
    if (date?.toString() === 'Invalid Date') {
        return undefined;
    }
    return date;
}

/**
 * The message shape of a `format=minimal` listing, where the payload is not available: only the
 * id, thread, labels, date and size
 * @param {Object} messageData - Gmail message
 * @param {Date} [date] - From gmailMessageDate()
 * @param {Object} flagsAndLabels - From formatFlagsAndLabels()
 */
function gmailMinimalMessage(messageData, date, { flags, labels, category }) {
    const result = {
        id: messageData.id,
        emailId: messageData.id || undefined,
        threadId: messageData.threadId || undefined,
        date: date ? date.toISOString() : undefined,
        flags,
        labels,
        category,
        unseen: !flags.includes('\\Seen') ? true : undefined,
        flagged: flags.includes('\\Flagged') ? true : undefined,
        draft: flags.includes('\\Draft') ? true : undefined,
        size: messageData.sizeEstimate
    };

    setLabelSpecialUse(result);

    return result;
}

// All headers of a message by lowercase name. pushHeaderValue() guards against names that resolve
// to Object.prototype members, which would otherwise throw for every fetch of that message
function gmailHeaderMap(payloadHeaders) {
    let headers = {};
    for (let header of payloadHeaders) {
        pushHeaderValue(headers, header.name.toLowerCase(), header.value);
    }
    return headers;
}

// The snippet carries HTML entities
function decodeSnippet(snippet) {
    try {
        return he.decode(snippet);
    } catch (err) {
        return snippet;
    }
}

// The first entry of a list (an address list), or undefined
function firstEntry(list) {
    return list && list[0] ? list[0] : undefined;
}

// A list (addresses, attachments), or undefined when it is missing or empty
function nonEmptyList(list) {
    return list && list.length ? list : undefined;
}

// Extract the Message-ID header value (including angle brackets) from a raw RFC822 message,
// tolerating folded headers. Returns null if the message has no Message-ID header.
function extractMessageIdHeader(raw) {
    let headerEnd = raw.indexOf('\r\n\r\n');
    if (headerEnd < 0) {
        headerEnd = raw.indexOf('\n\n');
    }
    let headerBlock = raw
        .subarray(0, headerEnd >= 0 ? headerEnd : raw.length)
        .toString()
        // unfold wrapped header lines
        .replace(/\r?\n[ \t]+/g, ' ');
    let match = headerBlock.match(/^Message-ID:\s*(<[^>]+>)/im);
    return match ? match[1] : null;
}

// Timing constants for Gmail Pub/Sub watch
// 1h by default (EENGINE_GMAIL_WATCH_RENEW_INTERVAL) - how often to check while there is no watch, and the
// shortest wait between checks; with a watch the next check is an hour before it expires
const RENEW_WATCH_TTL = duration('gmailWatchRenewInterval');
// 1 day by default (EENGINE_GMAIL_WATCH_MIN_TTL) - minimum time before renewing watch
const MIN_WATCH_TTL = duration('gmailWatchMinTtl');
// 10min default - fallback polling if no Pub/Sub notifications. Overridable via
// EENGINE_GMAIL_FALLBACK_POLL_INTERVAL (a duration, or milliseconds) so integration tests can
// exercise the poller without waiting the full interval.
const { GMAIL_FALLBACK_POLL_INTERVAL: FALLBACK_POLLING_INTERVAL } = require('./fallback-poll');

/*
Gmail API implementation status:

✅ listMessages - with cursor-based pagination
✅ getText
✅ getMessage
✅ updateMessage
✅ updateMessages
✅ listMailboxes
✅ moveMessage
✅ moveMessages
✅ deleteMessage - no force option (moves to trash)
✅ deleteMessages - no force option (moves to trash)
✅ getRawMessage
🟡 getQuota - not supported by Gmail API
✅ createMailbox
✅ renameMailbox
✅ deleteMailbox
✅ getAttachment
✅ submitMessage
✅ uploadMessage
🟡 subconnections - not supported (no IDLE equivalent)
*/

/**
 * Handles cursor-based pagination for Gmail API
 * Gmail uses pageTokens, but we wrap them in a more complex cursor
 * to support backward pagination and multiple pages
 */
class PageCursor {
    static create(cursorStr) {
        return new PageCursor(cursorStr);
    }

    constructor(cursorStr) {
        this.type = 'gmail';
        this.cursorList = []; // Array of page tokens for navigation history
        this.cursorStr = '';

        if (cursorStr) {
            // Extract cursor type prefix
            let splitPos = cursorStr.indexOf('_');
            if (splitPos >= 0) {
                let cursorType = cursorStr.substring(0, splitPos);
                cursorStr = cursorStr.substring(splitPos + 1);
                if (cursorType && this.type !== cursorType) {
                    let error = new Error('Invalid cursor');
                    error.code = 'InvalidCursorType';
                    error.statusCode = 400;
                    throw error;
                }
            }

            // Decode cursor data
            try {
                this.cursorList = msgpack.decode(Buffer.from(cursorStr, 'base64url'));
                this.cursorStr = cursorStr;
            } catch (err) {
                this.cursorList = [];
                this.cursorStr = '';
            }
        }
    }

    toString() {
        return this.cursorStr;
    }

    /**
     * Gets current page information from cursor
     * @returns {Object} Current page details
     */
    currentPage() {
        if (this.cursorList.length < 1) {
            return { page: 0, cursor: '', pageCursor: '' };
        }

        return { page: this.cursorList.length, cursor: this.decodeCursorValue(this.cursorList.at(-1)), pageCursor: this.cursorStr };
    }

    /**
     * Creates cursor for next page
     * @param {string} nextPageCursor - Gmail's nextPageToken
     * @returns {string|null} Encoded cursor string
     */
    nextPageCursor(nextPageCursor) {
        if (!nextPageCursor) {
            return null;
        }
        let encodedCursor = this.encodeCursorValue(nextPageCursor);
        // if nextPageCursor is an array, then it will be flattened, have to push instead
        let cursorListCopy = this.cursorList.concat([]);
        cursorListCopy.push(encodedCursor);
        return this.type + '_' + msgpack.encode(cursorListCopy).toString('base64url');
    }

    /**
     * Creates cursor for previous page by removing last page token
     * @returns {string|null} Encoded cursor string
     */
    prevPageCursor() {
        if (this.cursorList.length < 1) {
            return null;
        }

        return this.type + '_' + msgpack.encode(this.cursorList.slice(0, this.cursorList.length - 1)).toString('base64url');
    }

    /**
     * Encodes a cursor value (page token) for storage
     * Handles very large numeric IDs by chunking them
     * @param {string} cursor - Page token to encode
     * @returns {Buffer|Array<Buffer>} Encoded cursor
     */
    encodeCursorValue(cursor) {
        let hexNr = BigInt(cursor).toString(16);

        // split to chunks of 16. This monstrosity ensures that we start from the right
        let chunks = hexNr
            .split('')
            .reverse()
            .join('')
            .split(/(.{16})/)
            .filter(v => v)
            .reverse()
            .map(v => v.split('').reverse().join(''))
            .map(v => {
                let n = BigInt(`0x${v}`);
                let buf = Buffer.alloc(8);
                buf.writeBigUInt64LE(n, 0);
                return buf;
            });

        return chunks.length > 1 ? chunks : chunks[0];
    }

    /**
     * Decodes a stored cursor value back to page token
     * @param {Buffer|Array<Buffer>} value - Encoded cursor
     * @returns {string|null} Decoded page token
     */
    decodeCursorValue(value) {
        if (!value || !value.length) {
            return null;
        }

        if (typeof value[0] === 'number') {
            value = [value];
        }

        let hexNr = value
            .map(buf => {
                let n = buf.readBigUInt64LE(0);
                let hexN = n.toString(16);
                if (hexN.length < 16) {
                    // add missing zero padding
                    hexN = '0'.repeat(16 - hexN.length) + hexN;
                }
                return hexN;
            })
            .join('');

        return BigInt('0x' + hexNr).toString(10);
    }
}

/**
 * Gmail-specific email client implementation
 * Uses Gmail API instead of IMAP for better performance and features
 */
class GmailClient extends BaseClient {
    constructor(account, options) {
        super(account, options);
        // what the AI summary's and the OTP-Token's authentication trust rule key on, see summaryProvider()
        this.type = 'gmail';

        // A failed init() is scheduled again by the worker, see BaseClient.scheduleInitRetry()
        this.retriesInit = true;

        this.cachedAccessToken = null;
        this.cachedAccessTokenRaw = null;

        // pseudo path for webhooks - Gmail doesn't have folders like IMAP
        this.path = '\\All';
        this.listingEntry = { specialUse: '\\All' };

        this.processingHistory = null;
        this.renewWatchTimer = null;
        // Set once renewWatch() has logged that the linked Pub/Sub app is missing its topic/IAM
        // markers, so the warning is emitted once per connection instead of every renewal cycle.
        this._loggedMissingWatchMarkers = false;

        this.cachedLabels = null;
        this.cachedDetailedLabels = null;
        this.cachedDetailedLabelsTime = null;
    }

    /**
     * Makes authenticated request to Gmail API
     * Handles token refresh and rate limit retries automatically
     * @param {string} url - API endpoint URL
     * @param {string} [method='get'] - HTTP method
     * @param {*} [payload] - Request payload
     * @param {Object} [options={}] - Request options
     * @returns {Object} API response
     */
    /**
     * Calendars and contacts of this account run on this client's own request layer, through the
     * Google Calendar and People APIs (lib/pim/service.js)
     * @returns {string}
     */
    pimBackendKind() {
        return 'google';
    }

    async request(url, method, payload, options) {
        return gmailApiRequest(this, url, method, payload, options);
    }

    // PUBLIC METHODS

    /**
     * Initializes Gmail connection and sets up real-time notifications
     * @param {Object} opts - Initialization options
     */
    async init(opts) {
        opts = opts || {};

        this.state = 'connecting';
        this.cancelInitRetry();
        this.cancelDeferredRetryTimer();
        if (!(await this.beginApiInit())) {
            return;
        }

        await this.getClient(true);

        let accountData = await this.loadInitAccountData();

        const isSendOnly = this.computeSendOnly(accountData);

        if (!isSendOnly) {
            // Set up Gmail Pub/Sub watch for real-time notifications (not needed for send-only)
            await this.renewWatch(accountData, opts);
        }

        // Fetch user profile to verify authentication. Send-only accounts use the Google UserInfo
        // endpoint, which works with openid/email/profile scopes; full access accounts use the
        // Gmail profile endpoint to also get the historyId
        const profileRes = await this.probeApiAuth(() =>
            isSendOnly ? this.request(`https://www.googleapis.com/oauth2/v2/userinfo`, 'get') : this.request(`${GMAIL_API_BASE}/gmail/v1/users/me/profile`)
        );

        const updates = await this.collectProfileUpdates(accountData, profileRes, isSendOnly);
        if (Object.keys(updates).length) {
            await this.accountObject.update(updates);
            accountData = await this.accountObject.loadAccountData(this.account, false);
        }

        this.logger.info({
            msg: isSendOnly ? 'Initializing Gmail send-only account' : 'Initializing Gmail account',
            provider: accountData.oauth2.provider,
            user: accountData.oauth2.auth?.user,
            sendOnly: isSendOnly
        });

        await this.ensurePubSubBinding(accountData);

        if (!isSendOnly) {
            await this.syncHistoryOnConnect(profileRes, accountData);
            this.armBackgroundTimers();
        }

        await this.finishApiInit(accountData.oauth2?.auth?.user);
    }

    /**
     * Which of the send and read scopes the account holds, see BaseClient.computeSendOnly()
     * @param {Array<String>} scopes - Granted scopes
     * @returns {{hasSendScope: Boolean, hasReadScope: Boolean}}
     */
    checkScopes(scopes) {
        return checkAccountScopes('gmail', scopes);
    }

    /**
     * Ensures an access token exists, then reloads the account data so the OAuth2 scopes it carries
     * are the latest
     * @returns {Promise<Object>} Account data
     */
    async loadInitAccountData() {
        try {
            await this.getToken();
            return await this.accountObject.loadAccountData(this.account);
        } catch (err) {
            this.logger.warn({
                msg: 'Failed to get token or reload account data during init',
                account: this.account,
                err
            });
            throw err;
        }
    }

    /**
     * Account updates the profile probe calls for: a changed address, and for a full access account
     * a locale that was never stored
     * @param {Object} accountData - Loaded account data
     * @param {Object} profileRes - The UserInfo (send-only) or Gmail profile response
     * @param {Boolean} isSendOnly - Whether the account is send-only
     * @returns {Promise<Object>} Updates for Account.update(), empty when nothing changed
     */
    async collectProfileUpdates(accountData, profileRes, isSendOnly) {
        let updates = {};

        // UserInfo names the address `email`, the Gmail profile `emailAddress`
        const emailAddress = isSendOnly ? profileRes?.email : profileRes.emailAddress;
        if (emailAddress && accountData.oauth2.auth?.user !== emailAddress) {
            updates._oldOAuth2User = accountData.oauth2.auth?.user; // needed for cleanups
            updates.oauth2 = this.oauthUserUpdate(accountData.oauth2.auth, emailAddress);
        }

        // Detect and store user locale (only for full access accounts)
        if (!accountData.locale && !isSendOnly) {
            try {
                let locale = await this.getLocale();
                if (locale) {
                    updates.locale = locale;
                }
            } catch (err) {
                // not very important if succeeds or not
                this.logger.warn({
                    msg: 'Failed to resolve locale for account',
                    err
                });
            }
        }

        return updates;
    }

    /**
     * Makes sure the Pub/Sub routing hash sends this user's notifications to this account
     * @param {Object} accountData - Loaded account data
     */
    async ensurePubSubBinding(accountData) {
        const bindingKey = `${REDIS_PREFIX}oapp:h:${accountData.oauth2.provider}`;
        const pubsubUser = accountData.oauth2.auth?.user;
        if (!pubsubUser || (await this.redis.hget(bindingKey, pubsubUser.toLowerCase())) === this.account) {
            return;
        }

        try {
            // Another live account holding the same user keeps its routing: re-setting it here on
            // every connect let two such accounts take the notifications from each other
            await this.accountObject.assertOAuth2UserUnbound(accountData.oauth2.provider, pubsubUser);
            await this.redis.hset(bindingKey, pubsubUser.toLowerCase(), this.account);
            this.logger.info({ msg: 'Re-set missing Google Pub/Sub subscription', account: this.account, emailAddress: pubsubUser });
        } catch (err) {
            if (err.output?.payload?.code !== 'AccountAlreadyExists') {
                throw err;
            }
            this.logger.warn({
                msg: 'Another account holds the Google Pub/Sub routing for this user',
                account: this.account,
                existingAccount: err.output.payload.existingAccount,
                emailAddress: pubsubUser
            });
        }
    }

    /**
     * Seeds a missing history checkpoint from the profile, or replays the history that arrived
     * while the account was not connected
     * @param {Object} profileRes - The Gmail profile response
     * @param {Object} accountData - Loaded account data, its googleHistoryId updated when seeded
     */
    async syncHistoryOnConnect(profileRes, accountData) {
        let historyId = Number(profileRes?.historyId) || null;
        if (!accountData.googleHistoryId && !historyId) {
            // Nothing to seed from. The checkpoint stays unset, which every reader of it already
            // handles (a notification syncs from it as from a missing one), and the next connect
            // seeds it from a profile that carries one
            this.logger.warn({ msg: 'Profile has no history ID, left the history checkpoint unset', account: this.account });
        } else if (!accountData.googleHistoryId) {
            // set as initial
            await this.redis.hSetExists(this.getAccountKey(), 'googleHistoryId', historyId.toString());
            accountData.googleHistoryId = historyId;
            this.logger.info({ msg: 'Re-set missing Google History ID', account: this.account, historyId });
        }

        if (historyId && accountData.googleHistoryId && historyId > accountData.googleHistoryId) {
            // changes detected
            this.triggerSync(accountData.googleHistoryId, historyId);
        }
    }

    /**
     * Schedules the periodic watch renewal and the fallback polling (in case Pub/Sub notifications
     * are dropped) of a full access account
     */
    armBackgroundTimers() {
        this.setupRenewWatchTimer();

        this.lastNotificationTime = Date.now();
        this.setupFallbackPollingTimer();

        // Lets getToken() re-arm the timers after an authentication error clears
        this.backgroundTimersArmed = true;
    }

    /**
     * Closes Gmail connection and stops watch renewal
     */
    async close() {
        clearTimeout(this.renewWatchTimer);
        clearTimeout(this.fallbackPollingTimer);
        this.cancelInitRetry();
        this.cancelDeferredRetryTimer();
        this.closed = true;

        // A graceful close means the in-flight history entry did not kill this
        // worker, so it must not keep the strike a deploy or a pause would
        // otherwise leave behind. Guarded because the caller does not await
        // close() - a rejection here would surface as an unhandled rejection
        try {
            await this.redis.hdel(this.getAccountKey(), 'googleHistoryProcessing');
        } catch (err) {
            this.logger.debug({ msg: 'Failed to clear history processing marker', account: this.account, err });
        }

        // Clean up cached data
        this.cachedLabels = null;
        this.cachedLabelsTime = null;
        this.cachedDetailedLabels = null;
        this.cachedDetailedLabelsTime = null;
        this.pendingHistoryId = null;

        if (['init', 'connecting', 'syncing', 'connected'].includes(this.state)) {
            this.state = 'disconnected';
            await this.setStateVal();
            await emitChangeEvent(this.logger, this.account, 'state', this.state);
        }

        return null;
    }

    /**
     * Performs an on-demand catch-up sync. Triggered by the "Run sync" action
     * (PUT /v1/account/{account}/sync). Gmail has no folder-walk sync like IMAP; instead it
     * reads the current history checkpoint and processes anything that arrived since the last
     * stored historyId, reusing the same code path as live Pub/Sub notifications.
     */
    async syncMailboxes() {
        if (this.closed) {
            return null;
        }

        let accountData = await this.accountObject.loadAccountData(this.account, false);

        // Send-only accounts have no mailbox to sync
        if (isSendOnlyByScopes('gmail', accountData)) {
            return null;
        }

        let profileRes;
        try {
            profileRes = await this.request(`${GMAIL_API_BASE}/gmail/v1/users/me/profile`);
        } catch (err) {
            this.logger.error({ msg: 'Failed to fetch profile for manual sync', account: this.account, err });
            return null;
        }

        let currentHistoryId = Number(profileRes?.historyId) || null;
        // googleHistoryId is already loaded with the account data; reuse it (matches init())
        let storedHistoryId = Number(accountData.googleHistoryId) || null;

        if (currentHistoryId && storedHistoryId && currentHistoryId > storedHistoryId) {
            // Reuse triggerSync so the processingHistory guard prevents overlap with a
            // concurrent Pub/Sub-driven sync. triggerSync is fire-and-forget but catches its
            // own errors, so it cannot produce an unhandled rejection.
            this.triggerSync(storedHistoryId, currentHistoryId);
        }

        return true;
    }

    /**
     * Stops the account's Gmail Pub/Sub watch. Without this a deleted account's watch went on
     * publishing every mailbox change to the topic until it lapsed, up to seven days later
     * @returns {Promise<boolean>} True when a watch was stopped
     */
    async releaseRemoteResources() {
        try {
            // Most accounts have no watch to stop, which the one stored field tells without loading
            // and decrypting the whole account
            if (!(await this.accountObject.getStoredField('watchResponse'))) {
                return false;
            }
            const accountData = await this.accountObject.loadAccountData(this.account, false);
            if (!accountData._app?.pubSubApp || !accountData.watchResponse) {
                return false;
            }
            await this.prepare();
            await this.request(`${GMAIL_API_BASE}/gmail/v1/users/me/stop`, 'post', Buffer.alloc(0));
            this.logger.info({ msg: 'Stopped Gmail pubsub watch', account: this.account });
            return true;
        } catch (err) {
            this.logger.warn({ msg: 'Failed to stop Gmail pubsub watch', account: this.account, err });
            return false;
        }
    }

    async delete() {
        clearTimeout(this.renewWatchTimer);
        clearTimeout(this.fallbackPollingTimer);
        this.cancelInitRetry();
        this.cancelDeferredRetryTimer();
        this.closed = true;

        // Clean up cached data
        this.cachedLabels = null;
        this.cachedLabelsTime = null;
        this.cachedDetailedLabels = null;
        this.cachedDetailedLabelsTime = null;
        this.pendingHistoryId = null;

        if (['init', 'connecting', 'syncing', 'connected'].includes(this.state)) {
            this.state = 'disconnected';
            await this.setStateVal();
            await emitChangeEvent(this.logger, this.account, 'state', this.state);
        }

        return null;
    }

    async reconnect() {
        // A closed instance can be revived here, as IMAPClient.reconnect(force) does: every timer
        // and the watch setup return on `closed`, and init() does not reset it, so without this a
        // reconnect after close() reported a connected account that never synced. The auth-failure
        // safety net produces exactly that instance - the park closes the client but leaves it
        // assigned, and switching the flag back off through PUT /v1/account reconnects it in place.
        this.closed = false;
        return await this.init({ forceWatchRenewal: true });
    }

    /**
     * Lists Gmail labels as IMAP-style mailboxes
     * @param {Object} options - Listing options including status query
     * @returns {Array} Array of mailbox objects
     */
    async listMailboxes(options) {
        await this.prepare();

        let labelsResult = await this.getLabels();

        // Filter out system labels we don't want to show
        let labels = labelsResult.filter(label => !SKIP_LABELS.includes(label.id));

        let resultLabels;
        if (options && options.statusQuery?.unseen) {
            // Short-lived cache avoids N per-label API calls on repeated requests within 60s
            let now = Date.now();
            if (this.cachedDetailedLabels && now <= this.cachedDetailedLabelsTime + 60 * 1000) {
                resultLabels = this.cachedDetailedLabels;
            } else {
                resultLabels = await executeBatchRequests(
                    this,
                    labels,
                    label => this.request(`${GMAIL_API_BASE}/gmail/v1/users/me/labels/${label.id}`),
                    MAX_GMAIL_BATCH_SIZE
                );

                this.cachedDetailedLabels = resultLabels;
                this.cachedDetailedLabelsTime = now;
            }
        } else {
            resultLabels = labels;
        }

        // Convert Gmail labels to IMAP-style mailbox structure
        let mailboxes = resultLabels
            .map(label => {
                let pathParts = label.name.split('/');
                let name = pathParts.pop();
                let parentPath = pathParts.join('/');

                let folderData = {
                    id: label.id,
                    path: label.name,
                    delimiter: '/',
                    parentPath,
                    name: label.type === 'system' && SYSTEM_NAMES[name] ? SYSTEM_NAMES[name] : name,
                    listed: true,
                    subscribed: true
                };

                // Map system labels to IMAP special-use flags
                if (label.type === 'system' && SYSTEM_LABELS.hasOwnProperty(label.id)) {
                    folderData.specialUse = SYSTEM_LABELS[label.id];
                    folderData.specialUseSource = 'extension';
                }

                // Hide category labels (they appear as tabs in Gmail UI)
                if (label.type === 'system' && /^CATEGORY/.test(label.id)) {
                    return false;
                }

                // Include message counts if requested
                if (!isNaN(label.messagesTotal) && options?.statusQuery?.messages) {
                    folderData.status = {
                        messages: Number(label.messagesTotal) || 0,
                        unseen: Number(label.messagesUnread) || 0
                    };
                }

                return folderData;
            })
            .filter(value => value);

        // Add virtual "All Mail" folder for Gmail API
        // This allows exporting all messages without scanning individual labels
        mailboxes.unshift({
            id: 'virtual_all',
            path: '\\All',
            delimiter: '/',
            parentPath: '',
            name: 'All Mail',
            listed: true,
            subscribed: false,
            noSelect: true,
            specialUse: '\\All',
            specialUseSource: 'extension'
        });

        mailboxes.sort((a, b) => {
            // Sort: INBOX first, then special folders, then alphabetical
            if (a.path === 'INBOX') {
                return -1;
            } else if (b.path === 'INBOX') {
                return 1;
            }

            if (a.specialUse && !b.specialUse) {
                return -1;
            } else if (!a.specialUse && b.specialUse) {
                return 1;
            }

            return a.path.toLowerCase().localeCompare(b.path.toLowerCase());
        });

        return mailboxes;
    }

    /**
     * Lists messages with Gmail API, supporting search and pagination
     * @param {Object} query - Search and pagination parameters
     * @param {Object} options - Additional options
     * @returns {Object} Paginated message list
     */
    async listMessages(query, options) {
        options = options || {};

        await this.prepare();

        // Gmail doesn't support numeric page numbers, only cursors
        let page = Number(query.page) || 0;
        if (page > 0) {
            let error = new Error('Invalid page number. Only paging cursors are allowed for Gmail accounts.');
            error.code = 'InvalidInput';
            error.statusCode = 400;
            throw error;
        }

        let pageSize = Math.abs(Number(query.pageSize) || 20);

        let pageCursor = PageCursor.create(query.cursor);

        let path;
        let labelIds;
        if (query.path && query.path !== '\\All') {
            // Convert path to Gmail label ID
            let label = await this.getLabel(query.path);
            if (!label) {
                return false;
            }
            labelIds = [label.id];
            path = query.path;
        }

        if (query.search?.emailId) {
            return await this.listSingleMessage(query.search.emailId, path, pageSize);
        }

        if (query.search?.threadId) {
            return await this.listThreadMessages(query.search.threadId, path, pageSize, pageCursor);
        }

        const idsOnly = options.metadataOnly || query.metadataOnly;
        const format = options.minimalFields ? 'minimal' : query.compact ? 'metadata' : 'full';
        if (!idsOnly) {
            pageSize = Math.min(pageSize, format === 'full' ? GMAIL_MAX_PAGE_SIZE.full : GMAIL_MAX_PAGE_SIZE.compact);
        }

        let currentPage = pageCursor.currentPage();
        let requestQuery = this.buildGmailListQuery(query.search, pageSize, labelIds, currentPage);

        // The first page holds the newest messages, so the newest matches cover it and the lookup
        // does not have to wait for the page
        const firstPageMatches = !idsOnly && format === 'metadata' && !requestQuery.pageToken ? this.findAttachments(requestQuery) : null;

        // Fetch message list
        let listingResult = await this.request(`${GMAIL_API_BASE}/gmail/v1/users/me/messages`, 'get', requestQuery);
        let messageCount = listingResult.resultSizeEstimate;

        let pages = Math.ceil(messageCount / pageSize);

        let nextPageCursor = pageCursor.nextPageCursor(listingResult.nextPageToken);
        let prevPageCursor = pageCursor.prevPageCursor();

        let listingPage = messages => ({
            total: messageCount,
            page: currentPage.page,
            pages,
            nextPageCursor,
            prevPageCursor,
            messages
        });

        if (idsOnly) {
            // Return just IDs without fetching full content
            return listingPage(listingResult.messages);
        }

        const messages = await this.fetchMessagesBatched(listingResult.messages || [], path, format);
        if (format === 'metadata') {
            await this.flagAttachments(messages, requestQuery, firstPageMatches);
        }
        return listingPage(messages);
    }

    /**
     * Asks Gmail which messages of a listing have attachments, which `format=metadata` does not
     * say: one request, at the cost of a quarter of a message
     * @param {Object} requestQuery - The query of the listing
     * @param {string} [range] - Search terms that narrow it to the time range of a page
     * @returns {Promise<{ids: Set<string>, complete: boolean}|null>} The matching message ids,
     *     newest first, and whether that is all of them. Null when the request failed
     */
    async findAttachments(requestQuery, range) {
        const terms = [requestQuery.q && `(${requestQuery.q})`, 'has:attachment', range];
        const query = Object.assign({}, requestQuery, { maxResults: ATTACHMENT_LOOKUP_SIZE, q: terms.filter(term => term).join(' ') });
        delete query.pageToken;

        try {
            const result = await this.request(`${GMAIL_API_BASE}/gmail/v1/users/me/messages`, 'get', query);
            return { ids: new Set((result?.messages || []).map(({ id }) => id)), complete: !result?.nextPageToken };
        } catch (err) {
            this.logger.warn({ msg: 'Failed to look up which listed messages have attachments', account: this.account, err });
            return null;
        }
    }

    /**
     * Sets hasAttachments on the messages of a compact listing
     * @param {Array<Object>} messages - Formatted messages, changed in place. Without an answer the
     *     flag is null, which the API leaves out rather than report as no attachments
     * @param {Object} requestQuery - The query the page was listed with
     * @param {Promise} [firstPageMatches] - The lookup started along with the listing, for a first page
     */
    async flagAttachments(messages, requestQuery, firstPageMatches) {
        const pending = messages.filter(message => typeof message.hasAttachments !== 'boolean');

        let matches;
        if (firstPageMatches) {
            matches = await firstPageMatches;
        } else {
            const times = pending.map(message => Date.parse(message.date)).filter(time => !isNaN(time));
            if (times.length) {
                const range = `after:${Math.floor(Math.min(...times) / 1000) - 1} before:${Math.ceil(Math.max(...times) / 1000) + 1}`;
                matches = await this.findAttachments(requestQuery, range);
            }
        }

        if (!matches) {
            return;
        }

        for (const message of pending) {
            if (matches.ids.has(message.id)) {
                message.hasAttachments = true;
            } else if (matches.complete || firstPageMatches) {
                message.hasAttachments = false;
            }
        }
    }

    /**
     * Lists the one message a search names by its emailId
     * @param {string} emailId - Gmail message ID
     * @param {string} [path] - Folder the listing was asked for
     * @param {number} pageSize - Requested page size
     * @returns {Promise<Object>} Single-page message list
     */
    async listSingleMessage(emailId, path, pageSize) {
        let messageList = [];

        let messageEntry = await this.request(`${GMAIL_API_BASE}/gmail/v1/users/me/messages/${encodeURIComponent(emailId)}`, 'get', {
            format: 'full'
        });

        if (messageEntry) {
            messageList.push(this.formatMessage(messageEntry, { path }));
        }

        let messageCount = messageList.length;
        let pages = Math.ceil(messageCount / pageSize);

        return {
            total: messageCount,
            page: 0,
            pages,
            nextPageCursor: null,
            prevPageCursor: null,
            messages: messageList
        };
    }

    /**
     * Lists the messages of one thread. Gmail returns the whole thread, so it is paged here, the
     * cursor carrying the offset of the page
     * @param {string} threadId - Gmail thread ID
     * @param {string} [path] - Folder the listing was asked for
     * @param {number} pageSize - Requested page size
     * @param {PageCursor} pageCursor - Cursor of the requested page
     * @returns {Promise<Object>} Paginated message list
     */
    async listThreadMessages(threadId, path, pageSize, pageCursor) {
        let messageList = [];

        let threadListingResult = await this.request(`${GMAIL_API_BASE}/gmail/v1/users/me/threads/${encodeURIComponent(threadId)}`, 'get', {
            format: 'full'
        });

        let messageCount = threadListingResult?.messages?.length || 0;
        let currentPage = pageCursor.currentPage();

        let nextPageToken = null;
        if (messageCount > pageSize) {
            // Handle pagination within thread
            let pageStart = 0;

            if (currentPage?.cursor) {
                pageStart = Number(currentPage.cursor) || 0;
            }

            if (pageStart + pageSize < messageCount) {
                nextPageToken = (pageStart + pageSize).toString(10);
            }

            // extract messages for the current page only
            threadListingResult.messages = threadListingResult.messages.slice(pageStart, pageStart + pageSize);
        }

        if (threadListingResult?.messages) {
            for (let entry of threadListingResult.messages) {
                messageList.push(this.formatMessage(entry, { path }));
            }
        }

        let pages = Math.ceil(messageCount / pageSize);
        let nextPageCursor = pageCursor.nextPageCursor(nextPageToken);
        let prevPageCursor = pageCursor.prevPageCursor();

        return {
            total: messageCount,
            page: currentPage.page,
            pages,
            nextPageCursor,
            prevPageCursor,
            messages: messageList
        };
    }

    /**
     * Builds the query of a messages.list request
     * @param {Object} [search] - IMAP-style search, converted to a Gmail query
     * @param {number} pageSize - Requested page size
     * @param {Array<string>} [labelIds] - Label to list, none for the whole mailbox
     * @param {Object} currentPage - The cursor's current page
     * @returns {Object} Request query
     */
    buildGmailListQuery(search, pageSize, labelIds, currentPage) {
        let requestQuery = {
            maxResults: pageSize
        };

        if (labelIds) {
            requestQuery.labelIds = labelIds;
        }

        if (search) {
            // Convert IMAP-style search to Gmail query
            // NB! Might throw if using unsupported search terms
            const preparedQuery = this.prepareQuery(search);
            if (preparedQuery) {
                requestQuery.q = preparedQuery;
            }
        }

        // Apply pagination cursor
        if (currentPage?.cursor) {
            requestQuery.pageToken = currentPage.cursor;
        }

        return requestQuery;
    }

    /**
     * Fetches the listed messages, LIST_BATCH_SIZE requests at a time, and formats them in listing
     * order. A message deleted between the listing and its fetch is skipped
     * @param {Array<Object>} messages - Listed message entries
     * @param {string} [path] - Folder the listing was asked for
     * @param {string} [format] - What to fetch of each: "full", the default, "metadata" (everything
     *     but the message structure, so no attachments and no text part ids) or "minimal" (ids,
     *     labels, date and size)
     * @returns {Promise<Array<Object>>} Formatted messages
     */
    async fetchMessagesBatched(messages, path, format) {
        const messageFormat = format && format !== 'full' ? format : undefined;

        let messageList = [];
        let promises = [];

        let resolvePromises = async () => {
            if (!promises.length) {
                return;
            }
            let resultList = await Promise.allSettled(promises);
            for (let entry of resultList) {
                if (entry.status === 'rejected') {
                    if (isGmailNotFound(entry.reason)) {
                        // Deleted between the listing and this fetch. Skipped like a message that
                        // moved out of the page, instead of failing every other message on it
                        this.logger.debug({ msg: 'Listed message no longer exists', account: this.account, err: entry.reason });
                        continue;
                    }
                    throw entry.reason;
                }
                if (entry.value) {
                    messageList.push(this.formatMessage(entry.value, { path, format: messageFormat }));
                }
            }
            promises = [];
        };

        for (let { id: message } of messages) {
            let requestUrl = `${GMAIL_API_BASE}/gmail/v1/users/me/messages/${message}`;
            let requestParams = messageFormat ? { format: messageFormat } : undefined;
            promises.push(this.request(requestUrl, 'get', requestParams));
            if (promises.length >= LIST_BATCH_SIZE) {
                await resolvePromises();
            }
        }
        await resolvePromises();

        return messageList;
    }

    /**
     * Fetches raw RFC822 message content
     * @param {string} emailId - Gmail message ID
     * @returns {Buffer} Raw message buffer
     */
    async getRawMessage(emailId) {
        await this.prepare();

        const requestQuery = {
            format: 'raw'
        };
        const result = await this.request(`${GMAIL_API_BASE}/gmail/v1/users/me/messages/${emailId}`, 'get', requestQuery);

        return result?.raw ? Buffer.from(result?.raw, 'base64url') : null;
    }

    /**
     * Deletes a message (moves to trash in Gmail)
     * @param {string} emailId - Message ID
     * @returns {Object} Deletion result
     */
    async deleteMessage(emailId /*, force*/) {
        await this.prepare();

        // Gmail doesn't permanently delete, just moves to trash
        const url = `${GMAIL_API_BASE}/gmail/v1/users/me/messages/${emailId}/trash`;
        const result = await this.request(url, 'post', Buffer.alloc(0));

        return {
            deleted: result && result.labelIds?.includes('TRASH'),
            moved: {
                // the same shape IMAP and Graph answer with, deleteMessages() already named it
                destination: SYSTEM_NAMES.TRASH,
                message: result.id
            }
        };
    }

    /**
     * Deletes multiple messages matching criteria
     * @param {string} path - Source folder path
     * @param {Object} search - Search criteria
     * @returns {Object} Deletion result
     */
    async deleteMessages(path, search) {
        await this.prepare();

        path = [].concat(path || []).join('/');

        let sourceLabel = path && path !== '\\All' ? await this.getLabel(path) : null;
        if (path && path !== '\\All' && !sourceLabel) {
            throw this.unknownPathError(path);
        }

        // Add TRASH label and remove source label. When deleting from the Trash folder itself both
        // labels are TRASH - updateMessages resolves the add/remove conflict in favor of the add,
        // keeping the request valid (Gmail API accounts only hold the gmail.modify scope, so a
        // permanent batchDelete is not possible)
        let labelsUpdate = { add: 'TRASH' };
        if (sourceLabel) {
            labelsUpdate.delete = sourceLabel.id;
        }

        let updateResult = await this.updateMessages(path, search, { labels: labelsUpdate });

        return {
            deleted: true,
            moved: {
                destination: SYSTEM_NAMES.TRASH,
                emailIds: updateResult.emailIds
            }
        };
    }

    /**
     * Updates flags and labels for a single message
     * @param {string} emailId - Message ID
     * @param {Object} updates - Flags and labels to update
     * @returns {Object} Update result with final state
     */
    async updateMessage(emailId, updates) {
        await this.prepare();
        updates = updates || {};

        // Convert IMAP flags to Gmail labels
        let { addLabelIds, removeLabelIds } = this.flagsToLabelIds(updates.flags);

        // Process direct label updates
        if (updates.labels) {
            this.assertLabelSetSupported(updates.labels);

            for (let label of [].concat(updates.labels.add || [])) {
                addLabelIds.add(toGmailLabelId(label));
            }

            for (let label of [].concat(updates.labels.delete || [])) {
                removeLabelIds.add(toGmailLabelId(label));
            }
        }

        // Gmail rejects modify calls where the same label is both added and removed (deleting or
        // moving a message within its current folder re-adds the source label) - the add wins
        for (let label of addLabelIds) {
            removeLabelIds.delete(label);
        }

        if (!addLabelIds.size && !removeLabelIds.size) {
            return updates;
        }

        let labelUpdates = {};

        if (addLabelIds.size) {
            labelUpdates.addLabelIds = Array.from(addLabelIds);
        }

        if (removeLabelIds.size) {
            labelUpdates.removeLabelIds = Array.from(removeLabelIds);
        }

        let modifyResult;

        try {
            modifyResult = await this.request(`${GMAIL_API_BASE}/gmail/v1/users/me/messages/${emailId}/modify`, 'post', labelUpdates);
        } catch (err) {
            switch (err?.oauthRequest?.response?.error?.code) {
                case 400: {
                    // invalid name
                    let error = new Error(err?.oauthRequest?.response?.error?.message || 'Invalid label');
                    error.info = {
                        response: err?.oauthRequest?.response?.error?.message
                    };
                    error.code = err?.oauthRequest?.response?.error?.status;
                    error.statusCode = 400;
                    throw error;
                }

                case 403: {
                    // permission denied
                    let error = new Error(err?.oauthRequest?.response?.error?.message || 'Permission Denied');
                    error.info = {
                        response: err?.oauthRequest?.response?.error?.message
                    };
                    error.code = err?.oauthRequest?.response?.error?.status;
                    error.statusCode = 403;
                    throw error;
                }
            }

            throw err;
        }

        // Return final state after update
        let { flags: messageFlags, labels: messageLabels } = this.formatFlagsAndLabels(modifyResult);

        let response = {
            flags: Object.assign({}, updates.flags || {}, { result: messageFlags || [] }),
            labels: Object.assign({}, updates.labels || {}, { result: messageLabels || [] })
        };

        return response;
    }

    /**
     * Updates multiple messages matching search criteria
     * @param {string} path - Source folder path
     * @param {Object} search - Search criteria
     * @param {Object} updates - Updates to apply
     * @returns {Object} Update result
     */
    async updateMessages(path, search, updates) {
        await this.prepare();
        updates = updates || {};

        // Reject unsupported operations before any API calls are made
        if (updates.labels) {
            this.assertLabelSetSupported(updates.labels);
        }

        path = [].concat(path || []).join('/');

        if (path && path !== '\\All' && !(await this.getLabel(path))) {
            throw this.unknownPathError(path);
        }

        // Step 1. Resolve matching messages. Pages through the whole result set, as the IMAP
        // client does - the ids are applied in batchModify-sized chunks below
        let emailIds = search.emailIds;
        if (!emailIds) {
            emailIds = [];
            let cursor;
            do {
                let messageListResult = await this.listMessages(
                    {
                        path,
                        pageSize: 250,
                        search,
                        cursor
                    },
                    { metadataOnly: true }
                );

                for (let message of messageListResult?.messages || []) {
                    emailIds.push(message.id);
                }

                cursor = messageListResult?.nextPageCursor;
            } while (cursor);
        }

        if (!emailIds?.length) {
            // nothing to do here
            return updates;
        }

        // Convert flags to label operations
        let { addLabelIds, removeLabelIds } = this.flagsToLabelIds(updates.flags);

        if (updates.labels) {
            for (let label of [].concat(updates.labels.add || [])) {
                addLabelIds.add(toGmailLabelId(label));
            }

            for (let label of [].concat(updates.labels.delete || [])) {
                removeLabelIds.add(toGmailLabelId(label));
            }
        }

        // Gmail rejects batchModify calls where the same label is both added and removed (deleting
        // or moving messages within their current folder re-adds the source label) - the add wins
        for (let label of addLabelIds) {
            removeLabelIds.delete(label);
        }

        if (!addLabelIds.size && !removeLabelIds.size) {
            return { flags: {}, labels: {} };
        }

        let labelUpdates = {};

        if (addLabelIds.size) {
            labelUpdates.addLabelIds = Array.from(addLabelIds);
        }

        if (removeLabelIds.size) {
            labelUpdates.removeLabelIds = Array.from(removeLabelIds);
        }

        // Batch modify all messages, in the chunks the endpoint accepts
        for (let i = 0; i < emailIds.length; i += BATCH_MODIFY_MAX_IDS) {
            await this.request(
                `${GMAIL_API_BASE}/gmail/v1/users/me/messages/batchModify`,
                'post',
                Object.assign({ ids: emailIds.slice(i, i + BATCH_MODIFY_MAX_IDS) }, labelUpdates),
                { returnText: true }
            );
        }

        return Object.assign({}, updates, {
            emailIds
        });
    }

    /**
     * Moves a message between folders (labels)
     * @param {string} emailId - Message ID
     * @param {Object} target - Target folder
     * @param {Object} options - Move options
     * @returns {Object} Move result
     */
    async moveMessage(emailId, target, options) {
        await this.prepare();

        options = options || {};

        let path = [].concat(target?.path || []).join('/');

        let label = await this.getLabel(path);
        if (!label) {
            throw this.unknownPathError(path);
        }
        let labelsUpdate = { add: [label.id] };

        let sourcePath = options.source?.path;
        if (sourcePath) {
            let sourceLabel = await this.getLabel(sourcePath);
            if (!sourceLabel) {
                throw this.unknownPathError(sourcePath);
            }
            labelsUpdate.delete = sourceLabel.id;
        } else {
            // No source folder given: leave the folder the message is filed in the way Gmail's
            // own "move to" does, by dropping the system folder labels it carries. User labels
            // stay - without a source there is no telling which of them the caller sees as the
            // folder. Adding the target alone used to leave the message in the Inbox
            let currentData = await this.request(`${GMAIL_API_BASE}/gmail/v1/users/me/messages/${emailId}`, 'get', { format: 'minimal' });
            let folderLabels = (currentData?.labelIds || []).filter(labelId => FOLDER_SYSTEM_LABELS.has(labelId) && labelId !== label.id);
            if (folderLabels.length) {
                labelsUpdate.delete = folderLabels;
            }
        }

        await this.updateMessage(emailId, { labels: labelsUpdate });

        return {
            path,
            id: emailId
        };
    }

    /**
     * Moves multiple messages between folders
     * @param {string} source - Source folder path
     * @param {Object} search - Search criteria
     * @param {Object} target - Target folder
     * @returns {Object} Move result
     */
    async moveMessages(source, search, target) {
        await this.prepare();

        let path = [].concat(target?.path || []).join('/');

        let targetLabel = await this.getLabel(path);
        if (!targetLabel) {
            throw this.unknownPathError(path);
        }

        let sourceLabel = source ? await this.getLabel(source) : null;
        if (source && !sourceLabel) {
            throw this.unknownPathError(source);
        }

        let labelsUpdate = { add: targetLabel.id };
        if (sourceLabel) {
            labelsUpdate.delete = sourceLabel.id;
        }

        let updateResult = await this.updateMessages(source, search, { labels: labelsUpdate });

        return {
            path,
            emailIds: updateResult?.emailIds || null
        };
    }

    /**
     * Downloads attachment content
     * @param {string} attachmentId - Encoded attachment identifier
     * @returns {Object} Attachment data with headers
     */
    async getAttachment(attachmentId) {
        let attachmentData = await this.getAttachmentContent(attachmentId);

        if (!attachmentData || !attachmentData.content) {
            return false;
        }

        // Generate proper Content-Disposition header with filename
        let filenameParam = '';
        if (attachmentData.filename) {
            let isCleartextFilename = attachmentData.filename && /^[a-z0-9 _\-()^[\]~=,+*$]+$/i.test(attachmentData.filename);
            if (isCleartextFilename) {
                filenameParam = `; filename=${JSON.stringify(attachmentData.filename)}`;
            } else {
                // Use RFC 5987 encoding for non-ASCII filenames
                filenameParam = `; filename=${JSON.stringify(he.encode(attachmentData.filename))}; filename*=utf-8''${encodeURIComponent(
                    attachmentData.filename
                )}`;
            }
        }

        const contentResponse = {
            headers: {
                'content-type': attachmentData.contentType || 'application/octet-stream',
                'content-disposition': 'attachment' + filenameParam
            },
            contentType: attachmentData.contentType,
            filename: attachmentData.filename,
            disposition: attachmentData.disposition,
            data: attachmentData.content
        };

        return contentResponse;
    }

    /**
     * Fetches full message data with optional enhancements
     * @param {string} emailId - Message ID
     * @param {Object} options - Fetch options
     * @returns {Object} Complete message data
     */
    async getMessage(emailId, options) {
        options = options || {};
        await this.prepare();

        // Enable all enhancements for web-safe HTML
        applyWebSafeHtmlOptions(options);

        const requestQuery = {
            format: 'full'
        };
        const messageData = await this.request(`${GMAIL_API_BASE}/gmail/v1/users/me/messages/${emailId}`, 'get', requestQuery);

        let formattedMessage = this.formatMessage(messageData, { extended: true, textType: options.textType, maxBytes: options.maxBytes });

        // Resolve label IDs to human-readable names
        await this.resolveLabels(formattedMessage);

        // Mark as seen if requested
        if (options.markAsSeen && (!formattedMessage.flags || !formattedMessage.flags.includes('\\Seen'))) {
            //
            try {
                let response = await this.updateMessage(emailId, { flags: { add: ['\\Seen'] } });
                if (response?.flags?.result) {
                    formattedMessage.flags = response?.flags?.result;
                }
            } catch (err) {
                this.logger.debug({ msg: 'Failed to mark message as Seen', message: emailId, err });
            }
        }

        if (options.detectBounce) {
            await this.detectBounce(formattedMessage);
        }

        // Render the web-safe HTML or the Markdown, if requested

        await renderRequestedBody(formattedMessage, options);

        // Embed inline images as data URIs
        if (options.embedAttachedImages && formattedMessage.text?.html && formattedMessage.attachments) {
            let attachmentMap = new Map();
            let cidReferences = collectCidReferences(formattedMessage.text.html);

            // Find CID references in HTML
            for (let attachment of formattedMessage.attachments) {
                let contentId = attachment.contentId && attachment.contentId.replace(/^<|>$/g, '');
                if (contentId && cidReferences.has(contentId)) {
                    attachmentMap.set(contentId, { attachment, content: null });
                }
            }

            // Download referenced attachments
            for (let entry of attachmentMap.values()) {
                if (!entry.content) {
                    entry.content = await this.getAttachmentContent(entry.attachment.id);
                }
            }

            // Replace CID references with data URIs
            formattedMessage.text.html = embedCidImages(formattedMessage.text.html, contentId => {
                let { content } = attachmentMap.get(contentId) || {};
                return content?.content && { contentType: content.contentType, content: content.content.toString('base64') };
            });
        }

        return formattedMessage;
    }

    /**
     * Fetches multiple messages in parallel for batch export operations
     * @param {string[]} emailIds - Array of message IDs
     * @param {Object} options - Fetch options
     * @returns {Object[]} Array of results with messageId, data, and error fields
     */
    async getMessages(emailIds, options) {
        options = options || {};
        await this.prepare();

        // Pre-fetch labels to resolve label IDs to names
        const labelMap = new Map();
        try {
            const labelsResult = await this.getLabels();
            for (const label of labelsResult || []) {
                labelMap.set(label.id, label.name);
            }
        } catch (err) {
            this.logger.warn({ msg: 'Failed to fetch labels for export, using raw label IDs', account: this.account, err });
        }

        const results = [];
        const settingsBatchSize = await settings.get('gmailExportBatchSize');
        const batchSize = Math.min(settingsBatchSize || DEFAULT_GMAIL_EXPORT_BATCH_SIZE, MAX_GMAIL_BATCH_SIZE);

        for (let i = 0; i < emailIds.length; i += batchSize) {
            const batch = emailIds.slice(i, i + batchSize);

            const batchResults = await Promise.all(
                batch.map(async emailId => {
                    try {
                        const requestQuery = { format: 'full' };
                        const messageData = await this.request(`${GMAIL_API_BASE}/gmail/v1/users/me/messages/${emailId}`, 'get', requestQuery);
                        const formattedMessage = this.formatMessage(messageData, { extended: true, textType: options.textType, maxBytes: options.maxBytes });

                        await this.resolveLabels(formattedMessage, labelMap);

                        return {
                            messageId: emailId,
                            data: formattedMessage,
                            error: null
                        };
                    } catch (err) {
                        return {
                            messageId: emailId,
                            data: null,
                            error: { message: err.message, code: err.code, statusCode: err.statusCode }
                        };
                    }
                })
            );

            results.push(...batchResults);
        }

        return results;
    }

    /**
     * Fetches text content for a message
     * @param {string} textId - Encoded text identifier
     * @param {Object} options - Text options
     * @returns {Object} Text content
     */
    async getText(textId, options) {
        options = options || {};
        await this.prepare();

        // Decode text part references
        const [emailId, textParts] = this.unpackApiId(
            textId,
            parts => parts.length >= 2 && isSafePathSegment(parts[0]) && Array.isArray(parts[1]) && Array.isArray(parts[1][0]) && Array.isArray(parts[1][1])
        );

        const bodyParts = new Map();

        // Map part IDs to content types
        textParts[0].forEach(p => {
            bodyParts.set(p, 'plain');
        });

        textParts[1].forEach(p => {
            bodyParts.set(p, 'html');
        });

        const requestQuery = {
            format: 'full'
        };
        const messageData = await this.request(`${GMAIL_API_BASE}/gmail/v1/users/me/messages/${emailId}`, 'get', requestQuery);

        const response = {};

        if (options.textType && options.textType !== '*') {
            response[options.textType] = '';
        }

        // Walk message structure to find text parts
        const textContent = {};
        const walkBodyParts = node => {
            let textType = bodyParts.has(node.partId) ? bodyParts.get(node.partId) : false;

            if (textType && (options.textType === '*' || options.textType === textType) && node.body?.data) {
                if (!textContent[textType]) {
                    textContent[textType] = [];
                }
                textContent[textType].push(Buffer.from(node.body.data, 'base64'));
            }

            if (Array.isArray(node.parts)) {
                for (let part of node.parts) {
                    walkBodyParts(part);
                }
            }
        };
        walkBodyParts(messageData.payload);

        // Concatenate text parts
        for (let key of Object.keys(textContent)) {
            response[key] = textContent[key].map(buf => buf.toString()).join('\n');
        }

        response.hasMore = truncateTextContents(response, options.maxBytes);

        return response;
    }

    /**
     * Uploads a new message to Gmail
     * @param {Object} data - Message data
     * @returns {Object} Upload result
     */
    async uploadMessage(data) {
        await this.prepare();

        let path = [].concat(data.path || []).join('/');

        let targetLabel = await this.getLabel(path);
        if (!targetLabel) {
            throw this.unknownPathError(path);
        }

        // Generate raw message
        let { raw, messageId, referencedMessage } = await this.prepareRawMessage(data);
        if (raw?.buffer) {
            // convert from a Uint8Array to a Buffer
            raw = Buffer.from(raw);
        }

        let payload = {
            labelIds: [targetLabel.id],
            raw: raw.toString('base64url')
        };

        if (data.reference?.threadId) {
            payload.threadId = data.reference.threadId;
        }

        let uploadInfo;
        try {
            uploadInfo = await this.request(`${GMAIL_API_BASE}/gmail/v1/users/me/messages?internalDateSource=dateHeader`, 'post', payload);
        } catch (err) {
            switch (err?.oauthRequest?.response?.error?.code) {
                case 403: {
                    // permission denied
                    let error = new Error(err?.oauthRequest?.response?.error?.message || 'Permission Denied');
                    error.info = {
                        response: err?.oauthRequest?.response?.error?.message
                    };
                    error.code = err?.oauthRequest?.response?.error?.status;
                    error.statusCode = 403;
                    throw error;
                }
            }

            throw err;
        }

        let response = {
            id: uploadInfo?.id,
            path: [].concat(data.path || []).join('/'),
            messageId
        };

        if (data.reference && (data.reference.message || data.reference.threadId)) {
            response.reference = {};
            if (data.reference.message) {
                response.reference.message = data.reference.message;
                response.reference.success = referencedMessage ? true : false;
                if (!referencedMessage) {
                    response.reference.error = 'Referenced message was not found';
                }
            }
            if (data.reference.threadId) {
                response.reference.threadId = data.reference.threadId;
            }
        }

        return response;
    }

    /**
     * Resolves a stored draft message for sending
     * Verifies that the message carries the DRAFT label, downloads its raw content and
     * looks up the Gmail draft resource id so the delivery step can use drafts.send
     * @param {string} emailId - Gmail message id of the draft
     * @returns {Object} { raw: Buffer, draft: { message, draftId }, threadId }
     */
    async resolveDraftForSubmit(emailId) {
        await this.prepare();

        // A single format=raw fetch provides the label check, the thread id and the raw content
        let messageData;
        try {
            messageData = await this.request(`${GMAIL_API_BASE}/gmail/v1/users/me/messages/${emailId}`, 'get', { format: 'raw' });
        } catch (err) {
            if (isGmailNotFound(err)) {
                let error = new Error('Requested message was not found');
                error.code = 'MessageNotFound';
                error.statusCode = 404;
                throw error;
            }
            throw err;
        }

        if (!messageData?.labelIds?.includes('DRAFT')) {
            let err = new Error('Requested message is not a draft');
            err.code = 'MessageNotDraft';
            err.statusCode = 400;
            throw err;
        }

        let raw = messageData?.raw ? Buffer.from(messageData.raw, 'base64url') : null;
        if (!raw) {
            let err = new Error('Requested message was not found');
            err.code = 'MessageNotFound';
            err.statusCode = 404;
            throw err;
        }

        // Find the draft resource that wraps this message (Gmail wraps every DRAFT-labeled
        // message in one, even messages.insert uploads). The lookup can still come up empty -
        // no Message-ID header, or the rfc822msgid search index lagging behind a fresh upload -
        // and such a message is sent as a raw copy instead of drafts.send at delivery time
        let draftId = null;
        let messageIdHeader = extractMessageIdHeader(raw);
        if (messageIdHeader) {
            try {
                let listing = await this.request(`${GMAIL_API_BASE}/gmail/v1/users/me/drafts`, 'get', { q: `rfc822msgid:${messageIdHeader}` });
                draftId = listing?.drafts?.find(draftEntry => draftEntry?.message?.id === emailId)?.id || null;
            } catch (err) {
                // draft id resolution is best effort - fall back to sending the raw copy
                this.logger.warn({ msg: 'Failed to resolve Gmail draft id', emailId, err });
            }
        }

        return { raw, draft: { message: emailId, draftId }, threadId: messageData?.threadId };
    }

    /**
     * Sends a message via Gmail API or SMTP gateway
     * @param {Object} data - Message data
     * @returns {Object} Send result
     */
    async submitMessage(data) {
        await this.prepare();

        let accountData = await this.accountObject.loadAccountData();
        if (!accountData.smtp && !accountData.oauth2 && !data.gateway) {
            // can not make connection
            let err = new Error('SMTP configuration not found');
            err.code = 'SMTPUnavailable';
            err.statusCode = 404;
            throw err;
        }

        let { raw, messageId, queueId, job: jobData, envelope } = data;

        if (raw?.buffer) {
            // convert from a Uint8Array to a Buffer
            raw = Buffer.from(raw);
        }

        if (data.gateway) {
            // The message was queued for this gateway, so it must not go out through the provider API
            // instead: the SMTP path loads the gateway and reports one that is missing
            return await super.submitMessage(data);
        }

        // Verify job still exists
        const submitJobEntry = await this.submitQueue.getJob(jobData.id);
        if (!submitJobEntry) {
            // already failed?
            this.logger.error({
                msg: 'Submit job was not found',
                job: jobData.id
            });
            return false;
        }

        // A resolved draft is sent through drafts.send (Gmail moves the message from Drafts to
        // Sent itself); everything else goes out as a raw message - endpoint, content type and
        // payload encoding then depend on message size and threading, see
        // lib/email-client/gmail/send-request.js
        const { targetEndpoint, contentType, payload } = data.draft?.draftId
            ? buildDraftSendRequest(data.draft.draftId)
            : buildSendRequest(raw, data?.reference?.threadId);

        let submitInfo;
        try {
            // noRetry: a send is never repeated, not even after a 429 - a socket that drops after
            // Gmail accepted the message would otherwise deliver it twice
            submitInfo = await this.request(`${GMAIL_API_BASE}${targetEndpoint}`, 'post', payload, { contentType, noRetry: true });
        } catch (err) {
            // Report the failure the way the SMTP path does (messageDeliveryError webhook,
            // feedback key) before the job decides whether to retry
            await this.handleSubmitError(err, { data, jobData, queueId, envelope });
            throw err;
        }

        // Record the accept before anything else can throw: once Gmail has the message, a failure
        // in the bookkeeping below must not make the job retry and send it a second time
        // (isAlreadySent() in the submit worker keys on this progress state). Written once: the
        // Message-ID Gmail may rewrite is read back below and reaches the caller through the
        // messageSent notification and the job result, not through a second progress write
        try {
            await submitJobEntry.updateProgress({
                status: 'smtp-completed',
                messageId,
                originalMessageId: messageId
            });
        } catch (err) {
            this.logger.warn({ msg: 'Failed to update submit job progress', queueId, messageId, err });
        }

        if (data.draft && !data.draft.draftId) {
            // The draft resource could not be resolved at queue time, so the draft was sent as
            // a raw copy - remove the original draft message (the Gmail API can only move it
            // to Trash)
            await this.cleanupSubmittedDraft(data.draft, { permanent: false, queueId, messageId });
        }
        /*
            SEND RESPONSE {
            id: '18f85d2eb6adb232',
            threadId: '18f85d2eb6adb232',
            labelIds: [ 'SENT' ]
            }
        */

        // Gmail may rewrite the Message-ID, so the sent copy is read back for the real value.
        // Best effort: the message is already sent, a failed read only costs the rewritten id
        let gmailMessageId = messageId;
        if (submitInfo?.id) {
            // Detect send-only mode using centralized scope checker
            const scopes = accountData.oauth2?.accessToken?.scope || accountData.oauth2?.scope || [];
            const { hasSendScope, hasReadScope } = checkAccountScopes('gmail', scopes);
            const isSendOnly = hasSendScope && !hasReadScope;

            // Send-only accounts cannot read messages back, they keep the original messageId
            if (!isSendOnly) {
                try {
                    let messageEntry = await this.request(`${GMAIL_API_BASE}/gmail/v1/users/me/messages/${submitInfo.id}`, 'get', {
                        format: 'metadata',
                        metadataHeaders: 'message-id'
                    });
                    let messageIdHeader = messageEntry?.payload?.headers?.find(h => /^Message-ID$/i.test(h.name));
                    if (messageIdHeader?.value) {
                        gmailMessageId = messageIdHeader.value;
                    }
                } catch (err) {
                    this.logger.warn({ msg: 'Failed to read the Message-ID of a sent message', queueId, messageId, gmailId: submitInfo.id, err });
                }
            }
        }

        // Send success notification
        await this.notify(false, EMAIL_SENT_NOTIFY, {
            messageId: gmailMessageId,
            originalMessageId: messageId,
            queueId,
            envelope
        });

        // Update feedback key if provided
        if (data.feedbackKey) {
            await this.redis
                .multi()
                .hset(data.feedbackKey, 'success', 'true')
                .expire(data.feedbackKey, 1 * 60 * 60)
                .exec();
        }

        return {
            messageId: gmailMessageId
        };
    }

    /**
     * Creates a new Gmail label (folder)
     * @param {string} path - Label path
     * @returns {Object} Creation result
     */
    async createMailbox(path) {
        path = [].concat(path || []).join('/');

        await this.prepare();

        let labelData = {
            name: path
        };

        let label;
        try {
            label = await this.request(`${GMAIL_API_BASE}/gmail/v1/users/me/labels`, 'post', labelData);

            // clear cache
            this.cachedLabels = null;
            this.cachedDetailedLabels = null;
        } catch (err) {
            switch (err?.oauthRequest?.response?.error?.code) {
                case 409:
                    // already exists
                    return {
                        path,
                        created: false
                    };

                case 400: {
                    // invalid name
                    let error = new Error('Create failed');
                    error.info = {
                        response: err?.oauthRequest?.response?.error?.message
                    };
                    error.code = err?.oauthRequest?.response?.error?.status;
                    error.statusCode = 400;
                    throw error;
                }
            }

            throw err;
        }

        return {
            mailboxId: label.id,
            path: label.name,
            created: true
        };
    }

    /**
     * Modifies a Gmail label (rename only, subscription is ignored for Gmail)
     * @param {string} path - Current path
     * @param {string} newPath - New path (optional)
     * @param {boolean} subscribed - Ignored for Gmail API
     * @returns {Object} Modify result
     */
    async modifyMailbox(path, newPath, subscribed) {
        // Gmail API does not support subscription management, so we ignore the subscribed parameter
        // If no newPath provided, just return the current path without changes
        if (!newPath) {
            return {
                path: [].concat(path || []).join('/'),
                renamed: false
            };
        }

        return await this.renameMailbox(path, newPath);
    }

    /**
     * Renames a Gmail label
     * @param {string} path - Current path
     * @param {string} newPath - New path
     * @returns {Object} Rename result
     */
    async renameMailbox(path, newPath) {
        path = [].concat(path || []).join('/');
        newPath = [].concat(newPath || []).join('/');

        await this.prepare();

        let existingLabel = await this.getLabel(path);
        if (!existingLabel || existingLabel.type !== 'user') {
            return {
                path,
                newPath,
                renamed: false
            };
        }

        let labelData = {
            name: newPath
        };

        let label;
        try {
            label = await this.request(`${GMAIL_API_BASE}/gmail/v1/users/me/labels/${existingLabel.id}`, 'patch', labelData);

            // clear cache
            this.cachedLabels = null;
            this.cachedDetailedLabels = null;
        } catch (err) {
            switch (err?.oauthRequest?.response?.error?.code) {
                case 409:
                case 400: {
                    // invalid name
                    let error = new Error('Rename failed');
                    error.info = {
                        response: err?.oauthRequest?.response?.error?.message
                    };
                    error.code = err?.oauthRequest?.response?.error?.status;
                    error.statusCode = 400;
                    throw error;
                }
            }

            throw err;
        }

        return {
            mailboxId: existingLabel.id,
            path,
            newPath: label.name,
            renamed: true
        };
    }

    /**
     * Deletes a Gmail label
     * @param {string} path - Label path
     * @returns {Object} Deletion result
     */
    async deleteMailbox(path) {
        path = [].concat(path || []).join('/');

        await this.prepare();

        let existingLabel = await this.getLabel(path);
        if (!existingLabel || existingLabel.type !== 'user') {
            return {
                path,
                deleted: false
            };
        }

        try {
            await this.request(`${GMAIL_API_BASE}/gmail/v1/users/me/labels/${existingLabel.id}`, 'delete', Buffer.alloc(0), { returnText: true });

            // clear cache
            this.cachedLabels = null;
            this.cachedDetailedLabels = null;
        } catch (err) {
            switch (err?.oauthRequest?.response?.error?.code) {
                case 409:
                case 400: {
                    // invalid name
                    let error = new Error('Delete failed');
                    error.info = {
                        response: err?.oauthRequest?.response?.error?.message
                    };
                    error.code = err?.oauthRequest?.response?.error?.status;
                    error.statusCode = 400;
                    throw error;
                }
            }

            throw err;
        }

        return {
            mailboxId: existingLabel.id,
            path,
            deleted: true
        };
    }

    /**
     * Handles external notifications from Gmail Pub/Sub
     * @param {Object} message - Pub/Sub message
     * @returns {boolean} Processing result
     */
    async externalNotify(message) {
        // Track notification time for fallback polling
        this.lastNotificationTime = Date.now();

        let { historyId } = message || {};

        let existingHistoryId = Number(await this.redis.hget(this.getAccountKey(), 'googleHistoryId')) || null;
        if (historyId && (!existingHistoryId || historyId > existingHistoryId)) {
            // changes detected
            this.triggerSync(existingHistoryId, historyId);
        }

        return true;
    }

    // PRIVATE METHODS

    getAccountKey() {
        return accountDataKey(this.account);
    }

    async getAccount() {
        if (this.accountObject) {
            return this.accountObject;
        }
        // Pass `call` so Account.update() can dispatch a reconnect back to this worker when
        // OAuth credentials are re-authorized for an account in an error state (same channel the
        // IMAP path uses).
        this.accountObject = new Account({ redis: this.redis, account: this.account, secret: await getSecret(), call: msg => this.call(msg) });
        return this.accountObject;
    }

    async getTokenData() {
        let tokenData;
        try {
            tokenData = await this.accountObject.getActiveAccessTokenData();
            if (this.state === 'authenticationError') {
                // A valid token means the credential recovered, so announce it here as well as in
                // init() - this is also what clears the stored error state, which would otherwise
                // outlive the error it describes. Deliberately only the authentication error, the
                // same rule the Graph client follows: a token says nothing about `unset` (an
                // account the safety net parked) or `disconnected` (one that was closed), and
                // flipping either to `connected` for having fetched one was never right
                await this.notifyAuthenticationSuccess(tokenData.user);

                this.state = 'connected';
                await this.setStateVal();

                // Both background timers stop re-arming themselves on an authentication error,
                // so the recovery has to start them again or the watch would never be renewed
                // and nothing would poll for missed notifications until a manual reconnect.
                // Each setup clears its previous timer, so a still-armed one is not doubled.
                if (this.backgroundTimersArmed) {
                    this.setupRenewWatchTimer();
                    this.setupFallbackPollingTimer();
                }
            }

            // Track successful token refresh (only if token was actually refreshed, not cached)
            if (!tokenData.cached) {
                metricsMeta({ account: this.account }, this.logger, 'oauth2TokenRefresh', 'inc', { status: 'success', provider: 'gmail', statusCode: '200' });
            }
        } catch (E) {
            if (E.code === 'ETokenRefresh') {
                await this.reportTokenRefreshFailure(E, 'gmail');
            }

            throw E;
        }

        return { accessToken: tokenData.accessToken, cached: !!tokenData.cached };
    }

    async getClient(force) {
        if (this.oAuth2Client && !force) {
            return this.oAuth2Client;
        }
        let accountData = await this.accountObject.loadAccountData(this.account, false);
        this.oAuth2Client = await oauth2Apps.getClient(accountData.oauth2.provider, {
            logger: this.logger,
            logRaw: this.options.logRaw,
            // bound for the connection, like the proxy of an IMAP session: a change applies on reconnect
            route: await this.accountObject.getHttpRoute(accountData)
        });
        return this.oAuth2Client;
    }

    async prepare() {
        await this.getAccount();
        await this.getClient();
    }

    /**
     * Sets up timer to periodically renew Gmail watch subscription
     * Uses actual watch expiration if available for smarter scheduling
     */
    setupRenewWatchTimer() {
        if (this.closed) {
            return;
        }
        clearTimeout(this.renewWatchTimer);

        // Calculate optimal delay based on watch expiration
        let delay = RENEW_WATCH_TTL;
        if (this.watchExpiration) {
            // Renew 1 hour before expiration
            const renewAt = this.watchExpiration - 60 * 60 * 1000;
            const timeUntilRenewal = renewAt - Date.now();
            // Use the calculated time, but not less than RENEW_WATCH_TTL
            delay = Math.max(timeUntilRenewal, RENEW_WATCH_TTL);
        }

        this.renewWatchTimer = setTimeout(() => {
            if (this.closed) {
                return;
            }
            let authError = false;
            this.renewWatch()
                .catch(err => {
                    this.logger.error({ msg: 'Failed to renew Gmail subscription watch', account: this.account, err });
                    // Check if this is a permanent auth failure. A token endpoint that answered 429
                    // or a 5xx has not refused the credential, and stopping the timer on one would
                    // leave the watch unrenewed until something else happens to fetch a token
                    if ((err.code === 'ETokenRefresh' && !isTransientCredentialError(err)) || this.state === 'authenticationError') {
                        authError = true;
                    }
                })
                .finally(() => {
                    // Don't restart timer on auth failures - let the auth flow handle recovery
                    if (!this.closed && !authError && this.state !== 'authenticationError') {
                        this.setupRenewWatchTimer();
                    }
                });
        }, delay);
        this.renewWatchTimer.unref();
    }

    /**
     * Sets up fallback polling timer to check for missed notifications
     * If no Pub/Sub notifications received within the interval, triggers a proactive sync
     */
    setupFallbackPollingTimer() {
        if (this.closed) {
            return;
        }
        clearTimeout(this.fallbackPollingTimer);
        this.fallbackPollingTimer = setTimeout(async () => {
            if (this.closed) {
                return;
            }

            const timeSinceNotification = Date.now() - (this.lastNotificationTime || 0);
            if (timeSinceNotification >= FALLBACK_POLLING_INTERVAL) {
                // No notifications received within the interval, do a proactive sync
                this.logger.debug({
                    msg: 'No Pub/Sub notifications received, triggering fallback sync',
                    account: this.account,
                    timeSinceNotification
                });

                // Trigger sync to check for any missed changes
                this.triggerSyncFromCursor();
            }

            // Restart the timer
            if (!this.closed && this.state !== 'authenticationError') {
                this.setupFallbackPollingTimer();
            }
        }, FALLBACK_POLLING_INTERVAL);
        this.fallbackPollingTimer.unref();
    }

    /**
     * Renews Gmail Pub/Sub watch subscription
     * @param {Object} accountData - Account data
     * @param {Object} opts - Renewal options
     */
    async renewWatch(accountData, opts) {
        let { forceWatchRenewal } = opts || {};

        if (!accountData) {
            await this.getAccount();
            accountData = await this.accountObject.loadAccountData(this.account, false);
        }

        let now = Date.now();

        // Check if renewal is needed
        if (accountData._app?.pubSubApp && (forceWatchRenewal || !accountData.lastWatch || accountData.lastWatch < new Date(now - MIN_WATCH_TTL))) {
            let appData = await oauth2Apps.get(accountData._app?.pubSubApp);
            if (appData?.pubSubTopic && appData.pubSubIamPolicy) {
                await this.prepare();
                try {
                    // Request Gmail to send notifications to Pub/Sub topic
                    let watchResponse = await this.request(`${GMAIL_API_BASE}/gmail/v1/users/me/watch`, 'post', {
                        topicName: appData?.pubSubTopic
                    });
                    // { historyId: '3663748', expiration: '1720183655953' }

                    // Store expiration for smarter renewal scheduling
                    const watchExpiration = watchResponse?.expiration ? Number(watchResponse.expiration) : null;
                    this.watchExpiration = watchExpiration;

                    await this.accountObject.update({
                        lastWatch: new Date(now),
                        watchResponse,
                        watchExpiration,
                        watchFailure: null
                    });
                    // Markers are present and the watch armed - allow the missing-markers warning
                    // to fire again if the app's markers ever disappear.
                    this._loggedMissingWatchMarkers = false;
                    this.logger.info({
                        msg: 'Renewed Gmail pubsub watch',
                        account: this.account,
                        watchResponse,
                        watchExpiration: watchExpiration ? new Date(watchExpiration).toISOString() : null
                    });
                } catch (err) {
                    // NB! `lastWatch` is deliberately NOT moved here, so it now means "last
                    // successful arm" rather than "last attempt". It gates the renewal at the top of
                    // this method against MIN_WATCH_TTL, so writing it on a failure bought a broken
                    // watch a full day of silence even though the renewal timer fires hourly - and a
                    // Gmail watch lapses seven days after the last successful call, so a week of
                    // daily failures ended push entirely. The attempt time goes on the failure
                    // record instead, which is what reports how stale this is. A failing watch now
                    // retries at the timer's own cadence, hourly, with no backoff and no cap: one
                    // call per account per hour is orders of magnitude under the Gmail quota, and
                    // the alternative is the seven-day lapse this replaces
                    await this.accountObject.update({
                        watchFailure: {
                            err: err.message,
                            req: err.oauthRequest,
                            time: new Date(now).toISOString()
                        }
                    });
                    this.logger.error({
                        msg: 'Failed to set up Gmail pubsub watch',
                        account: this.account,
                        err
                    });
                }
            } else {
                // pubSubApp is linked and a renewal is due, but the topic/IAM markers required to
                // arm the watch are not recorded on the linked Pub/Sub app. This is the silent
                // failure that leaves Gmail push disabled (e.g. Pub/Sub resources pre-provisioned in
                // GCP, so ensurePubsub never persisted the markers). Surface it once per connection -
                // the renewal timer re-fires ~hourly and this branch never updates lastWatch, so an
                // unguarded warning would otherwise repeat every cycle.
                // Recorded, not just logged: this is the one failure mode that armed no watch and
                // wrote nothing, so an operator polling the account saw what a healthy one shows.
                // Written every cycle, unlike the warning below - the record's whole job is to say
                // when the state was last observed, and a latch would freeze that at the first
                // sighting while the check went on running hourly. Best effort, because init()
                // awaits this method and a Redis hiccup must not fail the account setup
                try {
                    await this.accountObject.update({
                        watchFailure: {
                            err: 'Pub/Sub topic and IAM markers are not recorded on the linked application',
                            time: new Date(now).toISOString()
                        }
                    });
                } catch (err) {
                    this.logger.error({ msg: 'Failed to record the missing watch markers', account: this.account, err });
                }

                if (!this._loggedMissingWatchMarkers) {
                    this._loggedMissingWatchMarkers = true;
                    this.logger.warn({
                        msg: 'Skipping Gmail watch renewal: Pub/Sub app linked but topic/IAM markers are not recorded',
                        account: this.account,
                        pubSubApp: accountData._app?.pubSubApp,
                        hasTopic: !!appData?.pubSubTopic,
                        hasIamPolicy: !!appData?.pubSubIamPolicy
                    });
                }
            }
        } else if (!accountData._app?.pubSubApp && (accountData.watchFailure || accountData.watchResponse)) {
            // Nothing pushes to this account any more: the Pub/Sub app was unlinked, or the account
            // was re-authorized onto an app that has none. The watch record is only ever cleared by
            // a successful arm, so an account with no push configured went on reporting the last
            // failure - state 'error' with a frozen lastCheck - for good. Keyed on the pubSubApp
            // term alone, never on the whole condition above: a still-linked account inside
            // MIN_WATCH_TTL takes the same else and its failure has to stay.
            // Best effort, because init() awaits this method and a Redis hiccup must not fail the
            // account setup
            this.watchExpiration = null;
            try {
                await this.getAccount();
                await this.accountObject.update({
                    lastWatch: null,
                    watchResponse: null,
                    watchFailure: null
                });
            } catch (err) {
                this.logger.error({ msg: 'Failed to clear the stored Gmail watch record', account: this.account, err });
            }
        }
    }

    /**
     * Fetches all Gmail labels with caching
     * @param {boolean} force - Force refresh
     * @returns {Array} Label list
     */
    async getLabels(force) {
        let now = Date.now();
        if (this.cachedLabels && !force && now <= this.cachedLabelsTime + 3600 * 1000) {
            return this.cachedLabels;
        }

        try {
            let cachedLabels = await this.request(`${GMAIL_API_BASE}/gmail/v1/users/me/labels`);
            this.cachedLabels = cachedLabels?.labels;
            this.cachedLabelsTime = now;

            return this.cachedLabels;
        } catch (err) {
            if (this.cachedLabels) {
                return this.cachedLabels;
            }
            throw err;
        }
    }

    /**
     * Resolves label IDs to human-readable names on a formatted message.
     * Mutates formattedMessage.labels in place. Labels starting with '\\' are
     * treated as special-use labels and left as-is.
     *
     * @param {Object} formattedMessage - Message with a .labels array
     * @param {Map} [labelMap] - Optional pre-built id-to-name map (avoids an extra getLabels call)
     */
    async resolveLabels(formattedMessage, labelMap) {
        if (!Array.isArray(formattedMessage?.labels)) {
            return;
        }

        if (!labelMap) {
            const labelsResult = await this.getLabels();
            labelMap = new Map();
            for (const label of labelsResult || []) {
                labelMap.set(label.id, label.name);
            }
        }

        formattedMessage.labels = formattedMessage.labels.map(label => {
            if (label.startsWith('\\')) {
                return label;
            }
            return labelMap.get(label) || label;
        });
    }

    /**
     * Resolves a label by path or ID
     * @param {string} path - Label path or ID
     * @returns {Object|false} Label object or false if not found
     */
    async getLabel(path) {
        path = []
            .concat(path || '')
            .join('/')
            .replace(/^INBOX(\/|$)/gi, 'INBOX');

        // Try system label mappings first
        for (let label of Object.keys(SYSTEM_LABELS)) {
            if (SYSTEM_LABELS[label].toLowerCase() === path.toLowerCase()) {
                path = label;
                break;
            }
        }

        for (let label of Object.keys(SYSTEM_NAMES)) {
            if (SYSTEM_NAMES[label].toLowerCase() === path.toLowerCase()) {
                path = label;
                break;
            }
        }

        let labelsResult = await this.getLabels();
        let label = labelsResult.find(entry => entry.name === path || entry.id === path);
        if (!label) {
            // try again by fetching the list without cache
            labelsResult = await this.getLabels(true);
            label = labelsResult.find(entry => entry.name === path || entry.id === path);
        }

        if (!label) {
            return false;
        }

        return label;
    }

    /**
     * Extracts envelope data from Gmail message
     * @param {Object} messageData - Gmail message object
     * @returns {Object} Envelope with parsed addresses
     */
    getEnvelope(messageData) {
        let envelope = {};

        // Parse address headers
        for (let key of ['from', 'to', 'cc', 'bcc', 'sender', 'reply-to']) {
            for (let header of messageData.payload.headers.filter(header => header.name.toLowerCase() === key)) {
                let parsed = addressparser(header.value, { flatten: true });

                let envelopekey = toCamelCase(key.toLowerCase());

                envelope[envelopekey] = [].concat(envelope[envelopekey] || []).concat(parsed || []);
            }
        }

        envelope.messageId = messageData.payload.headers.find(header => header.name.toLowerCase() === 'message-id')?.value?.trim();
        envelope.inReplyTo = messageData.payload.headers.find(header => header.name.toLowerCase() === 'in-reply-to')?.value?.trim();

        return envelope;
    }

    /**
     * Extracts attachments and text parts from message structure
     * @param {Object} messageData - Gmail message
     * @param {Object} options - Processing options
     * @returns {Object} Attachments and text information
     */
    getAttachmentList(messageData, options) {
        options = options || {};

        let encodedTextSize = {};
        const attachments = [];
        const textParts = [[], [], []]; // [plain, html, other]
        const textContents = [[], [], []];

        /**
         * Recursively walks message MIME structure
         * @param {Object} node - MIME part node
         * @param {boolean} isRelated - Whether part is inside multipart/related
         */
        let walk = (node, isRelated, isEnclosed) => {
            if (node.mimeType === 'multipart/related') {
                isRelated = true;
            }

            // Parse content headers
            const dispositionHeader = node.headers?.find(header => /^content-disposition$/i.test(header.name))?.value || '';
            const contentTypeHeader = node.headers?.find(header => /^content-type$/i.test(header.name))?.value || '';
            const contentId = (node.headers?.find(header => /^content-id$/i.test(header.name))?.value || '').toString().trim();

            let disposition;
            if (dispositionHeader) {
                disposition = libmime.parseHeaderValue(dispositionHeader);
                disposition.value = (disposition.value || '').toString().trim().toLowerCase();
            }

            let contentType;
            if (contentTypeHeader) {
                contentType = libmime.parseHeaderValue(contentTypeHeader);
                contentType.value = (contentType.value || '').toString().trim().toLowerCase();
            }

            if (!/^multipart\//.test(node.mimeType)) {
                if (node.body.attachmentId) {
                    // This is an attachment
                    const attachmentIdProps = [
                        messageData.id,
                        node.mimeType || null,
                        disposition?.value || null,
                        node.filename || null,
                        node.body.attachmentId
                    ];

                    const attachment = {
                        // Create stable attachment ID
                        id: msgpack.encode(attachmentIdProps).toString('base64url'),
                        contentType: node.mimeType,
                        encodedSize: node.body.size,
                        // the Gmail API reports the size of the decoded file
                        size: node.body.size,

                        embedded: isRelated,
                        inline: disposition?.value === 'inline' || (!disposition && isRelated),
                        encodedInMessage: isEnclosed || false
                    };

                    if (node.filename) {
                        attachment.filename = node.filename;
                    }

                    if (contentId) {
                        attachment.contentId = contentId.replace(/^<*/, '<').replace(/>*$/, '>');
                    }

                    // Calendar method for iCal
                    if (typeof contentType?.params?.method === 'string') {
                        attachment.method = contentType.params.method;
                    }

                    attachments.push(attachment);
                } else if ((!disposition || disposition.value === 'inline') && /^text\/(plain|html)/.test(node.mimeType)) {
                    // This is a text part
                    let type = node.mimeType.substr(5);
                    if (!encodedTextSize[type]) {
                        encodedTextSize[type] = 0;
                    }
                    encodedTextSize[type] += node.body.size;

                    // Track part IDs and optionally extract content. A zero-size part carries
                    // no body.data at all, so only parts with content are decoded (as getText does)
                    const hasData = typeof node.body.data === 'string';
                    switch (type) {
                        case 'plain':
                            textParts[0].push(node.partId);
                            if (hasData && [type, '*'].includes(options.textType)) {
                                textContents[0].push(Buffer.from(node.body.data, 'base64'));
                            }
                            break;
                        case 'html':
                            textParts[1].push(node.partId);
                            if (hasData && [type, '*'].includes(options.textType)) {
                                textContents[1].push(Buffer.from(node.body.data, 'base64'));
                            }
                            break;
                        default:
                            textParts[2].push(node.partId);
                            if (hasData && ['*'].includes(options.textType)) {
                                textContents[0].push(Buffer.from(node.body.data, 'base64'));
                            }
                            break;
                    }
                }
            }

            // Process child parts
            if (node.parts) {
                let enclosed = isEnclosed || node.mimeType === 'message/rfc822';
                node.parts.forEach(childNode => walk(childNode, isRelated, enclosed));
            }
        };

        walk(messageData.payload, false, false);

        // Concatenate text parts
        for (let i = 0; i < textContents.length; i++) {
            textContents[i] = textContents[i].length ? Buffer.concat(textContents[i]) : null;
        }

        return {
            attachments,
            textId: msgpack.encode([messageData.id, textParts]).toString('base64url'),
            encodedTextSize,
            textContents
        };
    }

    /**
     * Converts Gmail labels to IMAP-style flags and labels
     * @param {Object} messageData - Gmail message
     * @returns {Object} Flags, labels, and category
     */
    formatFlagsAndLabels(messageData) {
        messageData = messageData || {};

        let flags = [];
        let labels = [];
        let category;

        // Convert Gmail labels to IMAP flags
        if (!messageData.labelIds?.includes('UNREAD')) {
            flags.push('\\Seen');
        }

        if (messageData.labelIds?.includes('STARRED')) {
            flags.push('\\Flagged');
        }

        if (messageData.labelIds?.includes('DRAFT')) {
            flags.push('\\Draft');
        }

        // Process labels
        for (let label of messageData.labelIds || []) {
            if (SKIP_LABELS.includes(label)) {
                continue;
            }
            if (SYSTEM_LABELS.hasOwnProperty(label)) {
                labels.push(SYSTEM_LABELS[label]);
            } else if (SYSTEM_NAMES.hasOwnProperty(label) && /^CATEGORY/.test(label)) {
                // Extract category name
                category = label.split('_').pop().toLowerCase();
            } else {
                labels.push(label);
            }
        }

        // Default to primary category if in inbox
        if (!category && labels.includes('\\Inbox')) {
            category = 'primary';
        }

        return { flags, labels, category };
    }

    /**
     * Formats Gmail message to standard EmailEngine format
     * @param {Object} messageData - Raw Gmail message
     * @param {Object} options - Formatting options
     * @returns {Object} Formatted message
     */
    formatMessage(messageData, options) {
        let { extended, path, textType, format, maxBytes } = options || {};

        const date = gmailMessageDate(messageData);
        const flagsAndLabels = this.formatFlagsAndLabels(messageData);

        if (format === 'minimal') {
            return gmailMinimalMessage(messageData, date, flagsAndLabels);
        }

        const { flags, labels, category } = flagsAndLabels;

        let envelope = this.getEnvelope(messageData);
        let headers = gmailHeaderMap(messageData.payload.headers);

        const { attachments, textId, encodedTextSize, textContents } = format === 'metadata' ? {} : this.getAttachmentList(messageData, { textType });

        const textValues = {
            plain: textContents?.[0]?.toString(),
            html: textContents?.[1]?.toString()
        };
        const textHasMore = truncateTextContents(textValues, maxBytes);

        const result = {
            id: messageData.id,
            uid: messageData.uid,

            path: (extended && path) || undefined,

            emailId: messageData.id || undefined,
            threadId: messageData.threadId || undefined,

            date: date ? date.toISOString() : undefined,

            flags,
            labels,
            category,

            unseen: !flags.includes('\\Seen') ? true : undefined,
            flagged: flags.includes('\\Flagged') ? true : undefined,
            draft: flags.includes('\\Draft') ? true : undefined,

            size: messageData.sizeEstimate,
            subject: messageData.payload.headers.find(header => header.name.toLowerCase() === 'subject')?.value || undefined,
            from: firstEntry(envelope.from),

            replyTo: nonEmptyList(envelope.replyTo),
            sender: extended ? firstEntry(envelope.sender) : undefined,

            to: nonEmptyList(envelope.to),
            cc: nonEmptyList(envelope.cc),

            bcc: extended ? nonEmptyList(envelope.bcc) : undefined,

            attachments: nonEmptyList(attachments),
            messageId: (envelope.messageId && envelope.messageId.toString().trim()) || undefined,
            inReplyTo: envelope.inReplyTo || undefined,

            headers: extended ? headers : undefined,

            text: textId
                ? {
                      id: textId,
                      encodedSize: encodedTextSize,
                      plain: textValues.plain,
                      html: textValues.html,
                      hasMore: textContents?.[0] || textContents?.[1] ? textHasMore : undefined
                  }
                : undefined,

            preview: decodeSnippet(messageData.snippet)
        };

        if (format === 'metadata') {
            // has:attachment, which decides the rest, also matches a message that has nothing but
            // the images its HTML shows. See flagAttachments()
            result.hasAttachments = messageData.payload.mimeType === 'multipart/related' ? false : null;
        }

        // Gmail checks every message for an auto-reply, the subject alone can mark one
        this.finalizeApiMessage(result, false);

        setLabelSpecialUse(result);

        return result;
    }

    /**
     * Downloads attachment content from Gmail
     * @param {string} attachmentId - Encoded attachment ID
     * @param {Object} options - Download options
     * @returns {Object|Buffer} Attachment data
     */
    async getAttachmentContent(attachmentId, options) {
        options = options || {};
        // The message and attachment parts become path segments of the API URL, so a part that
        // would leave its segment is an invalid id rather than a request for a different resource
        const [emailId, contentType, disposition, filename, id] = this.unpackApiId(
            attachmentId,
            parts => parts.length >= 5 && isSafePathSegment(parts[0]) && isSafePathSegment(parts[4])
        );

        await this.prepare();

        const requestQuery = {};
        const result = await this.request(
            `${GMAIL_API_BASE}/gmail/v1/users/me/messages/${encodeURIComponent(emailId)}/attachments/${encodeURIComponent(id)}`,
            'get',
            requestQuery
        );

        const content = result?.data ? Buffer.from(result?.data, 'base64url') : null;

        return options.contentOnly
            ? content
            : {
                  content,
                  contentType,
                  disposition,
                  filename
              };
    }

    /**
     * Formats search terms for Gmail API
     * @param {*} term - Search term
     * @param {string} quot - Quote character
     * @returns {string} Formatted term
     */
    formatSearchTerm(term, quot = '"') {
        if (typeof term === 'object' && term && Object.prototype.toString.apply(term) === '[object Date]') {
            term = term.toISOString().substring(0, 10);
        }

        term = (term || '')
            .toString()
            .replace(/[\s"]+/g, ' ')
            .trim();

        if (term.indexOf(' ') >= 0) {
            return `${quot ? quot : ''}${term}${quot ? quot : ''}`;
        }
        return term;
    }

    /**
     * Converts IMAP flags to Gmail label operations
     * @param {string} flag - IMAP flag
     * @param {boolean} remove - Whether to remove the flag
     * @returns {Object} Label operation
     */
    flagToLabel(flag, remove) {
        switch (flag) {
            case '\\Seen':
                // Gmail uses inverse logic for UNREAD label
                return { [remove ? 'add' : 'remove']: 'UNREAD' };
            case '\\Flagged':
                return { [remove ? 'remove' : 'add']: 'STARRED' };
        }
    }

    /**
     * Converts an IMAP-style flag update request (add/delete/set) into Gmail label ID sets.
     * Set precedence is handled by BaseClient#normalizeFlagUpdates.
     * @param {Object} [flagUpdates] - Flag update request ({ add, delete, set })
     * @returns {Object} Label ID sets ({ addLabelIds: Set, removeLabelIds: Set })
     */
    flagsToLabelIds(flagUpdates) {
        let addLabelIds = new Set();
        let removeLabelIds = new Set();

        let normalized = this.normalizeFlagUpdates(flagUpdates, ['\\Seen', '\\Flagged']);

        let labelUpdates = [];

        for (let flag of normalized.add) {
            labelUpdates.push(this.flagToLabel(flag));
        }

        for (let flag of normalized.delete) {
            labelUpdates.push(this.flagToLabel(flag, true));
        }

        labelUpdates
            .filter(label => label)
            .forEach(label => {
                if (label.add) {
                    addLabelIds.add(label.add);
                }
                if (label.remove) {
                    removeLabelIds.add(label.remove);
                }
            });

        return { addLabelIds, removeLabelIds };
    }

    /**
     * Throws if the update request uses `labels.set`, which Gmail API accounts do not support
     * @param {Object} labels - Label update request
     */
    assertLabelSetSupported(labels) {
        if (labels.set) {
            let error = new Error('Replacing the full label set is not supported for Gmail API accounts');
            error.code = 'UnsupportedOperation';
            error.statusCode = 400;
            throw error;
        }
    }

    /**
     * Converts IMAP SEARCH query to Gmail API query
     * @param {Object} search - IMAP search object
     * @returns {string} Gmail query string
     */
    prepareQuery(search) {
        search = search || {};

        const queryParts = [];

        // Check for unsupported search terms
        for (let disabledKey of ['seq', 'uid', 'paths', 'modseq', 'answered', 'deleted', 'draft']) {
            if (disabledKey in search) {
                let error = new Error(`Unsupported search term "${disabledKey}"`);
                error.code = 'UnsupportedSearchTerm';
                error.statusCode = 400;
                throw error;
            }
        }

        // flagged
        if (typeof search.flagged === 'boolean') {
            queryParts.push(`${!search.flagged ? '-' : ''}is:starred`);
        }

        // unseen
        if (typeof search.unseen === 'boolean') {
            queryParts.push(`is:${search.unseen ? 'unread' : 'read'}`);
        }

        // seen
        if (typeof search.seen === 'boolean') {
            queryParts.push(`is:${search.seen ? 'read' : 'unread'}`);
        }

        // Address fields
        for (let key of ['from', 'to', 'cc', 'bcc', 'subject']) {
            if (search[key]) {
                queryParts.push(`${key}:${this.formatSearchTerm(search[key])}`);
            }
        }

        // Date ranges
        for (let key of ['since', 'sentSince']) {
            if (search[key]) {
                queryParts.push(`after:${this.formatSearchTerm(search[key], false)}`);
            }
        }

        for (let key of ['before', 'sentBefore']) {
            if (search[key]) {
                queryParts.push(`before:${this.formatSearchTerm(search[key])}`);
            }
        }

        // Size limits, in bytes
        for (let key of ['larger', 'smaller']) {
            if (search[key]) {
                queryParts.push(`${key}:${Number(search[key]) || 0}`);
            }
        }

        // Header searches
        for (let headerKey of Object.keys(search.header || {})) {
            switch (headerKey.toLowerCase().trim()) {
                case 'message-id':
                    queryParts.push(`rfc822msgid:${this.formatSearchTerm(search.header[headerKey])}`);
                    break;
                default: {
                    let error = new Error(`Unsupported search header "${headerKey}"`);
                    error.code = 'UnsupportedSearchTerm';
                    error.statusCode = 400;
                    throw error;
                }
            }
        }

        // Raw Gmail query passthrough
        if (search.gmailRaw && typeof search.gmailRaw === 'string') {
            queryParts.push(search.gmailRaw);
        }

        // Label filters - "has" matches messages with the label, "not" excludes them
        if (search.labels && typeof search.labels === 'object') {
            for (let label of [].concat(search.labels.has || [])) {
                if (label) {
                    queryParts.push(`label:${this.formatSearchTerm(label)}`);
                }
            }
            for (let label of [].concat(search.labels.not || [])) {
                if (label) {
                    queryParts.push(`-label:${this.formatSearchTerm(label)}`);
                }
            }
        }

        // body search
        if (search.body && typeof search.body === 'string') {
            queryParts.push(`${this.formatSearchTerm(search.body)}`);
        }

        return queryParts.join(' ').trim();
    }

    /**
     * Triggers history sync processing
     * @param {number} currentHistoryId - Last known history ID
     * @param {number} updatedHistoryId - New history ID
     */
    triggerSync(currentHistoryId, updatedHistoryId) {
        if (this.processingHistory) {
            // Queue the latest historyId instead of dropping the notification
            this.pendingHistoryId = Math.max(this.pendingHistoryId || 0, updatedHistoryId);
            this.logger.debug({
                msg: 'Sync already in progress, queued pending historyId',
                account: this.account,
                pendingHistoryId: this.pendingHistoryId
            });
            return;
        }
        this.processingHistory = true;
        const processedHistoryId = updatedHistoryId;
        this.processHistory(currentHistoryId, updatedHistoryId)
            .catch(err => {
                this.logger.error({ msg: 'Failed to process account history', currentHistoryId, updatedHistoryId, account: this.account, err });
            })
            .finally(() => {
                this.processingHistory = false;
                this.scheduleDeferredRetryTimer();
                // Process any queued sync notifications
                if (this.pendingHistoryId && this.pendingHistoryId > processedHistoryId) {
                    const pending = this.pendingHistoryId;
                    this.pendingHistoryId = null;
                    // From the stored cursor, not from where the finished run was headed: a run that
                    // failed partway left the cursor behind that, and the entries in between would
                    // never be fetched
                    this.triggerSyncFromCursor(pending);
                } else {
                    this.pendingHistoryId = null;
                }
            });
    }

    /**
     * Processes a single history entry for changes
     * @param {Object} historyEntry - Gmail history entry
     */
    async processHistoryEntry(historyEntry, context) {
        const historyContext = context || (await this.getHistoryContext());
        const { newMessageOptions } = historyContext;

        // The label list is cached for an hour, so a label created since is unknown to it and its
        // changes were silently dropped. An unknown id refreshes the list once per run; an id that
        // is still unknown after that is reported as is rather than dropped
        const resolveLabelName = async labelId => {
            let label = historyContext.labels?.find(entry => entry.id === labelId);
            if (!label && !historyContext.labelsRefreshed) {
                historyContext.labelsRefreshed = true;
                try {
                    historyContext.labels = await this.getLabels(true);
                } catch (err) {
                    this.logger.warn({ msg: 'Failed to refresh the label list', account: this.account, err });
                }
                label = historyContext.labels?.find(entry => entry.id === labelId);
            }
            return label ? label.name : labelId;
        };

        /**
         * Processes label changes and sends update notifications
         * @param {Array} labelsValue - Label change entries
         * @param {string} direction - 'add' or 'remove'
         */
        let processLabels = async (labelsValue, direction) => {
            let addedProp, deletedProp;
            switch (direction) {
                case 'remove':
                    addedProp = 'deleted';
                    deletedProp = 'added';
                    break;
                case 'add':
                default:
                    addedProp = 'added';
                    deletedProp = 'deleted';
                    break;
            }

            for (let entry of labelsValue || []) {
                if (!entry?.message) {
                    continue;
                }

                let changes = { flags: { added: [], deleted: [] }, labels: { added: [], deleted: [] } };

                // Convert label changes to flag/label changes
                for (let labelId of entry?.labelIds || []) {
                    switch (labelId) {
                        case 'UNREAD':
                            changes.flags[deletedProp].push('\\Seen');
                            break;
                        case 'STARRED':
                            changes.flags[addedProp].push('\\Flagged');
                            break;
                        case 'DRAFT':
                            changes.flags[addedProp].push('\\Draft');
                            break;
                        default:
                            if (SKIP_LABELS.includes(labelId)) {
                                continue;
                            }
                            if (SYSTEM_LABELS.hasOwnProperty(labelId)) {
                                changes.labels[addedProp].push(SYSTEM_LABELS[labelId]);
                            } else if (SYSTEM_NAMES.hasOwnProperty(labelId) && /^CATEGORY/.test(labelId)) {
                                // ignore category labels
                            } else {
                                // resolve Path for the label
                                changes.labels[addedProp].push(await resolveLabelName(labelId));
                            }
                            break;
                    }
                }

                let { flags: messageFlags, labels: messageLabels } = this.formatFlagsAndLabels(entry?.message);

                // clear empty values
                for (let key of ['added', 'deleted']) {
                    if (!changes.flags[key]?.length) {
                        delete changes.flags[key];
                    }
                    if (!changes.labels[key]?.length) {
                        delete changes.labels[key];
                    }
                }

                if (!Object.keys(changes.flags).length) {
                    delete changes.flags;
                } else {
                    changes.flags.value = messageFlags;
                }

                if (!Object.keys(changes.labels).length) {
                    delete changes.labels;
                } else {
                    changes.labels.value = messageLabels;
                }

                if (!changes.flags && !changes.labels) {
                    // only labels that are not reported changed (IMPORTANT, CHAT, a category)
                    continue;
                }

                let messageUpdate = {
                    id: entry.message.id,
                    threadId: entry.message.threadId,
                    changes
                };

                await this.notify(this, MESSAGE_UPDATED_NOTIFY, messageUpdate);
            }
        };

        // Process label additions and removals
        await processLabels(historyEntry?.labelsAdded, 'add');
        await processLabels(historyEntry?.labelsRemoved, 'remove');

        // Process deleted messages
        for (let entry of historyEntry?.messagesDeleted || []) {
            if (!entry?.message) {
                continue;
            }
            let { flags: messageFlags, labels: messageLabels, category: messageCategory } = this.formatFlagsAndLabels(entry?.message);
            let messageUpdate = {
                id: entry.message.id,
                threadId: entry.message.threadId,
                flags: messageFlags,
                labels: messageLabels,
                category: messageCategory
            };
            await this.notify(this, MESSAGE_DELETED_NOTIFY, messageUpdate);
        }

        // Process new messages. Each is fetched on its own, so one that fails is retried on its own
        // and does not take the rest of the entry with it
        for (let entry of historyEntry?.messagesAdded || []) {
            if (!entry?.message) {
                continue;
            }

            const { flags: messageFlags, labels: messageLabels, category: messageCategory } = this.formatFlagsAndLabels(entry?.message);
            const eventEntry = {
                id: entry.message.id,
                threadId: entry.message.threadId,
                flags: messageFlags,
                labels: messageLabels,
                category: messageCategory
            };

            await this.processAddedMessage(eventEntry, newMessageOptions);
        }
    }

    /**
     * Fetches a message reported as added and announces it, deferring it for a retry on failure
     * @param {Object} eventEntry - Message event data
     * @param {Object} options - Message fetch options
     * @param {Object} [event] - The deferred change being retried, when this is a retry
     */
    async processAddedMessage(eventEntry, options, event) {
        try {
            const messageData = await this.prepareNewMessage(eventEntry, options);
            if (messageData) {
                await this.processNew(messageData, options);
            }
        } catch (err) {
            await this.deferFailedChangeEvent(event || { type: 'created', message: eventEntry }, err);
        }
    }

    /**
     * What every history entry of a run needs from the API and the settings, resolved once per
     * run. Fetched before any entry is processed, so a failure here ends the run with the cursor
     * where it was and the next run fetches the same entries again: deferring each entry instead
     * would replay its label changes hours later, over whatever changed since
     * @returns {Promise<{labels: Object[], newMessageOptions: Object}>}
     */
    async getHistoryContext() {
        const [labels, newMessageOptions] = await Promise.all([this.getLabels(), this.getMessageFetchOptions()]);
        return { labels, newMessageOptions };
    }

    retryDeferredEvents() {
        // the same run a fallback poll makes, which picks up the due changes
        this.triggerSyncFromCursor();
    }

    /**
     * Starts a history run from the stored cursor
     * @param {number} [updatedHistoryId] - Where the run is headed, the cursor itself by default
     */
    triggerSyncFromCursor(updatedHistoryId) {
        this.redis
            .hget(this.getAccountKey(), 'googleHistoryId')
            .then(historyId => {
                if (historyId && !this.closed) {
                    this.logger.debug({ msg: 'Processing history from the stored cursor', account: this.account, historyId, updatedHistoryId });
                    this.triggerSync(Number(historyId), Math.max(Number(historyId), updatedHistoryId || 0));
                }
            })
            .catch(err => {
                this.logger.error({ msg: 'Failed to read the history cursor', account: this.account, err });
            });
    }

    /**
     * Processes Gmail history changes since last sync
     * @param {number} currentHistoryId - Starting history ID
     * @param {number} updatedHistoryId - Target history ID
     */
    async processHistory(currentHistoryId, updatedHistoryId) {
        // Resolved on first use, and once for the whole run, a failure included
        let contextPromise;
        const getContext = () => (contextPromise = contextPromise || this.getHistoryContext());

        // Messages deferred for a retry, every one of them a message reported as added. A context
        // failure is thrown, and processDueDeferredEvents() defers the message for it
        try {
            await this.processDueDeferredEvents(async event => this.processAddedMessage(event.message, (await getContext()).newMessageOptions, event));
        } catch (err) {
            this.logger.error({ msg: 'Failed to process deferred mailbox changes', account: this.account, err });
        }

        // The state of one run, shared by its steps
        const run = {
            currentHistoryId,
            updatedHistoryId,
            newestHistoryId: currentHistoryId,
            lastHistoryId: currentHistoryId,
            processingMarker: await this.readHistoryProcessingMarker()
        };

        let pageToken = null;
        do {
            // null when the cursor expired, which ends the run
            const historyRes = await this.fetchHistoryPage(run, pageToken);
            if (!historyRes) {
                break;
            }

            // Before any entry is marked in flight: a failure here ends the run with the cursor
            // where it was, see getHistoryContext()
            const context = historyRes?.history?.length ? await getContext() : null;

            // Process each history entry
            for (let entry of historyRes?.history || []) {
                await this.processHistoryEntryGuarded(run, entry, context);
            }

            if (Number(historyRes?.historyId) > run.newestHistoryId) {
                run.newestHistoryId = Number(historyRes.historyId);
            }

            // Continue with next page
            pageToken = historyRes?.nextPageToken;
        } while (pageToken);

        // Update to newest history ID
        if (run.newestHistoryId && run.newestHistoryId > currentHistoryId) {
            await this.redis.hSetExists(this.getAccountKey(), 'googleHistoryId', run.newestHistoryId.toString());
        }

        // the run finished without dying, drop the in-flight marker
        await this.redis.hdel(this.getAccountKey(), 'googleHistoryProcessing');
    }

    /**
     * The history cursor only advances after an entry is processed, so an entry that kills the
     * worker (OOM, heartbeat restart) is refetched by the restarted worker and would loop forever.
     * The in-flight marker records which entry processing last started on and how many times;
     * once the limit is hit the entry is skipped with a syncWarning
     * @returns {Promise<Object|null>} the marker a previous run left, if any
     */
    async readHistoryProcessingMarker() {
        try {
            return JSON.parse(await this.redis.hget(this.getAccountKey(), 'googleHistoryProcessing'));
        } catch (err) {
            // no marker or an unreadable one, nothing to resume
            return null;
        }
    }

    /**
     * Advances the durable cursor once an entry is handled (processed or skipped)
     * @param {Object} run - The history run
     * @param {number|null} historyEntryId - The entry that was handled
     */
    async advanceHistoryCursor(run, historyEntryId) {
        if (historyEntryId && historyEntryId > run.lastHistoryId) {
            await this.redis.hSetExists(this.getAccountKey(), 'googleHistoryId', historyEntryId.toString());
            run.lastHistoryId = historyEntryId;
        }
    }

    /**
     * Fetches a page of history
     * @param {Object} run - The history run
     * @param {string} [pageToken] - Pagination token
     * @returns {Promise<Object|null>} the page, null when the cursor has expired
     */
    async fetchHistoryPage(run, pageToken) {
        let queryArgs = {
            startHistoryId: run.currentHistoryId,
            maxResults: 500
        };

        if (pageToken) {
            queryArgs.pageToken = pageToken;
        }

        try {
            return await this.request(`${GMAIL_API_BASE}/gmail/v1/users/me/history`, 'get', queryArgs);
        } catch (err) {
            if (err?.oauthRequest?.response?.error?.code !== 404) {
                throw err;
            }
            await this.handleExpiredHistory(run, err);
            return null;
        }
    }

    /**
     * History ID too old - some changes may have been missed. Moves the run to the newest known
     * history ID so the cursor does not stay on the expired one
     * @param {Object} run - The history run
     * @param {Error} err - The 404 from the history request
     */
    async handleExpiredHistory(run, err) {
        const { currentHistoryId, updatedHistoryId } = run;

        this.logger.warn({
            msg: 'History ID too old, some email changes may have been missed',
            account: this.account,
            currentHistoryId,
            updatedHistoryId,
            err
        });
        // Emit warning event so the account can be flagged for attention
        await emitChangeEvent(this.logger, this.account, 'syncWarning', {
            type: 'historyIdExpired',
            message: 'Some email changes may have been missed due to expired history ID'
        });
        // Set to newest known value. A fallback poll or a retry is headed nowhere past
        // the expired cursor, so ask for the current one, or every run would 404 again
        run.newestHistoryId = updatedHistoryId;
        if (!(updatedHistoryId > currentHistoryId)) {
            try {
                const profileRes = await this.request(`${GMAIL_API_BASE}/gmail/v1/users/me/profile`);
                run.newestHistoryId = Number(profileRes?.historyId) || run.newestHistoryId;
            } catch (profileErr) {
                this.logger.warn({ msg: 'Failed to fetch the current history ID', account: this.account, err: profileErr });
            }
        }
    }

    /**
     * Processes one history entry under the in-flight marker: an entry that already took the
     * worker down GMAIL_MAX_HISTORY_ENTRY_ATTEMPTS times is skipped, any other is marked in flight
     * before it is touched and the cursor advances only after it went through
     * @param {Object} run - The history run
     * @param {Object} entry - History entry
     * @param {Object} context - What every entry of the run needs, see getHistoryContext()
     */
    async processHistoryEntryGuarded(run, entry, context) {
        let historyEntryId = Number(entry?.id) || null;

        let { processingMarker } = run;
        let attempts = processingMarker && entry?.id && String(processingMarker.id) === String(entry.id) ? Number(processingMarker.count) || 0 : 0;
        if (attempts >= GMAIL_MAX_HISTORY_ENTRY_ATTEMPTS) {
            await this.skipPoisonHistoryEntry(run, entry, historyEntryId, attempts);
            return;
        }

        if (entry?.id) {
            // mark the entry as in flight before touching it, so a
            // worker death mid-entry is attributable on restart
            await this.redis.hSetExists(this.getAccountKey(), 'googleHistoryProcessing', JSON.stringify({ id: entry.id, count: attempts + 1 }));
        }

        try {
            // A message in the entry that fails to fetch is deferred on its own inside
            await this.processHistoryEntry(entry, context);
            await this.advanceHistoryCursor(run, historyEntryId);
        } catch (err) {
            this.logger.error({
                msg: 'Failed to process history entry',
                account: this.account,
                entryId: entry?.id,
                messagesAdded: entry?.messagesAdded?.length,
                messagesDeleted: entry?.messagesDeleted?.length,
                labelsAdded: entry?.labelsAdded?.length,
                labelsRemoved: entry?.labelsRemoved?.length,
                err
            });
            // End the run here, with the cursor on the last entry that went through: the
            // next run starts from this entry again. Moving past it lost its label changes
            // and deletions without a trace. The in-flight marker stays, so an entry that
            // keeps failing is skipped with a syncWarning after the attempt limit above
            throw err;
        }
    }

    /**
     * Every attempt to process this entry has taken the worker down with it. Skip it and advance
     * the cursor so the account can make progress; the warning names the messages whose events
     * were lost so they can be recovered manually
     * @param {Object} run - The history run
     * @param {Object} entry - History entry
     * @param {number|null} historyEntryId - The entry's ID as the cursor stores it
     * @param {number} attempts - How many times processing it already started
     */
    async skipPoisonHistoryEntry(run, entry, historyEntryId, attempts) {
        let messageIds = (entry?.messagesAdded || []).map(added => added?.message?.id).filter(id => id);
        this.logger.error({
            msg: 'Skipping history entry that repeatedly failed or killed the worker',
            account: this.account,
            entryId: entry?.id,
            attempts,
            messageIds
        });
        await emitChangeEvent(this.logger, this.account, 'syncWarning', {
            type: 'historyEntrySkipped',
            message: 'Processing a history entry repeatedly failed or killed the sync worker, its changes were skipped',
            historyId: entry?.id,
            messageIds
        });
        await this.advanceHistoryCursor(run, historyEntryId);
    }

    /**
     * Prepares a new message for processing
     * @param {Object} eventEntry - Message event data
     * @param {Object} options - Processing options
     * @returns {Object} Prepared message data
     */
    async prepareNewMessage(eventEntry, options) {
        this.logger.debug({ msg: 'New message', id: eventEntry.id, flags: eventEntry.flags && Array.from(eventEntry.flags) });

        // Configure header fetching
        if (options.fetchHeaders) {
            options.headers = options.fetchHeaders;
        } else {
            options.headers = 'headers' in options ? options.headers : false;
        }

        let messageData;
        try {
            messageData = await this.getMessage(eventEntry.id, options);
        } catch (err) {
            if (err.statusCode !== 404) {
                throw err;
            }
            // deleted before the history entry was processed - reported as missing below, the
            // way the IMAP path reports a FETCH that finds nothing
        }

        if (!messageData) {
            await this.notify(this, MESSAGE_MISSING_NOTIFY, {
                id: eventEntry.id
            });
            return;
        }

        if (eventEntry.category) {
            messageData.category = eventEntry.category;
        }

        // Determine special-use folder
        for (let specialUseTag of ['\\Junk', '\\Sent', '\\Trash', '\\Inbox', '\\Drafts']) {
            if (this.listingEntry.specialUse === specialUseTag || (messageData.labels && messageData.labels.includes(specialUseTag))) {
                messageData.messageSpecialUse = specialUseTag;
                break;
            }
        }

        // Moving a message between folders is a label change in Gmail and never reaches this path,
        // so there is no seen-before check here. What is not new is mail the account sent itself
        messageData.seemsLikeNew = !isOwnSent(messageData);

        return messageData;
    }

    /**
     * Fetches user's language preference
     * @returns {string} Language code
     */
    async getLocale() {
        let languageRes;
        try {
            languageRes = await this.request(`${GMAIL_API_BASE}/gmail/v1/users/me/settings/language`, 'get');
        } catch (err) {
            switch (err?.oauthRequest?.response?.error?.code) {
                default:
                    throw err;
            }
        }

        return (languageRes?.displayLanguage || '').toString().split(/[-_]/).shift().trim().toLowerCase();
    }

    /**
     * Lists email signatures from Gmail settings
     * @returns {Object} Signatures data
     */
    async listSignatures() {
        let signatureListRes;
        try {
            signatureListRes = await this.request(`${GMAIL_API_BASE}/gmail/v1/users/me/settings/sendAs`, 'get');
        } catch (err) {
            switch (err?.oauthRequest?.response?.error?.code) {
                default:
                    throw err;
            }
        }

        let signatures = signatureListRes?.sendAs?.map(entry => ({ address: entry.sendAsEmail, signature: entry.signature })).filter(entry => entry.signature);

        return { signatures, signaturesSupported: true };
    }
}

// PageCursor and the label maps are exported for unit testing. The maps are
// exported as frozen copies so importers (or tests) cannot mutate the live
// objects used by the running Gmail client.
module.exports = {
    GmailClient,
    PageCursor,
    isGmailNotFound,
    SKIP_LABELS: Object.freeze([...SKIP_LABELS]),
    SYSTEM_LABELS: Object.freeze({ ...SYSTEM_LABELS }),
    SYSTEM_NAMES: Object.freeze({ ...SYSTEM_NAMES })
};
