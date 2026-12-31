'use strict';

const { parentPort } = require('worker_threads');
const { ImapFlowErrorCode } = require('imapflow');
const { createImapClient } = require('../create-imap-client');
const { Mailbox } = require('./imap/mailbox');
const logger = require('../logger');
const packageData = require('../../package.json');
const { backOff } = require('../utils/back-off');
const msgpack = require('../msgpack');

const { oauth2ProviderData } = require('../oauth2-apps');
const { BaseClient } = require('./base-client');
const { oauth2Apps } = require('../oauth2-apps');

const { Subconnection } = require('./imap/subconnection');
const { imapResponseLabels } = require('./imap/response-metrics');
const {
    decodeStoredListing,
    diffMailboxListing,
    buildStoredListingObject,
    matchesListingEntry,
    accountPathList,
    folderMonitoring
} = require('./imap/listing-diff');
const { samePath } = require('../utils/mailbox-path');
const { detachImapClient } = require('./imap/detach-client');
const { connectionNotAvailableError, connectionUnavailableError } = require('./imap/connection-errors');
const { ReconnectBackoff } = require('./reconnect-backoff');
const { isRefusedImapLogin, imapResponseText, imapThrottleText } = require('./imap/login-failure');
const { ThrottleHold, accountThrottledError, remainingUntil } = require('./imap/throttle-hold');
const { staleCheckInterval, knownUidNext, viewMark, planStaleViewProbe, evaluateStaleViewProbe } = require('./imap/stale-view');
const { applyIdleSettings, applyServerIdleSettings, isPollingCoremail, learnsIdleInterval, commandSocketTimeout } = require('./imap/idle-settings');
const { sessionExpiryOptions } = require('./imap/session-expiry');
const { recordClose } = require('./imap/adaptive-idle');
const { runLocked, rethrowUnavailableLock } = require('../lock-run');

const idleHostKey = host => (host || '').toString().trim().toLowerCase();

const {
    normalizePath,
    useAuthServerForConnection,
    emitChangeEvent,
    getByteSize,
    getBoolean,
    readEnvValue,
    validUidValidity,
    getDuration,
    download,
    LRUCache,
    getMailProxyUrl
} = require('../tools');
const { getLocalAddress } = require('../utils/network');

// Time to wait between mailbox resync operations (15 minutes)
const RESYNC_DELAY = 15 * 60;
// TTL for ensuring main mailbox selection after operations (5 seconds)
const ENSURE_MAIN_TTL = 5 * 1000;

// Consecutive failed resync passes retried on the short backoff before falling back to the
// regular resync interval
const RESYNC_FAST_RETRIES = 5;

const {
    AUTH_ERROR_NOTIFY,
    CONNECT_ERROR_NOTIFY,
    CONNECTION_CLOSING_CODES,
    DEFAULT_DOWNLOAD_CHUNK_SIZE,
    MAX_BACKOFF_DELAY,
    SPECIAL_USE_PATH_TYPES,
    STABLE_CONNECTION_TIME,
    THROTTLED_UNTIL_FIELD,
    TLS_DEFAULTS
} = require('../consts');

// Configuration for download operations - chunk size for streaming attachments/messages
const DOWNLOAD_CHUNK_SIZE = getByteSize(readEnvValue('EENGINE_CHUNK_SIZE')) || DEFAULT_DOWNLOAD_CHUNK_SIZE;
// Flag to disable IMAP compression (COMPRESS extension) if needed for debugging or compatibility
const DISABLE_IMAP_COMPRESSION = getBoolean(readEnvValue('EENGINE_DISABLE_COMPRESSION'));
// Custom socket timeout for IMAP connections
const IMAP_SOCKET_TIMEOUT = getDuration(readEnvValue('EENGINE_IMAP_SOCKET_TIMEOUT'));
// How long the main mailbox may stay quiet before a second connection checks the primary's view
// of it, see checkStaleMainView(). When not set (null) only the providers listed in stale-view.js are
// checked; a set value applies to every host, and 0 turns the check off
const IMAP_STALE_CHECK_ENV = readEnvValue('EENGINE_IMAP_STALE_CHECK_INTERVAL');
const IMAP_STALE_CHECK_INTERVAL = IMAP_STALE_CHECK_ENV === undefined || IMAP_STALE_CHECK_ENV === '' ? null : getDuration(IMAP_STALE_CHECK_ENV);

// Gmail API configuration
const GMAIL_API_BASE = 'https://gmail.googleapis.com';

logger.trace({ msg: 'Worker configuration', DOWNLOAD_CHUNK_SIZE, DISABLE_IMAP_COMPRESSION, IMAP_SOCKET_TIMEOUT, IMAP_STALE_CHECK_INTERVAL });

const settings = require('../settings');
const { redis } = require('../db');

/**
 * Sends metrics data to the parent process for monitoring and analytics
 * @param {Object} meta - Metadata object
 * @param {Object} logger - Logger instance
 * @param {string} key - Metric key
 * @param {string} method - Metric method (e.g., 'inc', 'dec')
 * @param {...any} args - Additional arguments for the metric
 */
async function metricsMeta(meta, logger, key, method, ...args) {
    try {
        parentPort.postMessage({
            cmd: 'metrics',
            key,
            method,
            args,
            meta: meta || {}
        });
    } catch (err) {
        logger.error({ msg: 'Failed to post metrics to parent', err });
    }
}

/**
 * Main IMAP client class that handles all IMAP operations for an email account
 * Extends BaseClient for common email client functionality
 */
class IMAPClient extends BaseClient {
    constructor(account, options) {
        options = options || {};
        super(account, options);

        // Connection state flags
        this.isClosing = false;
        this.isClosed = false;
        // Set by the worker when the account is not its own any more
        this.released = false;

        // Base IMAP configuration that will be merged with account-specific settings
        this.imapConfig = {
            // Set emitLogs to true if you want to get all the log entries as objects from the IMAP module
            logger: this.mainLogger.child({
                sub: 'imap-connection',
                channel: 'primary'
            }),
            clientInfo: {
                name: packageData.name,
                version: packageData.version,
                vendor: (packageData.author && packageData.author.name) || packageData.author,
                'support-url': (packageData.bugs && packageData.bugs.url) || packageData.bugs
            },
            logRaw: this.options.logRaw
        };

        // Map of normalized mailbox paths to Mailbox instances
        this.mailboxes = new Map();

        // Timer for periodic mailbox resynchronization
        this.resyncTimer = false;
        // Retry backoff of a failed resync pass (scheduleResync()): 4, 8, 16 seconds, then the
        // 30 second cap
        this.resyncBackoff = new ReconnectBackoff({ baseDelay: 4000, maxDelay: 30000, factor: 2 });

        // Timer to ensure we return to the main mailbox after operations
        this.completedTimer = false;

        // LRU caches for efficient UID packing/unpacking operations
        this.pathCache = new LRUCache();
        this.idCache = new LRUCache();

        // Default folder delimiter (usually '/' or '.')
        this.defaultDelimiter = '/';

        // Array of subconnection instances for monitoring multiple folders simultaneously
        this.subconnections = [];

        // Flag indicating if the connection is paused
        this.paused = false;

        // Primary IMAP connection instance
        this.imapClient = null;
        // Secondary connection for commands that shouldn't interrupt IDLE
        this.commandClient = null;

        // The client whose folder listing connect() already fetched and registered a
        // Mailbox for. syncMailboxes() consumes it once to skip a listing refresh that
        // would only re-issue the LIST connect() just ran. Keyed on the client rather
        // than a plain flag so a marker that is never consumed - a setup that finished
        // just as the account was paused - can not make an unrelated later sync, such
        // as an operator-requested one, skip its refresh
        this.listedClient = null;

        // Stale view check of the main mailbox: the id of the primary connection it describes, its
        // jittered interval and the state stale-view.js carries between passes. See checkStaleMainView()
        this.staleView = null;
        // Runs that check between resync passes when its interval is the shorter one, see
        // scheduleStaleViewCheck()
        this.staleViewTimer = null;

        // The IDLE restart interval this account is learning from its dropped sessions, as
        // `{ host, state }`, see recordIdleClose()
        this.idleLearning = null;

        // Flag indicating if mailbox synchronization is in progress
        this.syncing = false;

        // Counter for generating unique connection IDs
        this.connectionCount = 0;
        // Set of all active connections for tracking
        this.connections = new Set();

        // Indexing strategy for this account ('full' or other modes)
        this.imapIndexer = null;

        // Current connection state
        this.state = 'connecting';

        // Reconnection tracking for capped exponential backoff (failed setup path)
        this.reconnectBackoff = new ReconnectBackoff({ baseDelay: 1000, maxDelay: 30000 });

        // Error-triggered reconnection tracking. Base 3000 preserves the old
        // stored-delay curve, which multiplied its 2000 start by 1.5 before
        // the first use (3000, 4500, ... capped at 30000)
        this.errorReconnectBackoff = new ReconnectBackoff({ baseDelay: 3000, maxDelay: 30000 });
        this.reconnectTimer = null;

        // Unexpected-close reconnection throttle. Deliberately NOT reset after
        // a successful sync like the two backoffs above - a connection only
        // validates it by surviving STABLE_CONNECTION_TIME. A server that
        // accepts the full connection setup and then drops the connection
        // would otherwise reset the delay on every cycle and loop at full
        // speed (measured ~17 logins/sec against such a server). Jitter keeps
        // a fleet of accounts on one failing host from reconnecting in sync
        this.closeReconnectBackoff = new ReconnectBackoff({ baseDelay: 2000, maxDelay: 30000, jitter: 1000 });

        // Keeps every connection and request of the account away from a server that throttled it
        this.throttleHold = new ThrottleHold();
    }

    /**
     * Holds the account when the server throttled it. Called for every failed or closed connection
     * of the account, the first report starts the hold. The hold is in place when this returns its
     * promise, so an event handler that runs next already sees it. Never rejects
     * @param {Error|Object} err - The failure, or `{ reason: client.byeReason }` of a closed connection
     * @returns {Promise<string|null>} What the server said, null when it did not throttle the account
     */
    async holdForThrottling(err) {
        const response = imapThrottleText(err);
        if (!response || !this.throttleHold.start()) {
            return response;
        }
        const until = new Date(this.throttleHold.until).toISOString();
        this.logger.warn({
            msg: 'The mail server throttled the account, holding it',
            account: this.account,
            response,
            attempt: this.throttleHold.backoff.attempts,
            until
        });
        try {
            await this.redis.hSetExists(this.getAccountKey(), THROTTLED_UNTIL_FIELD, until);
        } catch (err) {
            this.logger.error({ msg: 'Failed to store the throttling hold', account: this.account, err });
        }
        return response;
    }

    /**
     * Ends a running hold, for a reconnect somebody asked for
     */
    async releaseThrottleHold() {
        if (!this.throttleHold.remaining()) {
            return;
        }
        this.throttleHold.release();
        try {
            await this.redis.hdel(this.getAccountKey(), THROTTLED_UNTIL_FIELD);
        } catch (err) {
            this.logger.error({ msg: 'Failed to clear the throttling hold', account: this.account, err });
        }
    }

    /**
     * Refuses to send anything to the server while the account is held
     * @throws {Error} A 429 with `retryAfter`
     */
    assertNotThrottled() {
        const remaining = this.throttleHold.remaining();
        if (remaining) {
            throw accountThrottledError(remaining);
        }
    }

    /**
     * Records what an unexpected close of the primary connection did to the account: disconnected,
     * or a connection error when the server closed it to throttle the account, as the account then
     * stays offline for minutes and the reason is of interest
     * @param {string|null} throttled - What the server said when it throttled the account
     */
    async reportClosedConnection(throttled) {
        try {
            if (throttled) {
                await this.notify(false, CONNECT_ERROR_NOTIFY, { response: throttled, serverResponseCode: ImapFlowErrorCode.ETHROTTLE });
                return;
            }
            this.state = 'disconnected';
            await this.setStateVal();
            await emitChangeEvent(this.logger, this.account, 'state', this.state);
        } catch (err) {
            this.logger.error({ msg: 'Failed to update state on connection close', account: this.account, err });
        }
    }

    /**
     * The IDLE restart interval this account learned from its own dropped sessions on the host, see
     * lib/email-client/imap/adaptive-idle.js
     * @param {string} host - IMAP server host
     * @returns {number|null} Milliseconds
     */
    learnedIdleInterval(host) {
        const learning = this.idleLearning;
        return (learning && learning.host === idleHostKey(host) && learning.state.interval) || null;
    }

    /**
     * Records what an unexpected close of the primary connection says about the server's idle
     * timer. The state is this account's alone and is kept in memory: what was learned on another
     * host (the account was pointed at a new server) is dropped
     * @param {Object} imapClient - The closed connection
     * @param {number} [closedAt] - When it closed, epoch ms
     */
    recordIdleClose(imapClient, closedAt = Date.now()) {
        const host = idleHostKey(imapClient.options?.host || this.imapConfig?.host);
        if (this.idleLearning && this.idleLearning.host !== host) {
            // learned on another host, and not to be counted as learned any more
            this.idleLearning = null;
        }
        if (!host || !learnsIdleInterval(host)) {
            return;
        }
        const learning = this.idleLearning;
        const recorded = recordClose(learning && learning.state, imapClient, closedAt);
        if (!recorded) {
            return;
        }
        this.idleLearning = recorded.state ? { host, state: recorded.state } : null;
        if (recorded.before === recorded.after) {
            return;
        }
        // A shorter interval is more traffic for as long as it holds, so the operator gets to see it
        const shortened = recorded.after && (!recorded.before || recorded.after < recorded.before);
        this.logger[shortened ? 'warn' : 'info']({
            msg: shortened
                ? 'Learned an IDLE restart interval for the account'
                : recorded.after
                  ? 'Relaxed the learned IDLE restart interval of the account'
                  : 'Dropped the learned IDLE restart interval of the account',
            host,
            account: this.account,
            interval: recorded.after,
            previous: recorded.before,
            observation: recorded.observation
        });
    }

    /**
     * Checks whether a dropped connection had proven itself stable by
     * surviving STABLE_CONNECTION_TIME, resetting the survival-gated close
     * backoff when it had. Both the error and the close handler consult this,
     * so a server that accepts the full connection setup and then drops the
     * connection gets throttled the same way regardless of whether the drop
     * surfaces as an error event or a bare close - the other backoffs are
     * reset by a completed setup, which such a server passes on every cycle
     * @param {Object} imapClient - The dropped connection
     * @returns {Boolean} True when the connection had proven itself stable
     */
    validateConnectionAge(imapClient) {
        if (Date.now() - imapClient.context?.startedAt >= STABLE_CONNECTION_TIME) {
            this.closeReconnectBackoff.reset();
            return true;
        }
        return false;
    }

    /**
     * Schedules a debounced reconnection attempt. Shared by the error and
     * close handlers - both draw from the single reconnectTimer slot, so
     * whichever fires first owns the retry. Never earlier than the end of a throttling hold
     * @param {Object} backoff - ReconnectBackoff instance that provides the delay
     * @param {String} msg - Log message for the scheduling entry
     */
    scheduleReconnect(backoff, msg) {
        if (this.reconnectTimer) {
            return;
        }
        const retryDelay = Math.max(backoff.nextDelay(), this.throttleHold.remaining());
        this.logger.info({ msg, account: this.account, attempt: backoff.attempts, delay: Math.round(retryDelay) });
        this.reconnectTimer = setTimeout(() => {
            this.reconnectTimer = null;
            // The backoff counter is reset after a successful sync (or for the
            // close backoff by proven connection survival), not here -
            // reconnect() also resolves when the setup failed and was rescheduled
            this.reconnect().catch(err => {
                this.logger.warn({
                    msg: 'IMAP reconnection error',
                    account: this.account,
                    err,
                    attempt: backoff.attempts
                });
            });
        }, retryDelay);
    }

    /**
     * Called when a task is completed - ensures we return to the main mailbox
     * This prevents the connection from staying in a rarely-used mailbox
     *
     * Only the primary connection has a mailbox worth returning to. A task served by a pooled
     * secondary never moved the primary, so scheduling a re-select for it is at best wasted work
     * and at worst pulls the primary out of a mailbox it is still using. getMailboxLock() makes
     * the same distinction when it clears this timer, so the two sides agree.
     *
     * @param {Object} [connectionClient] - IMAP client that completed the task (defaults to the primary)
     */
    onTaskCompleted(connectionClient) {
        if (connectionClient && connectionClient !== this.imapClient) {
            return;
        }

        // A download reports its task from a stream callback that can fire long after the account
        // was paused or deleted. close() clears this timer but leaves this.imapClient pointing at
        // the closed client, so without this a late callback arms a fresh one against a connection
        // that is gone - and if a reconnect has since replaced the client, the re-select lands on
        // the new connection mid-walk.
        if (this.isClosing || this.isClosed) {
            return;
        }

        // check if we need to re-select main mailbox
        clearTimeout(this.completedTimer);
        this.completedTimer = setTimeout(() => {
            this.ensureMainMailbox().catch(err => {
                if (CONNECTION_CLOSING_CODES.has(err.code)) {
                    this.logger.debug({ msg: 'Select skipped, connection closing', err });
                } else {
                    this.logger.error({ msg: 'Failed to select main mailbox', err });
                }
            });
        }, ENSURE_MAIN_TTL);
    }

    /**
     * Gets an IMAP connection for executing commands
     * @param {Object} connectionOptions - Connection options
     * @param {boolean} connectionOptions.allowSecondary - Whether to allow using secondary connections
     * @param {boolean} connectionOptions.noPool - Force creation of new connection
     * @param {Object} connectionOptions.connectionClient - Existing connection to reuse
     * @param {string} reason - Reason for requesting the connection (for logging)
     * @returns {Object} IMAP connection instance
     */
    async getImapConnection(connectionOptions, reason) {
        connectionOptions = connectionOptions || {};

        let { allowSecondary, noPool, connectionClient: existingConnectionClient } = connectionOptions || {};

        // If an existing connection was provided and it's usable, return it
        if (existingConnectionClient && existingConnectionClient.usable) {
            return existingConnectionClient;
        }

        // Determine if we're in a syncing state where secondary connections might be needed
        let syncing = this.syncing || ['init', 'connecting', 'syncing'].includes(this.state);
        if (!noPool && (!syncing || !allowSecondary)) {
            // Return the primary connection for most operations
            if (!this.imapClient) {
                throw connectionNotAvailableError();
            }
            return this.imapClient;
        }

        // TODO: if noPool is true, then always create a new connection

        try {
            // Try to get or create a command connection for operations that shouldn't interrupt IDLE
            const connectionClient = await this.getCommandConnection(reason);
            if (connectionClient && connectionClient.usable) {
                connectionOptions.connectionClient = connectionClient;
                return connectionClient;
            }
        } catch (err) {
            this.logger.warn({ msg: 'Failed to acquire command connection', reason, err });
        }

        // Fall back to primary connection
        if (!this.imapClient) {
            throw connectionNotAvailableError();
        }
        return this.imapClient;
    }

    /**
     * Gets or creates a command connection (secondary connection for non-IDLE operations)
     * This allows running IMAP commands without interrupting the primary connection's IDLE state
     * @param {string} reason - Reason for requesting the connection
     * @returns {Object} Command connection instance
     */
    async getCommandConnection(reason) {
        // Return existing command connection if available
        if (this.commandClient && this.commandClient.usable) {
            // use existing command channel
            return this.commandClient;
        }

        this.assertNotThrottled();

        // Acquire a lock to prevent multiple simultaneous connection attempts
        let lockKey = ['commandClient', this.account].join(':');

        return await runLocked(
            this.accountObject.getLock(),
            lockKey,
            { ttl: 5 * 60 * 1000, wait: 1 * 60 * 1000 },
            () => this.createCommandConnection(reason),
            rethrowUnavailableLock(this.logger, 'Failed to get connection lock', { lockKey })
        );
    }

    /**
     * The part of getCommandConnection() that runs under the connection lock: opens the command
     * connection unless one was created while waiting for the lock
     * @param {string} reason - Why the connection is needed
     * @returns {Promise<Object|null>} The command connection, null when IMAP is not usable
     */
    async createCommandConnection(reason) {
        // again, for a call that waited for the lock while the login of another was throttled
        this.assertNotThrottled();

        // create a new connection for the command channel
        let accountData = await this.accountObject.loadAccountData();

        // Check if IMAP is configured and enabled
        if ((!accountData.imap && !accountData.oauth2) || (accountData.imap && accountData.imap.disabled)) {
            return null;
        }

        // Check again if command client was created while waiting for lock
        if (this.commandClient && this.commandClient.usable) {
            // use existing command channel created during the lock
            return this.commandClient;
        }

        // Generate unique connection ID for tracking
        const commandCid = `${this.cid}:c:${this.connectionCount++}`;

        let imapConfig = await this.getImapConfig(accountData);

        // Create new IMAP connection with specific settings for command operations
        let commandClient = createImapClient(
            Object.assign({}, imapConfig, {
                disableAutoIdle: true, // Don't automatically IDLE on this connection
                id: commandCid,
                socketTimeout: commandSocketTimeout(imapConfig.maxIdleTime),
                logger: this.logger.child({
                    cid: commandCid,
                    channel: 'command'
                })
            })
        );
        this.connections.add(commandClient);
        await this.redis.hSetExists(this.getAccountKey(), 'connections', this.connections.size.toString());

        commandClient.log.debug({ msg: 'Created command client', reason });

        this.commandClient = commandClient;

        // Set up error handling for the command connection
        const onErr = err => {
            // Idle timeout (ETIMEOUT) is expected - the command client has no keepalive
            const logLevel = err.code === 'ETIMEOUT' ? 'debug' : 'warn';
            if (!commandClient) {
                // the close handler already let go of this client
                return;
            }
            commandClient.log[logLevel]({ msg: 'IMAP connection error', cid: commandCid, channel: 'command', account: this.account, err });
            commandClient.close();
            // A late event from a replaced client must not drop the reference to its successor,
            // which would then stay open until its own socket timeout
            if (this.commandClient === commandClient) {
                this.commandClient = null;
            }
        };
        commandClient.on('error', onErr);

        try {
            await commandClient.connect();
            commandClient.log.info({ msg: 'Command channel connected', cid: commandCid, channel: 'command', account: this.account });
        } catch (err) {
            // untrackConnection() swallows its own Redis failure, so the connect error is
            // what the caller sees - a hiccup while updating the count must not replace it
            await this.untrackConnection(commandClient);
            await this.holdForThrottling(err);
            commandClient.log.warn({ msg: 'Failed to connect command client', cid: commandCid, channel: 'command', account: this.account, err });
            throw err;
        }

        // Clean up when connection closes. EventEmitter never observes what an async listener
        // returns, so nothing in this body may escape - see the primary connection's handler
        commandClient.on('close', async () => {
            try {
                await this.holdForThrottling({ reason: commandClient.byeReason });
                await this.untrackConnection(commandClient);
                commandClient.log.info({ msg: 'Connection closed', cid: commandCid, channel: 'command', account: this.account });
            } catch (err) {
                this.logger.error({ msg: 'Error in command client close handler', cid: commandCid, account: this.account, err });
            }

            if (this.commandClient === commandClient) {
                this.commandClient = null;
            }
            detachImapClient(commandClient, this.logger, { type: 'commandClient', cid: commandCid, account: this.account });
            commandClient = null;
        });

        return commandClient;
    }

    /**
     * Ensures the main mailbox is selected on the primary connection
     * This is called after operations to return to the monitored mailbox
     */
    async ensureMainMailbox() {
        let mainPath = this.main ? this.main.path : 'INBOX';

        // start waiting for changes (Mailbox.select() returns right away when it is already open)
        await this.select(mainPath);
    }

    /**
     * Packs a mailbox path and UID into a compact base64url string for use as message IDs
     * This creates a unique identifier that can be unpacked later to retrieve the message
     * @param {Object|string} mailbox - Mailbox object or path
     * @param {number} uid - Message UID
     * @param {Map} [statusCache] - Stored status by mailbox path, for a caller packing many UIDs
     *   of the same folder (a listing): the status is read once instead of one HGETALL per message
     * @param {bigint|number} [knownUidValidity] - The UIDVALIDITY the server just reported for the
     *   folder (COPYUID, APPENDUID); used instead of the stored one, which is then not read at all
     * @returns {string|false} Base64url encoded ID or false on error
     */
    async packUid(mailbox, uid, statusCache, knownUidValidity) {
        if (isNaN(uid) || !mailbox) {
            return false;
        }

        if (typeof uid !== 'number') {
            uid = Number(uid);
        }

        // Convert mailbox path to mailbox object if needed
        if (typeof mailbox === 'string') {
            const registered = this.mailboxes.get(normalizePath(mailbox));
            if (registered) {
                mailbox = registered;
            } else if (!validUidValidity(knownUidValidity)) {
                return false;
            }
        }

        // The UIDVALIDITY the server just reported (COPYUID of a MOVE or COPY, APPENDUID of an
        // APPEND) is current, where a stored one can be missing (a folder created moments ago and
        // not registered or synced yet) or stale (a folder recreated since), so nothing is read
        if (validUidValidity(knownUidValidity)) {
            return await this.packMailboxUid(typeof mailbox === 'string' ? mailbox : mailbox.path, knownUidValidity, uid);
        }

        // Get stored mailbox status including UID validity
        let storedStatus = statusCache?.get(mailbox.path);
        if (!storedStatus) {
            storedStatus = await mailbox.getStoredStatus();
        }

        // If stored status missing uidValidity, try live IMAP mailbox status
        if (!validUidValidity(storedStatus.uidValidity)) {
            try {
                const liveStatus = mailbox.getMailboxStatus();
                if (validUidValidity(liveStatus.uidValidity)) {
                    this.logger.debug({
                        msg: 'packUid using live mailbox status (stored uidValidity missing)',
                        path: mailbox.path,
                        liveUidValidity: liveStatus.uidValidity.toString()
                    });
                    storedStatus = {
                        ...storedStatus,
                        uidValidity: liveStatus.uidValidity,
                        path: liveStatus.path || mailbox.path
                    };
                }
            } catch (err) {
                // Live status not available (mailbox not selected)
                this.logger.debug({
                    msg: 'packUid live status fallback unavailable',
                    path: mailbox.path,
                    error: err.message
                });
            }
        }

        // Final validation
        if (!validUidValidity(storedStatus.uidValidity) || !storedStatus.path) {
            this.logger.warn({
                msg: 'packUid failed due to invalid stored status',
                uid,
                mailboxPath: mailbox.path,
                storedUidValidity: storedStatus.uidValidity,
                storedUidValidityType: typeof storedStatus.uidValidity,
                storedPath: storedStatus.path,
                storedUidNext: storedStatus.uidNext,
                storedMessages: storedStatus.messages,
                syncing: mailbox.syncing || false
            });
            return false;
        }

        // Only a usable status is reused, so a folder whose status is missing is looked at again
        statusCache?.set(mailbox.path, storedStatus);

        return await this.packMailboxUid(storedStatus.path, storedStatus.uidValidity, uid);
    }

    /**
     * The message id of a UID in a folder whose path and UIDVALIDITY are known
     * @param {string} path - Folder path as the server spells it
     * @param {bigint|number} uidValidity
     * @param {number} uid
     * @returns {Promise<string|false>}
     */
    async packMailboxUid(path, uidValidity, uid) {
        // Pack UID validity and mailbox path into a buffer
        let uidValBuf = Buffer.alloc(8);
        uidValBuf.writeBigUInt64BE(BigInt(uidValidity), 0);
        let mailboxBuf = Buffer.concat([uidValBuf, Buffer.from(path)]);

        // Get or create a numeric mailbox ID for efficient storage
        let mailboxId;
        if (this.pathCache.has(mailboxBuf.toString('hex'))) {
            mailboxId = this.pathCache.get(mailboxBuf.toString('hex'));
        } else {
            mailboxId = await this.redis.zGetMailboxId(this.getAccountKey(), this.getMailboxHashKey(), mailboxBuf);
            if (isNaN(mailboxId) || typeof mailboxId !== 'number') {
                return false;
            }

            // Cache for future use
            this.pathCache.set(mailboxBuf.toString('hex'), mailboxId);
            this.idCache.set(mailboxId, mailboxBuf);
        }

        // Pack mailbox ID and UID into final buffer
        let uidBuf = Buffer.alloc(4 + 4);
        uidBuf.writeUInt32BE(mailboxId, 0);
        uidBuf.writeUInt32BE(uid, 4);

        let res = uidBuf.toString('base64url');

        return res;
    }

    /**
     * Unpacks a base64url encoded ID back into mailbox path and UID
     * @param {string|Buffer} id - Packed message ID
     * @returns {Object|false} Object with path, uidValidity, and uid or false on error
     */
    async unpackUid(id) {
        const packed = Buffer.isBuffer(id) ? id : Buffer.from(id, 'base64url');

        if (packed.length < 8) {
            // too short to hold a mailbox id and a UID - not an id this client issued
            return false;
        }

        let mailboxId = packed.readUInt32BE(0);
        let uid = packed.readUInt32BE(4);

        // Look up mailbox path from ID
        let mailboxBuf;
        if (this.idCache.has(mailboxId)) {
            mailboxBuf = this.idCache.get(mailboxId);
        } else {
            mailboxBuf = await this.redis.zGetMailboxPathBuffer(this.getMailboxHashKey(), mailboxId);
            if (!mailboxBuf) {
                return false;
            }

            // Cache for future use
            this.pathCache.set(mailboxBuf.toString('hex'), mailboxId);
            this.idCache.set(mailboxId, mailboxBuf);
        }

        if (!mailboxBuf) {
            return false;
        }

        // Extract path and UID validity from buffer
        let path = mailboxBuf.subarray(8).toString();
        return {
            path,
            uidValidity: mailboxBuf.readBigUInt64BE(0).toString(),
            uid
        };
    }

    /**
     * Unpacks a text content ID to get message location and text part paths
     * @param {string} textId - Base64url encoded text ID
     * @returns {Object} Object with message info and text parts array
     */
    async getMessageTextPaths(textId) {
        let buf = Buffer.from(textId, 'base64url');
        let id = buf.subarray(0, 8);

        // The tail is msgpack, and the decoder throws outright on a truncated or absent one - an
        // id one byte short of its parts list, or any foreign value, reached the API as a 500
        let textParts;
        try {
            textParts = msgpack.decode(buf.subarray(8));
        } catch (err) {
            throw this.invalidIdError();
        }

        let message = await this.unpackUid(id);
        if (!message) {
            return { message: false };
        }

        return { message, textParts };
    }

    /**
     * Clears all cached data for a specific mailbox
     * Used when a mailbox is deleted or needs to be reset
     * @param {Object} entry - Mailbox entry with path
     */
    async clearMailboxEntry(entry) {
        if (!entry || !entry.path) {
            return; // ?
        }

        let mailbox;
        if (!this.mailboxes.has(normalizePath(entry.path))) {
            mailbox = new Mailbox(this, entry);
        } else {
            mailbox = this.mailboxes.get(normalizePath(entry.path));
        }

        await mailbox.clear();
    }

    /**
     * Retrieves the current mailbox listing from the IMAP server
     * Compares with stored listing to detect new/deleted/renamed folders.
     * NB! The returned array is the only carrier of the one-shot `isNew` flag
     * (it is not persisted) - callers refreshing the listing to process folder
     * changes must pass the result to processListing(), or use
     * refreshAndProcessListing() which does both steps
     * @param {Object} options - Listing options
     * @param {Object} connectionOptions - Connection options
     * @returns {Array} Array of mailbox objects
     */
    async getCurrentListing(options, connectionOptions) {
        options = options || {};

        this.checkIMAPConnection(connectionOptions);

        const connectionClient = await this.getImapConnection(connectionOptions, 'getCurrentListing');

        let accountData = await this.accountObject.loadAccountData();

        // Build hints for special-use folders from account configuration
        let specialUseHints = {};
        for (let type of SPECIAL_USE_PATH_TYPES) {
            if (accountData.imap && accountData.imap[`${type}MailPath`]) {
                specialUseHints[type] = accountData.imap[`${type}MailPath`];
            }
        }

        options = Object.assign({}, options, {
            specialUseHints
        });

        // Get mailbox listing from server
        let listing = await connectionClient.list(options);

        // Extract delimiter from INBOX (most reliable source)
        let inboxData = (listing || []).find(entry => /^INBOX$/i.test(entry.path));
        if (inboxData && inboxData.delimiter) {
            this.defaultDelimiter = inboxData.delimiter;
        }

        // ignore non-selectable folders (RFC 5258: \NonExistent implies \Noselect)
        listing = listing
            .filter(mailbox => !mailbox.flags.has('\\Noselect') && !mailbox.flags.has('\\NonExistent'))
            .map(mailbox => {
                mailbox.noInferiors = mailbox.flags.has('\\Noinferiors');
                return mailbox;
            });

        // Checked AFTER filtering, not just on the raw response: INBOX always exists and is
        // always selectable, so a listing with nothing selectable left is the same server bug as
        // an empty one. Treating it as real would clear every stored folder below - wiping each
        // folder's message index and firing a mailboxDeleted webhook per folder - on a listing
        // that only failed to report a single selectable folder for one pass.
        if (!listing.length) {
            // server bug, the list can never be empty
            if (this.imapClient) {
                this.imapClient.close();
            }
            let error = new Error('Server bug: empty mailbox listing');
            error.code = 'ServerBug';
            throw error;
        }

        // compare listing for new / deleted / renamed folders (see lib/email-client/imap/listing-diff.js)
        const { entries: storedListing, corruptPaths } = decodeStoredListing(await this.redis.hgetallBuffer(this.getMailboxListKey()));

        // Flags entries of `listing` as isNew as a side effect - that one-shot flag is what makes
        // processListing() emit mailboxNew, so it has to ride along on the returned listing.
        let { hasChanges, hasChangesBesidesNew, deletedEntries } = diffMailboxListing(listing, storedListing);

        if (corruptPaths.length) {
            // An unusable stored value is not part of the comparison at all, so it can not be
            // reported as deleted either. Forcing the rewrite is the only thing that clears it.
            //
            // This is also where the corruption is escalated, rather than on the read path in
            // Account.getMailboxListing(): here it is reported once per occurrence with every
            // affected folder in hand, while the read path would report the same condition again
            // on every /v1/account/{account}/mailboxes request until the next sync repairs it.
            this.logger.error({ msg: 'Purging corrupt stored mailbox listing entries', account: this.account, paths: corruptPaths });
            if (logger.notifyError) {
                let corruptErr = new Error('Corrupt stored mailbox listing entries');
                logger.notifyError(corruptErr, { user: this.account, meta: { paths: corruptPaths.join(', ') } });
            }
            hasChanges = true;
            hasChangesBesidesNew = true;
        }

        for (let entry of deletedEntries) {
            // found deleted!
            await this.clearMailboxEntry(entry);
        }

        // A folder that appeared is only recorded by a pass that can announce it: processListing()
        // registers nothing without a primary connection, which a listing read over a pooled
        // secondary is allowed to run without, and the stored listing is what the next pass diffs
        // against (see .claude/rules/workers.md). Deletions are not deferred - they are complete on
        // their own - so a pass that found nothing but folders it must defer has nothing to write.
        const deferNewEntries = !this.imapClient;

        // on changes store updated listing
        if (hasChanges && (!deferNewEntries || hasChangesBesidesNew)) {
            // Atomic update of the mailbox listing. HMSET refuses an empty hash, and that error
            // aborts the entire MULTI including the DEL, so the write is only queued when there
            // is something to write.
            let listingObject = buildStoredListingObject(deferNewEntries ? listing.filter(entry => !entry.isNew) : listing);
            let updateListing = this.redis.multi().del(this.getMailboxListKey());
            if (Object.keys(listingObject).length) {
                updateListing = updateListing.hmset(this.getMailboxListKey(), listingObject);
            }
            await updateListing.exec();
        }

        return listing;
    }

    /**
     * Registers a Mailbox instance for a listing entry, replacing whatever instance the
     * path was tracked by. The one-shot `isNew` flag rides on the instance being replaced
     * until an open of the folder succeeds, so it is carried over: the listing a
     * reconnect registers from no longer reports the folder as new (it has been in the
     * stored listing since the pass that discovered it), and a first sync interrupted by a
     * disconnect - which can take minutes on a large folder - would otherwise lose its
     * mailboxNew for good.
     * @param {Object} entry - Mailbox entry from the server listing
     * @returns {Mailbox} The registered mailbox instance
     */
    registerMailbox(entry) {
        const normalizedPath = normalizePath(entry.path);

        let previous = this.mailboxes.get(normalizedPath);
        if (previous && previous.listingEntry && previous.listingEntry.isNew) {
            entry.isNew = true;
        }

        let mailbox = new Mailbox(this, entry);
        this.mailboxes.set(normalizedPath, mailbox);
        return mailbox;
    }

    /**
     * Registers Mailbox instances for previously unseen entries in a mailbox
     * listing and runs the initial sync for them. Entries carrying the one-shot
     * `isNew` flag from getCurrentListing() become Mailbox instances whose first
     * sync emits the mailboxNew notification, so every listing refresh must route
     * its result through here - callers that only read the listing hand it over
     * through processNewListingEntries().
     * Intentionally not guarded by `refreshingList`: it must also run when called
     * from inside refreshFolderList()'s own sync loop.
     * @param {Array} listing - Listing returned by getCurrentListing()
     * @returns {Set} Set of newly created mailbox instances that were synced
     */
    async processListing(listing) {
        let syncNeeded = new Set();

        // Registration belongs to a connected account. A listing can be read over a pooled
        // secondary connection while the primary is down (listMailboxes() allows that), and
        // the provider flags this method filters on - isGmail above all - are only decided
        // by connect(), which registers the whole listing itself once it is done
        if (!this.imapClient) {
            await this.releaseUnregisteredEntries(listing);
            return syncNeeded;
        }

        // Every entry is tracked already, so the loop below would register nothing. Answered
        // before the account load because this runs on every resync pass and after every
        // folder-changing operation, and a listing that holds no unseen folder is the norm
        if (!(listing || []).some(entry => !this.mailboxes.has(normalizePath(entry.path)))) {
            return syncNeeded;
        }

        let accountData = await this.accountObject.loadAccountData();

        // Get configured paths to monitor (default to all)
        const accountPaths = accountPathList(accountData);

        for (let entry of listing || []) {
            if (
                // previously unseen
                !this.mailboxes.has(normalizePath(entry.path))
            ) {
                // the same rule connect() applies to the folders it registers
                if (!folderMonitoring(accountPaths, entry, this.isGmail).monitored) {
                    entry.syncDisabled = true;
                }

                let mailbox = this.registerMailbox(entry);
                syncNeeded.add(mailbox);
            }
        }

        // sync new mailboxes
        for (let mailbox of syncNeeded) {
            if (this.mailboxes.get(normalizePath(mailbox.path)) !== mailbox) {
                // A nested listing refresh (a new mailbox that itself went
                // missing mid-sync re-lists the folders) already cleared this
                // entry as deleted - do not sync a stale instance
                continue;
            }
            await mailbox.sync(true);
        }

        return syncNeeded;
    }

    /**
     * Fetches a fresh mailbox listing and processes it: folder deletions are
     * cleared by getCurrentListing() and newly found folders are registered
     * and synced by processListing(). Use this instead of a bare
     * getCurrentListing() call whenever the goal is to process folder changes
     * @returns {Set} Set of newly created mailbox instances that were synced
     */
    async refreshAndProcessListing() {
        let listing = await this.getCurrentListing();
        return await this.processListing(listing);
    }

    /**
     * Hands a freshly read listing to processListing() without waiting for it, so a caller
     * that only wanted to read the listing does not drop the one-shot `isNew` flag riding
     * on it (see getCurrentListing()). The initial sync of a new folder can take minutes,
     * which is why the caller does not wait
     * @param {Array} listing - Listing returned by getCurrentListing()
     */
    processNewListingEntries(listing) {
        this.processListing(listing).catch(err => {
            this.logger.error({ msg: 'Failed to process listing', err });
        });
    }

    /**
     * Takes the folders a listing found back out of the stored listing when the pass that
     * read them could not register them.
     *
     * getCurrentListing() leaves the `isNew` entries out of what it writes when the primary
     * is down, but it decides that from the connection it saw before the write, and the
     * primary can go away between that write and processListing(). The flag itself is not
     * persisted, so a folder written in that window is absorbed: the next pass diffs it as
     * known and its mailboxNew is never sent. Removing the entry is what the deferring write
     * would have done, and the next pass finds the folder new again.
     * @param {Array} listing - Listing returned by getCurrentListing()
     */
    async releaseUnregisteredEntries(listing) {
        const deferred = (listing || []).filter(entry => entry.isNew).map(entry => normalizePath(entry.path));
        if (!deferred.length) {
            return;
        }

        try {
            await this.redis.hdel(this.getMailboxListKey(), ...deferred);
        } catch (err) {
            this.logger.error({ msg: 'Failed to defer the folders a disconnected pass found', paths: deferred, err });
        }
    }

    /**
     * Refreshes the folder list and creates Mailbox instances for new folders
     * @returns {Set} Set of newly created mailbox instances that need syncing
     */
    async refreshFolderList() {
        if (this.refreshingList) {
            return;
        }
        this.refreshingList = true;

        try {
            return await this.refreshAndProcessListing();
        } finally {
            this.refreshingList = false;
        }
    }

    /**
     * Establishes initial IMAP connection and performs setup
     * Sets up event handlers and determines account type (Gmail, Outlook, etc.)
     * @returns {Object} Connection response
     */
    async connect() {
        if (this.isClosing || this.isClosed || this.paused) {
            return false;
        }

        this.state = 'connecting';
        await this.setStateVal();

        let imapClient = this.imapClient;

        let accountData = await this.accountObject.loadAccountData();

        if (this.isClosing || this.isClosed || this.paused) {
            // pause() or close() was called while account data was loading. No
            // socket exists yet (imapClient.connect() below is what dials out), so
            // bail out here rather than let connect() refuse a closed client, and
            // without overwriting the paused/closed state
            return false;
        }

        // throws if connection fails
        let response = await imapClient.connect();
        applyServerIdleSettings(imapClient);

        if (this.isClosing || this.isClosed || this.paused) {
            // pause() or close() raced with the connection handshake. close()
            // already closed this.imapClient (assigned before connect() was
            // called), so skip the setup instead of marking the account as
            // syncing and clobbering the paused state
            return false;
        }

        this.state = 'syncing';
        await this.setStateVal();
        await emitChangeEvent(this.logger, this.account, 'state', this.state);

        let listing = await this.getCurrentListing();

        // Detect email provider type based on capabilities and folder structure
        // User might have disabled All Mail folder access and in that case we should treat it as a regular mailbox
        this.isGmail = imapClient.capabilities.has('X-GM-EXT-1') && listing.some(entry => entry.specialUse === '\\All');
        this.isOutlook = /\boffice365\.com$/i.test(imapClient.host); // || /The Microsoft Exchange IMAP4 service is ready/.test(imapClient.greeting);
        this.isLarkSuite = /\blarksuite\.com$/i.test(imapClient.host);

        const accountPaths = accountPathList(accountData);
        const watchesAll = accountPaths.includes('*');

        // store synced folder entries
        const mainList = [];

        // Process mailbox listing and determine which folders to monitor
        for (let entry of listing) {
            let { monitored, index } = folderMonitoring(accountPaths, entry, this.isGmail);
            if (!monitored) {
                entry.syncDisabled = true;
            }

            if (index >= 0) {
                // limited path monitoring: insert to stored list with the sorting index
                mainList.push({ index, entry });
            } else if (watchesAll && ((this.isGmail && entry.specialUse === '\\All') || (!this.isGmail && entry.specialUse === '\\Inbox'))) {
                // In case of gmail prefer All mail folder as the folder to actively track, otherwise INBOX
                // idle in this folder
                this.main = entry;
            }

            this.registerMailbox(entry);
        }

        if (mainList.length) {
            // set the highest synced entry as the main folder
            this.main = mainList.sort((a, b) => a.index - b.index)[0].entry;
        }

        // Set up event handlers for IMAP notifications. Each listener delegates to a
        // method that wraps the whole body (including normalizePath/lookup) in
        // try/catch, so a malformed event can never become an unhandled rejection
        // that kills the worker.

        // Process untagged EXISTS responses (new messages)
        imapClient.on('exists', event => this.handleExistsEvent(imapClient, event));

        // Handle mailbox open events
        imapClient.on('mailboxOpen', event => this.handleMailboxOpenEvent(imapClient, event));

        // Handle mailbox close events
        imapClient.on('mailboxClose', event => this.handleMailboxCloseEvent(imapClient, event));

        // Handle flag changes
        imapClient.on('flags', event => this.handleFlagsEvent(imapClient, event));

        // A polling server without IDLE reports flag changes only through its HIGHESTMODSEQ
        imapClient.on('highestModseq', event => this.handleHighestModseqEvent(imapClient, event));

        // The loop above registered a Mailbox for every listed folder, which is what
        // processListing() would have done, so the sync that follows this call has
        // nothing left to discover from a second listing. Keep the two registration
        // paths in step - a filtering rule added to processListing() alone would never
        // be applied during connection setup
        this.listedClient = imapClient;

        return response;
    }

    /**
     * Resolves the tracked Mailbox for an IMAP event, or null when the event has no
     * tracked path. May throw on a malformed path - callers must run it inside a
     * try/catch (see the handle*Event methods below).
     * @param {Object} event - IMAP event with a `path` property
     * @returns {Mailbox|null} Tracked mailbox or null
     */
    resolveEventMailbox(event) {
        if (!event || !event.path) {
            return null;
        }

        let path = normalizePath(event.path);
        if (!this.mailboxes.has(path)) {
            return null;
        }

        return this.mailboxes.get(path);
    }

    /**
     * Checks whether a folder is present in the tracked listing, either by
     * path or by special-use selector (subconnections can be configured with
     * either form)
     * @param {string} path - Folder path or special-use selector
     * @returns {boolean} True when a tracked mailbox matches
     */
    hasListedMailbox(path) {
        if (this.mailboxes.has(normalizePath(path))) {
            return true;
        }
        if (!path.startsWith('\\')) {
            // Special-use selectors always start with a backslash - a plain
            // path that missed the map lookup can not match the fallback scan
            return false;
        }
        for (let mailbox of this.mailboxes.values()) {
            if (mailbox.listingEntry && matchesListingEntry(path, mailbox.listingEntry)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Removes a client from connection tracking and persists the updated
     * connection count. Used wherever a client goes away without its 'close'
     * listener firing (listeners already removed, or no socket was ever
     * opened). Never throws
     * @param {Object} imapClient - Tracked ImapFlow instance
     */
    async untrackConnection(imapClient) {
        if (this.connections.delete(imapClient)) {
            try {
                await this.redis.hSetExists(this.getAccountKey(), 'connections', this.connections.size.toString());
            } catch (err) {
                this.logger.error({ msg: 'Failed to update connection count in Redis', err });
            }
        }
    }

    /**
     * Handles an untagged EXISTS notification (new messages in a mailbox)
     * @param {Object} imapClient - IMAP connection that emitted the event
     * @param {Object} event - Event payload
     */
    async handleExistsEvent(imapClient, event) {
        try {
            let mailbox = this.resolveEventMailbox(event);
            if (!mailbox) {
                return;
            }
            await mailbox.onExists(event);
        } catch (err) {
            imapClient.log.error({ msg: 'Failed to process EXISTS notification', path: event?.path, err });
        }
    }

    /**
     * Handles a HIGHESTMODSEQ change found by ImapFlow's polling fallback
     * @param {Object} imapClient - IMAP connection that emitted the event
     * @param {Object} event - Event payload
     */
    async handleHighestModseqEvent(imapClient, event) {
        try {
            let mailbox = this.resolveEventMailbox(event);
            if (!mailbox) {
                return;
            }
            await mailbox.onHighestModseq(event);
        } catch (err) {
            imapClient.log.error({ msg: 'Failed to process HIGHESTMODSEQ change', path: event?.path, err });
        }
    }

    /**
     * Handles a mailbox open notification
     * @param {Object} imapClient - IMAP connection that emitted the event
     * @param {Object} event - Event payload
     */
    async handleMailboxOpenEvent(imapClient, event) {
        try {
            let mailbox = this.resolveEventMailbox(event);
            if (!mailbox) {
                return;
            }
            // Pass the emitting client so the re-entrancy latch in onOpen()
            // can tell a same-connection re-SELECT apart from an open event
            // that arrived from a replacement connection after a reconnect
            await mailbox.onOpen(event, imapClient);
        } catch (err) {
            if (CONNECTION_CLOSING_CODES.has(err.code)) {
                imapClient.log.debug({ msg: 'Open skipped, connection closing', err });
            } else {
                imapClient.log.error({ msg: 'Failed to process mailbox open notification', path: event?.path, err });
            }
        }
    }

    /**
     * Handles a mailbox close notification
     * @param {Object} imapClient - IMAP connection that emitted the event
     * @param {Object} event - Event payload
     */
    async handleMailboxCloseEvent(imapClient, event) {
        try {
            let mailbox = this.resolveEventMailbox(event);
            if (!mailbox) {
                return;
            }
            await mailbox.onClose(event);
        } catch (err) {
            imapClient.log.error({ msg: 'Failed to process mailbox close notification', path: event?.path, err });
        }
    }

    /**
     * Handles a flag change notification
     * @param {Object} imapClient - IMAP connection that emitted the event
     * @param {Object} event - Event payload
     */
    async handleFlagsEvent(imapClient, event) {
        try {
            let mailbox = this.resolveEventMailbox(event);
            if (!mailbox) {
                return;
            }
            await mailbox.onFlags(event);
        } catch (err) {
            imapClient.log.error({ msg: 'Failed to process flag change notification', path: event?.path, err });
        }
    }

    /**
     * Handles reconnection with exponential backoff
     * @param {boolean} force - Force reconnection even if paused/closed
     * @returns {boolean} Success status
     */
    async reconnect(force) {
        if (this._connecting) {
            // backoff reconnect already in progress
            return false;
        }
        if (this.paused || this.isClosing || (this.isClosed && !force)) {
            this.logger.debug({
                msg: 'Skipped establishing connection',
                paused: this.paused,
                hasClient: !!this.imapClient,
                usable: this.imapClient?.usable,
                closing: this.isClosing,
                closed: this.isClosed,
                force
            });
            return false;
        }
        if (!force && this.throttleHold.remaining()) {
            this.scheduleReconnect(this.closeReconnectBackoff, 'Delaying the connection of a throttled account');
            return false;
        }
        this.logger.debug({ msg: 'Establishing connection', force });

        if (force) {
            // Close all subconnections and command client when forcing reconnection
            this.closeSubconnections();
            if (this.commandClient) {
                this.commandClient.close();
            }
            // Takes the place of a scheduled attempt, which would replace the connection made here
            clearTimeout(this.reconnectTimer);
            this.reconnectTimer = null;
        }

        this._connecting = true;
        this.isClosed = false;

        try {
            if (force) {
                // Somebody asked for it, so try right away. A server that still throttles the
                // account starts a new, longer hold
                await this.releaseThrottleHold();
            }

            this.logger.debug({ msg: 'Initiating connection to IMAP' });
            // Use exponential backoff for connection attempts. Account data is
            // loaded inside start(), so a transient load failure (e.g. a Redis
            // hiccup) is retried by this loop - a throw that escaped past the
            // retry scheduling below used to stall the account until the next
            // external trigger
            await backOff(() => this.start(), {
                maxDelay: MAX_BACKOFF_DELAY,
                numOfAttempts: Infinity,
                retry: () => !this.isClosing && !this.isClosed && !this.throttleHold.remaining(),
                startingDelay: 2000
            });
            this.logger.debug({
                msg: 'Connection created',
                hasClient: !!this.imapClient,
                usable: this.imapClient && this.imapClient.usable,
                connected: this.isConnected()
            });
        } catch (err) {
            if (this.isClosing || this.isClosed || !this.throttleHold.remaining()) {
                throw err;
            }
            // The timer rather than the retry loop waits the hold out, so a pause or a requested
            // reconnect in the meantime does not have to
            this.scheduleReconnect(this.closeReconnectBackoff, 'Delaying the connection of a throttled account');
            return false;
        } finally {
            this._connecting = false;
        }

        if (this.paused) {
            this.logger.debug({ msg: 'Skipped connection setup', reason: 'paused' });
            return;
        }

        if (this.state === 'unset') {
            this.logger.debug({ msg: 'Skipped connection setup', reason: 'unset' });
            return;
        }

        try {
            await this.checkIMAPConnection();
            this.logger.debug({ msg: 'Starting mailbox sync' });
            await this.syncMailboxes();
            this.logger.debug({ msg: 'Mailboxes synced', usable: this.imapClient?.usable });

            if (this.imapClient?.usable) {
                // was able to finish syncing, clear the failure flag
                try {
                    await this.redis.hdel(this.getAccountKey(), 'syncError');
                } catch (err) {
                    // ignore
                }

                // Reset reconnection backoff only after a fully successful setup.
                // syncMailboxes() can also return without throwing when the client
                // drops mid-sync, so gate the reset on a still-usable client.
                this.reconnectBackoff.reset();
                this.errorReconnectBackoff.reset();
            }
        } catch (err) {
            // ended in an unconncted state
            this.logger.warn({ msg: 'Failed to set up connection, will retry', err });

            // Through the shared reconnectTimer slot: a bare timer here was neither debounced
            // against the close handler's own retry (two start() calls, the second tearing down
            // the healthy connection the first made) nor cleared by close()/pause(), so it
            // survived a pause and tore down the resumed connection
            this.scheduleReconnect(this.reconnectBackoff, 'Scheduling reconnection attempt');
            return;
        }

        this.logger.debug({
            msg: 'Connection established',
            hasClient: !!this.imapClient,
            usable: this.imapClient && this.imapClient.usable,
            connected: this.isConnected()
        });
    }

    /**
     * Synchronizes all mailboxes and schedules periodic resync
     * Handles the main synchronization loop for the account
     */
    async syncMailboxes() {
        // Clear any pending timers. The pass runs the stale view check itself when it is done
        clearTimeout(this.resyncTimer);
        clearTimeout(this.staleViewTimer);
        clearTimeout(this.completedTimer);

        // Consumed unconditionally, so every later pass on this connection refreshes as
        // usual (see the field declaration for why this is keyed on the client)
        const listingIsFresh = this.listedClient === this.imapClient;
        this.listedClient = null;

        if (!this.imapClient || !this.imapClient.usable) {
            this.logger.debug({ msg: 'Skipped syncing', reason: 'no imap client' });
            return;
        }

        // Refresh folder list and sync new folders
        let synced;
        if (!listingIsFresh) {
            try {
                synced = await this.refreshFolderList();
            } catch (err) {
                if (!err.responseStatus || !this.imapClient || !this.imapClient.usable || !this.mailboxes.size) {
                    // Only a tagged command failure is tolerated. Network-level errors carry
                    // no responseStatus and keep propagating (same rule as in mailbox.js), a
                    // dead connection has to be re-established, and with no folder tracked
                    // there would be nothing left to sync anyway
                    throw err;
                }
                // The refresh only looks for folder changes - the folders already tracked
                // can be synced without it, and the next pass tries again. Some servers
                // refuse a repeated LIST on an otherwise healthy session (one Exchange-alike
                // answers "NO [SERVERBUG]"), and letting that throw used to tear down an
                // authenticated connection and reconnect on every attempt
                this.logger.warn({ msg: 'Failed to refresh folder list, syncing known folders', err });
            }
        }

        // Sync existing folders that weren't just synced
        for (let mailbox of this.mailboxes.values()) {
            if (!this.imapClient || !this.imapClient.usable) {
                this.logger.debug({ msg: 'IMAP client disconnected during mailbox sync' });
                return;
            }
            if (!synced || !synced.has(mailbox)) {
                // The pass ends with its own select of the main mailbox. A folder synced
                // earlier in the walk reported a task when its lock was released, and a
                // stretch of STATUS-only folders can outlast that timer - clear it so the
                // main mailbox is not selected mid-walk and again at the end
                clearTimeout(this.completedTimer);
                await mailbox.sync();
            }
        }

        if (!this.imapClient || !this.imapClient.usable) {
            this.logger.debug({ msg: 'Syncing completed, skipping state change', reason: 'no imap client' });
            return;
        }

        // Update state to connected
        this.state = 'connected';
        await this.setStateVal();

        // Capture local reference to avoid race conditions during async operations
        const imapClient = this.imapClient;
        if (!imapClient || !imapClient.usable) {
            this.logger.debug({ msg: 'IMAP client disconnected or not usable after state update' });
            return;
        }

        // Store IMAP server capabilities for reference
        const capabilities = (imapClient.rawCapabilities || []).map(entry => entry && entry.value).filter(entry => entry);
        const authCapabilities = [];
        let lastUsedAuthCapability = null;
        if (imapClient.authCapabilities) {
            for (let [authCapa, usedAuth] of imapClient.authCapabilities) {
                authCapabilities.push(authCapa);
                if (usedAuth) {
                    lastUsedAuthCapability = authCapa;
                }
            }
        }

        const serverInfo = Object.assign({}, imapClient.serverInfo || {}, {
            capabilities,
            authCapabilities,
            lastUsedAuthCapability
        });

        await this.redis.hSetExists(this.getAccountKey(), 'imapServerInfo', JSON.stringify(serverInfo));

        // NB! the stored error state is cleared by the login in start(), not here - see
        // BaseClient.notifyAuthenticationSuccess()
        await emitChangeEvent(this.logger, this.account, 'state', this.state);

        // Revive subconnections that disabled themselves while their monitored
        // folder was missing, once the folder shows up in the listing again.
        // setupSubConnections() is otherwise only invoked from start(), so on
        // a stable long-lived connection a re-created folder would never get
        // its subconnection back. Permanently disabled placeholders (covered
        // by the primary connection etc.) are left alone. A subconnection whose login was
        // refused is revived here too: it stops retrying on its own, so this pass (once per
        // resync interval) is its slow retry
        if (
            this.subconnections.some(subconnection => subconnection.loginRefused || (subconnection.mailboxMissing && this.hasListedMailbox(subconnection.path)))
        ) {
            this.setupSubConnections()
                .then(result => {
                    this.logger.info({ msg: 'Reconciled subconnections after a folder change', account: this.account, result });
                })
                .catch(err => {
                    this.logger.error({ msg: 'Failed to reconcile subconnections', account: this.account, err });
                });
        }

        // Select main mailbox for IDLE monitoring
        let mainPath = this.main ? this.main.path : 'INBOX';

        // Check if client disconnected before mailbox selection
        if (!this.imapClient || !this.imapClient.usable) {
            this.logger.debug({ msg: 'IMAP client disconnected before mailbox selection' });
            return;
        }

        this.logger.debug({ msg: 'Syncing completed, selecting main path', path: mainPath });
        // start waiting for changes
        await this.select(mainPath);

        // Schedule next sync cycle. The pass completed, so a retry streak is over
        this.resyncBackoff.reset();
        this.scheduleResync(this.resyncDelay);

        // The walk above skips the main mailbox, the selected one, whose changes only arrive
        // through the primary connection. A failed check is not a failed pass
        await this.runStaleViewCheck();
    }

    /**
     * Runs the stale view check of the main mailbox, logging a failure instead of throwing, and
     * arms the next one when it falls due before the next resync pass
     */
    async runStaleViewCheck() {
        try {
            await this.checkStaleMainView();
        } catch (err) {
            this.logger.warn({ msg: 'Failed to check the main mailbox view', account: this.account, err });
        }
        this.scheduleStaleViewCheck();
    }

    /**
     * A resync pass runs the stale view check when it ends, which is often enough for a quiet
     * period as long as the resync interval. A shorter one (the providers stale-view.js lists get
     * 5 minutes against the 15 minute pass) would otherwise wait for the pass anyway, and the two
     * probes a reconnect takes would hold a missed message for up to 45 minutes. So the check also
     * runs on its own timer, every interval, until the next pass clears it and arms it again
     */
    scheduleStaleViewCheck() {
        clearTimeout(this.staleViewTimer);
        this.staleViewTimer = null;

        const imapClient = this.imapClient;
        const staleView = this.staleView;
        const interval = imapClient?.usable && staleView && staleView.clientId === imapClient.id ? staleView.interval : 0;
        if (!interval || interval >= this.resyncDelay || this.isClosed || this.isClosing || this.paused) {
            return;
        }

        this.staleViewTimer = setTimeout(() => {
            this.staleViewTimer = null;
            this.runStaleViewCheck().catch(err => {
                this.logger.error({ msg: 'Failed to run the main mailbox view check', account: this.account, err });
            });
        }, interval);
    }

    /**
     * Checks that the primary connection still sees what the server holds in the main mailbox,
     * and drops the connection when it does not (EENGINE_IMAP_STALE_CHECK_INTERVAL; off by default except
     * for the providers stale-view.js lists and Coremail servers without IDLE).
     *
     * Some servers keep a long-lived session alive - IDLE, NOOP, LIST and STATUS of other folders
     * all answer OK - while its view of the selected mailbox stops moving, so the account reports
     * "connected" and receives nothing until it reconnects. Nothing on that connection reveals it,
     * so once the primary has seen nothing new in the main mailbox for the interval, the command
     * connection asks for its STATUS. A UIDNEXT ahead of what the primary knows (a different message
     * count on a server that reports no UIDNEXT) on two probes in a row closes the primary
     * connection, and the close handler reconnects it like any dropped connection. The decisions
     * live in stale-view.js
     */
    async checkStaleMainView() {
        const imapClient = this.imapClient;
        if (!this.main || !imapClient) {
            return;
        }

        const interval = staleCheckInterval(IMAP_STALE_CHECK_INTERVAL, imapClient.host, isPollingCoremail(imapClient));
        const mailbox = this.mailboxes.get(normalizePath(this.main.path));
        if (!interval || !imapClient.usable || !mailbox || mailbox.syncDisabled) {
            return;
        }

        // What the primary knows of the main mailbox, see knownUidNext(). Only while it is the
        // folder open there: otherwise getMailboxStatus() throws, and the next pass looks again
        const readKnown = async () => {
            if (this.imapClient !== imapClient || !imapClient.usable || !mailbox.isSelected()) {
                return null;
            }
            const storedStatus = await mailbox.getStoredStatus();
            const sessionStatus = mailbox.getMailboxStatus(imapClient);
            return {
                uidNext: knownUidNext(storedStatus.uidNext, sessionStatus.uidNext),
                uidValidity: storedStatus.uidValidity,
                messages: sessionStatus.messages,
                storedUidNext: storedStatus.uidNext,
                sessionUidNext: sessionStatus.uidNext
            };
        };

        // The state belongs to one connection, a reconnect starts the quiet period over. Keyed on
        // the connection id, so a dropped client is not kept alive by it. Each connection stretches
        // the interval by up to a quarter at random: a worker restart connects every account within
        // minutes, and without it their probes would all fall due in the same resync window
        if (!this.staleView || this.staleView.clientId !== imapClient.id) {
            this.staleView = { clientId: imapClient.id, state: null, interval: Math.round(interval * (1 + Math.random() / 4)) };
        }

        const before = await readKnown();
        if (!before) {
            return;
        }

        const plan = planStaleViewProbe(this.staleView.state, viewMark(before), Date.now(), this.staleView.interval);
        this.staleView.state = plan.state;
        if (!plan.probe) {
            return;
        }

        const commandClient = await this.getCommandConnection('staleViewCheck');
        if (!commandClient || !commandClient.usable) {
            return;
        }

        const serverStatus = await commandClient.status(mailbox.path, { uidNext: true, uidValidity: true, messages: true });

        // Read again: an arrival while the probe was running proves the connection alive
        const known = await readKnown();
        if (!known) {
            // replaced, dropped or moved to another folder while the probe was running
            return;
        }

        const result = evaluateStaleViewProbe(this.staleView.state, known, serverStatus, Date.now());
        this.staleView.state = result.state;

        if (!result.ahead) {
            return;
        }

        const details = {
            account: this.account,
            path: mailbox.path,
            storedUidNext: known.storedUidNext,
            sessionUidNext: known.sessionUidNext,
            serverUidNext: serverStatus.uidNext,
            sessionMessages: known.messages,
            serverMessages: serverStatus.messages
        };

        if (!result.stale) {
            this.logger.info({ msg: 'Main mailbox view is behind the server, confirming on the next check', ...details });
            return;
        }

        this.logger.warn({ msg: 'Main mailbox view is stale, reconnecting', ...details });
        imapClient.close();
    }

    /**
     * Arms the periodic resync. A failed pass is retried after a short capped backoff rather
     * than a full resync interval, and the retry lives in the same tracked slot, so close() and
     * pause() clear it and a later setup replaces it instead of racing it
     * @param {Number} delay - Delay in milliseconds before the next pass
     */
    scheduleResync(delay) {
        clearTimeout(this.resyncTimer);
        this.resyncTimer = setTimeout(() => {
            this.resyncTimer = null;
            // A completed pass re-arms the regular interval by itself
            this.syncMailboxes().catch(err => {
                // A pass that keeps failing the same way goes back to the regular interval after
                // the fast retries, so a persistent failure does not turn into a full folder walk
                // every 30 seconds. The backoff still counts the attempt, so the log keeps saying
                // how long the streak is
                const backoffDelay = this.resyncBackoff.nextDelay();
                const retryCount = this.resyncBackoff.attempts;
                const retryDelay = retryCount > RESYNC_FAST_RETRIES ? this.resyncDelay : backoffDelay;
                this.logger.warn({ msg: 'Failed to sync mailboxes, will retry', err, retryCount, retryDelay });
                if (this.isClosed || this.isClosing || this.paused) {
                    return;
                }
                this.scheduleResync(retryDelay);
            });
        }, delay);
    }

    /**
     * Selects a mailbox on the IMAP connection
     * @param {string} path - Mailbox path to select
     */
    async select(path) {
        if (!this.mailboxes.has(normalizePath(path))) {
            // nothing to do here, mailbox not found
            this.logger.debug({ msg: 'Can not select unlisted path', path });
            return;
        }

        let mailbox = this.mailboxes.get(normalizePath(path));
        await mailbox.select();
    }

    /**
     * Builds IMAP configuration from account data
     * Handles both OAuth2 and regular authentication
     * @param {Object} accountData - Account configuration data
     * @param {Object} ctx - Context object (defaults to this)
     * @returns {Object} Complete IMAP configuration
     */
    async getImapConfig(accountData, ctx) {
        if (!accountData) {
            accountData = await this.accountObject.loadAccountData();
        }

        // the same method is also called by subconnections, so do not mark the primary connection as failing if something happens
        ctx = ctx || this;
        let imapConnectionConfig;
        // ImapFlow's sessionExpires/sessionExpiryLead, for a session that ends with its token
        let sessionOptions = null;

        if (accountData.oauth2 && accountData.oauth2.auth) {
            // OAuth2 authentication configuration
            const { oauth2User, accessToken, oauth2App, expires } = await this.loadOAuth2AccountCredentials(accountData, ctx, 'imap');
            const providerData = oauth2ProviderData(oauth2App.provider, oauth2App.cloud);
            sessionOptions = sessionExpiryOptions(oauth2App.provider, expires, Date.now());

            imapConnectionConfig = Object.assign(
                {
                    auth: {
                        user: oauth2User,
                        accessToken
                    },
                    resyncDelay: RESYNC_DELAY
                },
                providerData.imap || {}
            );
        } else {
            // Regular password authentication
            // deep copy of imap settings
            imapConnectionConfig = JSON.parse(JSON.stringify(accountData.imap));
        }

        // If authentication server is set then it overrides authentication data
        if (await useAuthServerForConnection(imapConnectionConfig, ctx.logger, { account: this.account, target: 'imap' })) {
            imapConnectionConfig.auth = await this.resolveAuthServerCredentials('imap', ctx);
            // the expiry of the stored token says nothing about the one the session logs in with
            sessionOptions = null;
        }

        // Configure TLS settings
        if (!imapConnectionConfig.tls) {
            imapConnectionConfig.tls = {};
        }

        // Set local address for outgoing connections (for IP rotation)
        const localAddress = await getLocalAddress(redis, 'imap', this.account);
        imapConnectionConfig.tls.localAddress = localAddress.localAddress;
        this.logger.debug({
            msg: 'Selected local address',
            account: this.account,
            proto: 'IMAP',
            address: localAddress.localAddress,
            name: localAddress.name,
            selector: localAddress.addressSelector
        });

        // Apply default TLS settings
        for (let key of Object.keys(TLS_DEFAULTS)) {
            if (!(key in imapConnectionConfig.tls)) {
                imapConnectionConfig.tls[key] = TLS_DEFAULTS[key];
            }
        }

        // reload log config
        await this.accountLogger.reload();

        // Build final IMAP configuration
        let imapConfig = Object.assign(
            {
                resyncDelay: RESYNC_DELAY,
                id: this.cid,
                emitLogs: this.accountLogger.enabled
            },
            imapConnectionConfig,
            this.imapConfig,
            {
                // Allow customization of client identification
                clientInfo: {
                    name: (await settings.get('imapClientName')) || this.imapConfig.clientInfo.name,
                    version: (await settings.get('imapClientVersion')) || this.imapConfig.clientInfo.version,
                    vendor: (await settings.get('imapClientVendor')) || this.imapConfig.clientInfo.vendor,
                    'support-url': (await settings.get('imapClientSupportUrl')) || this.imapConfig.clientInfo['support-url']
                }
            },
            // Exchange Online ends the session when its token expires; ImapFlow closes the connection
            // before that while nothing runs on it, and the close handlers open a new one (see
            // session-expiry.js). Applies to every connection built from this configuration
            sessionOptions
        );

        this.resyncDelay = imapConfig.resyncDelay * 1000;

        // set up proxy if needed
        if (accountData.proxy) {
            imapConfig.proxy = accountData.proxy;
        } else {
            let mailProxyUrl = await getMailProxyUrl();
            if (mailProxyUrl && !imapConfig.proxy) {
                imapConfig.proxy = mailProxyUrl;
            }
        }

        // Provider IDLE workarounds, what the account's dropped sessions taught, and the account's
        // own IDLE restart interval
        applyIdleSettings(imapConfig, accountData.imap, this.learnedIdleInterval(imapConfig.host));

        // Apply global settings
        if (DISABLE_IMAP_COMPRESSION) {
            imapConfig.disableCompression = true;
        }

        if (IMAP_SOCKET_TIMEOUT) {
            imapConfig.socketTimeout = IMAP_SOCKET_TIMEOUT;
        }

        // Handle certificate validation settings
        const ignoreMailCertErrors = await settings.get('ignoreMailCertErrors');
        if (ignoreMailCertErrors && imapConfig?.tls?.rejectUnauthorized !== false) {
            imapConfig.tls = imapConfig.tls || {};
            imapConfig.tls.rejectUnauthorized = false;
        }

        return imapConfig;
    }

    /**
     * Initializes a new IMAP connection and sets up event handlers
     * This is the main connection setup method
     */
    async start() {
        if (this.paused) {
            this.logger.debug({ msg: 'Skipped start', reason: 'paused' });
            return;
        }

        // Another connection of the account can have been throttled while this one waited to retry
        this.assertNotThrottled();

        let initialState = this.state;

        // Clean up existing connection if any
        if (this.imapClient) {
            this.logger.debug({ msg: 'Clearing previous connection' });
            let prevImapClient = this.imapClient;
            prevImapClient.context.disabled = true;
            try {
                detachImapClient(prevImapClient, this.logger, { type: 'imapClient', previous: true, account: this.account });
                prevImapClient.close();

                if (this.commandClient) {
                    this.logger.debug({ msg: 'Clearing previous command connection' });
                    this.commandClient.close();
                }
            } catch (err) {
                this.logger.warn({ msg: 'IMAP close error', err });
            } finally {
                if (prevImapClient === this.imapClient) {
                    this.imapClient = null;
                }

                if (prevImapClient === this.listedClient) {
                    // Only reachable when this start() returns before connect() reassigns
                    // the marker (e.g. an account with no usable credentials). Without it
                    // the closed client stays referenced until some later setup or sync
                    this.listedClient = null;
                }

                // The close handler that maintains the connection count was removed
                // above, so update the tracking for the replaced client manually
                await this.untrackConnection(prevImapClient);
            }
        }

        try {
            let accountData = await this.accountObject.loadAccountData();

            // Load notification settings
            this.notifyFrom = accountData.notifyFrom;

            // Get indexing strategy for this account
            this.imapIndexer = typeof accountData.imapIndexer === 'string' && accountData.imapIndexer ? accountData.imapIndexer : 'full';

            if ((!accountData.imap && !accountData.oauth2) || (accountData.imap && accountData.imap.disabled)) {
                // can not make a connection
                this.state = 'unset';
                return;
            }

            let imapConfig = await this.getImapConfig(accountData);

            // Generate unique connection ID
            imapConfig.id = `${imapConfig.id}:m:${this.connectionCount++}`;

            // Create new IMAP connection instance
            let imapClient = createImapClient(
                Object.assign({}, imapConfig, {
                    expungeHandler: async payload => await this.expungeHandler(payload),
                    // startedAt is the birth time of this connection attempt: the unexpected-close
                    // handler uses the age to tell a stable connection dropping from a connect/drop
                    // cycle that needs throttling. Not ImapFlow's connectedAt, which stays unset
                    // when the attempt never got a socket. `disabled` marks a replaced client
                    context: { startedAt: Date.now(), disabled: false }
                })
            );
            this.connections.add(imapClient);
            await this.redis.hSetExists(this.getAccountKey(), 'connections', this.connections.size.toString());

            imapClient.log.debug({ msg: 'Created primary client' });

            this.imapClient = imapClient;

            // Forward IMAP logs to account logger
            // if emitLogs option is true then separate log event is fired for every log entry
            imapClient.on('log', entry => {
                if (!entry) {
                    return false;
                }

                if (typeof entry === 'string') {
                    // should not happen
                    entry = { msg: entry };
                }

                this.accountLogger.log(entry);
            });

            // Handle connection errors
            imapClient.on('error', err => {
                imapClient?.log.warn({ msg: 'IMAP connection error', type: 'imapClient', account: this.account, err });
                if (imapClient !== this.imapClient || this._connecting) {
                    return;
                }
                imapClient.close(); // ensure the client is closed on errors

                if (this.validateConnectionAge(imapClient)) {
                    // Transient error on a proven-stable connection
                    this.scheduleReconnect(this.errorReconnectBackoff, 'Scheduling error-triggered reconnection');
                } else {
                    // The connection died soon after it was set up - use the
                    // survival-gated backoff, the error backoff is reset by
                    // every completed setup and would never grow here
                    this.scheduleReconnect(this.closeReconnectBackoff, 'Throttling reconnection of a short-lived connection');
                }
            });

            // Track IMAP command/response metrics. The response status and code are atoms the
            // server chose, and a Prometheus label value is a series on the main thread, so
            // only the known vocabulary becomes a label and anything else is counted as `other`
            imapClient.on('response', data => {
                metricsMeta({}, this.logger, 'imapResponses', 'inc', imapResponseLabels(data));

                // update byte counters as well
                let imapStats = imapClient.stats(true);

                metricsMeta({}, this.logger, 'imapBytesSent', 'inc', imapStats.sent);
                metricsMeta({}, this.logger, 'imapBytesReceived', 'inc', imapStats.received);
            });

            // Handle connection close events. EventEmitter never observes what an async
            // listener returns, so anything that escapes this body becomes an unhandled
            // rejection and takes the whole worker down. The steps below carry their own
            // catches; this outer one is what keeps that true for an await added outside them.
            imapClient.on('close', async () => {
                // before the awaits below, which would otherwise count as quiet time
                const closedAt = Date.now();
                try {
                    // first of all: a connection attempt that fails with this close looks for the hold
                    const throttled = await this.holdForThrottling({ reason: imapClient.byeReason });

                    await this.untrackConnection(imapClient);
                    imapClient?.log.info({ msg: 'Connection closed', type: 'imapClient', account: this.account, disabled: imapClient.context?.disabled });

                    // Update state on unexpected disconnect
                    if (!this.released && ['init', 'connecting', 'syncing', 'connected'].includes(this.state)) {
                        // a close during a connection attempt is reported by the attempt
                        await this.reportClosedConnection(this._connecting ? null : throttled);
                    }

                    try {
                        // Handle cleanup for all mailboxes
                        for (let [, mailbox] of this.mailboxes) {
                            if (mailbox.syncing) {
                                try {
                                    // set failure flag
                                    await this.redis.hSetNew(
                                        this.getAccountKey(),
                                        'syncError',
                                        JSON.stringify({
                                            path: mailbox.path,
                                            time: new Date().toISOString(),
                                            error: {
                                                error: 'Connection closed unexpectedly'
                                            }
                                        })
                                    );
                                } catch (err) {
                                    // ignore
                                }
                            }

                            if (mailbox.selected) {
                                // should be at most one though
                                await mailbox.onClose();
                            }
                        }
                    } catch (err) {
                        imapClient.log.error({ msg: 'Connection close error', err });
                    }

                    // a close of the live primary connection that nothing here asked for
                    const unexpected = !imapClient.context?.disabled && imapClient === this.imapClient;
                    if (unexpected) {
                        try {
                            this.recordIdleClose(imapClient, closedAt);
                        } catch (err) {
                            // learning is optional, the reconnect below is not
                            imapClient.log.error({ msg: 'Failed to record the connection close for IDLE learning', err });
                        }
                    }

                    try {
                        // Attempt reconnection if this was an unexpected close
                        if (unexpected && !this._connecting) {
                            if (this.validateConnectionAge(imapClient)) {
                                // A proven-stable connection dropped - reconnect right away
                                if (!this.reconnectTimer) {
                                    imapClient.log.debug({ msg: 'Requesting reconnection due to unexpected close', type: 'imapClient', account: this.account });
                                    await this.reconnect();
                                }
                            } else {
                                // The connection died soon after it was set up. An
                                // immediate retry against a server that drops
                                // connections right after setup turns into an
                                // unthrottled login loop (the setup itself
                                // "succeeds", so the sync-reset backoffs never
                                // grow), so schedule the reconnect with a growing
                                // delay instead
                                this.scheduleReconnect(this.closeReconnectBackoff, 'Throttling reconnection of a short-lived connection');
                            }
                        }
                    } catch (err) {
                        // This is the only path that re-arms the connection after an unexpected close.
                        // If it throws, nothing else reconnects the account, so it stays offline until
                        // the worker restarts - never demote this below error.
                        imapClient.log.error({ msg: 'Reconnection error', account: this.account, err });
                    }
                } catch (err) {
                    this.logger.error({ msg: 'Failed to process connection close', account: this.account, err });
                } finally {
                    imapClient = null;
                }
            });

            try {
                // Establish connection and perform initial sync
                let connectResponse = await this.connect();
                if (connectResponse === false) {
                    // connect() bailed out - the account was paused or closed
                    // while the connection was being set up. Do not send success
                    // notifications or set up subconnections for a connection
                    // that was never established. NB! a successful connect()
                    // resolves with undefined, so compare strictly
                    this.logger.debug({ msg: 'Skipped post-connection setup', reason: 'connection not established' });

                    // The bailed client never opened a socket, so the 'close'
                    // listener that maintains the connection count will not
                    // fire - drop the tracking entry manually, otherwise a
                    // paused account keeps reporting an active connection
                    // (and holds the dormant client) until the next resume
                    await this.untrackConnection(imapClient);
                    return;
                }

                // Announces the login and clears what the previous attempt left behind
                await this.notifyAuthenticationSuccess(imapConfig.auth.user);

                // Set up subconnections for monitoring multiple folders
                this.setupSubConnections()
                    .then(result => {
                        if (result !== null) {
                            this.logger.info({ msg: 'Set up subconnections', account: this.account, result });
                        }
                    })
                    .catch(err => {
                        this.logger.error({ msg: 'Failed to set up subconnections', account: this.account, err });
                    });
            } catch (err) {
                if (this.paused || this.isClosing || this.isClosed) {
                    // pause()/close() interrupted the connection attempt.
                    // ImapFlow rejects a pending connect() when the client is
                    // closed, so the pause re-checks inside connect() never
                    // run on this path. This is a requested shutdown, not a
                    // connection error: sending a connectError webhook and
                    // overwriting the freshly written 'paused' state here
                    // would misreport a deliberately paused account
                    this.logger.debug({
                        msg: 'Skipped connection error handling',
                        reason: 'connection attempt interrupted by pause or close',
                        paused: this.paused,
                        closing: this.isClosing,
                        closed: this.isClosed,
                        err
                    });
                    return;
                }

                const throttled = await this.holdForThrottling(err);

                // Handle various authentication and connection errors
                if (!throttled && err.oauthError && err.oauthError.status === 'invalid_request') {
                    // access token is invalid, clear it
                    try {
                        await this.accountObject.invalidateAccessToken();
                    } catch (err) {
                        this.logger.error({ msg: 'Failed to invalidate OAuth2 access token', account: this.account, err });
                    }
                }

                let errorResponse = imapResponseText(err);
                if (isRefusedImapLogin(err)) {
                    this.logger.warn({ msg: 'Failed to authenticate', account: this.account, err });
                    await this.notify(false, AUTH_ERROR_NOTIFY, {
                        response: errorResponse,
                        serverResponseCode: err.serverResponseCode
                    });
                    this.state = 'authenticationError';
                } else {
                    this.logger.warn({ msg: 'Failed to connect', account: this.account, err });
                    await this.notify(false, CONNECT_ERROR_NOTIFY, {
                        response: throttled || errorResponse || err.message,
                        serverResponseCode: throttled ? ImapFlowErrorCode.ETHROTTLE : err.serverResponseCode || err.code
                    });
                    this.state = 'connectError';
                }
                throw err;
            }
        } finally {
            // Update state if it changed during connection
            if (this.state !== initialState) {
                // update state
                try {
                    let existingState = await this.redis.hget(this.getAccountKey(), 'state');
                    if (existingState !== this.state) {
                        await this.setStateVal();
                        await emitChangeEvent(this.logger, this.account, 'state', this.state);
                    }
                } catch (err) {
                    // ignore
                }
            }
        }
    }

    /**
     * Initializes the IMAP client and starts the connection
     */
    async init() {
        try {
            // A restart of the worker does not end the hold of a throttled account
            this.throttleHold.resume(remainingUntil(await this.redis.hget(this.getAccountKey(), THROTTLED_UNTIL_FIELD)));
        } catch (err) {
            this.logger.error({ msg: 'Failed to read the throttling hold', account: this.account, err });
        }
        await this.reconnect();
    }

    /**
     * Deletes the account and cleans up all resources
     * This permanently removes all cached data
     */
    async delete() {
        if (this.isClosed || this.isClosing) {
            return;
        }
        this.isClosing = true;

        if (this.imapClient) {
            this.imapClient.context.disabled = true;
            this.imapClient.close();
            if (this.commandClient) {
                this.commandClient.close();
            }
        }

        // Clear all timers
        clearTimeout(this.resyncTimer);
        clearTimeout(this.staleViewTimer);
        clearTimeout(this.completedTimer);
        clearTimeout(this.reconnectTimer);
        // The error handler only schedules a debounced reconnection while
        // this.reconnectTimer is unset, and only the timer callback clears it.
        // A cleared-but-assigned handle would block error-triggered
        // reconnections for the rest of this instance's lifetime (resume()
        // reuses the instance), so drop the reference explicitly
        this.reconnectTimer = null;

        try {
            // Clean up all mailboxes
            for (let [, mailbox] of this.mailboxes) {
                if (mailbox.selected) {
                    await mailbox.onClose();
                }
                await mailbox.clear({ skipNotify: true });
                mailbox = false;
            }

            // Remove mailbox listing from Redis
            await this.redis.del(this.getMailboxListKey());
        } finally {
            this.isClosing = false;
            this.isClosed = true;

            // Tear down subconnections just like close() does, otherwise their IMAP
            // clients keep reconnecting to the now-deleted account. This runs in the
            // finally so a mailbox or Redis error above cannot leave them alive
            // (closeSubconnections is internally guarded and never throws).
            this.closeSubconnections();
        }

        this.logger.info({ msg: 'Deleted account', account: this.account });
    }

    /**
     * Closes the IMAP connection without deleting account data
     * Can be reopened later
     */
    close() {
        if (this.isClosed || this.isClosing) {
            return;
        }
        this.isClosing = true;

        if (this.imapClient) {
            // a close asked for here (pause, shutdown, a move to another worker, a requested
            // reconnect): the close handler must neither reconnect it nor learn from it
            this.imapClient.context.disabled = true;
            this.imapClient.close();
        }

        if (this.commandClient) {
            this.commandClient.close();
        }

        clearTimeout(this.resyncTimer);
        clearTimeout(this.staleViewTimer);
        clearTimeout(this.completedTimer);
        clearTimeout(this.reconnectTimer);
        // See delete() - a stale handle would permanently disable the
        // error-triggered reconnection debounce after pause()/resume()
        this.reconnectTimer = null;

        this.isClosing = false;
        this.isClosed = true;

        this.closeSubconnections();
    }

    /**
     * Checks if the IMAP connection is active and usable
     * @returns {boolean} Connection status
     */
    isConnected() {
        return this.imapClient && this.imapClient.usable && !this.isClosing && !this.isClosed;
    }

    /**
     * Gets the current connection state
     * @returns {string} Current state
     */
    async currentState() {
        if (this.state === 'connected' && !this.isConnected()) {
            this.state = 'disconnected';
        }
        return this.state;
    }

    /**
     * Validates that IMAP connection is available
     * @param {Object} connectionOptions - Connection options
     * @throws {Error} If connection is not available, or the account is held after being throttled
     */
    checkIMAPConnection(connectionOptions) {
        connectionOptions = connectionOptions || {};

        if (!connectionOptions.connectionClient?.usable) {
            // Not for a step of an operation that already runs on a working connection
            this.assertNotThrottled();
        }

        if (
            !this.isConnected() &&
            !connectionOptions.noPool &&
            !connectionOptions.allowSecondary &&
            (!connectionOptions.connectionClient || !connectionOptions.connectionClient.usable)
        ) {
            throw connectionUnavailableError();
        }
    }

    // Mailbox level user methods

    /**
     * Fetch message text from IMAP. Resulting value is a unicode string.
     *
     * @param {string} textId ID of the text content
     * @param {object} [options] Options object
     * @param {number} [options.maxBytes] Size limit in UTF-8 bytes, applied to each text type separately
     * @param {string} [options.contentType] If set then limits output for selected type only
     * @returns {Object} Text object, where key is text type (either 'plain' or 'html') and value is a unicode string
     */
    async getText(textId, options, connectionOptions) {
        options = options || {};
        connectionOptions = connectionOptions || { allowSecondary: true };

        this.checkIMAPConnection(connectionOptions);

        let { message, textParts } = await this.getMessageTextPaths(textId);
        if (!message || !textParts || !textParts.length) {
            return false;
        }

        if (!this.mailboxes.has(normalizePath(message.path))) {
            return false; //?
        }

        let mailbox = this.mailboxes.get(normalizePath(message.path));

        let textType = (options.textType || '').toLowerCase().trim();

        // Process text parts based on requested type
        if (Array.isArray(textParts)) {
            let re = /^\d+(\.\d+)*$/;
            switch (textType) {
                case 'plain':
                    textParts = Array.isArray(textParts[0]) ? textParts[0].filter(entry => re.test(entry)) : false;
                    break;
                case 'html':
                    textParts = Array.isArray(textParts[1]) ? textParts[1].filter(entry => re.test(entry)) : false;
                    break;
                default:
                    textParts = textParts.flatMap(part => part).filter(entry => re.test(entry));
                    break;
            }
        } else {
            textParts = [];
        }

        let result = await mailbox.getText(message, textParts, options, connectionOptions);
        if (!result) {
            // the id was issued for a previous incarnation of the folder
            return false;
        }

        // Filter result based on requested type
        if (textType && textType !== '*') {
            result = {
                [textType]: result[textType] || '',
                hasMore: result.hasMore
            };
        }

        return result;
    }

    /**
     * Retrieves a complete message by ID
     * @param {string} id - Message ID
     * @param {Object} options - Retrieval options
     * @param {Object} connectionOptions - Connection options
     * @returns {Object|false} Message object or false if not found
     */
    async getMessage(id, options, connectionOptions) {
        options = options || {};
        connectionOptions = connectionOptions || { allowSecondary: true };

        this.checkIMAPConnection(connectionOptions);

        let buf = Buffer.from(id, 'base64url');
        let message = await this.unpackUid(buf.subarray(0, 8));
        if (!message) {
            return false;
        }

        if (!this.mailboxes.has(normalizePath(message.path))) {
            return false; //?
        }

        let mailbox = this.mailboxes.get(normalizePath(message.path));

        return await mailbox.getMessage(message, options, connectionOptions);
    }

    /**
     * Updates message flags/labels
     * @param {string} id - Message ID
     * @param {Object} updates - Update operations (e.g., flags to add/remove)
     * @param {Object} connectionOptions - Connection options
     * @returns {Object|false} Update result or false if failed
     */
    async updateMessage(id, updates, connectionOptions) {
        updates = updates || {};
        connectionOptions = connectionOptions || { allowSecondary: true };

        this.checkIMAPConnection(connectionOptions);

        let buf = Buffer.from(id, 'base64url');
        let message = await this.unpackUid(buf.subarray(0, 8));
        if (!message) {
            return false;
        }

        if (!this.mailboxes.has(normalizePath(message.path))) {
            return false; //?
        }

        let mailbox = this.mailboxes.get(normalizePath(message.path));

        return await mailbox.updateMessage(message, updates, connectionOptions);
    }

    /**
     * Updates multiple messages matching search criteria
     * @param {string} path - Mailbox path
     * @param {Object} search - Search criteria
     * @param {Object} updates - Update operations
     * @param {Object} connectionOptions - Connection options
     * @returns {Object|false} Update result or false if failed
     */
    async updateMessages(path, search, updates, connectionOptions) {
        updates = updates || {};
        connectionOptions = connectionOptions || { allowSecondary: true };

        this.checkIMAPConnection(connectionOptions);

        path = await this.resolvePathAlias(path);

        if (!this.mailboxes.has(path)) {
            return false; //?
        }

        let mailbox = this.mailboxes.get(path);

        return await mailbox.updateMessages(search, updates, connectionOptions);
    }

    /**
     * Lists all mailboxes/folders
     * @param {Object} options - Listing options
     * @param {Object} connectionOptions - Connection options
     * @returns {Array} Array of mailbox objects
     */
    async listMailboxes(options, connectionOptions) {
        connectionOptions = connectionOptions || { allowSecondary: true };

        this.checkIMAPConnection(connectionOptions);

        let listing = await this.getCurrentListing(options, connectionOptions);
        this.processNewListingEntries(listing);
        return listing;
    }

    /**
     * Moves a message to another mailbox
     * @param {string} id - Message ID
     * @param {Object} target - Target mailbox info
     * @param {Object} options - Move options
     * @param {Object} connectionOptions - Connection options
     * @returns {Object|false} Move result or false if failed
     */
    async moveMessage(id, target, options, connectionOptions) {
        target = target || {};
        connectionOptions = connectionOptions || { allowSecondary: true };

        this.checkIMAPConnection(connectionOptions);

        let buf = Buffer.from(id, 'base64url');
        let message = await this.unpackUid(buf.subarray(0, 8));

        if (!message) {
            return false;
        }

        if (!this.mailboxes.has(normalizePath(message.path))) {
            return false; //?
        }

        let mailbox = this.mailboxes.get(normalizePath(message.path));
        return await mailbox.moveMessage(message, target, options, connectionOptions);
    }

    /**
     * Moves multiple messages to another mailbox
     * @param {string} source - Source mailbox path
     * @param {Object} search - Search criteria
     * @param {Object} target - Target mailbox info
     * @param {Object} connectionOptions - Connection options
     * @returns {Object|false} Move result or false if failed
     */
    async moveMessages(source, search, target, connectionOptions) {
        target = target || {};
        connectionOptions = connectionOptions || { allowSecondary: true };

        this.checkIMAPConnection(connectionOptions);

        source = await this.resolvePathAlias(source);

        if (!this.mailboxes.has(source)) {
            return false; //?
        }

        let mailbox = this.mailboxes.get(source);

        let res = await mailbox.moveMessages(search, target, connectionOptions);

        // force sync target mailbox to show moved messages
        let targetMailbox = this.mailboxes.get(normalizePath(target.path));
        if (targetMailbox) {
            targetMailbox.sync().catch(err => this.logger.warn({ msg: 'Failed to sync mailbox', path: target.path, err }));
        }

        return res;
    }

    /**
     * Deletes a message
     * @param {string} id - Message ID
     * @param {boolean} force - Force permanent deletion
     * @param {Object} connectionOptions - Connection options
     * @returns {Object|false} Delete result or false if failed
     */
    async deleteMessage(id, force, connectionOptions) {
        connectionOptions = connectionOptions || { allowSecondary: true };

        this.checkIMAPConnection(connectionOptions);

        let buf = Buffer.from(id, 'base64url');
        let message = await this.unpackUid(buf.subarray(0, 8));
        if (!message) {
            return false;
        }

        if (!this.mailboxes.has(normalizePath(message.path))) {
            return false; //?
        }

        let mailbox = this.mailboxes.get(normalizePath(message.path));

        return await mailbox.deleteMessage(message, force, connectionOptions);
    }

    /**
     * Deletes multiple messages matching search criteria
     * @param {string} path - Mailbox path
     * @param {Object} search - Search criteria
     * @param {boolean} force - Force permanent deletion
     * @param {Object} connectionOptions - Connection options
     * @returns {Object|false} Delete result or false if failed
     */
    async deleteMessages(path, search, force, connectionOptions) {
        connectionOptions = connectionOptions || { allowSecondary: true };

        this.checkIMAPConnection(connectionOptions);

        path = await this.resolvePathAlias(path);

        if (!this.mailboxes.has(path)) {
            return false; //?
        }

        let mailbox = this.mailboxes.get(path);
        let res = await mailbox.deleteMessages(search, force, connectionOptions);

        // force sync target mailbox if messages were moved to trash
        if (res && res.moved && res.moved.destination) {
            let targetMailbox = this.mailboxes.get(normalizePath(res.moved.destination));
            if (targetMailbox) {
                targetMailbox.sync().catch(err => this.logger.warn({ msg: 'Failed to sync mailbox', path: res && res.moved && res.moved.destination, err }));
            }
        }

        return res;
    }

    /**
     * Downloads an attachment from IMAP as a binary stream
     *
     * @param {string} attachmentId ID of the attachment
     * @param {object} [options] Options object
     * @param {number} [options.maxLength] If set then limits output stream to specified bytes
     * @returns {Boolean|Stream} Attachment stream or `false` if not found
     */
    async getAttachment(attachmentId, options, connectionOptions) {
        options = Object.assign(
            {
                chunkSize: DOWNLOAD_CHUNK_SIZE
            },
            options || {}
        );
        connectionOptions = connectionOptions || { allowSecondary: true };

        this.checkIMAPConnection(connectionOptions);

        // Unpack attachment ID to get message location and part number
        let buf = Buffer.from(attachmentId, 'base64url');
        let id = buf.subarray(0, 8);
        let part = buf.subarray(8).toString();

        let message = await this.unpackUid(id);
        if (!message) {
            return false;
        }

        if (!this.mailboxes.has(normalizePath(message.path))) {
            return false; //?
        }

        let mailbox = this.mailboxes.get(normalizePath(message.path));

        return mailbox.getAttachment(message, part, options, connectionOptions);
    }

    /**
     * Downloads attachment content as a buffer
     * @param {string} attachmentId - Attachment ID
     * @param {Object} options - Download options
     * @param {Object} connectionOptions - Connection options
     * @returns {Buffer|false} Attachment content or false if not found
     */
    async getAttachmentContent(attachmentId, options, connectionOptions) {
        let stream = await this.getAttachment(attachmentId, options, connectionOptions);
        if (!stream) {
            return false;
        }

        return new Promise((resolve, reject) => {
            let chunks = [];
            let chunklen = 0;
            stream.on('error', reject);
            stream.on('readable', () => {
                let chunk;
                while ((chunk = stream.read()) !== null) {
                    chunks.push(chunk);
                    chunklen += chunk.length;
                }
            });
            stream.on('end', () => resolve(Buffer.concat(chunks, chunklen)));
        });
    }

    /**
     * Downloads raw message from IMAP as a binary stream
     *
     * @param {string} id ID of the message
     * @param {object} [options] Options object
     * @param {number} [options.maxLength] If set then limits output stream to specified bytes
     * @returns {Boolean|Stream} Attachment stream or `false` if not found
     */
    async getRawMessage(id, options, connectionOptions) {
        options = Object.assign(
            {
                chunkSize: DOWNLOAD_CHUNK_SIZE
            },
            options || {}
        );
        connectionOptions = connectionOptions || { allowSecondary: true };

        this.checkIMAPConnection(connectionOptions);

        let buf = Buffer.from(id, 'base64url');
        let message = await this.unpackUid(buf.subarray(0, 8));
        if (!message) {
            return false;
        }

        if (!this.mailboxes.has(normalizePath(message.path))) {
            return false; //?
        }

        let mailbox = this.mailboxes.get(normalizePath(message.path));

        // Use false as part to get the entire message
        return mailbox.getAttachment(message, false, options, connectionOptions);
    }

    /**
     * Resolves a stored draft message for sending
     * Verifies that the message is a draft and downloads its raw content
     * @param {string} id - API message id of the draft
     * @param {Object} connectionOptions - Connection options
     * @returns {Object} { raw: Buffer, draft: { message } }
     */
    async resolveDraftForSubmit(id, connectionOptions) {
        connectionOptions = connectionOptions || { allowSecondary: true };

        this.checkIMAPConnection(connectionOptions);

        let buf = Buffer.from(id, 'base64url');
        let message = await this.unpackUid(buf.subarray(0, 8));
        if (!message) {
            let err = new Error('Requested message was not found');
            err.code = 'MessageNotFound';
            err.statusCode = 404;
            throw err;
        }

        // The message counts as a draft when it is stored in the Drafts folder or carries
        // the \Draft flag (covers accounts that keep drafts in a non-special-use folder)
        const inDraftsFolder = this.mailboxes.get(normalizePath(message.path))?.listingEntry?.specialUse === '\\Drafts';
        if (!inDraftsFolder) {
            // fetch flags only - nothing else from the message is needed for the check
            let messageData = await this.getMessage(id, { fields: { uid: true, flags: true } }, connectionOptions);
            if (!messageData) {
                let err = new Error('Requested message was not found');
                err.code = 'MessageNotFound';
                err.statusCode = 404;
                throw err;
            }

            if (!(messageData.flags || []).includes('\\Draft')) {
                let err = new Error('Requested message is not a draft');
                err.code = 'MessageNotDraft';
                err.statusCode = 400;
                throw err;
            }
        }

        let rawStream = await this.getRawMessage(id, {}, connectionOptions);
        if (!rawStream) {
            let err = new Error('Requested message was not found');
            err.code = 'MessageNotFound';
            err.statusCode = 404;
            throw err;
        }

        let raw = await download(rawStream);

        return { raw, draft: { message: id } };
    }

    /**
     * Lists messages in a mailbox with pagination and search
     * @param {Object} options - Listing options including path, search criteria, pagination
     * @param {Object} connectionOptions - Connection options
     * @returns {Object|false} Message listing or false if failed
     */
    async listMessages(options, connectionOptions) {
        options = options || {};
        connectionOptions = connectionOptions || { allowSecondary: true };

        this.checkIMAPConnection(connectionOptions);

        // Handle special-use folder aliases
        let path = await this.resolvePathAlias(options.path);

        if (!this.mailboxes.has(path)) {
            if (samePath(path, '\\All')) {
                // The alias did not resolve: this server has no All Mail folder, so the account has
                // no whole-account view at all, which is a different answer from an unknown folder
                let err = new Error('This account has no All Mail folder, so it cannot be listed or searched as a whole. Read one folder at a time');
                err.code = 'AllMailNotAvailable';
                err.statusCode = 404;
                throw err;
            }
            return false;
        }

        let mailbox = this.mailboxes.get(path);

        let listing = await mailbox.listMessages(options, connectionOptions);
        return listing;
    }

    /**
     * Deletes a mailbox/folder
     * @param {string} path - Mailbox path to delete
     * @param {Object} connectionOptions - Connection options
     * @returns {Object} Delete result
     */
    async deleteMailbox(path, connectionOptions) {
        connectionOptions = connectionOptions || { allowSecondary: true };

        this.checkIMAPConnection(connectionOptions);

        const connectionClient = await this.getImapConnection(connectionOptions, 'deleteMailbox');

        let result = {
            path,
            deleted: false // set to true if mailbox is actually deleted
        };

        // A refused SELECT or DELETE is reported the way createMailbox()/renameMailbox() report
        // theirs. Swallowing it returned deleted:false and still cleared the local index below,
        // which emitted mailboxDeleted for a folder that was still there and then re-synced it
        // from scratch once the listing found it again
        let mapDeleteError = err => {
            if (err.mailboxMissing) {
                return this.unknownPathError(path);
            }
            if (err.serverResponseCode || err.responseStatus === 'NO') {
                let error = new Error('Delete failed');
                error.info = {
                    response: err.response && typeof err.response === 'string' && err.response.replace(/^[^\s]*\s*/, '')
                };
                error.code = err.serverResponseCode || 'DeleteFailed';
                error.statusCode = 400;
                return error;
            }
            return err;
        };

        // Acquire lock to prevent concurrent operations on the mailbox
        let lock;
        try {
            lock = await connectionClient.getMailboxLock(path, { description: `Delete mailbox ${path}` });
        } catch (err) {
            this.logger.debug({ msg: 'Mailbox select error', path, err });
            throw mapDeleteError(err);
        }

        try {
            await connectionClient.mailboxClose();
            try {
                await connectionClient.mailboxDelete(path);
                result.deleted = true;
            } catch (err) {
                throw mapDeleteError(err);
            }
        } finally {
            lock.release();
            // mailboxClose() leaves the connection with no mailbox selected, and ImapFlow can
            // only re-arm IDLE for a mailbox it is in - so on the primary this is what puts the
            // account back to watching for new mail. The lock here is ImapFlow's own rather
            // than Mailbox.getMailboxLock(), which is the one that clears completedTimer, so
            // nothing else on this path would report the task.
            this.onTaskCompleted(connectionClient);
        }

        // Clean up local cache, now that the folder is gone from the server
        if (this.mailboxes.has(normalizePath(path))) {
            let mailbox = this.mailboxes.get(normalizePath(path));
            await mailbox.clear();
        }

        return result;
    }

    /**
     * Refreshes mailbox listing after account configuration changes
     */
    runPostListing() {
        this.refreshAndProcessListing().catch(err => {
            this.logger.warn({ msg: 'Failed to refresh folder listing', err });
        });
    }

    /**
     * Gets IMAP quota information
     * @param {Object} connectionOptions - Connection options
     * @returns {Object|false} Quota info or false if not supported
     */
    async getQuota(connectionOptions) {
        connectionOptions = connectionOptions || { allowSecondary: true };

        this.checkIMAPConnection(connectionOptions);

        const connectionClient = await this.getImapConnection(connectionOptions, 'getQuota');

        try {
            let result = await connectionClient.getQuota();
            return (result && result.storage) || false;
        } catch (err) {
            if (err.serverResponseCode) {
                let error = new Error('Quota request failed');
                error.info = {
                    response: err.response && typeof err.response === 'string' && err.response.replace(/^[^\s]*\s*/, '')
                };
                error.code = err.serverResponseCode;
                error.statusCode = 400;
                throw error;
            } else if (err.responseStatus === 'NO') {
                return false;
            } else {
                throw err;
            }
        }
    }

    /**
     * Creates a new mailbox/folder
     * @param {string} path - Mailbox path to create
     * @param {Object} connectionOptions - Connection options
     * @returns {Object} Create result
     */
    async createMailbox(path, connectionOptions) {
        connectionOptions = connectionOptions || { allowSecondary: true };

        this.checkIMAPConnection(connectionOptions);

        const connectionClient = await this.getImapConnection(connectionOptions, 'createMailbox');

        try {
            let result = await connectionClient.mailboxCreate(path);
            if (result) {
                result.created = !!result.created;
            }

            // Refresh listing to include new mailbox
            setImmediate(() => this.runPostListing());

            return result;
        } catch (err) {
            if (err.serverResponseCode) {
                let error = new Error('Create failed');
                error.info = {
                    response: err.response && typeof err.response === 'string' && err.response.replace(/^[^\s]*\s*/, '')
                };
                error.code = err.serverResponseCode;
                error.statusCode = 400;
                throw error;
            } else if (err.responseStatus === 'NO') {
                return {
                    path: [].concat(path || []).join('/'),
                    created: false
                };
            } else {
                throw err;
            }
        }
    }

    /**
     * Modifies a mailbox (rename and/or change subscription status)
     * @param {string} path - Current mailbox path
     * @param {string|Array<string>} newPath - New mailbox path (optional)
     * @param {boolean} subscribed - Subscription status (optional)
     * @param {Object} connectionOptions - Connection options
     * @returns {Object} Modify result
     */
    async modifyMailbox(path, newPath, subscribed, connectionOptions) {
        connectionOptions = connectionOptions || { allowSecondary: true };

        this.checkIMAPConnection(connectionOptions);

        const connectionClient = await this.getImapConnection(connectionOptions, 'modifyMailbox');

        let result = {};

        // Handle rename if newPath is provided and different from path
        if (newPath) {
            let normalizedNewPath = [].concat(newPath || []).join('/');
            let normalizedPath = [].concat(path || []).join('/');

            if (normalizedNewPath !== normalizedPath) {
                // Acquire lock to prevent concurrent operations on the mailbox. ImapFlow's RENAME
                // first CLOSEs the mailbox when it is the selected one, which leaves the connection
                // with no mailbox selected - the same deselection deleteMailbox() goes through - so
                // the lock/onTaskCompleted pair below is what re-arms IDLE on the primary
                // connection afterwards. Without it a rename of the watched mailbox left the
                // account deaf to new mail until the next resync.
                let lock;
                try {
                    lock = await connectionClient.getMailboxLock(path, { description: `Rename mailbox ${path}` });
                } catch (err) {
                    this.logger.debug({ msg: 'Mailbox select error', path, err });
                }

                try {
                    let renameResult = await connectionClient.mailboxRename(path, newPath);
                    if (renameResult) {
                        result.path = renameResult.path;
                        result.newPath = renameResult.newPath;
                        result.renamed = !!renameResult.newPath;
                        path = renameResult.newPath;

                        // Subscribe to renamed mailbox if not explicitly managing subscription
                        if (subscribed === undefined) {
                            try {
                                await connectionClient.mailboxSubscribe(renameResult.newPath);
                            } catch (err) {
                                this.logger.debug({ msg: 'Failed to subscribe mailbox', path: renameResult.newPath, err });
                            }
                        }
                    }
                } catch (err) {
                    if (err.serverResponseCode && err.serverResponseCode !== 'ALREADYEXISTS') {
                        let error = new Error('Rename failed');
                        error.info = {
                            response: err.response
                        };
                        error.code = err.serverResponseCode;
                        error.statusCode = 400;
                        throw error;
                    } else if (err.responseStatus === 'NO') {
                        let error = new Error('Can not rename mailbox');
                        error.info = {
                            response: err.response && typeof err.response === 'string' && err.response.replace(/^[^\s]*\s*/, '')
                        };
                        error.code = err.serverResponseCode || 'RenameFailed';
                        error.statusCode = 400;
                        throw error;
                    } else {
                        throw err;
                    }
                } finally {
                    if (lock) {
                        lock.release();
                    }
                    // See deleteMailbox(): the RENAME may have left the connection with no mailbox
                    // selected, and on the primary this is what schedules the re-select that puts
                    // the account back to watching for new mail
                    this.onTaskCompleted(connectionClient);
                }
            } else {
                result.path = normalizedPath;
                result.renamed = false;
            }
        } else {
            result.path = [].concat(path || []).join('/');
        }

        // Handle subscription change if explicitly specified
        if (subscribed !== undefined) {
            try {
                if (subscribed) {
                    await connectionClient.mailboxSubscribe(path);
                } else {
                    await connectionClient.mailboxUnsubscribe(path);
                }
                result.subscribed = subscribed;
            } catch (err) {
                this.logger.debug({ msg: 'Failed to change subscription status', path, subscribed, err });
            }
        }

        // Refresh listing to update mailbox paths
        setImmediate(() => this.runPostListing());

        return result;
    }

    /**
     * Gets a mailbox by its special-use flag
     * @param {string} specialUse - Special-use flag (e.g., '\\Sent', '\\Drafts')
     * @returns {Object|undefined} Mailbox info if found
     */
    async getSpecialUseMailbox(specialUse) {
        let storedListing = await this.redis.hgetallBuffer(this.getMailboxListKey());
        return decodeStoredListing(storedListing).entries.find(entry => entry.specialUse === specialUse);
    }

    /**
     * Resolves a special-use folder alias (e.g. "\Sent") to the real mailbox path.
     * Returns the normalized input path unchanged if it is not an alias or if no
     * mailbox with the requested special-use flag exists.
     * @param {string} path - Mailbox path or special-use alias
     * @returns {string} Normalized mailbox path
     */
    async resolvePathAlias(path) {
        path = normalizePath(path);

        if (['\\Junk', '\\Sent', '\\Trash', '\\Inbox', '\\Drafts', '\\All'].includes(path)) {
            let resolved = await this.getSpecialUseMailbox(path);
            if (resolved) {
                path = normalizePath(resolved.path);
            }
        }

        return path;
    }

    /**
     * Uploads a message to a mailbox
     * @param {Object} data - Message data including path, flags, content
     * @param {Object} connectionOptions - Connection options
     * @returns {Object} Upload result with message ID
     */
    async uploadMessage(data, connectionOptions) {
        connectionOptions = connectionOptions || { allowSecondary: true };

        this.checkIMAPConnection(connectionOptions);

        const connectionClient = await this.getImapConnection(connectionOptions, 'uploadMessage');

        // Prepare raw message for upload
        let { raw, messageId, referencedMessage } = await this.prepareRawMessage(data, null, { connectionClient });

        // Upload message to selected folder
        try {
            let response = {};

            let uploadResponse = await connectionClient.append(data.path, raw, data.flags, data.internalDate);

            // Return to IDLE if using primary connection
            this.resumeIdle(connectionClient);

            // Pack response data. ImapFlow's append() returns `destination` as the
            // append target and `path` as the currently selected mailbox (often the
            // idling INBOX), so prefer `destination` when building the response path
            // and message id. Otherwise uploads to a non-selected folder would report
            // an id that points at the selected mailbox and fails to resolve.
            let destinationPath = uploadResponse.destination || uploadResponse.path || data.path;

            if (uploadResponse.uid) {
                response.id = await this.packUid(destinationPath, uploadResponse.uid, null, uploadResponse.uidValidity);
            }

            response.path = destinationPath;

            if (uploadResponse.uid) {
                response.uid = uploadResponse.uid;
            }

            if (validUidValidity(uploadResponse.uidValidity)) {
                response.uidValidity = uploadResponse.uidValidity.toString();
            }

            if (uploadResponse.seq) {
                response.seq = uploadResponse.seq;
            }

            if (messageId) {
                response.messageId = messageId;
            }

            // Include reference information if provided
            if (data.reference && data.reference.message) {
                response.reference = {
                    message: data.reference.message,
                    success: referencedMessage ? true : false
                };

                if (!referencedMessage) {
                    response.reference.error = 'Referenced message was not found';
                }
            }

            return response;
        } catch (err) {
            // An APPEND to a missing folder is refused with TRYCREATE; mailboxMissing is only set by a SELECT
            if (err.mailboxMissing || err.serverResponseCode === 'TRYCREATE') {
                // this mailbox is missing, refresh listing
                try {
                    let listing = await this.getCurrentListing(false, { connectionClient });
                    this.processNewListingEntries(listing);
                } catch (E) {
                    this.logger.error({ msg: 'Failed to refresh listing after missing mailbox', err: E });
                }

                // The API clients answer an unknown target folder with a 404 as well
                throw this.unknownPathError(data.path);
            }

            err.code = 'UploadFail';
            err.statusCode = 502;
            throw err;
        }
    }

    /**
     * Handles EXPUNGE and VANISHED notifications in order
     * @param {Object} payload - Expunge event data
     */
    async expungeHandler(payload) {
        try {
            let mailbox = this.resolveEventMailbox(payload);
            if (!mailbox) {
                return;
            }
            await mailbox.onExpunge(payload);
        } catch (err) {
            this.logger.error({ msg: 'Failed to process EXPUNGE notification', path: payload?.path, err });
        }
    }

    /**
     * Sets up subconnections for monitoring multiple folders simultaneously
     * @returns {number|null} Number of subconnections created
     */
    async setupSubConnections() {
        if (this._settingUpSubConnections) {
            // A reconciliation run is already in flight (it can take a while -
            // each created subconnection dials out during init). Overlapping
            // runs would race the shared subconnections array, so defer this
            // request: the active run picks it up and executes one more pass
            // with the then-current state
            this._rerunSubConnections = true;
            return null;
        }
        this._settingUpSubConnections = true;
        try {
            let result = await this.processSubConnections();
            while (this._rerunSubConnections) {
                // A request arrived while the run above was in flight - the
                // config or listing may have changed since that run captured
                // its state, so reconcile once more instead of dropping it
                this._rerunSubConnections = false;
                result = await this.processSubConnections();
            }
            return result;
        } finally {
            this._settingUpSubConnections = false;
            this._rerunSubConnections = false;
        }
    }

    /**
     * Reconciles the tracked subconnections against the account configuration
     * and the current folder listing. Internal worker for
     * setupSubConnections(), which holds the single-flight latch - never call
     * this directly
     * @returns {number|null} Number of tracked subconnections
     */
    async processSubConnections() {
        const accountData = await this.accountObject.loadAccountData();

        if (!accountData.subconnections?.length && !this.subconnections.length) {
            // Nothing to do here
            return null;
        }

        const mailboxes = [];

        const commandClientBefore = this.commandClient;
        const listing = await this.getCurrentListing(false, { allowSecondary: true });
        this.processNewListingEntries(listing);
        // Only a command client the listing call itself created is ours to close afterwards. One
        // that existed before is shared with API requests routed to it while the account is
        // syncing, and closing it would cut a concurrent download short
        const commandClientForListing = this.commandClient !== commandClientBefore ? this.commandClient : null;

        // Process each configured subconnection
        for (const path of accountData.subconnections || []) {
            const entry = listing.find(entry => matchesListingEntry(path, entry));

            if (!entry) {
                // Mailbox not found - mark as disabled. mailboxMissing is the
                // machine-readable marker consumed by the revival trigger in
                // syncMailboxes(); the disabledReason text is display copy
                mailboxes.push({
                    path,
                    disabled: true,
                    state: 'disabled',
                    disabledReason: 'Mailbox folder not found',
                    mailboxMissing: true
                });
                continue;
            }

            const accountPaths = accountPathList(accountData);

            // Check if already covered by primary connection
            if (samePath(accountPaths[0], entry.path)) {
                mailboxes.push({
                    path: entry.path,
                    disabled: true,
                    state: 'disabled',
                    disabledReason: 'Covered by the primary connection'
                });
                continue;
            }

            // Gmail-specific checks
            if (this.isGmail && accountPaths.includes('*') && !['\\Trash', '\\Junk'].includes(entry.specialUse)) {
                // no need to check this folder, as \All already covers it
                this.logger.info({ msg: 'Skip subconnection', path, reason: 'Covered by the All Mail folder' });
                mailboxes.push({
                    path: entry.path,
                    disabled: true,
                    state: 'disabled',
                    disabledReason: 'Covered by the "All Mail" folder'
                });
                continue;
            }

            // Non-Gmail checks
            if (!this.isGmail && accountPaths.includes('*') && entry.specialUse === '\\Inbox') {
                // already the default
                this.logger.info({ msg: 'Skip subconnection', path, reason: 'Trying to use the default folder' });
                mailboxes.push({
                    path: entry.path,
                    disabled: true,
                    state: 'disabled',
                    disabledReason: 'Can not use the default folder'
                });
                continue;
            }

            mailboxes.push(entry);
        }

        // remove unneeded subconnections
        for (let i = this.subconnections.length - 1; i >= 0; i--) {
            let subconnection = this.subconnections[i];
            const mailbox = mailboxes.find(mailbox => samePath(mailbox.path, subconnection.path));

            if (mailbox && !mailbox.disabled === !subconnection.disabled) {
                // Still listed with the same active/disabled status - keep it
                continue;
            }

            // Not listed anymore, or flipped between active and disabled (e.g.
            // the monitored folder was deleted or re-created). Drop the entry -
            // the create loop below adds the replacement where needed
            this.subconnections.splice(i, 1);
            this.closeSubconnection(subconnection);
        }

        // create missing subconnections
        for (const mailbox of mailboxes) {
            if (this.subconnections.find(subconnection => samePath(mailbox.path, subconnection.path))) {
                // already exists
                continue;
            }

            if (mailbox.disabled) {
                this.subconnections.push(mailbox);
                continue;
            }

            // create new subconnection
            const subconnection = new Subconnection({
                parent: this,
                account: this.account,
                mailbox,
                logger: this.logger.child({
                    cid: `${this.cid}:s:${this.connectionCount++}`,
                    channel: 'subconnection',
                    subconnection: mailbox.path
                })
            });
            this.subconnections.push(subconnection);

            // Handle change notifications from subconnection
            subconnection.on('changes', path => {
                let mailbox;

                if (this.mailboxes.has(normalizePath(path))) {
                    mailbox = this.mailboxes.get(normalizePath(path));
                    try {
                        mailbox
                            .sync()
                            .then(() => this.ensureMainMailbox())
                            .catch(err => {
                                this.logger.error({ msg: 'Failed to sync mailbox', path, err });
                            });
                    } catch (err) {
                        this.logger.error({ msg: 'Failed to sync mailbox', path, err });
                    }
                }
            });

            await subconnection.init();
        }

        // Close the command client if it is still the same instance we captured above
        if (commandClientForListing && this.commandClient === commandClientForListing) {
            this.commandClient.close();
            this.commandClient = null;
        }

        return this.subconnections.length;
    }

    /**
     * Cleans up a single tracked subconnection entry. Disabled entries can be
     * placeholder objects without a close method, while a disabled live
     * instance still needs its listeners removed and its connection closed
     * @param {Subconnection|Object} subconnection - Live instance or placeholder
     */
    closeSubconnection(subconnection) {
        if (typeof subconnection.close !== 'function') {
            return;
        }
        try {
            subconnection.removeAllListeners();
            subconnection.close();
        } catch (err) {
            this.logger.error({ msg: 'Failed to close subconnection', path: subconnection.path, err });
        }
    }

    /**
     * Closes all subconnections
     */
    closeSubconnections() {
        const subconnections = [...this.subconnections];
        this.subconnections = [];

        for (let subconnection of subconnections) {
            this.closeSubconnection(subconnection);
        }
    }

    /**
     * Pauses the IMAP connection
     * @returns {boolean} Success status
     */
    async pause() {
        if (this.paused) {
            return false;
        }
        this.paused = true;
        this.logger.info({ msg: 'Closing connection', action: 'pause' });
        this.close();

        this.state = 'paused';
        await this.setStateVal();
        await emitChangeEvent(this.logger, this.account, 'state', this.state);
    }

    /**
     * Resumes a paused IMAP connection
     * @returns {boolean} Success status
     */
    async resume() {
        if (!this.paused) {
            return false;
        }
        this.paused = false;
        if (this.isClosed) {
            this.isClosed = false;
        }

        this.logger.info({ msg: 'Creating connection', action: 'resume' });
        // do not wait
        this.init().catch(err => this.logger.error({ msg: 'Resuming failed', action: 'resume', err }));
    }

    /**
     * Lists email signatures (Gmail only via API)
     * @returns {Object} Signatures list with support status
     */
    async listSignatures() {
        const emptyResponse = { signatures: [], signaturesSupported: false };
        let accountData = await this.accountObject.loadAccountData();

        if (!accountData.oauth2?.provider) {
            // Not an OAuth2 account
            return emptyResponse;
        }

        if (accountData?._app?.provider && !['gmail'].includes(accountData?._app?.provider)) {
            // Signatures not supported for this provider
            return emptyResponse;
        }

        const { accessToken, oauth2App } = await this.loadOAuth2AccountCredentials(accountData, this, 'api');

        if (oauth2App && !this.oAuth2Client) {
            this.oAuth2Client = await oauth2Apps.getClient(accountData.oauth2.provider, {
                logger: this.logger,
                logRaw: this.options.logRaw,
                route: await this.accountObject.getHttpRoute(accountData)
            });
        }

        if (!oauth2App || !this.oAuth2Client) {
            return emptyResponse;
        }

        switch (oauth2App.provider) {
            case 'gmail': {
                // Fetch Gmail signatures via API
                const signatureListRes = await this.oAuth2Client.request(accessToken, `${GMAIL_API_BASE}/gmail/v1/users/me/settings/sendAs`, 'get');

                let signatures = signatureListRes?.sendAs
                    ?.map(entry => ({ address: entry.sendAsEmail, signature: entry.signature }))
                    .filter(entry => entry.signature);

                return { signatures, signaturesSupported: true };
            }
        }

        return emptyResponse;
    }
}

module.exports = { IMAPClient };
