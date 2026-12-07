'use strict';

const { redis } = require('../../db');
const { REDIS_PREFIX } = require('../../consts');
const { isTransientNetworkError } = require('../../network-errors');
const logger = require('../../logger').child({
    component: 'google-subscriber'
});
const { oauth2Apps } = require('../../oauth2-apps');

const { normalizeHashKeys } = require('../../tools');

// Recovery attempts made back to back (paced only by the loop's own backoff). Past this the next
// attempt waits RECOVERY_BACKOFF_STEP per extra attempt, up to RECOVERY_BACKOFF_MAX: an operator
// who fixes the IAM permissions after the fifth failure used to get nothing until a restart
const RECOVERY_FAST_ATTEMPTS = 5;
const RECOVERY_BACKOFF_STEP = 10 * 60 * 1000;
const RECOVERY_BACKOFF_MAX = 4 * 60 * 60 * 1000;

class PubSubInstance {
    constructor(parent, opts) {
        this.parent = parent;
        this.opts = opts || {};
        this.app = opts.app;

        this.stopped = false;
        this._loopTimer = null;
        this._immediateHandle = null;
        this._abortController = null;
        // Initialize to true so the first successful pull clears any stale
        // pubSubFlag left in Redis by a previously crashed process
        this._hadPubSubFlag = true;
        // Track whether we have already reported an error this session
        // (separate from _hadPubSubFlag which tracks stale flag clearing)
        this._pubSubFlagSetThisSession = false;
        this._lastLoopError = null;
        this._consecutiveErrors = 0;
        this._recoveryAttempts = 0;
        this._nextRecoveryAt = 0;

        this.checkSchemaVersions()
            .catch(err => {
                logger.error({ msg: 'Failed to process schema versions', app: this.app, err });
            })
            .finally(() => {
                if (!this.stopped) {
                    this.startLoop();
                }
            });
    }

    getPubsubAppKey() {
        return `${REDIS_PREFIX}oapp:pub:${this.app}`;
    }

    startLoop() {
        if (this.stopped) {
            return;
        }
        this.run()
            .then(messageCount => {
                if (this.stopped) {
                    return;
                }
                this._lastLoopError = null;
                this._consecutiveErrors = 0;
                this._recoveryAttempts = 0;
                this._nextRecoveryAt = 0;
                if (messageCount > 0) {
                    this._immediateHandle = setImmediate(() => this.startLoop());
                } else {
                    // Add a small delay when no messages were received to prevent
                    // tight loops if Google returns empty responses immediately
                    this._loopTimer = setTimeout(() => this.startLoop(), 1000);
                }
            })
            .catch(err => {
                if (this.stopped || err.name === 'AbortError') {
                    return;
                }
                let errKey = [err.message, err.code, err.statusCode].filter(val => val).join('|');
                if (this._lastLoopError !== errKey) {
                    if (err.eeLogged) {
                        // already logged with full context where it happened; keep only a trace of the loop retry
                        logger.debug({ msg: 'Failed to process subscription loop', app: this.app, err });
                    } else {
                        logger.error({ msg: 'Failed to process subscription loop', app: this.app, err });
                    }
                    this._lastLoopError = errKey;

                    this._setPubSubFlag({
                        message: 'Failed to process subscription loop',
                        description: [err.message, err.reason, err.code].filter(val => val).join('; ')
                    }).catch(() => {});
                }
                this._consecutiveErrors++;
                let retryDelay = err.retryDelay || this._backoffMs(this._consecutiveErrors);
                this._loopTimer = setTimeout(() => this.startLoop(), retryDelay);
            });
    }

    async checkSchemaVersions() {
        let subscriberApps = await redis.smembers(this.getPubsubAppKey());
        let currentSchemaId = 3;
        for (let subscriberApp of subscriberApps) {
            if (this.stopped) return;
            let schemaVersion = Number(await redis.hget(`${REDIS_PREFIX}oapp:h:${subscriberApp}`, '__schemaVersion')) || 0;
            if (schemaVersion < currentSchemaId) {
                // migrate
                try {
                    let normalizationResults = await normalizeHashKeys(redis, `${REDIS_PREFIX}oapp:h:${subscriberApp}`, {
                        batchSize: 50, // Process 50 operations at a time
                        scanCount: 200 // Scan 200 fields per iteration
                    });
                    // normalization passed
                    await redis.hset(`${REDIS_PREFIX}oapp:h:${subscriberApp}`, '__schemaVersion', currentSchemaId.toString(10));

                    logger.info({ msg: 'Normalized hash keys', app: subscriberApp, schemaVersion, currentSchemaId, normalizationResults });
                } catch (err) {
                    logger.error({ msg: 'Failed to normalize hash keys', app: subscriberApp, schemaVersion, currentSchemaId, err });
                }
            }
        }
    }

    async processPulledMessage(messageId, data) {
        logger.debug({ msg: 'Processing subscription message', app: this.app, messageId, data });

        let payload;
        try {
            payload = JSON.parse(data);
        } catch (err) {
            logger.error({
                msg: 'Failed to process subscription message',
                app: this.app,
                messageId,
                dataLength: (data || '').length,
                dataPreview: (data || '').toString().slice(0, 256),
                err
            });
            return;
        }

        if (!payload?.emailAddress || !payload?.historyId) {
            logger.warn({
                msg: 'Ignoring Pub/Sub message with missing required fields',
                app: this.app,
                messageId,
                hasPayload: !!payload,
                hasEmailAddress: !!payload?.emailAddress,
                hasHistoryId: !!payload?.historyId
            });
            return;
        }

        let subscriberApps = await redis.smembers(this.getPubsubAppKey());
        let accountIds = new Set();
        for (let subscriberApp of subscriberApps) {
            let accountId = await redis.hget(`${REDIS_PREFIX}oapp:h:${subscriberApp}`, payload.emailAddress.toLowerCase());
            if (accountId) {
                accountIds.add(accountId);
            }
        }

        if (!accountIds.size) {
            logger.debug({ msg: 'No account matched for Pub/Sub notification', app: this.app, subscriberApps, messageId, emailAddress: payload.emailAddress });
            return;
        }

        await this.parent.call({ cmd: 'externalNotify', accounts: [...accountIds], historyId: Number(payload.historyId) || null });
    }

    async run() {
        // check if app still exists
        let appExists = await redis.sismember(this.parent.getSubscribersKey(), this.app);
        if (!appExists) {
            logger.info({ msg: 'App data not found anymore, removing subscription instance', app: this.app });
            this.stopped = true;
            this.parent.remove(this.app);
            return;
        }

        if (!(await this.ensureSubscriptionConfigured())) {
            return; // re-enter pull loop via startLoop
        }

        let accessToken = await this.getAccessToken();
        if (this.stopped) {
            // Replaced or removed while the token was fetched: remove() found no pull to abort,
            // and a pull started now would take messages this stopped instance then drops
            // unacknowledged, which Pub/Sub holds back until their ack deadline (30 s) passes
            return;
        }
        if (!accessToken) {
            // not logged here: the thrown error is logged by the startLoop catch
            throw new Error('Failed to retrieve access token');
        }

        let pullUrl = `https://pubsub.googleapis.com/v1/${this.appData.pubSubSubscription}:pull`;
        let acknowledgeUrl = `https://pubsub.googleapis.com/v1/${this.appData.pubSubSubscription}:acknowledge`;

        try {
            let pullStartTime = Date.now();

            let pullRes = await this.pullMessages(accessToken, pullUrl);
            if (this.stopped) {
                return;
            }

            let reqTime = Date.now() - pullStartTime;

            logger.debug({
                msg: 'Pulled subscription messages',
                app: this.app,
                messages: pullRes?.receivedMessages?.length || 0,
                reqTime
            });

            let ackIds = await this.processPulledBatch(pullRes);
            if (!ackIds) {
                // stopped while processing
                return;
            }

            // Batch ACK all successfully processed messages
            if (ackIds.length > 0) {
                await this.ackMessages(ackIds, accessToken, acknowledgeUrl, pullStartTime);
            }

            if (this._hadPubSubFlag) {
                try {
                    await oauth2Apps.setMeta(this.app, { pubSubFlag: null });
                    this._hadPubSubFlag = false;
                } catch (metaErr) {
                    logger.error({ msg: 'Failed to clear pubSubFlag after successful pull', app: this.app, err: metaErr });
                }
            }

            return ackIds.length;
        } catch (err) {
            return await this.handlePullError(err);
        }
    }

    /**
     * Checks the app has a subscription to pull from, using the cached app data first and a fresh
     * read to confirm a missing one, and runs a recovery attempt when it is really missing
     * @returns {Promise<boolean>} False when there was nothing to pull from
     */
    async ensureSubscriptionConfigured() {
        await this.getApp();
        if (this.appData.pubSubSubscription) {
            return true;
        }

        // Force refresh to confirm subscription is really missing
        await this.getApp(true);
        if (this.appData.pubSubSubscription) {
            return true;
        }

        await this.attemptRecovery('Subscription not configured');
        return false;
    }

    /**
     * One long-poll pull, aborted after five minutes or by stop()
     * @param {string} accessToken - Service access token
     * @param {string} pullUrl - The subscription's pull URL
     * @returns {Promise<Object>} Pull response
     */
    async pullMessages(accessToken, pullUrl) {
        this._abortController = new AbortController();
        let pullTimeoutId = setTimeout(() => this._abortController.abort(), 5 * 60 * 1000);
        try {
            return await this.client.request(
                accessToken,
                pullUrl,
                'POST',
                { returnImmediately: false, maxMessages: 100 },
                { signal: this._abortController.signal }
            );
        } finally {
            clearTimeout(pullTimeoutId);
            this._abortController = null;
        }
    }

    /**
     * Routes each pulled message to its accounts. A message that failed to process is left out of
     * the ACK so Pub/Sub delivers it again
     * @param {Object} pullRes - Pull response
     * @returns {Promise<Array<string>|null>} The ackIds to acknowledge, null when stopped meanwhile
     */
    async processPulledBatch(pullRes) {
        let ackIds = [];

        for (let receivedMessage of pullRes?.receivedMessages || []) {
            // Check stopped flag at start of each message for faster shutdown
            if (this.stopped) {
                logger.info({ msg: 'Stopping message processing due to shutdown', app: this.app });
                return null;
            }

            let messageId = receivedMessage?.message?.messageId;

            try {
                await this.processPulledMessage(messageId, Buffer.from(receivedMessage?.message?.data || '', 'base64').toString());
            } catch (err) {
                // Processing failed - skip ACK so message will be redelivered
                logger.error({ msg: 'Failed to process subscription message', app: this.app, messageId, err });
                continue;
            }

            if (receivedMessage?.ackId) {
                ackIds.push(receivedMessage.ackId);
            }
        }

        return ackIds;
    }

    /**
     * Acknowledges the processed messages in one request, retried once. A failure is logged, not
     * thrown: the messages are delivered again
     * @param {Array<string>} ackIds - Ids to acknowledge
     * @param {string} accessToken - The token the pull used
     * @param {string} acknowledgeUrl - The subscription's acknowledge URL
     * @param {number} pullStartTime - When the pull started
     */
    async ackMessages(ackIds, accessToken, acknowledgeUrl, pullStartTime) {
        // Refresh access token if the pull took a long time (token may be near expiration)
        let elapsed = Date.now() - pullStartTime;
        if (elapsed > 4 * 60 * 1000) {
            try {
                accessToken = await this.getAccessToken();
            } catch (err) {
                logger.warn({ msg: 'Failed to refresh access token before ACK, using original', app: this.app, err });
            }
        }

        try {
            await this.client.request(accessToken, acknowledgeUrl, 'POST', { ackIds }, { returnText: true });
            logger.debug({ msg: 'Batch acked subscription messages', app: this.app, count: ackIds.length });
        } catch (err) {
            logger.warn({ msg: 'Batch ACK failed, retrying once', app: this.app, count: ackIds.length, err });
            try {
                await new Promise(resolve => setTimeout(resolve, 1000));
                await this.client.request(accessToken, acknowledgeUrl, 'POST', { ackIds }, { returnText: true });
                logger.info({ msg: 'Batch ACK retry succeeded', app: this.app, count: ackIds.length });
            } catch (retryErr) {
                logger.error({ msg: 'Batch ACK retry also failed, messages will be redelivered', app: this.app, count: ackIds.length, err: retryErr });
            }
        }
    }

    /**
     * Decides what a failed pull means for the loop. Rethrows with a retryDelay for the errors the
     * loop backs off from, and answers (re-entering the loop) after a recovery attempt for a
     * subscription that is gone
     * @param {Error} err - The failure
     * @returns {Promise<undefined>} Only for a deleted subscription; everything else throws
     */
    async handlePullError(err) {
        // Manual timeout abort or shutdown - not an error, just restart the loop
        if (err.name === 'AbortError') {
            throw err;
        }
        // Transient network errors are expected for long-polling connections
        if (isTransientNetworkError(err)) {
            logger.warn({ msg: 'Transient error pulling subscription messages', app: this.app, code: err.code });
            err.retryDelay = 5000;
            err.eeLogged = true;
            throw err;
        }
        // Rate limited by Google API - respect Retry-After header
        if (err.statusCode === 429) {
            let retryDelay = (err.retryAfter ? err.retryAfter * 1000 : null) || 30000;
            logger.warn({ msg: 'Rate limited by Google Pub/Sub API', app: this.app, retryAfterSec: err.retryAfter });
            err.retryDelay = retryDelay;
            err.eeLogged = true;
            throw err;
        }
        // Detect deleted subscription (expired after 31 days of inactivity) and try to recreate
        if (err.statusCode === 404 || err?.oauthRequest?.response?.error?.code === 404) {
            await this.attemptRecovery('Subscription not found (404)');
            return; // re-enter the pull loop
        }

        // Authentication or authorization failure -- set operator-visible flag and let startLoop retry with backoff.
        // 401: token refresh happens automatically via getServiceAccessToken() on next run().
        // 403: permanent until operator fixes IAM permissions; retrying ensurePubsub wastes API calls.
        if (err.statusCode === 401 || err.statusCode === 403) {
            if (err.statusCode === 401) {
                // The cached service token was refused. Left in place, every run would keep
                // presenting it until its recorded expiry instead of fetching a new one
                await this.invalidateAccessToken();
            }
            logger.error({
                msg: 'Authentication/authorization error pulling subscription messages',
                app: this.app,
                statusCode: err.statusCode,
                err
            });
            err.eeLogged = true;
            if (!this._pubSubFlagSetThisSession) {
                await this._setPubSubFlag({
                    message:
                        err.statusCode === 401 ? 'Service account access token expired or revoked' : 'Insufficient permissions to pull from the subscription',
                    description: [err.message, err.reason, err.code].filter(val => val).join('; ')
                });
            }
            throw err;
        }

        logger.error({ msg: 'Failed to pull subscription messages', app: this.app, err });
        err.eeLogged = true;
        throw err;
    }

    async attemptRecovery(reason) {
        let now = Date.now();
        if (this._recoveryAttempts >= RECOVERY_FAST_ATTEMPTS && now < this._nextRecoveryAt) {
            let err = new Error(`Recovery attempted ${this._recoveryAttempts} times without a successful pull; backing off`);
            // the loop sleeps until the next attempt is due instead of polling for it
            err.retryDelay = this._nextRecoveryAt - now;
            throw err;
        }

        this._recoveryAttempts++;
        if (this._recoveryAttempts >= RECOVERY_FAST_ATTEMPTS) {
            // reset by the loop after a run that completes
            this._nextRecoveryAt = now + Math.min(RECOVERY_BACKOFF_STEP * (this._recoveryAttempts - RECOVERY_FAST_ATTEMPTS + 1), RECOVERY_BACKOFF_MAX);
        }

        logger.info({ msg: 'Attempting subscription recovery', app: this.app, reason, attempt: this._recoveryAttempts });

        try {
            if (this.stopped) return;
            await this.getApp(true);
            if (this.stopped) return;
            await oauth2Apps.ensurePubsub(this.appData);
            if (this.stopped) return;

            // Verify recovery actually created a subscription
            await this.getApp(true);
            if (!this.appData.pubSubSubscription) {
                throw new Error('Pub/Sub setup completed but subscription is still missing');
            }

            if (this.stopped) return;
            await this.getClient(true);
            if (this.stopped) return;
            await oauth2Apps.setMeta(this.app, { pubSubFlag: null });
            this._hadPubSubFlag = false;
            this._pubSubFlagSetThisSession = false;
            logger.info({ msg: 'Successfully recovered Pub/Sub subscription', app: this.app, reason });
        } catch (recoveryErr) {
            logger.warn({ msg: 'Subscription recovery failed', app: this.app, reason, err: recoveryErr });
            recoveryErr.eeLogged = true;
            throw recoveryErr;
        }
    }

    async getClient(force) {
        if (this.client && !force) {
            return this.client;
        }
        const appData = await this.getApp(force);
        this.client = await oauth2Apps.getClient(appData.id);
        return this.client;
    }

    async getApp(force) {
        if (this.appData && !force) {
            return this.appData;
        }
        let result = await oauth2Apps.get(this.app);
        if (!result) {
            logger.info({ msg: 'App data not found in getApp, removing subscription instance', app: this.app });
            this.stopped = true;
            this.parent.remove(this.app);
            throw new Error('App no longer exists');
        }
        this.appData = result;
        return this.appData;
    }

    async getAccessToken() {
        await this.getClient();
        return await oauth2Apps.getServiceAccessToken(this.appData, this.client);
    }

    async invalidateAccessToken() {
        try {
            await oauth2Apps.invalidateServiceAccessToken(this.app);
        } catch (err) {
            logger.error({ msg: 'Failed to clear the cached service access token', app: this.app, err });
        }
        if (this.appData) {
            // getServiceAccessToken() reads the token off this record first
            this.appData.accessToken = null;
            this.appData.accessTokenExpires = null;
        }
    }

    _setPubSubFlag(flag) {
        this._hadPubSubFlag = true;
        this._pubSubFlagSetThisSession = true;
        return oauth2Apps.setMeta(this.app, { pubSubFlag: flag }).catch(metaErr => {
            logger.error({ msg: 'Failed to update pubSubFlag', app: this.app, err: metaErr });
        });
    }

    _backoffMs(attempts) {
        let base = Math.min(3000 * Math.pow(2, Math.min(attempts, 20)), 5 * 60 * 1000);
        return Math.floor(base * (0.5 + Math.random() * 0.5));
    }
}

class GooglePubSub {
    constructor(opts) {
        this.opts = opts || {};
        this.call = opts.call;
        this.pubSubInstances = new Map();
    }

    getSubscribersKey() {
        return `${REDIS_PREFIX}oapp:sub`;
    }

    async start() {
        // Backfill apps with baseScopes === 'pubsub' that are missing from the subscribers set
        let apps = await oauth2Apps.backfillPubSubApps();
        for (let app of apps) {
            await this.update(app);
        }
    }

    async update(app) {
        if (this.pubSubInstances.has(app)) {
            this.remove(app);
        }
        this.pubSubInstances.set(app, new PubSubInstance(this, { app }));
    }

    remove(app) {
        if (this.pubSubInstances.has(app)) {
            const instance = this.pubSubInstances.get(app);
            instance.stopped = true;
            clearTimeout(instance._loopTimer);
            clearImmediate(instance._immediateHandle);
            if (instance._abortController) {
                instance._abortController.abort();
            }
            this.pubSubInstances.delete(app);
        }
    }

    stopAll() {
        for (let app of [...this.pubSubInstances.keys()]) {
            this.remove(app);
        }
    }
}

module.exports = { GooglePubSub, PubSubInstance };
