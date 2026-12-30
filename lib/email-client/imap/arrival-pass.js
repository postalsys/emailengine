'use strict';

// One pass over the queued arrivals of a folder: the messages a sync found, announced in UID order.
// Entries are read without removing them, so whatever ends the pass early leaves the rest in Redis
// for the next one. Runs under the mailbox lock, which the wait for missing messages holds as well,
// so that wait is paid once per pass and not once per message.
//
// A message the server lists but does not return yet (replication lag) is set aside, not waited for:
// everything that can be fetched is announced first. The entries set aside then share three rounds of
// waiting, and what is still missing after the last one is reported as messageMissing. An entry set
// aside stays in the queue until then.
//
// A message whose content takes the worker down with it would be processed again after every
// restart. Which entry is being processed, and how often that was started, is therefore written to
// Redis first and removed on every ordinary outcome, a lost connection included, so only a crash
// counts. After MAX_ARRIVAL_ATTEMPTS of them the message is announced without reading its content.

const { ImapFlowErrorCode } = require('imapflow');
const { isBeforeNotifyFrom } = require('../notify-from');
const { isTransientRedisError } = require('../../utils/redis-errors');
const { emitChangeEvent } = require('../../tools');
const { TRANSIENT_NETWORK_CODES, CONNECTION_CLOSING_CODES } = require('../../consts');

// The waits between the attempts to fetch a missing message, shared by all of them. The counts and
// the total are reported in messageMissing and are documented there
const MISSING_ROUND_DELAYS = [1000, 1700, 2890];

// UIDs one command asks the server about
const PRESENCE_CHUNK_SIZE = 500;

// Queue entries read at once while looking past the ones set aside
const LOOKAHEAD_SIZE = 100;

// Times the processing of a message may take the worker down before its content is no longer read
const MAX_ARRIVAL_ATTEMPTS = 3;

const PROCESSING_FIELD = 'arrivalProcessing';

/**
 * Whether the connection is gone, rather than this message being a problem. An enrichment step that
 * hits one must let it propagate: the pass keeps the message queued for the next pass
 * instead of announcing it with its inline images pointing at content that was never downloaded.
 * No notification has been sent by then - processNew() emits all of them at the end - so the retry
 * delivers exactly one webhook rather than a second copy.
 *
 * Deliberately narrower than the set the outer catch in the pass tests: it covers only
 * "the connection went away", which ends the pass anyway and clears itself on the reconnect. A
 * transient network code is not obviously self-correcting, and because that loop always reads the
 * head of the queue, a message failing the same way on every pass would block every message behind
 * it in the folder for good.
 *
 * Work earlier in the pass does run twice when a later step re-queues the message: the seen-messages
 * HyperLogLog (so the retry reports `seemsLikeNew: false`, an informational field) and, the
 * expensive one, the LLM summary, which sits just before the inline-image download.
 * All of it needs the connection to
 * die in one narrow window, and a re-queue was already reachable from every error thrown outside
 * these catches
 * @param {Error} err - The error to check
 * @returns {Boolean} True when the connection, not the message, is what failed
 */
function isConnectionGone(err) {
    return !!err && CONNECTION_CLOSING_CODES.has(err.code);
}

/**
 * Whether a message that failed to process should stay queued for the next pass rather than be
 * dropped: the connection went away, the network failed, or the server throttled every FETCH retry.
 * ImapFlow throws ETHROTTLE since 2.0.8 (it used to resolve undefined, which read as "not found"
 * and ended in messageMissing). A server can throttle one message every time (Microsoft 365
 * throttles by bandwidth), so the pass keeps a throttled one for a bounded number of
 * passes only, see MAX_THROTTLED_ARRIVAL_PASSES
 * @param {Error} err - The error to check
 * @returns {Boolean}
 */
function keepsArrivalQueued(err) {
    return (
        isConnectionGone(err) ||
        TRANSIENT_NETWORK_CODES.has(err?.code) ||
        err?.code === ImapFlowErrorCode.ETHROTTLE ||
        // Redis refused a step for now (OOM, LOADING, a failover): queueing the webhook or storing
        // the message index, say. Dropping the entry lost the message for good
        isTransientRedisError(err)
    );
}

// Passes a queued arrival may be throttled on before it is dropped, so a message the server
// throttles every time cannot hold up every later arrival in its folder
const MAX_THROTTLED_ARRIVAL_PASSES = 5;

class ArrivalPass {
    /**
     * @param {Object} mailbox - The Mailbox the queue belongs to
     * @param {Object} opts
     * @param {Object} opts.storedStatus - Current mailbox status
     * @param {Object} opts.fetchOptions - What to fetch of each message
     * @param {Object} opts.passSettings - NEW_MESSAGE_SETTINGS, read once for the pass
     */
    constructor(mailbox, { storedStatus, fetchOptions, passSettings }) {
        this.mailbox = mailbox;
        this.logger = mailbox.logger;
        this.redis = mailbox.connection.redis;
        this.queueKey = mailbox.getNotificationsKey();
        this.storedStatus = storedStatus;
        this.fetchOptions = fetchOptions;
        this.passSettings = passSettings;
        // counted across passes, so it lives on the mailbox
        this.throttledArrivals = mailbox.throttledArrivals ||= new Map();

        // The entries set aside, by their queue member: two members can name the same UID
        this.waiting = new Map();
        // Lowest UID that can still hold an entry this pass has not looked at. Not a position: an
        // expunge can take entries out of the queue at any time
        this.cursor = '-inf';
        this.checkedPresence = false;
    }

    /**
     * @returns {Promise<boolean>} Whether the queue held anything
     */
    async run() {
        let hadEntries = false;
        // Gmail categories of the messages this pass announces, looked up together
        const categories = this.mailbox.createCategoryResolver(count => this.redis.zHeadScores(this.queueKey, count, this.cursor));

        let entry;
        while ((entry = await this.nextEntry())) {
            if (!hadEntries) {
                hadEntries = true;
                this.marker = await this.readMarker();
            }
            if (!(await this.readEntry(entry))) {
                continue;
            }
            if (!(await this.process(entry, categories))) {
                this.waiting.set(entry.member, entry);
                await this.setAsideAbsent();
            }
        }

        if (this.waiting.size) {
            await this.retryWaiting();
        }
        return hadEntries;
    }

    /**
     * The first queued entry at or after the cursor that was not set aside
     * @returns {Promise<{member: string, uid: number}|null>}
     */
    async nextEntry() {
        const count = this.waiting.size ? LOOKAHEAD_SIZE : 1;
        for (let offset = 0; ; offset += count) {
            const rows = await this.redis.zrangebyscore(this.queueKey, this.cursor, '+inf', 'WITHSCORES', 'LIMIT', offset, count);
            if (!rows || !rows.length) {
                return null;
            }
            for (let i = 0; i < rows.length; i += 2) {
                if (!this.waiting.has(rows[i])) {
                    const uid = Number(rows[i + 1]);
                    this.cursor = uid;
                    return { member: rows[i], uid };
                }
            }
        }
    }

    /**
     * Reads what the sync stored about a message. An entry that can not be read, or is too old to
     * announce, leaves the queue
     * @param {Object} entry - Gets `messageData`
     * @returns {Promise<boolean>} false when there is nothing to process
     */
    async readEntry(entry) {
        try {
            entry.messageData = JSON.parse(entry.member);
            if (typeof entry.messageData.internalDate === 'string') {
                entry.messageData.internalDate = new Date(entry.messageData.internalDate);
            }
        } catch (err) {
            await this.redis.zrem(this.queueKey, entry.member);
            return false;
        }
        if (isBeforeNotifyFrom(entry.messageData.internalDate, this.mailbox.connection.notifyFrom)) {
            await this.redis.zrem(this.queueKey, entry.member);
            return false;
        }
        return true;
    }

    /**
     * Announces one message and takes it out of the queue, also when it failed for a reason of its own
     * @param {Object} entry
     * @param {Object} categories
     * @param {Object} [missing] - { missingRetries, missingDelay }, in a later round
     * @returns {Promise<boolean>} false when the server does not return the message; it stays queued
     * @throws When the pass has to end and the message has to stay queued
     */
    async process(entry, categories, missing) {
        const { member, uid, messageData } = entry;
        const crashes = this.marker && this.marker.uid === uid ? this.marker.count : 0;
        this.marker = null;
        if (crashes > MAX_ARRIVAL_ATTEMPTS) {
            await this.dropCrashing(entry, crashes);
            return true;
        }
        const plain = crashes === MAX_ARRIVAL_ATTEMPTS;
        if (plain) {
            this.logger.error({ msg: 'Announcing a message without its content, as reading it stopped the worker', uid, id: messageData.id, crashes });
        }

        await this.redis.hSetExists(this.mailbox.getMailboxKey(), PROCESSING_FIELD, JSON.stringify({ uid, count: crashes + 1 }));
        try {
            const options = Object.assign({}, this.fetchOptions, plain ? { textType: false } : {});
            if (!(await this.mailbox.processNew(messageData, options, this.storedStatus, categories, this.passSettings, { missing, plain }))) {
                await this.clearMarker();
                return false;
            }
        } catch (err) {
            // Wider than the enrichment steps on purpose: this is the last chance to keep a message that
            // failed on a transient network error, and it is not a step that can re-run the same failure
            // indefinitely - the pass ends here either way
            if (keepsArrivalQueued(err)) {
                // in memory: a restart starting the count over only costs a few more passes
                const throttled = err.code === ImapFlowErrorCode.ETHROTTLE ? (this.throttledArrivals.get(member) || 0) + 1 : 0;
                if (throttled <= MAX_THROTTLED_ARRIVAL_PASSES) {
                    if (throttled) {
                        this.throttledArrivals.set(member, throttled);
                    }
                    // Redis itself may be what failed, and the error to report is the first one
                    await this.clearMarker().catch(() => false);
                    throw err;
                }
            }
            this.logger.error({ msg: 'Failed to process new message', uid, id: messageData.id, err });
        }
        this.throttledArrivals.delete(member);
        await this.finish(entry);
        return true;
    }

    /**
     * After the first miss of a pass: asks for the rest of the queue together and sets the absent
     * messages aside without fetching them one by one. A server that answers with hundreds of UIDs
     * it does not hold would otherwise take a fetch, a NOOP and another fetch for each
     */
    async setAsideAbsent() {
        if (this.checkedPresence) {
            return;
        }
        this.checkedPresence = true;

        const rows = await this.redis.zrangebyscore(this.queueKey, this.cursor, '+inf', 'WITHSCORES');
        const entries = [];
        for (let i = 0; i < rows.length; i += 2) {
            if (!this.waiting.has(rows[i])) {
                entries.push({ member: rows[i], uid: Number(rows[i + 1]) });
            }
        }
        const present = await this.findPresent(entries);
        for (const entry of entries) {
            if (!present.has(entry.uid) && (await this.readEntry(entry))) {
                this.waiting.set(entry.member, entry);
            }
        }
    }

    /**
     * Asks the server which messages it has. Only a hint, as it may answer this wrongly too: a
     * message named here can still fail to be fetched, and is then set aside like any other
     * @param {Object[]} entries
     * @returns {Promise<Set<number>>} The UIDs it answered with, or all of them when it refused to say
     */
    async findPresent(entries) {
        const uids = [...new Set(entries.map(entry => entry.uid))];
        const present = new Set();
        if (!uids.length) {
            return present;
        }
        const client = this.mailbox.requireImapClient();
        try {
            // lets a session that has not seen the new messages yet catch up
            await client.noop();
            for (let i = 0; i < uids.length; i += PRESENCE_CHUNK_SIZE) {
                for await (const { uid } of client.fetch(uids.slice(i, i + PRESENCE_CHUNK_SIZE).join(','), { uid: true }, { uid: true })) {
                    present.add(uid);
                }
            }
        } catch (err) {
            if (isConnectionGone(err) || TRANSIENT_NETWORK_CODES.has(err?.code)) {
                throw err;
            }
            this.logger.warn({ msg: 'Failed to look up queued messages together, fetching them one by one', count: uids.length, err });
            return new Set(uids);
        }
        return present;
    }

    /**
     * The rounds for the entries set aside: wait, ask for all of them together, announce the ones
     * that turned up. Reports the rest as missing after the last round
     */
    async retryWaiting() {
        const missing = { missingRetries: 0, missingDelay: 0 };
        for (const delay of MISSING_ROUND_DELAYS) {
            this.logger.debug({ msg: 'Missing messages', status: 'not found', count: this.waiting.size, ...missing, nextRetry: delay });
            await new Promise(r => setTimeout(r, delay));
            missing.missingRetries++;
            missing.missingDelay += delay;

            const present = await this.findPresent([...this.waiting.values()]);
            // a lookup of its own: the one of the pass was made while these could not be found
            const categories = this.mailbox.createCategoryResolver(async () => [...present]);
            for (const entry of [...this.waiting.values()]) {
                if (!present.has(entry.uid)) {
                    continue;
                }
                if (!(await this.isQueued(entry)) || (await this.process(entry, categories, { ...missing }))) {
                    this.waiting.delete(entry.member);
                }
            }
            if (!this.waiting.size) {
                return;
            }
        }

        for (const entry of this.waiting.values()) {
            if (await this.isQueued(entry)) {
                this.logger.debug({ msg: 'Missing message', status: 'not found', uid: entry.uid, ...missing, nextRetry: null });
                await this.mailbox.notifyMissing(entry.uid, missing);
                await this.redis.zrem(this.queueKey, entry.member);
            }
        }
    }

    // An expunge takes a message out of the queue while the pass waits
    async isQueued(entry) {
        return (await this.redis.zscore(this.queueKey, entry.member)) !== null;
    }

    async readMarker() {
        try {
            const marker = JSON.parse(await this.redis.hget(this.mailbox.getMailboxKey(), PROCESSING_FIELD));
            return marker && { uid: Number(marker.uid), count: Number(marker.count) || 0 };
        } catch (err) {
            // an unreadable marker, nothing to resume
            return null;
        }
    }

    async clearMarker() {
        await this.redis.hdel(this.mailbox.getMailboxKey(), PROCESSING_FIELD);
    }

    // Out of the queue before the marker goes: a crash between the two counts, it does not repeat
    async finish(entry) {
        await this.redis.zrem(this.queueKey, entry.member);
        await this.clearMarker();
    }

    /**
     * Even announcing the message without its content took the worker down. The change event is the
     * only record left that it was never announced
     * @param {Object} entry
     * @param {number} crashes
     */
    async dropCrashing(entry, crashes) {
        const { account } = this.mailbox.connection;
        this.logger.error({ msg: 'Skipping a new message that repeatedly stopped the worker', uid: entry.uid, id: entry.messageData.id, crashes });
        await emitChangeEvent(this.logger, account, 'syncWarning', { type: 'arrivalSkipped', path: this.mailbox.path, uid: entry.uid });
        await this.finish(entry);
    }
}

module.exports = { ArrivalPass, keepsArrivalQueued, isConnectionGone, MAX_ARRIVAL_ATTEMPTS };
