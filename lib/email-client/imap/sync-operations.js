'use strict';

const { duration } = require('../../duration-overrides');
const { samePath } = require('../../utils/mailbox-path');
const { connectionClosedError, connectionNotAvailableError, syncInterrupted } = require('./connection-errors');
const crypto = require('crypto');
const { createTransaction } = require('../../redis-operations');
const { isTransientRedisError } = require('../../utils/redis-errors');
const { compareExisting, calculateFetchBackoff, readEnvValue, validUidValidity } = require('../../tools');
const config = require('@zone-eu/wild-config');
const { DEFAULT_FETCH_BATCH_SIZE, FETCH_RETRY_MAX_TIME, FETCH_RETRY_MIN_ATTEMPTS, MAILBOX_RESET_NOTIFY } = require('../../consts');

// Fetched messages compared with the index per read of it
const SYNC_CHUNK_SIZE = 500;

// Configurable batch size for fetching messages (default: 250)
const FETCH_BATCH_SIZE = Number(readEnvValue('EENGINE_FETCH_BATCH_SIZE') || config.service.fetchBatchSize) || DEFAULT_FETCH_BATCH_SIZE;

// Do not check for flag updates using full sync more often than this value (30 minutes,
// EENGINE_IMAP_FULL_SYNC_DELAY)
const FULL_SYNC_DELAY = duration('imapFullSyncDelay');

function checkFetchRetryTimeout(retryCount, startTime) {
    if (retryCount >= FETCH_RETRY_MIN_ATTEMPTS && Date.now() - startTime > FETCH_RETRY_MAX_TIME) {
        const err = new Error('FETCH retry time limit exceeded');
        err.code = 'FetchRetryTimeout';
        err.statusCode = 504;
        throw err;
    }
}

/**
 * Calculates the next range of sequence numbers to fetch based on the last fetched range
 * @param {Number} totalMessages - Total number of messages in the mailbox
 * @param {String} lastRange - Last fetched range in format "start:end" or "start:*"
 * @returns {String|false} Next range to fetch or false if no more messages
 */
function getFetchRange(totalMessages, lastRange) {
    let lastEndMarker = lastRange ? lastRange.split(':').pop() : false;
    if (lastEndMarker === '*') {
        // Already fetched to the end
        return false;
    }
    let lastSeq = lastRange ? Number(lastEndMarker) : 0;
    let startSeq = lastSeq + 1;
    if (startSeq > totalMessages) {
        // No more messages to fetch
        return false;
    }
    let endMarker = startSeq + FETCH_BATCH_SIZE - 1;
    if (endMarker >= totalMessages) {
        // Use * to fetch to the end
        endMarker = '*';
    }
    return `${startSeq}:${endMarker}`;
}

/**
 * Determines if a full sync should be skipped based on timing
 * @param {Object} storedStatus - Stored mailbox status
 * @returns {Boolean} True if full sync was performed recently
 */
function isRecentFullSync(storedStatus) {
    return storedStatus.lastFullSync && storedStatus.lastFullSync >= new Date(Date.now() - FULL_SYNC_DELAY);
}

/**
 * Checks if UIDVALIDITY has changed (mailbox was recreated). getStoredStatus() reports a
 * missing UIDVALIDITY as false, never as an absent key, so the value is tested rather than
 * the presence of the key
 * @param {Object} storedStatus - Stored mailbox status
 * @param {Object} mailboxStatus - Current mailbox status from IMAP
 * @returns {Boolean} True if UIDVALIDITY changed
 */
function hasUidValidityChanged(storedStatus, mailboxStatus) {
    // Both sides have to be real values. mailboxStatusFromInfo() reports a missing or malformed
    // UIDVALIDITY in the SELECT answer as false, and reading that as a change wiped the folder
    // index and sent mailboxReset over what is only a non-compliant response
    return validUidValidity(storedStatus.uidValidity) && validUidValidity(mailboxStatus.uidValidity) && mailboxStatus.uidValidity !== storedStatus.uidValidity;
}

/**
 * Checks if MODSEQ indicates no changes
 * @param {Object} storedStatus - Stored mailbox status
 * @param {Object} mailboxStatus - Current mailbox status from IMAP
 * @returns {Boolean} True if MODSEQ is unchanged
 */
function hasNoModseqChanges(storedStatus, mailboxStatus) {
    return storedStatus.highestModseq && storedStatus.highestModseq === mailboxStatus.highestModseq;
}

/**
 * Determines if partial sync can be used based on CONDSTORE support
 * @param {Object} imapClient - IMAP client with enabled extensions
 * @param {Object} storedStatus - Stored mailbox status
 * @param {Object} mailboxStatus - Current mailbox status from IMAP
 * @returns {Boolean} True if partial sync with CONDSTORE is appropriate
 */
function canUseCondstorePartialSync(imapClient, storedStatus, mailboxStatus) {
    return (
        imapClient.enabled.has('CONDSTORE') &&
        storedStatus.highestModseq < mailboxStatus.highestModseq &&
        storedStatus.messages <= mailboxStatus.messages &&
        mailboxStatus.uidNext - storedStatus.uidNext === mailboxStatus.messages - storedStatus.messages
    );
}

/**
 * Determines if partial sync can be used based on message count
 * @param {Object} storedStatus - Stored mailbox status
 * @param {Object} mailboxStatus - Current mailbox status from IMAP
 * @returns {Boolean} True if only new messages were added
 */
function canUseSimplePartialSync(storedStatus, mailboxStatus) {
    return storedStatus.messages < mailboxStatus.messages && mailboxStatus.uidNext - storedStatus.uidNext === mailboxStatus.messages - storedStatus.messages;
}

/**
 * Determines if sync can be skipped due to no changes
 * @param {Object} storedStatus - Stored mailbox status
 * @param {Object} mailboxStatus - Current mailbox status from IMAP
 * @returns {Boolean} True if no sync is needed
 */
function canSkipSync(storedStatus, mailboxStatus) {
    return storedStatus.messages === mailboxStatus.messages && storedStatus.uidNext === mailboxStatus.uidNext && isRecentFullSync(storedStatus);
}

/**
 * Determines whether a folder with no stored sync state should be rebuilt SILENTLY
 * (recording existing messages without emitting messageNew) instead of replayed as new mail.
 *
 * This is the "lost index recovery" case: the account has already completed a previous
 * connected session, yet this folder's mailbox hash is gone entirely while the server
 * still reports messages. That mismatch means EmailEngine's per-mailbox state was lost
 * (e.g. Redis evicted it) - replaying those already-synced messages as new would flood
 * the webhook queue. A genuine first sync keeps `previouslyConnected <= 1` and is left
 * to the normal notifyFrom-bounded path so intentional backfills still work.
 *
 * The decision keys on `hasStoredState` (did the hash hold ANY field), not on individual
 * fields: Redis eviction removes whole keys, never single hash fields, while individual
 * fields can legitimately stay absent forever - most notably `uidNext` on servers that
 * omit UIDNEXT from the SELECT response (updateStoredStatus skips persisting falsy
 * values), which must not re-trigger the reseed on every open.
 *
 * @param {Object} storedStatus - Stored mailbox status from getStoredStatus()
 * @param {Object} mailboxStatus - Current mailbox status from IMAP
 * @param {Number} previouslyConnected - Account-level connected-session counter (`state:count:connected`)
 * @returns {Boolean} True if the index should be silently reseeded
 */
function shouldSeedLostIndex(storedStatus, mailboxStatus, previouslyConnected) {
    return Number(previouslyConnected) > 1 && !(storedStatus && storedStatus.hasStoredState) && Number(mailboxStatus.messages) > 0;
}

/**
 * Packs UIDs the way an IMAP sequence set does: "4,7:9"
 * @param {number[]} uids - In ascending order
 * @returns {string} Empty for no UIDs
 */
function packUids(uids) {
    const ranges = [];
    for (const uid of uids) {
        const last = ranges[ranges.length - 1];
        if (last && uid === last[1] + 1) {
            last[1] = uid;
        } else {
            ranges.push([uid, uid]);
        }
    }
    return ranges.map(([from, to]) => (from === to ? `${from}` : `${from}:${to}`)).join(',');
}

/**
 * @param {string|false} packed - UIDs from packUids()
 * @returns {function(number): boolean} Whether a UID is one of them
 */
function packedUidMatcher(packed) {
    const ranges = (packed || '')
        .split(',')
        .filter(range => range)
        .map(range => {
            const [from, to] = range.split(':').map(Number);
            return [from, to || from];
        });
    return uid => ranges.some(([from, to]) => uid >= from && uid <= to);
}

/**
 * What a fast sync stores as the state of the folder: the snapshot from before its FETCH, and the
 * UIDs the FETCH returned at or above the snapshot's UIDNEXT.
 *
 * A server sends no UIDNEXT with an EXISTS, so during a session the snapshot's UIDNEXT is from
 * before the arrival the pass has just announced, and the next pass fetches that message again. The
 * UIDs are how it knows. Storing a UIDNEXT past them instead loses mail: a server can answer the
 * FETCH with the messages of another folder (reported for Tencent Exmail), whose UIDs are far above
 * those of this one, and everything that arrives here would then be taken for old.
 *
 * Only this pass's UIDs are kept, so the ones that turn out not to be in the folder are forgotten
 * by the next pass, before the folder gets to them
 * @param {Object} storedStatus - Stored mailbox status, as read before the FETCH
 * @param {Object} mailboxStatus - Mailbox status from IMAP, as read before the FETCH
 * @param {Object[]} messages - What the FETCH returned, sorted by UID
 * @returns {Object} Status for updateStoredStatus()
 */
function fastSyncStatus(storedStatus, mailboxStatus, messages) {
    // Without a UIDNEXT from the server the stored one stays where queueNewMessages() left it, past
    // every message announced
    const announcedUids = mailboxStatus.uidNext ? packUids(messages.map(messageData => messageData.uid).filter(uid => uid >= mailboxStatus.uidNext)) : '';
    if (!announcedUids && !storedStatus.announcedUids) {
        return mailboxStatus;
    }
    return Object.assign({}, mailboxStatus, { announcedUids });
}

/**
 * The entry a fetched message is queued with for new message processing
 * @param {Object} messageData - Fetched message
 * @returns {string}
 */
function notificationEntry(messageData) {
    return JSON.stringify({
        uid: messageData.uid,
        flags: messageData.flags,
        internalDate: (messageData.internalDate && typeof messageData.internalDate.toISOString === 'function' && messageData.internalDate.toISOString()) || null
    });
}

/**
 * Queues fetched messages for new message processing onto a transaction
 * @param {Object} txn - Transaction from createTransaction()
 * @param {string} notificationsKey - The mailbox's notifications queue
 * @param {Object[]} messages - Fetched messages
 */
function queueNotifications(txn, notificationsKey, messages) {
    for (const messageData of messages) {
        txn.add('zadd', notificationsKey, messageData.uid, notificationEntry(messageData));
    }
}

/**
 * Handles the synchronization of IMAP mailboxes
 */
class SyncOperations {
    /**
     * Creates a new SyncOperations instance
     * @param {Object} mailbox - The parent Mailbox instance
     */
    constructor(mailbox) {
        this.mailbox = mailbox;
        this.connection = mailbox.connection;
        this.logger = mailbox.logger;
    }

    /**
     * Ends a sync operation: gives the mailbox lock back (its release reports the task
     * to the connection, see Mailbox.getMailboxLock()) and clears the syncing flags
     * @param {Object} lock - Lock returned by Mailbox.getMailboxLock()
     */
    releaseSyncLock(lock) {
        lock.release();
        this.connection.syncing = false;
        this.mailbox.syncing = false;
    }

    /**
     * Performs full synchronization based on indexer type
     * @returns {Promise} Resolves when sync is complete
     */
    async fullSync() {
        const imapIndexer = this.mailbox.imapIndexer;

        this.logger.trace({ msg: 'Running full sync', imapIndexer });

        if (imapIndexer === 'fast') {
            return this.runFastSync();
        }
        return this.runFullSync();
    }

    /**
     * Performs partial synchronization based on indexer type
     * @returns {Promise} Resolves when sync is complete
     */
    async partialSync() {
        const imapIndexer = this.mailbox.imapIndexer;

        this.logger.trace({ msg: 'Running partial sync', imapIndexer });

        if (imapIndexer === 'fast') {
            return this.runFastSync();
        }
        return this.runPartialSync();
    }

    /**
     * Rebuilds the mailbox baseline from the server's current state WITHOUT emitting
     * messageNew notifications. Used when the stored sync state was lost (e.g. Redis evicted
     * it) or invalidated (UIDVALIDITY change), then emits a single mailboxReset event so
     * integrators can reconcile.
     *
     * Full indexer mode records every message on the server in the message index so only
     * mail arriving afterwards is advertised as new. Fast indexer mode never maintains that
     * index - the only baseline it needs is the stored uidNext that runFastSync compares
     * against, so no per-message fetch is performed.
     *
     * @param {Object} mailboxStatus - Current mailbox status from IMAP
     * @param {Object} [options]
     * @param {String} [options.reason] - Why the reseed happened (included in the mailboxReset payload and logs)
     * @param {String|Boolean} [options.prevUidValidity] - Previous UIDVALIDITY, when reseeding after a UIDVALIDITY change
     * @returns {Number} Count of indexed messages (always 0 in fast indexer mode)
     */
    async seedMailboxIndex(mailboxStatus, options) {
        options = options || {};
        let reason = options.reason || 'syncStateLost';

        let imapClient = this.connection.imapClient;
        if (!imapClient) {
            throw connectionNotAvailableError();
        }

        let imapIndexer = this.mailbox.imapIndexer;

        let lock = await this.mailbox.getMailboxLock(null, { description: 'Seed mailbox index' });
        this.connection.syncing = true;
        this.mailbox.syncing = true;
        try {
            // Drop any stale queued notifications - we are establishing a fresh baseline
            await this.connection.redis.del(this.mailbox.getNotificationsKey());

            let indexed = 0;

            if (imapIndexer === 'fast') {
                // Fast mode detects new messages by comparing UIDs against the stored uidNext
                // (hUpdateBigger in runFastSync), so that value is the baseline to establish.
                // updateStoredStatus below persists it; when the server omits UIDNEXT from the
                // SELECT response, derive the baseline from the highest UID on the server -
                // otherwise the next runFastSync would replay every message as messageNew.
                if (!mailboxStatus.uidNext && Number(mailboxStatus.messages) > 0) {
                    let lastMessage = await imapClient.fetchOne('*', { uid: true });
                    if (lastMessage && lastMessage.uid) {
                        mailboxStatus = Object.assign({}, mailboxStatus, { uidNext: lastMessage.uid + 1 });
                    }
                }
            } else {
                let fields = { uid: true, flags: true, modseq: true, emailId: true, labels: true, internalDate: true };

                // Record every message currently on the server as already-seen, without queuing notifications
                for await (let messageData of imapClient.fetch('1:*', fields, { uid: true })) {
                    // A server can answer a FETCH without the fields it was asked for, and
                    // everything below this point dereferences the flag set
                    if (!messageData || !messageData.uid || !messageData.flags) {
                        continue;
                    }
                    // ignore Recent flag
                    messageData.flags.delete('\\Recent');
                    await this.mailbox.entryListSet(messageData);
                    indexed++;
                }
            }

            // Persist the current server state as the new baseline. updateStoredStatus also sets
            // initialUidNext (via hSetNew) so future arrivals are detected normally.
            await this.mailbox.updateStoredStatus(mailboxStatus);

            this.logger.warn({
                msg: 'Rebuilt mailbox baseline without notifications',
                action: 'lost_index_recovery',
                path: this.mailbox.path,
                imapIndexer,
                messages: imapIndexer === 'fast' ? Number(mailboxStatus.messages) || 0 : indexed,
                reason
            });

            // Inform integrators that this folder was reset so they can reconcile if needed
            let resetPayload = {
                path: this.mailbox.listingEntry.path,
                name: this.mailbox.listingEntry.name,
                specialUse: this.mailbox.listingEntry.specialUse || false,
                uidValidity: validUidValidity(mailboxStatus.uidValidity) ? mailboxStatus.uidValidity.toString() : false,
                reason
            };
            if (typeof options.prevUidValidity !== 'undefined') {
                resetPayload.prevUidValidity = options.prevUidValidity;
            }
            await this.connection.notify(this.mailbox, MAILBOX_RESET_NOTIFY, resetPayload);

            return indexed;
        } finally {
            this.releaseSyncLock(lock);
        }
    }

    /**
     * Fast sync mode - only tracks new messages, doesn't maintain full message list
     * More efficient for large mailboxes where we only care about new messages
     */
    async runFastSync() {
        let lock = await this.mailbox.getMailboxLock(null, { description: 'Fast sync' });
        this.connection.syncing = true;
        this.mailbox.syncing = true;
        try {
            if (!this.connection.imapClient) {
                throw connectionNotAvailableError();
            }

            // Both snapshots are read under the lock, which guarantees this folder is the
            // selected one: read before it, the mailbox counters could belong to a folder
            // an API command opened in the meantime, and the stored state could predate a
            // sync of this folder that ran just ahead of this one. Neither is accepted from
            // the caller for that reason - onOpen() reads its own copy before the lock, to
            // pick a strategy from, and a sync ahead of this one in the lock queue leaves
            // that copy behind
            let storedStatus = await this.mailbox.getStoredStatus();
            let mailboxStatus = this.mailbox.getMailboxStatus();

            let knownUidNext = typeof storedStatus.uidNext === 'number' ? storedStatus.uidNext || 1 : 1;
            let fetched = [];

            if (knownUidNext && mailboxStatus.messages) {
                // detected new emails
                let fields = { uid: true, flags: true, modseq: true, emailId: true, labels: true, internalDate: true };

                let imapClient = this.connection.imapClient;

                // If we have not yet scanned this folder, then start by finding the earliest matching email
                if (typeof storedStatus.uidNext !== 'number' && this.connection.notifyFrom && this.connection.notifyFrom < new Date()) {
                    // Find first message after notifyFrom date
                    let matchingMessages = await imapClient.search({ since: this.connection.notifyFrom }, { uid: true });
                    if (matchingMessages) {
                        let earliestUid = matchingMessages[0];
                        if (earliestUid) {
                            knownUidNext = earliestUid;
                        } else if (mailboxStatus.uidNext) {
                            // no match, start from newest
                            knownUidNext = mailboxStatus.uidNext;
                        }
                    }
                }

                let range = `${knownUidNext}:*`;
                let opts = {
                    uid: true
                };

                // Fetch messages with retry logic
                let fetchCompleted = false;
                let fetchRetryCount = 0;
                let fetchStartTime = Date.now();

                while (!fetchCompleted) {
                    try {
                        let messages = [];

                        // Fetch all messages in range
                        for await (let messageData of imapClient.fetch(range, fields, opts)) {
                            if (!messageData || !messageData.uid || (fields.flags && !messageData.flags)) {
                                //TODO: support partial responses
                                this.logger.debug({ msg: 'Partial FETCH response', code: 'partial_fetch', query: { range, fields, opts } });
                                continue;
                            }

                            // ignore Recent flag
                            messageData.flags.delete('\\Recent');

                            messages.push(messageData);
                        }
                        // ensure that messages are sorted by UID
                        messages = messages.sort((a, b) => a.uid - b.uid);

                        // UIDs of a previous incarnation of the folder say nothing about this one
                        await this.queueNewMessages(messages, hasUidValidityChanged(storedStatus, mailboxStatus) ? '' : storedStatus.announcedUids);
                        fetched = messages;

                        try {
                            // clear failure flag
                            await this.connection.redis.hdel(this.connection.getAccountKey(), 'syncError');
                        } catch (err) {
                            // ignore
                        }
                        fetchCompleted = true;
                    } catch (err) {
                        try {
                            // set failure flag
                            await this.connection.redis.hSetExists(
                                this.connection.getAccountKey(),
                                'syncError',
                                JSON.stringify({
                                    path: this.mailbox.path,
                                    time: new Date().toISOString(),
                                    error: {
                                        error: err.message,
                                        responseStatus: err.responseStatus,
                                        responseText: err.responseText
                                    }
                                })
                            );
                        } catch (err) {
                            // ignore
                        }

                        // Retry with exponential backoff
                        if (syncInterrupted(imapClient, err)) {
                            // connection closed, throw so callers know sync was interrupted
                            throw connectionClosedError(err);
                        }

                        const fetchRetryDelay = calculateFetchBackoff(++fetchRetryCount);
                        this.logger.warn({ msg: 'FETCH failed, retrying', retryDelay: Math.round(fetchRetryDelay), err });
                        await new Promise(r => setTimeout(r, fetchRetryDelay));

                        if (syncInterrupted(imapClient, err)) {
                            // connection closed, throw so callers know sync was interrupted
                            throw connectionClosedError(err);
                        }

                        checkFetchRetryTimeout(fetchRetryCount, fetchStartTime);
                    }
                }
            }

            // Persist the pre-sync snapshot so any arrivals that landed
            // during this FETCH are still detected as drift on the next trigger.
            await this.mailbox.updateStoredStatus(fastSyncStatus(storedStatus, mailboxStatus, fetched));

            await this.mailbox.publishSyncedEvents(storedStatus);
        } finally {
            this.releaseSyncLock(lock);
        }
    }

    /**
     * Fast sync: queues the fetched messages above the stored UIDNEXT for processing and moves the
     * stored UIDNEXT past them
     * @param {Object[]} messages - Fetched messages, sorted by UID
     * @param {string|false} [announcedUids] - The ones the previous pass queued, see fastSyncStatus()
     */
    async queueNewMessages(messages, announcedUids) {
        if (!messages.length) {
            return;
        }

        // One read and one transaction instead of two round trips per message. The messages are in
        // UID order, so the ones a per-message HUPDATEBIGGER let through are exactly those above the
        // stored value (all of them when it is missing or not a number). The transaction queues them
        // and moves UIDNEXT together, so a failed write can no longer leave UIDNEXT past a message it
        // did not queue. Runs under the mailbox lock, which is what keeps the read current
        const mailboxKey = this.mailbox.getMailboxKey();
        const storedUidNext = Number(await this.connection.redis.hget(mailboxKey, 'uidNext'));
        const wasAnnounced = packedUidMatcher(announcedUids);
        const fresh = (Number.isFinite(storedUidNext) ? messages.filter(messageData => messageData.uid + 1 > storedUidNext) : messages).filter(
            messageData => !wasAnnounced(messageData.uid)
        );
        if (!fresh.length) {
            return;
        }

        const txn = createTransaction(this.connection.redis, { logger: this.logger });
        queueNotifications(txn, this.mailbox.getNotificationsKey(), fresh);
        const uidNext = fresh[fresh.length - 1].uid + 1;
        txn.add('hUpdateBigger', mailboxKey, 'uidNext', uidNext, uidNext);
        await txn.execOrThrow();
    }

    /**
     * Full sync: compares a chunk of fetched messages with the index. The index is read once for
     * the chunk, as every entry from the last compared UID to the chunk's last one, instead of once
     * per message, which made a resync of an unchanged folder cost a round trip per message.
     *
     * The entries between two consecutive fetched messages are the messages the server no longer
     * has, but only when nothing on the server lies between those two: their sequence numbers have
     * to be adjacent. Otherwise one of them is a message the server answered without UID or FLAGS
     * (a partial row), or the numbering shifted under an expunge during the pass, and any of the
     * entries could be it, so they are left for the next pass. Deletions used to be worked out from
     * how far an entry's position in the index had moved from its sequence number, which took the
     * wrong entries whenever a message missing from the index sat among them: it reported that one
     * deleted and kept the one actually gone
     * @param {Object[]} messages - Fetched messages in UID order, all above position.uid
     * @param {{uid: number, seq: number}} position - Last message compared, updated as the chunk is processed
     */
    async syncFetchedChunk(messages, position) {
        if (!messages.length) {
            return;
        }

        const stored = await this.mailbox.entryListRange(position.uid, messages[messages.length - 1].uid);

        const fresh = [];
        const changed = [];
        const gone = [];
        let next = 0;
        for (const messageData of messages) {
            const gap = [];
            while (next < stored.length && stored[next].uid < messageData.uid) {
                gap.push(stored[next++]);
            }
            const storedMessage = next < stored.length && stored[next].uid === messageData.uid ? stored[next++] : null;

            if (gap.length) {
                gone.push(...this.gapDeletions(gap, messageData.seq - position.seq - 1));
            }

            if (!storedMessage || !storedMessage.entry) {
                // a message the index does not know
                fresh.push(messageData);
            } else {
                const changes = compareExisting(storedMessage.entry, messageData);
                if (changes) {
                    changed.push({ messageData, changes });
                }
            }

            position.uid = messageData.uid;
            position.seq = messageData.seq;
        }

        await this.writeChunk(fresh, changed);
        await this.expungeStoredMany(gone);
    }

    /**
     * Writes what a chunk compared: the index entries of its new and changed messages and the
     * notifications queue entries of the new ones, in one transaction, then reports each changed
     * message. The index write can not refuse a message with a UID (it replaces whatever held the
     * UID), so the new messages are queued alongside it
     * @param {Object[]} fresh - Fetched messages the index did not know
     * @param {Array<{messageData: Object, changes: Object}>} changed - Messages whose flags or labels changed
     */
    async writeChunk(fresh, changed) {
        if (!fresh.length && !changed.length) {
            return;
        }
        const txn = createTransaction(this.connection.redis, { logger: this.logger });
        queueNotifications(txn, this.mailbox.getNotificationsKey(), this.mailbox.entryListSetMany(txn, fresh));
        const indexed = new Set(
            this.mailbox.entryListSetMany(
                txn,
                changed.map(entry => entry.messageData)
            )
        );
        await txn.execOrThrow();

        // one stored status read for the messages reported, not one per message
        const statusCache = new Map();
        for (const { messageData, changes } of changed) {
            if (indexed.has(messageData)) {
                await this.mailbox.processChanges(messageData, changes, statusCache);
            }
        }
    }

    /**
     * The index entries to report deleted from a gap: all of them when the server has nothing
     * between the messages around it, none otherwise
     * @param {Object[]} entries - Index entries, from entryListRange()
     * @param {number} unseen - Server messages between the two fetched messages that were not compared
     * @returns {number[]} UIDs
     */
    gapDeletions(entries, unseen) {
        if (unseen !== 0) {
            this.logger.debug({ msg: 'Kept index entries next to messages not compared', entries: entries.length, unseen });
            return [];
        }
        this.logger.trace({ msg: 'Deleted range', inloop: true, entries: entries.length });
        return entries.map(entry => entry.uid);
    }

    /**
     * Removes entries from the index, and their notifications queue entries, in one round trip and
     * reports each message deleted
     * @param {number[]} uids
     */
    async expungeStoredMany(uids) {
        const statusCache = new Map();
        for (const deletedEntry of await this.mailbox.entryListExpungeMany(uids)) {
            await this.mailbox.processDeleted(deletedEntry, { statusCache, dequeued: true });
        }
    }

    /**
     * Full sync: reports the index entries past the last message compared as deleted, unless the
     * server has messages past it that could not be compared (a partial row at the end), which used
     * to be reported deleted as well
     * @param {{uid: number, seq: number}} position - Last message compared
     * @param {number} serverMessages - Messages in the folder
     */
    async expungeTrailing(position, serverMessages) {
        if (serverMessages > position.seq) {
            this.logger.debug({ msg: 'Kept index entries past messages not compared', position, serverMessages });
            return;
        }
        // A chunk at a time: after a mass deletion this can be most of the folder. The cursor moves
        // past each chunk read, so an entry the expunge refuses can not bring the same chunk back
        let after = position.uid;
        let uids;
        do {
            uids = await this.mailbox.entryListUidsAfter(after, SYNC_CHUNK_SIZE);
            if (uids.length) {
                this.logger.trace({ msg: 'Deleted range', inloop: false, entries: uids.length, after });
                await this.expungeStoredMany(uids);
                after = uids[uids.length - 1];
            }
        } while (uids.length === SYNC_CHUNK_SIZE);
    }

    /**
     * Partial sync - fetches only changed messages using MODSEQ or UID range
     * Used for incremental updates when we know something changed
     */
    async runPartialSync() {
        let lock = await this.mailbox.getMailboxLock(null, { description: 'Partial sync' });
        this.connection.syncing = true;
        this.mailbox.syncing = true;
        try {
            if (!this.connection.imapClient) {
                throw connectionNotAvailableError();
            }

            // Read under the lock for the same reason as in runFastSync()
            let storedStatus = await this.mailbox.getStoredStatus();
            let mailboxStatus = this.mailbox.getMailboxStatus();

            let fields = { uid: true, flags: true, modseq: true, emailId: true, labels: true, internalDate: true };
            let range = '1:*';
            let opts = {
                uid: true
            };

            // Use CONDSTORE if available for efficient change detection
            if (this.connection.imapClient.enabled.has('CONDSTORE') && storedStatus.highestModseq) {
                // Only fetch messages changed since last known MODSEQ
                opts.changedSince = storedStatus.highestModseq;
            } else if (storedStatus.uidNext) {
                // Fall back to fetching new messages only
                range = `${storedStatus.uidNext}:*`;
            }

            if (mailboxStatus.messages) {
                // only fetch messages if there are some
                let fetchCompleted = false;
                let fetchRetryCount = 0;
                let fetchStartTime = Date.now();
                while (!fetchCompleted) {
                    // Get fresh imapClient reference inside retry loop
                    let imapClient = this.connection.imapClient;
                    if (!imapClient || !imapClient.usable) {
                        this.logger.debug({ msg: 'IMAP client not available for partial sync' });
                        throw connectionNotAvailableError();
                    }

                    try {
                        // Fetch and process each message
                        for await (let messageData of imapClient.fetch(range, fields, opts)) {
                            if (!messageData || !messageData.uid || (fields.flags && !messageData.flags)) {
                                //TODO: support partial responses
                                this.logger.debug({ msg: 'Partial FETCH response', code: 'partial_fetch', query: { range, fields, opts } });
                                continue;
                            }

                            // ignore Recent flag
                            messageData.flags.delete('\\Recent');

                            let storedMessage = await this.mailbox.entryListGet(messageData.uid, { uid: true });

                            let changes;
                            if (!storedMessage) {
                                // New message: indexed and queued for processing in one transaction.
                                // Written apart, a queue write Redis refused after the index write
                                // went through left a message the retried FETCH found indexed, so
                                // it was never announced
                                await this.writeChunk([messageData], []);
                            } else if ((changes = compareExisting(storedMessage.entry, messageData))) {
                                // Existing message with changes
                                let seq = await this.mailbox.entryListSet(messageData);
                                if (seq) {
                                    await this.mailbox.processChanges(messageData, changes);
                                }
                            }
                        }
                        try {
                            // clear failure flag
                            await this.connection.redis.hdel(this.connection.getAccountKey(), 'syncError');
                        } catch (err) {
                            // ignore
                        }
                        fetchCompleted = true;
                    } catch (err) {
                        if (isTransientRedisError(err)) {
                            // Redis refused to store what the FETCH returned, which fetching it
                            // again from the server cannot change; the pass ends and gives the
                            // mailbox lock back, and the caller runs it again once Redis recovers
                            // (Mailbox.schedulePartialSync())
                            throw err;
                        }
                        try {
                            // set failure flag
                            await this.connection.redis.hSetExists(
                                this.connection.getAccountKey(),
                                'syncError',
                                JSON.stringify({
                                    path: this.mailbox.path,
                                    time: new Date().toISOString(),
                                    error: {
                                        error: err.message,
                                        responseStatus: err.responseStatus,
                                        responseText: err.responseText
                                    }
                                })
                            );
                        } catch (err) {
                            // ignore
                        }

                        // Retry with exponential backoff
                        if (syncInterrupted(imapClient, err)) {
                            // connection closed, throw so callers know sync was interrupted
                            throw connectionClosedError(err);
                        }

                        const fetchRetryDelay = calculateFetchBackoff(++fetchRetryCount);
                        this.logger.warn({ msg: 'FETCH failed, retrying', retryDelay: Math.round(fetchRetryDelay), err });
                        await new Promise(r => setTimeout(r, fetchRetryDelay));

                        if (syncInterrupted(imapClient, err)) {
                            // connection closed, throw so callers know sync was interrupted
                            throw connectionClosedError(err);
                        }

                        checkFetchRetryTimeout(fetchRetryCount, fetchStartTime);
                    }
                }
            }

            // Persist the pre-sync snapshot so any arrivals that landed
            // during this FETCH are still detected as drift on the next trigger.
            await this.mailbox.updateStoredStatus(mailboxStatus);

            await this.mailbox.publishSyncedEvents(storedStatus);
        } finally {
            this.releaseSyncLock(lock);
        }
    }

    /**
     * Decides whether one row of a full sync FETCH is compared with the index, counting it by kind
     * and logging the ones that cannot be used
     * @param {Object} messageData - The row
     * @param {number} lastUid - The highest UID compared or pending so far
     * @param {Object} query - The FETCH, { range, fields, opts }, for the log
     * @param {Object} responseCounters - Rows seen by kind, counted up
     * @returns {boolean} True for a row to compare with the index; false for an empty or partial
     *     row, or one an earlier batch already returned
     */
    classifyFetchRow(messageData, lastUid, query, responseCounters) {
        if (!messageData) {
            this.logger.debug({ msg: 'Empty FETCH response', code: 'empty_fetch', query });
            responseCounters.empty++;
            return false;
        }

        if (!messageData.uid || (query.fields.flags && !messageData.flags)) {
            // TODO: support partial responses
            // For now, without UID or FLAGS there's nothing to do
            this.logger.debug({
                msg: 'Partial FETCH response',
                code: 'partial_fetch',
                query,
                responseKeys: Object.keys(messageData)
            });
            responseCounters.partial++;
            return false;
        }

        if (messageData.uid <= lastUid) {
            // already processed in the previous batch
            // probably an older email was deleted which shifted message entries
            return false;
        }

        responseCounters.messages++;
        return true;
    }

    /**
     * Runs one FETCH of a full sync batch and compares what it returns with the index. The rows
     * are compared in chunks (see syncFetchedChunk()); rows of a chunk not compared yet when the
     * FETCH fails are dropped, and the retry fetches them again
     * @param {Object} imapClient - The connection to fetch on
     * @param {Object} batch - { loopId, batchNumber, range, fields, opts }
     * @param {Object} retry - { count, total, startTime }, for the log
     * @param {Object} mailboxStatus - The folder status the batch runs with, for the log
     * @param {Object} position - The last message compared with the index, moved on
     * @param {Object} responseCounters - Rows seen by kind, counted up
     */
    async fetchBatchOnce(imapClient, batch, retry, mailboxStatus, position, responseCounters) {
        const { loopId, batchNumber, range, fields, opts } = batch;
        const query = { range, fields, opts };

        this.logger.debug({
            msg: 'Starting FETCH command',
            code: 'fetch_start',
            loopId,
            batchNumber,
            range,
            retryCount: retry.count,
            totalMessages: mailboxStatus.messages
        });

        let pending = [];
        for await (let messageData of imapClient.fetch(range, fields, opts)) {
            if (!this.classifyFetchRow(messageData, pending.length ? pending[pending.length - 1].uid : position.uid, query, responseCounters)) {
                continue;
            }

            if (fields.internalDate && !messageData.internalDate) {
                this.logger.debug({
                    msg: 'Missing INTERNALDATE',
                    code: 'fetch_date_missing',
                    query,
                    responseKeys: Object.keys(messageData)
                });
            }

            // ignore Recent flag
            messageData.flags.delete('\\Recent');

            pending.push(messageData);
            if (pending.length >= SYNC_CHUNK_SIZE) {
                await this.syncFetchedChunk(pending, position);
                pending = [];
            }
        }
        await this.syncFetchedChunk(pending, position);

        try {
            // clear failure flag
            await this.connection.redis.hdel(this.connection.getAccountKey(), 'syncError');
        } catch (err) {
            // ignore
        }

        this.logger.debug({
            msg: 'FETCH completed successfully',
            code: 'fetch_success',
            loopId,
            batchNumber,
            range,
            retryCount: retry.count
        });
    }

    /**
     * Handles a failed full sync FETCH: ends the pass when the connection is gone, otherwise records
     * the failure on the account, waits, checks that the folder is still the one selected, and
     * reads the folder status again, since it can have changed while the batch failed
     * @param {Object} imapClient - The connection the FETCH ran on
     * @param {Error} err - The FETCH failure
     * @param {Object} batch - { loopId, batchNumber, range }
     * @param {Object} retry - { count, total, startTime }; count is this batch's, total the pass's
     * @param {Object} mailboxStatus - The folder status the batch ran with
     * @returns {Promise<Object>} The folder status to continue with
     */
    async handleFetchFailure(imapClient, err, batch, retry, mailboxStatus) {
        const { loopId, batchNumber, range } = batch;

        if (syncInterrupted(imapClient, err)) {
            // A connection dropped mid-FETCH is the most common way a full sync
            // dies, and this path sets no syncError flag, so report it here
            this.logger.warn({
                msg: 'FETCH failed, connection is no longer usable',
                code: 'fetch_error',
                loopId,
                batchNumber,
                range,
                retryCount: retry.count,
                totalMessages: mailboxStatus.messages,
                err
            });

            throw connectionClosedError(err);
        }

        try {
            // set failure flag
            await this.connection.redis.hSetExists(
                this.connection.getAccountKey(),
                'syncError',
                JSON.stringify({
                    path: this.mailbox.path,
                    time: new Date().toISOString(),
                    error: {
                        error: err.message,
                        responseStatus: err.responseStatus,
                        responseText: err.responseText
                    }
                })
            );
        } catch (err) {
            // ignore
        }

        // Retry with exponential backoff
        retry.total++;
        const fetchRetryDelay = calculateFetchBackoff(++retry.count);
        this.logger.warn({
            msg: 'FETCH failed, retrying',
            code: 'fetch_error',
            loopId,
            batchNumber,
            range,
            retryCount: retry.count,
            totalMessages: mailboxStatus.messages,
            retryDelay: Math.round(fetchRetryDelay),
            err
        });
        await new Promise(r => setTimeout(r, fetchRetryDelay));

        if (syncInterrupted(imapClient, err)) {
            // connection closed, throw so callers know sync was interrupted
            throw connectionClosedError(err);
        }

        // Verify we're still on the correct mailbox after the delay
        // Another operation might have changed the mailbox while we were waiting
        const currentMailbox = this.connection.imapClient?.mailbox;
        if (!currentMailbox || !samePath(currentMailbox.path, this.mailbox.path)) {
            this.logger.warn({
                msg: 'Mailbox changed during retry delay, aborting sync',
                expectedPath: this.mailbox.path,
                currentPath: currentMailbox ? currentMailbox.path : 'none',
                loopId
            });
            throw new Error('Mailbox changed during sync operation', { cause: err });
        }

        // Refresh mailbox status in case it changed
        const refreshedStatus = this.mailbox.getMailboxStatus();

        this.logger.debug({
            msg: 'Refreshed mailbox status after error',
            code: 'mailbox_status_refresh',
            loopId,
            batchNumber,
            oldMessages: mailboxStatus.messages,
            newMessages: refreshedStatus.messages,
            range
        });

        checkFetchRetryTimeout(retry.total, retry.startTime);

        return refreshedStatus;
    }

    /**
     * Ends a full sync: removes what the pass did not see, stores the status and announces what it
     * found
     * @param {Object} position - The last message compared with the index
     * @param {Object} mailboxStatus - The folder status of the pass
     */
    async finishFullSync(position, mailboxStatus) {
        // Delete any messages that weren't seen in this sync
        await this.expungeTrailing(position, mailboxStatus.messages);

        // Persist the pre-sync snapshot (plus the full-sync timestamp) so
        // any arrivals that landed during this FETCH are still detected as
        // drift on the next trigger.
        let status = Object.assign({}, mailboxStatus, { lastFullSync: new Date() });

        await this.mailbox.updateStoredStatus(status);
        let storedStatus = await this.mailbox.getStoredStatus();

        await this.mailbox.publishSyncedEvents(storedStatus);
    }

    /**
     * Full sync - fetches all messages and detects additions, deletions, and changes
     * Most thorough but slowest sync method
     */
    async runFullSync() {
        let fields = { uid: true, flags: true, modseq: true, emailId: true, labels: true, internalDate: true };
        let opts = {};

        let lock = await this.mailbox.getMailboxLock(null, { description: 'Full sync' });
        this.connection.syncing = true;
        this.mailbox.syncing = true;
        try {
            // Generate unique ID for this sync loop to track batch ordering
            const loopId = crypto.randomUUID();

            let mailboxStatus = this.mailbox.getMailboxStatus();

            this.logger.debug({
                msg: 'Starting full sync',
                code: 'full_sync_start',
                loopId,
                mailboxStatus
            });

            // The last message compared with the index, shared by every batch, see syncFetchedChunk()
            let position = { uid: 0, seq: 0 };

            let responseCounters = {
                empty: 0,
                partial: 0,
                messages: 0
            };

            if (mailboxStatus.messages) {
                this.logger.debug({
                    msg: 'Running FETCH',
                    code: 'run_fetch',
                    query: { fields, opts },
                    expectedMessages: mailboxStatus.messages,
                    mailbox: mailboxStatus,
                    maxBatchSize: FETCH_BATCH_SIZE,
                    expectedBatches: Math.ceil(mailboxStatus.messages / FETCH_BATCH_SIZE)
                });

                // Process messages in batches to avoid memory issues
                let range = false;
                let batchNumber = 0;
                let retry = { count: 0, total: 0, startTime: Date.now() };
                // process messages in batches
                while ((range = getFetchRange(mailboxStatus.messages, range))) {
                    batchNumber++;
                    this.logger.debug({
                        msg: 'Processing batch',
                        code: 'fetch_batch',
                        loopId,
                        batchNumber,
                        range,
                        totalMessages: mailboxStatus.messages,
                        previousRange: batchNumber > 1 ? 'calculated' : 'initial'
                    });
                    const batch = { loopId, batchNumber, range, fields, opts };
                    let fetchCompleted = false;
                    retry.count = 0;
                    while (!fetchCompleted) {
                        // Get fresh imapClient reference inside retry loop
                        // This ensures we use the current connection state
                        const imapClient = this.connection.imapClient;
                        if (!imapClient || !imapClient.usable) {
                            this.logger.debug({ msg: 'IMAP client not available for FETCH' });
                            throw connectionNotAvailableError();
                        }

                        try {
                            await this.fetchBatchOnce(imapClient, batch, retry, mailboxStatus, position, responseCounters);
                            fetchCompleted = true;
                        } catch (err) {
                            // the refreshed status moves where the remaining batches end
                            mailboxStatus = await this.handleFetchFailure(imapClient, err, batch, retry, mailboxStatus);
                        }
                    }
                }
            }

            await this.finishFullSync(position, mailboxStatus);
        } finally {
            this.releaseSyncLock(lock);
        }
    }
}

module.exports = {
    SyncOperations,
    checkFetchRetryTimeout,
    getFetchRange,
    isRecentFullSync,
    hasUidValidityChanged,
    hasNoModseqChanges,
    canUseCondstorePartialSync,
    canUseSimplePartialSync,
    canSkipSync,
    shouldSeedLostIndex,
    packUids,
    packedUidMatcher,
    fastSyncStatus,
    FETCH_BATCH_SIZE,
    FULL_SYNC_DELAY
};
