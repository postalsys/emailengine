'use strict';

/**
 * The stored hold of an account: a held account stays registered but no worker gets it, so nothing
 * connects, syncs or subscribes for it, whatever its type. The hold is kept in Redis (the `ia:hold`
 * hash, account id to a JSON description), which is what makes it outlive a restart; imported
 * accounts arrive under one (lib/console/import.js).
 *
 * The main thread owns the assignment and follows this hash the way it follows the account cap
 * (lib/account-cap.js): it reads the hash at startup, and again whenever a change is announced on
 * the channel below. Redis pub/sub rather than a worker message, because holds are changed by the
 * command line, a process that has no worker channel (lib/revocation-events.js does the same).
 */

const { accountDataKey } = require('./redis-keys');
const { REDIS_PREFIX } = require('./consts');

const HOLD_KEY = `${REDIS_PREFIX}ia:hold`;
const ACCOUNTS_KEY = `${REDIS_PREFIX}ia:accounts`;

const PAUSED_STATE = 'paused';
const RELEASED_STATE = 'init';

// Accounts handled in one round trip
const BATCH_SIZE = 500;

/**
 * The channel a hold change is announced on. Pub/sub ignores the selected database, so its number is
 * part of the name: two instances sharing a Redis server must not answer for each other
 * @param {Object} redis
 * @returns {string}
 */
const holdChannel = redis => `${REDIS_PREFIX}ee:holds:${(redis.options && redis.options.db) || 0}`;

/**
 * The stored description of a hold
 * @param {Object} [opts]
 * @param {string} [opts.reason] - Why the account is held, e.g. 'import'
 * @param {number} [opts.now]
 * @returns {string}
 */
const holdEntry = ({ reason, now } = {}) => JSON.stringify({ since: now || Date.now(), reason: reason || null });

function parseHold(account, stored) {
    let entry;
    try {
        entry = JSON.parse(stored);
    } catch (err) {
        // the entry still holds the account, it only cannot say since when
    }
    entry = entry && typeof entry === 'object' ? entry : {};
    return { account, since: Number(entry.since) || null, reason: typeof entry.reason === 'string' ? entry.reason : null };
}

function* batches(list) {
    for (let pos = 0; pos < list.length; pos += BATCH_SIZE) {
        yield list.slice(pos, pos + BATCH_SIZE);
    }
}

async function execOrThrow(pipeline) {
    const results = await pipeline.exec();
    for (const [err] of results || []) {
        if (err) {
            throw err;
        }
    }
    return (results || []).map(([, value]) => value);
}

/**
 * Tells a running server that the holds changed
 * @param {Object} redis
 * @returns {Promise<boolean>} Whether a server received it
 */
async function announceHolds(redis) {
    return Number(await redis.publish(holdChannel(redis), 'changed')) > 0;
}

/**
 * Whether a server that follows the holds of this database is running. It listens on the hold
 * channel for as long as it lives
 * @param {Object} redis
 * @returns {Promise<boolean>}
 */
async function isServerListening(redis) {
    const reply = await redis.pubsub('NUMSUB', holdChannel(redis));
    const count = Array.isArray(reply) ? reply[1] : Object.values(reply || {})[0];
    return Number(count) > 0;
}

/**
 * Holds registered accounts
 * @param {Object} redis - The client of lib/db.js
 * @param {string[]} accounts
 * @param {Object} [opts]
 * @param {string} [opts.reason]
 * @returns {Promise<{held: string[], missing: string[], applied: boolean}>} `missing` are ids that
 *   are not registered; `applied` tells whether a running server took the change over at once
 */
async function holdAccounts(redis, accounts, { reason } = {}) {
    const held = [];
    const missing = [];
    for (const batch of batches([...new Set(accounts)])) {
        const known = await execOrThrow(batch.reduce((pipeline, account) => pipeline.sismember(ACCOUNTS_KEY, account), redis.pipeline()));
        const registered = batch.filter((account, i) => known[i]);
        missing.push(...batch.filter((account, i) => !known[i]));
        if (!registered.length) {
            continue;
        }
        let multi = redis.multi();
        for (const account of registered) {
            multi = multi.hset(HOLD_KEY, account, holdEntry({ reason })).hSetExists(accountDataKey(account), 'state', PAUSED_STATE);
        }
        await execOrThrow(multi);
        held.push(...registered);
    }
    return { held, missing, applied: held.length ? await announceHolds(redis) : false };
}

/**
 * Releases held accounts. A running server connects them at once, otherwise the next start does
 * @param {Object} redis - The client of lib/db.js
 * @param {string[]} accounts
 * @param {Object} [opts]
 * @param {Function} [opts.onProgress]
 * @returns {Promise<{released: string[], notHeld: string[], applied: boolean}>}
 */
async function releaseAccounts(redis, accounts, { onProgress } = {}) {
    const released = [];
    const notHeld = [];
    const list = [...new Set(accounts)];
    for (const batch of batches(list)) {
        let multi = redis.multi();
        for (const account of batch) {
            multi = multi.hdel(HOLD_KEY, account).hSetIfEquals(accountDataKey(account), 'state', RELEASED_STATE, PAUSED_STATE);
        }
        const results = await execOrThrow(multi);
        batch.forEach((account, i) => (results[i * 2] ? released : notHeld).push(account));
        if (onProgress) {
            onProgress({ done: released.length + notHeld.length, total: list.length, step: 'release' });
        }
    }
    return { released, notHeld, applied: released.length ? await announceHolds(redis) : false };
}

/**
 * Releases every held account
 * @param {Object} redis - The client of lib/db.js
 * @param {Object} [opts]
 * @param {Function} [opts.onProgress]
 * @returns {Promise<{released: string[], notHeld: string[], applied: boolean}>}
 */
async function releaseAllAccounts(redis, opts) {
    return await releaseAccounts(redis, await redis.hkeys(HOLD_KEY), opts);
}

/**
 * The held accounts, longest held first
 * @param {Object} redis
 * @returns {Promise<Array<{account: string, since: number|null, reason: string|null}>>}
 */
async function listHeldAccounts(redis) {
    const entries = await redis.hgetall(HOLD_KEY);
    return Object.keys(entries || {})
        .map(account => parseHold(account, entries[account]))
        .sort((a, b) => (a.since || 0) - (b.since || 0) || (a.account < b.account ? -1 : 1));
}

const countHeldAccounts = async redis => await redis.hlen(HOLD_KEY);

const isAccountHeld = async (redis, account) => !!(await redis.hexists(HOLD_KEY, account));

/**
 * The refusal for an operation on a held account. Not permanent: a queued message waits, without
 * spending its attempts (lib/submit-processor.js), and goes out once the account is released
 * @returns {Error}
 */
function accountPausedError() {
    const err = new Error('This account is paused and not connected. Start it with "emailengine accounts start" to use it.');
    err.code = 'AccountPaused';
    err.statusCode = 503;
    err.permanent = false;
    return err;
}

/**
 * The refusal for the paths that reach a mailbox without going through the main thread, or null for
 * an account that is not held
 * @param {Object} redis
 * @param {string} account
 * @returns {Promise<Error|null>}
 */
async function pausedRefusal(redis, account) {
    return (await isAccountHeld(redis, account)) ? accountPausedError() : null;
}

/**
 * What a set of holds read from Redis changes against the set the main thread acts by
 * @param {Set<string>} current - The holds in effect
 * @param {Iterable<string>} stored - The holds in Redis
 * @returns {{added: string[], removed: string[]}}
 */
function diffHolds(current, stored) {
    const next = new Set(stored);
    return {
        added: [...next].filter(account => !current.has(account)),
        removed: [...current].filter(account => !next.has(account))
    };
}

/**
 * Stores the paused state of held accounts for this run of the server, so the listings report it and
 * not the `init` an account no worker has processed yet reads as
 * @param {Object} redis - The client of lib/db.js
 * @param {string[]} accounts
 * @param {number} runIndex
 * @returns {Promise<void>}
 */
async function storePausedState(redis, accounts, runIndex) {
    for (const batch of batches(accounts)) {
        let pipeline = redis.pipeline();
        for (const account of batch) {
            pipeline = pipeline
                .hSetExists(accountDataKey(account), 'state', PAUSED_STATE)
                .hSetBigger(accountDataKey(account), 'runIndex', (Number(runIndex) || 0).toString());
        }
        await execOrThrow(pipeline);
    }
}

module.exports = {
    HOLD_KEY,
    PAUSED_STATE,
    holdChannel,
    holdEntry,
    announceHolds,
    isServerListening,
    holdAccounts,
    releaseAccounts,
    releaseAllAccounts,
    listHeldAccounts,
    countHeldAccounts,
    isAccountHeld,
    accountPausedError,
    pausedRefusal,
    diffHolds,
    storePausedState
};
