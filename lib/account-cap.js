'use strict';

/**
 * The account cap of a limited license (lib/license-limits.js), against Redis.
 *
 * Account.create() records when an account was first created in the `ia:created` sorted set (score:
 * milliseconds, written NX so re-saving an account keeps its place). Under a cap the oldest accounts
 * keep syncing and the rest are held: the main thread does not assign them to a worker, and lists
 * them in `ia:capheld` so the admin pages can say so. Nothing is deleted. Accounts that predate the
 * record are backfilled with score 0, so they count as older than every account created since.
 */

const { REDIS_PREFIX } = require('./consts');
const { allowedAccounts, heldAccountRefusal, UPGRADE_URL } = require('./license-limits');

const ACCOUNTS_KEY = `${REDIS_PREFIX}ia:accounts`;
const CREATED_KEY = `${REDIS_PREFIX}ia:created`;
const HELD_KEY = `${REDIS_PREFIX}ia:capheld`;

/**
 * Every registered account with its creation time, backfilling the ones without a record
 * @param {Object} redis
 * @returns {Promise<Array<{account: string, created: number}>>}
 */
async function creationOrder(redis) {
    const [[, members], [, scored]] = await redis.multi().smembers(ACCOUNTS_KEY).zrange(CREATED_KEY, 0, -1, 'WITHSCORES').exec();

    const created = new Map();
    for (let i = 0; i + 1 < scored.length; i += 2) {
        created.set(scored[i], Number(scored[i + 1]) || 0);
    }

    const missing = members.filter(account => !created.has(account));
    if (missing.length) {
        await redis.zadd(CREATED_KEY, 'NX', ...missing.flatMap(account => [0, account]));
    }

    return members.map(account => ({ account, created: created.get(account) || 0 }));
}

/**
 * Which accounts sync under a cap, and records the held ones for the admin pages
 * @param {Object} redis
 * @param {number|null} cap
 * @returns {Promise<{allowed: (Set<string>|null), held: Set<string>, total: number}>} allowed is null
 *   when every account syncs
 */
async function applyAccountCap(redis, cap) {
    if (cap === null || cap === undefined) {
        await redis.del(HELD_KEY);
        return { allowed: null, held: new Set(), total: await redis.scard(ACCOUNTS_KEY) };
    }

    const entries = await creationOrder(redis);
    const allowed = allowedAccounts(entries, cap);
    const held = new Set(allowed ? entries.map(entry => entry.account).filter(account => !allowed.has(account)) : []);

    let multi = redis.multi().del(HELD_KEY);
    if (held.size) {
        multi = multi.sadd(HELD_KEY, ...held);
    }
    await multi.exec();

    return { allowed, held, total: entries.length };
}

/**
 * The accounts held back by the cap, as last recorded by the main thread
 * @param {Object} redis
 * @returns {Promise<Set<string>>}
 */
async function heldAccounts(redis) {
    return new Set(await redis.smembers(HELD_KEY));
}

/**
 * The refusal for an account the cap holds back, for the paths that reach a mailbox without going
 * through the main thread (the IMAP proxy logs in to the upstream server itself); everything else
 * is refused by the main thread. Names the cap when the main thread can be asked for it
 * @param {Object} redis
 * @param {string} account
 * @param {Function} call - RPC to the main thread
 * @returns {Promise<Error|null>}
 */
async function heldRefusal(redis, account, call) {
    const held = await heldAccounts(redis);
    if (!held.has(account)) {
        return null;
    }
    let cap = null;
    try {
        const licenseInfo = await call({ cmd: 'license' });
        cap = licenseInfo && licenseInfo.accountLimit ? licenseInfo.accountLimit.limit : null;
    } catch (err) {
        // the refusal still stands, it only cannot name the number
    }
    return heldAccountRefusal(account, held, cap);
}

/**
 * What the account pages say about the cap: the notice on the list and on a held account's page
 * @param {Object} redis
 * @param {Object} licenseInfo - request.app.licenseInfo
 * @param {string} [account] - on an account's own page, whether it is one of the held ones
 * @returns {Promise<Object>} { accountLimit, upgradeUrl, accountCapHeld? }
 */
async function accountCapView(redis, licenseInfo, account) {
    let accountLimit = (licenseInfo && licenseInfo.accountLimit) || null;
    let view = { accountLimit: accountLimit && accountLimit.held ? accountLimit : null, upgradeUrl: UPGRADE_URL };
    if (account && view.accountLimit) {
        view.accountCapHeld = (await heldAccounts(redis)).has(account);
    }
    return view;
}

/**
 * Marks the listed accounts the cap holds back (`capHeld`)
 * @param {Object} redis
 * @param {Array<Object>} rows - the account list rows
 * @returns {Promise<Array<Object>>} the same rows
 */
async function markHeldAccounts(redis, rows) {
    let held = await heldAccounts(redis);
    if (held.size) {
        for (let row of rows) {
            row.capHeld = held.has(row.account);
        }
    }
    return rows;
}

module.exports = { creationOrder, applyAccountCap, heldAccounts, heldRefusal, accountCapView, markHeldAccounts, ACCOUNTS_KEY, CREATED_KEY, HELD_KEY };
