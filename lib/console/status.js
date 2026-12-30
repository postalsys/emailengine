'use strict';

// What the console shows about the instance next to its actions, read often and therefore cheap: no
// record of an account is read. Accounts, messages and queues are the business of the web interface.

const { REDIS_PREFIX } = require('../consts');
const { redisMemoryWarnings } = require('../redis-memory-warnings');
const { getLicense } = require('./license');
const { ACCOUNTS_KEY } = require('../account-cap');
const { countHeldAccounts, isServerListening } = require('../account-hold');
const { getAdminStatus } = require('./admin');
const { testSecret } = require('./connection');
const { readInstanceRecord } = require('../instance-record');

/**
 * Whether a server works on this database. It listens on the channel account holds are announced on;
 * one of a version before that channel shows by its queue workers
 * @param {Object} opts
 * @param {Object} opts.redis
 * @param {Object} [opts.queue] - The BullMQ notify queue
 * @returns {Promise<boolean|null>} null when Redis does not say (both commands can be forbidden)
 */
async function isServerRunning({ redis, queue }) {
    try {
        if (await isServerListening(redis)) {
            return true;
        }
        const db = String((redis.options && redis.options.db) || 0);
        const workers = await (queue || require('../db').notifyQueue).getWorkers();
        return workers.some(worker => String(worker.db) === db);
    } catch (err) {
        return null;
    }
}

/**
 * What Redis says about its memory
 * @param {Object} redis
 * @returns {Promise<{version: string|null, used: number, max: number, evicts: boolean, nearlyFull: boolean}|null>} null when it does not tell
 */
async function readRedisState(redis) {
    let info;
    try {
        info = Object.fromEntries((await redis.info()).split(/\r?\n/).map(line => line.split(/:(.*)/).slice(0, 2)));
    } catch (err) {
        return null;
    }
    const warnings = redisMemoryWarnings(info).map(({ key }) => key);
    return {
        version: info.redis_version || null,
        used: Number(info.used_memory) || 0,
        max: Number(info.maxmemory) || 0,
        // The policy and not the counter of evicted keys, which stays after the policy is corrected
        evicts: !!info.maxmemory_policy && info.maxmemory_policy !== 'noeviction',
        nearlyFull: warnings.includes('memory-limit')
    };
}

/**
 * The state of the instance
 * @param {Object} opts
 * @param {Object} opts.redis - The client of lib/db.js
 * @param {Object} [opts.queues] - { notify }, that of lib/db.js by default
 * @returns {Promise<{found: boolean, neverStarted: boolean, running: boolean|null, admin: Object, accounts: number, paused: number, tokens: number, version: string|null, run: number|null, started: string|null, license: Object, memory: Object|null}>}
 *   `found` is false when no EmailEngine has used this database, and `neverStarted` is true when it was
 *   only prepared: every start of the server counts itself. `admin` is what getAdminStatus() returns,
 *   `version`, `run` and `started` belong to the last start
 */
async function getStatus({ redis, queues }) {
    const settingsKey = `${REDIS_PREFIX}settings`;
    const [found, starts, running, admin, accounts, paused, tokens, record, license, memory] = await Promise.all([
        // An import can bring accounts or tokens alone
        redis.exists(settingsKey, ACCOUNTS_KEY, `${REDIS_PREFIX}tokens`),
        redis.hget(settingsKey, 'run'),
        isServerRunning({ redis, queue: queues && queues.notify }),
        getAdminStatus(),
        redis.scard(ACCOUNTS_KEY),
        countHeldAccounts(redis),
        redis.hlen(`${REDIS_PREFIX}tokens`),
        readInstanceRecord(redis),
        getLicense({ redis }),
        readRedisState(redis)
    ]);
    const { version = null, run = null, started = null } = record || {};
    return { found: !!found, neverStarted: !starts && !running, running, admin, accounts, paused, tokens, version, run, started, license, memory };
}

/**
 * Whether the secret of this process fits the database, tried on one credential
 * @param {Object} opts
 * @param {Object} opts.redis
 * @param {string} [opts.secret]
 * @returns {Promise<string>} See testSecret()
 */
const checkSecret = ({ redis, secret }) => testSecret(redis, { secret });

module.exports = { isServerRunning, getStatus, checkSecret };
