'use strict';

// What the console shows about the instance next to its actions, read often and therefore cheap: no
// record of an account is read. Accounts, messages and queues are the business of the web interface.

const { REDIS_PREFIX } = require('../consts');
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
 * The state of the instance
 * @param {Object} opts
 * @param {Object} opts.redis - The client of lib/db.js
 * @param {Object} [opts.queues] - { notify }, that of lib/db.js by default
 * @returns {Promise<{found: boolean, running: boolean|null, admin: Object, accounts: number, paused: number, version: string|null, run: number|null}>}
 *   `found` is false when no EmailEngine has used this database, `admin` is what getAdminStatus() returns, `version` and `run` belong to the last start of the server
 */
async function getStatus({ redis, queues }) {
    const [found, running, admin, accounts, paused, record] = await Promise.all([
        redis.exists(`${REDIS_PREFIX}settings`),
        isServerRunning({ redis, queue: queues && queues.notify }),
        getAdminStatus(),
        redis.scard(ACCOUNTS_KEY),
        countHeldAccounts(redis),
        readInstanceRecord(redis)
    ]);
    return { found: !!found, running, admin, accounts, paused, version: record && record.version, run: record && record.run };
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
