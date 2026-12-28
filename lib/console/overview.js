'use strict';

// The state of an instance as far as Redis tells it, without asking the server: what the console
// shows on its first screen, and works when the server does not run.

const packageData = require('../../package.json');
const { accountDataKey } = require('../redis-keys');
const { REDIS_PREFIX, AUTH_FAILURE_DISABLED_FIELD } = require('../consts');
const { ACCOUNTS_KEY } = require('../account-cap');
const { HOLD_KEY, PAUSED_STATE, isServerListening } = require('../account-hold');
const { getDisplayState, ERROR_STATES } = require('../account/account-state');
const { isApiBasedApp } = require('../oauth2-apps');
const { getRedisStats, getDateBuckets } = require('../tools');
const { redisMemoryWarnings } = require('../redis-memory-warnings');
const { redisBackendWarnings } = require('../redis-backend-warnings');
const { queueStats } = require('../queue-stats');
const msgpack = require('../msgpack');
const { scanSet, pipelined, progressCounter } = require('./scan');
const { getAdminStatus } = require('./admin');
const { getLicense } = require('./license');

const SETTINGS_KEY = `${REDIS_PREFIX}settings`;
const HOUR = 3600 * 1000;
const HOURS_SHOWN = 24;
const FAILING_SHOWN = 10;

const ACCOUNT_FIELDS = ['email', 'name', 'state', 'runIndex', 'oauth2', 'imap', AUTH_FAILURE_DISABLED_FIELD, 'lastErrorState', 'lastError:first'];

const parseJson = stored => {
    try {
        return JSON.parse(stored || 'null');
    } catch (err) {
        return null;
    }
};

// ---- the server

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

// ---- accounts

async function loadApps(redis) {
    const ids = await redis.smembers(`${REDIS_PREFIX}oapp:i`);
    const row = ids.length ? await redis.hmgetBuffer(`${REDIS_PREFIX}oapp:c`, ...ids.map(id => `${id}:data`)) : [];
    return new Map(
        ids.map((id, i) => {
            try {
                return [id, msgpack.decode(row[i])];
            } catch (err) {
                return [id, null];
            }
        })
    );
}

/**
 * The type of an account, as Account.listAccounts() names it
 */
function accountType({ oauth2, imap, parked }, apps) {
    if (oauth2 && oauth2.provider) {
        const app = apps.get(oauth2.provider);
        return (app && app.provider) || 'oauth2';
    }
    if (oauth2 && oauth2.auth && oauth2.auth.delegatedAccount) {
        return 'delegated';
    }
    return imap && (!imap.disabled || parked) ? 'imap' : 'sending';
}

function readAccount(account, row, { apps, held, runIndex }) {
    const [email, name, state, accountRunIndex, oauth2Stored, imapStored, parked, errorStored, failingSince] = row;
    const oauth2 = parseJson(oauth2Stored);
    const app = oauth2 && oauth2.provider ? apps.get(oauth2.provider) : null;
    const displayState = getDisplayState({ state: state || 'init', runIndex: Number(accountRunIndex) || 0, isApi: !!app && isApiBasedApp(app) }, runIndex);
    const error = parseJson(errorStored) || {};
    return {
        account,
        email: email || (oauth2 && oauth2.auth && oauth2.auth.user) || null,
        name: name || null,
        type: accountType({ oauth2, imap: parseJson(imapStored), parked }, apps),
        state: held.has(account) ? PAUSED_STATE : displayState,
        since: failingSince && !isNaN(new Date(failingSince)) ? new Date(failingSince).toISOString() : null,
        error: error.response || error.description || error.serverResponseCode || null
    };
}

// Longest failing first, the ones without a date last
const byAge = (a, b) => ((a.since || '9') < (b.since || '9') ? -1 : 1);

/**
 * Accounts by state and by type, and the ones that have been failing the longest
 * @param {Object} opts
 * @param {Object} opts.redis
 * @param {boolean|null} [opts.serverRunning] - Without a server the last stored states are reported
 * @param {number} [opts.limit] - Failing accounts to list (10)
 * @param {Function} [opts.onProgress]
 * @param {AbortSignal} [opts.signal]
 * @returns {Promise<{total: number, paused: number, failing: number, byState: Object, byType: Object, longestFailing: Array<{account: string, email: string|null, name: string|null, type: string, state: string, since: string|null, error: string|null}>}>}
 */
async function getAccountOverview({ redis, serverRunning = null, limit = FAILING_SHOWN, onProgress, signal }) {
    const [apps, heldList, run, count] = await Promise.all([
        loadApps(redis),
        redis.hkeys(HOLD_KEY),
        redis.hget(SETTINGS_KEY, 'run'),
        redis.scard(ACCOUNTS_KEY)
    ]);
    const context = { apps, held: new Set(heldList), runIndex: serverRunning === false ? null : Number(run) || null };
    const progress = progressCounter(onProgress, 'accounts', count);
    const result = { total: count, paused: heldList.length, failing: 0, byState: {}, byType: {}, longestFailing: [] };
    for await (const ids of scanSet(redis, ACCOUNTS_KEY, { signal })) {
        const rows = await pipelined(redis, ids, (pipeline, id) => pipeline.hmget(accountDataKey(id), ...ACCOUNT_FIELDS));
        const accounts = rows.map((row, i) => readAccount(ids[i], row, context));
        for (const { state, type } of accounts) {
            result.byState[state] = (result.byState[state] || 0) + 1;
            result.byType[type] = (result.byType[type] || 0) + 1;
        }
        const failing = accounts.filter(({ state }) => ERROR_STATES.includes(state));
        result.failing += failing.length;
        result.longestFailing = result.longestFailing.concat(failing).sort(byAge).slice(0, limit);
        progress(ids.length);
    }
    return result;
}

// ---- counters, queues, Redis

/**
 * New messages per hour over the last 24 hours, the current hour last
 * @param {Object} opts
 * @param {Object} opts.redis
 * @param {number} [opts.now]
 * @returns {Promise<{total: number, hours: Array<{time: string, count: number}>}>}
 */
async function getMessageCounts({ redis, now = Date.now() }) {
    const currentHour = Math.floor(now / HOUR) * HOUR;
    const hours = Array.from({ length: HOURS_SHOWN }, (_, i) => ({ time: new Date(currentHour - (HOURS_SHOWN - 1 - i) * HOUR).toISOString(), count: 0 }));
    const index = new Map(hours.map(entry => [entry.time.slice(0, 13).replace(/\D/g, ''), entry]));
    const { bucketKeys } = getDateBuckets(HOURS_SHOWN * 3600);
    const buckets = await pipelined(redis, bucketKeys, (pipeline, day) => pipeline.hgetall(`${REDIS_PREFIX}stats:events:messageNew:${day}`));
    for (const [minute, count] of buckets.flatMap(bucket => Object.entries(bucket || {}))) {
        const hour = index.get(minute.slice(0, 10));
        if (hour) {
            hour.count += Number(count) || 0;
        }
    }
    return { total: hours.reduce((sum, hour) => sum + hour.count, 0), hours };
}

/**
 * The jobs in the webhook, submission and export queues
 * @param {Object} [opts]
 * @param {Object} [opts.queues] - { notify, submit, export }, those of lib/db.js by default
 * @returns {Promise<Object>} { notify, submit, export }, each { active, waiting, delayed, failed, total, isPaused }
 */
async function getQueueCounts({ queues } = {}) {
    const { notifyQueue, submitQueue, exportQueue } = queues ? {} : require('../db');
    const all = queues || { notify: notifyQueue, submit: submitQueue, export: exportQueue };
    const entries = await Promise.all(
        Object.entries(all).map(async ([name, queue]) => {
            const { active, waiting, delayed, failed, total, isPaused } = await queueStats(queue, { failed: true });
            return [name, { active, waiting, delayed, failed, total, isPaused }];
        })
    );
    return Object.fromEntries(entries);
}

/**
 * The Redis server
 * @param {Object} opts
 * @param {Object} opts.redis
 * @returns {Promise<{version: string|null, ping: number, usedMemory: number|null, maxMemory: number|null, policy: string|null, keys: number, warnings: Array<{key: string, title: string, details: string[], danger: boolean}>}>}
 *   `ping` in milliseconds; `maxMemory` is null without a limit
 */
async function getRedisStatus({ redis }) {
    const started = process.hrtime.bigint();
    await redis.ping();
    const ping = Number(process.hrtime.bigint() - started) / 1e6;
    let info = {};
    try {
        info = await getRedisStats(redis);
    } catch (err) {
        // a restricted Redis user may not read INFO
    }
    return {
        version: info.redis_version ? String(info.redis_version) : null,
        ping: Math.round(ping * 100) / 100,
        usedMemory: Number(info.used_memory) || null,
        maxMemory: Number(info.maxmemory) || null,
        policy: info.maxmemory_policy || null,
        keys: await redis.dbsize(),
        warnings: redisBackendWarnings(info)
            .concat(redisMemoryWarnings(info))
            .map(({ key, title, details, color }) => ({ key, title, details, danger: color === 'danger' }))
    };
}

// ---- alerts

const LICENSE_ALERTS = {
    none: ['warn', 'No license key is registered'],
    expired: ['error', 'The license has expired'],
    suspended: ['error', 'The license is suspended'],
    invalid: ['error', 'The license key is not valid']
};

function failedJobAlerts(queues) {
    return Object.entries(queues)
        .filter(([, queue]) => queue.failed)
        .map(([name, queue]) => ({
            level: 'warn',
            id: `queue-${name}`,
            text: `${queue.failed} failed job${queue.failed === 1 ? '' : 's'} in the ${name} queue`
        }));
}

/**
 * What of an overview needs attention, the worst first
 * @param {Object} overview
 * @returns {Array<{level: string, id: string, text: string}>} `level` is 'error', 'warn' or 'info'
 */
function overviewAlerts({ server, secretSet, admin, accounts, queues, redis, license }) {
    const alerts = [
        ...redis.warnings.map(({ key, title, danger }) => ({ level: danger ? 'error' : 'warn', id: `redis-${key}`, text: title })),
        ...failedJobAlerts(queues)
    ];
    const add = (condition, level, id, text) => condition && alerts.push({ level, id, text });
    const plural = count => (count === 1 ? ' is' : 's are');
    add(server.running === false, 'warn', 'server', 'The server does not seem to be running');
    add(!secretSet, 'warn', 'secret', 'No secret is set (EENGINE_SECRET), so credentials are stored without encryption');
    add(!admin.passwordSet, 'warn', 'admin-password', 'No admin password is set');
    const [level, text] = LICENSE_ALERTS[license.status] || [];
    add(level, level, 'license', text);
    add(license.subscription && license.status === 'active', 'warn', 'subscription', 'A payment for the license is due');
    add(accounts.failing, 'warn', 'accounts', `${accounts.failing} account${plural(accounts.failing)} failing`);
    add(accounts.paused, 'info', 'paused', `${accounts.paused} account${plural(accounts.paused)} paused`);
    const order = ['error', 'warn', 'info'];
    return alerts.sort((a, b) => order.indexOf(a.level) - order.indexOf(b.level));
}

/**
 * Everything the first screen of the console shows
 * @param {Object} opts
 * @param {Object} opts.redis - The client of lib/db.js
 * @param {string} [opts.secret] - The instance secret
 * @param {Object} [opts.queues] - See getQueueCounts()
 * @param {Function} [opts.onProgress]
 * @param {AbortSignal} [opts.signal]
 * @returns {Promise<{version: string, server: {running: boolean|null}, secretSet: boolean, admin: Object, accounts: Object, messages: Object, queues: Object, redis: Object, license: Object, alerts: Array<Object>}>}
 *   The parts are what getAdminStatus(), getAccountOverview(), getMessageCounts(), getQueueCounts(),
 *   getRedisStatus() and getLicense() return
 */
async function getOverview({ redis, secret, queues, onProgress, signal }) {
    const running = await isServerRunning({ redis, queue: queues && queues.notify });
    const [admin, accounts, messages, queueCounts, redisStatus, license] = await Promise.all([
        getAdminStatus(),
        getAccountOverview({ redis, serverRunning: running, onProgress, signal }),
        getMessageCounts({ redis }),
        getQueueCounts({ queues }),
        getRedisStatus({ redis }),
        getLicense({ redis })
    ]);
    const overview = {
        version: packageData.version,
        server: { running },
        secretSet: !!secret,
        admin,
        accounts,
        messages,
        queues: queueCounts,
        redis: redisStatus,
        license
    };
    return { ...overview, alerts: overviewAlerts(overview) };
}

module.exports = {
    getOverview,
    overviewAlerts,
    isServerRunning,
    getAccountOverview,
    getMessageCounts,
    getQueueCounts,
    getRedisStatus
};
