'use strict';

// Queue entries for the memory view. A job is stored under its id, and only the list of its state
// says whether it waits, has finished or has failed. So the lists are counted, and the size of the
// jobs is estimated from a spread of them.

const { REDIS_PREFIX, APP_LEVEL_EVENTS } = require('../consts');
const { accountDataKey } = require('../redis-keys');
const { decryptField } = require('../encrypt');
const msgpack = require('../msgpack');
const settings = require('../settings');
const { webhooks } = require('../webhooks');
const { pipelined, throwIfAborted } = require('./scan');
const { QUEUES, queueStates, queueKey } = require('./memory-groups');

// Jobs of one state that are measured, read in slices spread over the list
const SAMPLED_JOBS = 500;
const SLICE = 50;
// Failed jobs that are read to say why they failed. A webhook payload can be megabytes, so few at a time
const DESCRIBED_JOBS = 200;
const READ_AT_ONCE = 10;
const MAX_ROWS = 10;
const MAX_REASON = 200;

/**
 * Positions of the slices to read of a list
 * @param {number} length
 * @returns {number[]}
 */
function slicePositions(length) {
    const slices = Math.ceil(Math.min(length, SAMPLED_JOBS) / SLICE);
    const step = length <= SAMPLED_JOBS ? SLICE : (length - SLICE) / (slices - 1);
    return Array.from({ length: slices }, (entry, i) => Math.floor(i * step));
}

async function sampleJobIds(redis, key, { sorted }, length) {
    const range = sorted ? 'zrange' : 'lrange';
    const slices = await pipelined(redis, slicePositions(length), (pipeline, from) => pipeline[range](key, from, from + SLICE - 1));
    return [...new Set(slices.flat())];
}

/**
 * The jobs of one state: how many, and about how much memory they take
 * @param {Object} ctx - redis, usage (keys => sizes, null when the server does not measure)
 * @param {string} queue
 * @param {Object} state - From queueStates()
 * @returns {Promise<{group: string, keys: number, bytes: number}>}
 */
async function measureState({ redis, usage }, queue, state) {
    const key = queueKey(queue, state.list);
    // Between two versions of BullMQ a list can be missing, which counts as empty
    const keys = await redis[state.sorted ? 'zcard' : 'llen'](key);
    if (!keys || !usage) {
        return { group: state.group, keys, bytes: 0 };
    }
    const ids = await sampleJobIds(redis, key, state, keys);
    const sizes = (await usage(ids.map(id => queueKey(queue, id)))).filter(Boolean);
    const average = sizes.length ? sizes.reduce((sum, size) => sum + size, 0) / sizes.length : 0;
    const [list] = await usage([key]);
    return { group: state.group, keys, bytes: Math.round(average * keys) + (list || 0) };
}

/**
 * The jobs of every queue by group
 * @param {Object} ctx - redis, usage, signal
 * @returns {Promise<Array<{group: string, keys: number, bytes: number}>>}
 */
async function measureQueues(ctx) {
    const results = [];
    for (const queue of QUEUES) {
        for (const state of queueStates(queue)) {
            throwIfAborted(ctx.signal);
            results.push(await measureState(ctx, queue, state));
        }
    }
    return results;
}

// ---- why they failed

const parse = text => {
    try {
        return JSON.parse(text);
    } catch (err) {
        return null;
    }
};

function toFailure([name, data, progress, failedReason, finishedOn]) {
    const { account, _route: route } = parse(data) || {};
    const { error } = parse(progress) || {};
    const { statusCode, code, message } = error || {};
    return {
        event: name,
        account: typeof account === 'string' ? account : null,
        route: (route && route.id) || null,
        answer: statusCode || code || null,
        reason: String(message || failedReason || 'unknown').slice(0, MAX_REASON),
        time: Number(finishedOn) || null
    };
}

const JOB_FIELDS = ['name', 'data', 'progress', 'failedReason', 'finishedOn'];

async function readFailures(redis, queue, signal) {
    const ids = await redis.zrevrange(queueKey(queue, 'failed'), 0, DESCRIBED_JOBS - 1);
    const failures = [];
    for (let pos = 0; pos < ids.length; pos += READ_AT_ONCE) {
        throwIfAborted(signal);
        const jobs = await pipelined(redis, ids.slice(pos, pos + READ_AT_ONCE), (pipeline, id) => pipeline.hmget(queueKey(queue, id), ...JOB_FIELDS));
        // The newest are listed first, and one can be retried or removed meanwhile
        failures.push(...jobs.filter(([name]) => name).map(toFailure));
    }
    return failures;
}

/** Counts what `keyOf` says, most frequent first. Each row takes the values of its newest entry */
function countBy(entries, keyOf, rowOf) {
    const rows = new Map();
    for (const entry of entries) {
        const key = keyOf(entry);
        const row = rows.get(key) || { ...rowOf(entry), count: 0 };
        row.count++;
        rows.set(key, row);
    }
    return [...rows.values()].sort((a, b) => b.count - a.count).slice(0, MAX_ROWS);
}

/**
 * Finds the address a webhook goes to, in the order the delivery does: the route, the account, the
 * global one. As it is set now, which can differ from when the delivery failed
 */
class Targets {
    constructor({ redis, secret }) {
        Object.assign(this, { redis, secret, known: new Map() });
    }

    async load(failure) {
        const key = JSON.stringify([failure.route, failure.account]);
        if (!this.known.has(key)) {
            this.known.set(key, await this.find(failure));
        }
        return this.known.get(key);
    }

    async find({ event, route, account }) {
        if (route) {
            const stored = await this.redis.hgetBuffer(webhooks.getWebhooksContentKey(), `${route}:meta`);
            return { source: 'route', route, url: stored && decryptField((msgpack.decode(stored) || {}).targetUrl, this.secret) };
        }
        const own = account && !APP_LEVEL_EVENTS.has(event) && (await this.redis.hget(accountDataKey(account), 'webhooks'));
        if (own) {
            return { source: 'account', account, url: decryptField(own, this.secret) };
        }
        const stored = await this.redis.hget(`${REDIS_PREFIX}settings`, 'webhooks');
        return { source: 'global', url: stored && (await settings.getValue(this.secret, 'webhooks', stored)) };
    }
}

async function failedTargets(ctx, failures) {
    // Loaded here, as nothing else in this module needs it
    const { describeTarget } = require('./access');
    const targets = new Targets(ctx);
    const located = [];
    for (const failure of failures) {
        const target = await targets.load(failure);
        // Without the login and the query, where a key can be. Empty for what does not decrypt
        located.push({
            ...target,
            url: target.url && URL.canParse(target.url) ? describeTarget(target.url).name : null,
            answer: failure.answer,
            time: failure.time
        });
    }
    return countBy(
        located,
        ({ source, route, account, url }) => JSON.stringify([source, route, account, url]),
        target => target
    );
}

/**
 * What the newest failed entries of a queue have in common
 * @param {Object} ctx - redis, secret, signal
 * @param {string} queue
 * @returns {Promise<{total: number, sampled: number, reasons: Array<{reason: string, count: number}>, targets: Array<{source: string, route?: string, account?: string, url: string|null, answer: number|string|null, time: number|null, count: number}>}>}
 *   `targets` only for webhooks, with the credentials in an address masked. `answer` is the HTTP status
 *   or the error code of the newest failure
 */
async function describeFailures({ redis, secret, signal }, queue) {
    const total = await redis.zcard(queueKey(queue, 'failed'));
    const failures = await readFailures(redis, queue, signal);
    return {
        total,
        sampled: failures.length,
        reasons: countBy(
            failures,
            ({ reason }) => reason,
            ({ reason }) => ({ reason })
        ),
        targets: queue === 'notify' ? await failedTargets({ redis, secret }, failures) : []
    };
}

module.exports = { measureQueues, describeFailures };
