'use strict';

// What fills Redis, and clearing the part of it that is safe to lose. Sizes are estimates: Redis is
// asked about single keys (MEMORY USAGE), and of a group with very many keys only about some.

const { REDIS_PREFIX } = require('../consts');
const { ACCOUNTS_KEY } = require('../account-cap');
const { scanKeys, scanSet, pipelined, chunked, progressCounter, throwIfAborted } = require('./scan');
const { keyAccounts, AccountLookup } = require('./doctor/keyspace');
const { consoleError } = require('./portable');
const { GROUPS, GROUPS_BY_ID, QUEUES, groupOf } = require('./memory-groups');
const { measureQueues, describeFailures } = require('./memory-queues');

const LARGEST_ACCOUNTS = 20;
// Keys measured before only every second one is, then every fourth, and so on
const SAMPLES = 2000;
const SAMPLES_UNEVEN = 100000;
const BATCH_SIZE = 500;
// The members of a key Redis looks at. More than its 5, as the messages in one outbox differ a lot
const MEMBER_SAMPLES = 20;

const askUsage = (redis, keys) => pipelined(redis, keys, (pipeline, key) => pipeline.memory('USAGE', key, 'SAMPLES', MEMBER_SAMPLES));

/**
 * How to measure keys on this server
 * @param {Object} redis
 * @returns {Promise<Function|null>} async keys => sizes, null for a key that is gone. null itself when the
 *   server can not measure: not every Redis-compatible one has the command, and it can be forbidden
 */
async function usageReader(redis) {
    try {
        await redis.memory('USAGE', `${REDIS_PREFIX}settings`);
    } catch (err) {
        return null;
    }
    return async keys => {
        const sizes = [];
        for (const batch of chunked(keys, BATCH_SIZE)) {
            sizes.push(...(await askUsage(redis, batch)));
        }
        return sizes;
    };
}

/** Adds up a group. Of many keys only some are measured, and each stands for those skipped with it */
class GroupTotal {
    constructor({ uneven }) {
        this.limit = uneven ? SAMPLES_UNEVEN : SAMPLES;
        this.keys = 0;
        this.bytes = 0;
        this.measured = 0;
        this.stride = 1;
    }

    /** Counts a key, and says how many keys its size stands for, 0 when it is not to be measured */
    count() {
        if (this.measured >= this.limit) {
            this.stride *= 2;
            this.measured = 0;
        }
        const chosen = this.keys++ % this.stride === 0;
        this.measured += chosen ? 1 : 0;
        return chosen ? this.stride : 0;
    }
}

class Survey {
    constructor({ redis, usage }) {
        Object.assign(this, { redis, usage, accounts: new Map() });
        this.lookup = new AccountLookup(redis);
        this.totals = new Map(GROUPS.map(group => [group.id, new GroupTotal(group)]));
    }

    /** The group of every key that has one by itself, and the account it belongs to */
    async sort(keys) {
        const owned = keys.map(key => ({ key, group: groupOf(key), accounts: keyAccounts(key) })).filter(({ group }) => group);
        const gone = new Set(await this.lookup.missing(owned.flatMap(({ accounts }) => accounts)));
        return owned.map(({ key, group, accounts }) => {
            const account = accounts.find(name => !gone.has(name));
            return { key, account, group: accounts.length && account === undefined ? 'leftovers' : group };
        });
    }

    async add(keys) {
        const chosen = (await this.sort(keys)).map(entry => ({ ...entry, weight: this.totals.get(entry.group).count() })).filter(({ weight }) => weight);
        if (!this.usage) {
            return;
        }
        const sizes = await this.usage(chosen.map(({ key }) => key));
        chosen.forEach(({ group, account, weight }, i) => {
            const bytes = (sizes[i] || 0) * weight;
            this.totals.get(group).bytes += bytes;
            if (account !== undefined) {
                this.accounts.set(account, (this.accounts.get(account) || 0) + bytes);
            }
        });
    }

    addJobs({ group, keys, bytes }) {
        const total = this.totals.get(group);
        total.keys += keys;
        total.bytes += bytes;
    }

    /** The content of failed messages is kept in the outbox of its account, and goes with them */
    moveRetainedContent(bytes) {
        const [outbox, failed] = ['queue-content', 'failed-messages'].map(id => this.totals.get(id));
        const moved = Math.min(bytes, outbox.bytes);
        outbox.bytes -= moved;
        failed.bytes += moved;
    }

    largestAccounts() {
        return [...this.accounts]
            .filter(([, bytes]) => bytes)
            .sort((a, b) => b[1] - a[1])
            .slice(0, LARGEST_ACCOUNTS)
            .map(([account, bytes]) => ({ account, bytes }));
    }
}

const infoNumber = value => (/^\d+$/.test(value || '') ? Number(value) : null);

/**
 * What the server says about its memory
 * @param {Object} redis
 * @returns {Promise<{used: number|null, max: number|null, policy: string|null}>} `max` is 0 without a
 *   limit. null for what the server does not tell
 */
async function serverMemory(redis) {
    const info = await redis.info('memory').catch(() => '');
    const facts = Object.fromEntries(
        String(info)
            .split(/\r?\n/)
            .map(line => line.split(/:(.*)/s))
    );
    return { used: infoNumber(facts.used_memory), max: infoNumber(facts.maxmemory), policy: facts.maxmemory_policy || null };
}

function toGroup({ id, label, clearable = false }, totals, sum) {
    const { keys, bytes } = totals.get(id);
    return { id, label, keys, bytes, share: sum ? bytes / sum : 0, clearable };
}

async function retainedContentSize() {
    const entries = await require('../outbox').listRetainedFailedContent();
    return entries.reduce((sum, { size }) => sum + size, 0);
}

/**
 * Finds out what fills the database. Reads only, in batches
 * @param {Object} opts
 * @param {Object} opts.redis - The client of lib/db.js
 * @param {Function} [opts.onProgress] - { done, total, step }
 * @param {AbortSignal} [opts.signal]
 * @returns {Promise<{used: number|null, max: number|null, policy: string|null, total: number, keys: number, groups: Array<{id: string, label: string, keys: number, bytes: number, share: number, clearable: boolean}>, accounts: Array<{account: string, bytes: number}>, estimated: boolean, measurable: boolean}>}
 *   `used`, `max` and `policy` are the server's, which can hold other databases. `total` is about what this
 *   instance takes in bytes, and a `share` is a part of that, from 0 to 1. `accounts` are the 20
 *   largest, without their queue entries. Without `measurable` there are only numbers of keys
 */
async function measureMemory({ redis, onProgress, signal }) {
    const [server, usage, size] = await Promise.all([serverMemory(redis), usageReader(redis), redis.dbsize()]);
    const survey = new Survey({ redis, usage });
    const progress = progressCounter(onProgress, 'keys', size);
    for await (const keys of scanKeys(redis, { signal })) {
        await survey.add(keys);
        progress(keys.length);
    }
    (await measureQueues({ redis, usage, signal })).forEach(jobs => survey.addJobs(jobs));
    if (usage) {
        survey.moveRetainedContent(await retainedContentSize());
    }
    const totals = [...survey.totals.values()];
    const total = totals.reduce((sum, { bytes }) => sum + bytes, 0);
    return {
        ...server,
        total,
        keys: totals.reduce((sum, { keys }) => sum + keys, 0),
        groups: GROUPS.map(group => toGroup(group, survey.totals, total)).sort((a, b) => b.bytes - a.bytes || b.keys - a.keys),
        accounts: survey.largestAccounts(),
        estimated: true,
        measurable: !!usage
    };
}

function groupById(id) {
    const group = GROUPS_BY_ID.get(id);
    if (!group) {
        throw consoleError(`Unknown group: ${id}. Known groups: ${GROUPS.map(entry => entry.id).join(', ')}`, 'UnknownGroup');
    }
    return group;
}

/**
 * What there is to say about a group besides its size
 * @param {Object} opts
 * @param {Object} opts.redis
 * @param {string} [opts.secret] - The instance secret, for the addresses of webhooks
 * @param {string} opts.id - Id of a group
 * @param {AbortSignal} [opts.signal]
 * @returns {Promise<{id: string, label: string, clearable: boolean, failures: Object|null}>} `failures` is
 *   what describeFailures() (./memory-queues.js) found, for a group of failed queue entries
 */
async function describeGroup({ redis, secret, id, signal }) {
    const { label, clearable = false, queue } = groupById(id);
    return { id, label, clearable, failures: queue ? await describeFailures({ redis, secret, signal }, queue) : null };
}

// ---- clearing

// The logger of the queue browser and the outbox, which the console and the command line keep silent
const quiet = { info() {}, warn() {}, error() {}, debug() {}, trace() {} };

const sumOf = sizes => sizes.reduce((sum, size) => sum + (size || 0), 0);

/** The log of an existing account. Its id is known, so no other key that merely ends the same is taken */
async function clearLogs({ redis, usage, signal, progress }) {
    const result = { removed: 0, freed: 0 };
    for await (const accounts of scanSet(redis, ACCOUNTS_KEY, { signal })) {
        const keys = accounts.map(account => `${REDIS_PREFIX}iam:${account}:g`);
        const types = await pipelined(redis, keys, (pipeline, key) => pipeline.type(key));
        const logs = keys.filter((key, i) => types[i] === 'list');
        result.freed += usage ? sumOf(await usage(logs)) : 0;
        result.removed += sumOf(await pipelined(redis, logs, (pipeline, key) => pipeline.unlink(key)));
        progress(accounts.length);
    }
    return result;
}

async function jobsSize(ctx, id) {
    if (!ctx.usage) {
        return 0;
    }
    const jobs = (await measureQueues(ctx)).filter(({ group }) => group === id);
    return sumOf(jobs.map(({ bytes }) => bytes)) + (id === 'failed-messages' ? await retainedContentSize() : 0);
}

/** Through the queue browser, which knows what else belongs to a job: the content of a failed message */
const clearJobs = (queues, state) =>
    async function (ctx, id) {
        const { cleanQueue, QUEUES_BY_NAME } = require('../queue-browser');
        const before = await jobsSize(ctx, id);
        let removed = 0;
        for (const queue of queues) {
            throwIfAborted(ctx.signal);
            const count = await cleanQueue({ queue: QUEUES_BY_NAME.get(queue), state, logger: quiet });
            removed += count;
            ctx.progress(count);
        }
        return { removed, freed: Math.max(0, before - (await jobsSize(ctx, id))) };
    };

/** The repair of the doctor, which checks again for every key that its account is gone */
async function clearLeftovers({ redis, usage, signal, onProgress }) {
    const { previewRepair, applyRepair } = require('./doctor');
    const result = { removed: 0, freed: 0 };
    let preview;
    do {
        preview = await previewRepair({ redis, id: 'account-leftovers', onProgress, signal });
        const keys = [...new Set(preview.items.filter(({ op }) => op === 'deleteKey').map(({ key }) => key))];
        const size = usage ? sumOf(await usage(keys)) : 0;
        const { applied, failures } = await applyRepair({ redis, preview, onProgress, signal });
        if (failures.length) {
            throw consoleError(`${failures.length} keys could not be removed: ${failures[0].reason}`, 'NotRemoved');
        }
        result.removed += applied;
        result.freed += size;
        // A preview has a limit. Nothing removed means that what is left is not a leftover any more
        preview.truncated = preview.truncated && applied > 0;
    } while (preview.truncated);
    return result;
}

const CLEAR = {
    'account-logs': clearLogs,
    'queue-finished': clearJobs(QUEUES, 'completed'),
    'failed-webhooks': clearJobs(['notify'], 'failed'),
    'failed-messages': clearJobs(['submit'], 'failed'),
    'failed-exports': clearJobs(['export'], 'failed'),
    leftovers: clearLeftovers
};

/**
 * Clears a group that is safe to lose, next to a running server or without one. What was removed when it
 * is stopped halfway stays removed
 * @param {Object} opts
 * @param {Object} opts.redis - The client of lib/db.js
 * @param {string} opts.id - Id of a group that is `clearable`
 * @param {Function} [opts.onProgress] - { done, total, step }
 * @param {AbortSignal} [opts.signal]
 * @returns {Promise<{id: string, removed: number, freed: number|null}>} `freed` is about the bytes, null
 *   when the server does not measure
 */
async function clearMemory({ redis, id, onProgress, signal }) {
    const { label, clearable } = groupById(id);
    if (!clearable) {
        throw consoleError(`"${label}" can not be cleared, it is in use`, 'NotClearable');
    }
    const usage = await usageReader(redis);
    const ctx = { redis, usage, signal, onProgress, progress: progressCounter(onProgress, 'clear') };
    const { removed, freed } = await CLEAR[id](ctx, id);
    return { id, removed, freed: usage ? freed : null };
}

/**
 * The groups there are
 * @returns {Array<{id: string, label: string, clearable: boolean}>}
 */
const listMemoryGroups = () => GROUPS.map(({ id, label, clearable = false }) => ({ id, label, clearable }));

module.exports = { listMemoryGroups, measureMemory, describeGroup, clearMemory };
