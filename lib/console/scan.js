'use strict';

// Cursor walks over Redis for the console tools. Everything here reads in batches, so a database with
// millions of keys costs round trips rather than memory, and stops at the next batch when the caller
// aborts.

const { REDIS_PREFIX } = require('../consts');
const { escapeRedisGlob } = require('../tools');

const SCAN_COUNT = 1000;

/**
 * Throws when the caller asked to stop
 * @param {AbortSignal} [signal]
 */
function throwIfAborted(signal) {
    if (signal && signal.aborted) {
        const err = new Error('The operation was cancelled');
        err.name = 'AbortError';
        err.code = 'Aborted';
        throw err;
    }
}

/**
 * Batches of keys of this instance, over the whole keyspace. SCAN may return a key twice
 * @param {Object} redis
 * @param {Object} [opts]
 * @param {string} [opts.match] - Glob, by default everything under the key prefix
 * @param {AbortSignal} [opts.signal]
 * @returns {AsyncGenerator<string[]>}
 */
async function* scanKeys(redis, { match, signal } = {}) {
    const pattern = match || `${escapeRedisGlob(REDIS_PREFIX)}*`;
    let cursor = '0';
    do {
        throwIfAborted(signal);
        const [next, keys] = await redis.scan(cursor, 'MATCH', pattern, 'COUNT', SCAN_COUNT);
        cursor = next;
        if (keys.length) {
            yield keys;
        }
    } while (cursor !== '0');
}

/**
 * Batches of set members
 * @param {Object} redis
 * @param {string} key
 * @param {Object} [opts]
 * @param {AbortSignal} [opts.signal]
 * @returns {AsyncGenerator<string[]>}
 */
async function* scanSet(redis, key, { signal } = {}) {
    let cursor = '0';
    do {
        throwIfAborted(signal);
        const [next, members] = await redis.sscan(key, cursor, 'COUNT', SCAN_COUNT);
        cursor = next;
        if (members.length) {
            yield members;
        }
    } while (cursor !== '0');
}

/**
 * Batches of hash entries
 * @param {Object} redis
 * @param {string} key
 * @param {Object} [opts]
 * @param {AbortSignal} [opts.signal]
 * @returns {AsyncGenerator<Array<[string, Buffer]>>} field and raw value
 */
async function* scanHash(redis, key, { signal } = {}) {
    let cursor = '0';
    do {
        throwIfAborted(signal);
        const [next, flat] = await redis.hscanBuffer(key, cursor, 'COUNT', SCAN_COUNT);
        cursor = next.toString();
        const entries = [];
        for (let i = 0; i + 1 < flat.length; i += 2) {
            entries.push([flat[i].toString(), flat[i + 1]]);
        }
        if (entries.length) {
            yield entries;
        }
    } while (cursor !== '0');
}

/**
 * Runs one command per item in a pipeline and returns the replies in order
 * @param {Object} redis
 * @param {Array} items
 * @param {Function} queue - (pipeline, item) => queues exactly one command
 * @returns {Promise<Array>}
 */
async function pipelined(redis, items, queue) {
    if (!items.length) {
        return [];
    }
    const pipeline = redis.pipeline();
    items.forEach(item => queue(pipeline, item));
    return (await pipeline.exec()).map(([err, value]) => {
        if (err) {
            throw err;
        }
        return value;
    });
}

/**
 * Splits a list into batches
 * @param {Array} list
 * @param {number} [size]
 * @returns {Generator<Array>}
 */
function* chunked(list, size = SCAN_COUNT) {
    for (let pos = 0; pos < list.length; pos += size) {
        yield list.slice(pos, pos + size);
    }
}

/**
 * A progress reporter that does nothing without a callback
 * @param {Function} [onProgress]
 * @param {string} step
 * @param {number|null} [total]
 * @returns {Function} (count) => adds to the done counter and reports it
 */
function progressCounter(onProgress, step, total = null) {
    let done = 0;
    return (count = 1) => {
        done += count;
        if (onProgress) {
            onProgress({ done, total, step });
        }
    };
}

module.exports = { SCAN_COUNT, throwIfAborted, scanKeys, scanSet, scanHash, pipelined, chunked, progressCounter };
