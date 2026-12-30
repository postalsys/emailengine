'use strict';

// The accounts as they can be read without the server: the last state it stored, and whether they are
// paused (lib/account-hold.js).

const { accountDataKey } = require('../redis-keys');
const { listHeldAccounts } = require('../account-hold');
const { ACCOUNTS_KEY } = require('../account-cap');
const { pipelined, progressCounter, throwIfAborted } = require('./scan');

const BATCH_SIZE = 500;
const FIELDS = ['name', 'email', 'state'];

/**
 * Every account, sorted by its ID
 * @param {Object} opts
 * @param {Object} opts.redis
 * @param {Function} [opts.onProgress]
 * @param {AbortSignal} [opts.signal]
 * @returns {Promise<Array<{account: string, name: string, email: string, state: string|null, paused: {since: number, reason: string|null}|null}>>}
 *   `state` is the one the server stored last. It can be old when the server is stopped
 */
async function listAccounts({ redis, onProgress, signal }) {
    const [ids, held] = await Promise.all([redis.smembers(ACCOUNTS_KEY), listHeldAccounts(redis)]);
    const holds = new Map(held.map(({ account, since, reason }) => [account, { since, reason }]));
    const progress = progressCounter(onProgress, 'accounts', ids.length);
    ids.sort((a, b) => a.localeCompare(b));
    const accounts = [];
    for (let i = 0; i < ids.length; i += BATCH_SIZE) {
        throwIfAborted(signal);
        const batch = ids.slice(i, i + BATCH_SIZE);
        const records = await pipelined(redis, batch, (pipeline, account) => pipeline.hmget(accountDataKey(account), ...FIELDS));
        batch.forEach((account, k) => {
            const [name, email, state] = records[k];
            accounts.push({ account, name: name || '', email: email || '', state: state || null, paused: holds.get(account) || null });
        });
        progress(batch.length);
    }
    return accounts;
}

module.exports = { listAccounts };
