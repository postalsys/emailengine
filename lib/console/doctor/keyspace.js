'use strict';

// One pass over every key, sorting out the ones that belong to an account. It answers three questions
// at once, so the doctor goes through a large database a single time: which account records are
// missing from the index, which keys belong to accounts that no longer exist, and which index keys of
// tokens and webhook routes there are.

const { REDIS_PREFIX } = require('../../consts');
const { accountDataKey } = require('../../redis-keys');
const { ACCOUNT_KEY_SUFFIX } = require('../../account/own-account-key');
const { ACCOUNTS_KEY, CREATED_KEY, HELD_KEY } = require('../../account-cap');
const { HOLD_KEY } = require('../../account-hold');
const { scanKeys, scanSet, scanHash, pipelined, progressCounter } = require('../scan');

const PIM_SUFFIX = /^pim(?::.*)?$/;
// Accounts whose existence is remembered during a pass
const CACHE_LIMIT = 50000;

const isAccountSuffix = suffix => ACCOUNT_KEY_SUFFIX.test(suffix) || PIM_SUFFIX.test(suffix);

// Every way to read `<account>:<suffix>`. An account id may hold colons itself, so there can be more
// than one, and a key is only a leftover when none of the accounts it could belong to exists
function splitAccountSuffix(rest) {
    const accounts = [];
    for (let pos = rest.indexOf(':'); pos >= 0; pos = rest.indexOf(':', pos + 1)) {
        if (pos > 0 && isAccountSuffix(rest.slice(pos + 1))) {
            accounts.push(rest.slice(0, pos));
        }
    }
    return accounts;
}

const whole = rest => [rest];

// The key families of an account, as Account.delete() lists them, by what comes before the account id.
// Access tokens and webhook routes are records of their own and have their own checks
const ACCOUNT_KEYS = [
    ['iad:', whole],
    ['ial:', whole],
    ['iah:', whole],
    ['iar:b:', whole],
    ['iar:s:', whole],
    ['iaq:', whole],
    ['iac:', whole],
    // the notification queue, and with `:r` the changes waiting for a retry
    ['iap:', rest => (rest.endsWith(':r') ? [rest.slice(0, -2), rest] : [rest])],
    ['iam:', splitAccountSuffix],
    ['tpl:', rest => (/.:[ic]$/.test(rest) ? [rest.slice(0, -2)] : [])],
    ['expidx:', whole]
];

/**
 * The accounts a key can belong to
 * @param {string} key
 * @returns {string[]} Empty for a key that is not an account's
 */
function keyAccounts(key) {
    const name = key.slice(REDIS_PREFIX.length);
    const family = ACCOUNT_KEYS.find(([head]) => name.startsWith(head));
    return family ? family[1](name.slice(family[0].length)).filter(Boolean) : [];
}

/**
 * Remembers which accounts exist: registered in the index, or with a record of their own
 */
class AccountLookup {
    constructor(redis) {
        this.redis = redis;
        this.cache = new Map();
    }

    /**
     * @param {string[]} accounts
     * @returns {Promise<Map<string, {indexed: boolean, record: boolean}>>}
     */
    async load(accounts) {
        const result = new Map();
        const missing = [...new Set(accounts)].filter(account => {
            if (this.cache.has(account)) {
                result.set(account, this.cache.get(account));
                return false;
            }
            return true;
        });
        const indexed = await pipelined(this.redis, missing, (pipeline, account) => pipeline.sismember(ACCOUNTS_KEY, account));
        const stored = await pipelined(this.redis, missing, (pipeline, account) => pipeline.hget(accountDataKey(account), 'account'));
        if (this.cache.size + missing.length > CACHE_LIMIT) {
            this.cache.clear();
        }
        missing.forEach((account, i) => {
            const entry = { indexed: !!indexed[i], record: stored[i] === account };
            this.cache.set(account, entry);
            result.set(account, entry);
        });
        return result;
    }

    async missing(accounts) {
        const known = await this.load(accounts);
        return [...known].filter(([, entry]) => !entry.indexed && !entry.record).map(([account]) => account);
    }
}

/**
 * The conditions under which an account does not exist, for a guarded write
 * @param {string} account
 * @returns {Array<Object>}
 */
const accountIsGone = account => [
    { command: ['SISMEMBER', ACCOUNTS_KEY, account], equals: 0 },
    { command: ['HGET', accountDataKey(account), 'account'], equals: null }
];

// Members of instance-wide keys that name an account
const MEMBER_LISTS = [
    { key: CREATED_KEY, remove: 'ZREM' },
    { key: HELD_KEY, remove: 'SREM' },
    { key: HOLD_KEY, remove: 'HDEL' }
];

async function* listMembers(redis, { key, remove }, signal) {
    if (remove === 'SREM') {
        yield* scanSet(redis, key, { signal });
    } else if (remove === 'HDEL') {
        for await (const entries of scanHash(redis, key, { signal })) {
            yield entries.map(([field]) => field);
        }
    } else {
        for (let pos = 0, batch; (batch = await redis.zrange(key, pos, pos + 999)).length; pos += batch.length) {
            yield batch;
        }
    }
}

/**
 * Yields what is left of accounts that no longer exist, and passes every key batch on
 * @param {Object} ctx - redis, signal, onProgress
 * @param {Function} [visit] - async (keys, lookup) => called with every batch of keys
 * @returns {AsyncGenerator<{op: string, key: string, account: string, member?: string}>}
 */
async function* leftoverItems({ redis, signal, onProgress }, visit) {
    const lookup = new AccountLookup(redis);
    const progress = progressCounter(onProgress, 'keys', await redis.dbsize());
    for await (const keys of scanKeys(redis, { signal })) {
        if (visit) {
            await visit(keys, lookup);
        }
        const owned = keys.map(key => ({ key, accounts: keyAccounts(key) })).filter(entry => entry.accounts.length);
        const gone = new Set(await lookup.missing(owned.flatMap(entry => entry.accounts)));
        for (const { key, accounts } of owned) {
            if (accounts.every(account => gone.has(account))) {
                yield { op: 'deleteKey', key, account: accounts[0], accounts };
            }
        }
        progress(keys.length);
    }
    for (const list of MEMBER_LISTS) {
        for await (const members of listMembers(redis, list, signal)) {
            for (const account of await lookup.missing(members)) {
                yield { op: 'removeMember', key: list.key, member: account, account, accounts: [account], command: list.remove };
            }
        }
    }
}

const RECORD_HEAD = accountDataKey('');

// The accounts among a batch of keys whose complete record is not in the index
async function unindexedAccounts(keys, lookup) {
    const known = await lookup.load(keys.filter(key => key.startsWith(RECORD_HEAD)).map(key => key.slice(RECORD_HEAD.length)));
    return [...known].filter(([, entry]) => entry.record && !entry.indexed).map(([account]) => account);
}

const INDEX_KEY = new RegExp(`^(?:iat:.|wh:[at]:.|wh:r$)`);

/**
 * The pass behind the checks that need every key
 * @param {Object} ctx - redis, signal, onProgress
 * @param {Object} [opts]
 * @param {Function} [opts.onLeftover] - Called with every leftover item, which are not kept
 * @returns {Promise<{unindexed: Set<string>, indexKeys: Set<string>}>} `indexKeys` are the token and
 *   route indexes found
 */
async function surveyKeyspace(ctx, { onLeftover = () => {} } = {}) {
    const unindexed = new Set();
    const indexKeys = new Set();
    const visit = async (keys, lookup) => {
        (await unindexedAccounts(keys, lookup)).forEach(account => unindexed.add(account));
        keys.filter(key => INDEX_KEY.test(key.slice(REDIS_PREFIX.length))).forEach(key => indexKeys.add(key));
    };
    for await (const item of leftoverItems(ctx, visit)) {
        onLeftover(item);
    }
    return { unindexed, indexKeys };
}

module.exports = { surveyKeyspace, keyAccounts, accountIsGone, AccountLookup };
