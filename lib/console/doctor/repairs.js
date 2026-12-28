'use strict';

// What each repair item does. Every one of them looks at the database again right before it writes,
// and states what it saw as the condition of the write, so an item that is no longer wrong is left
// alone: an account added again in the meantime keeps its keys.

const { accountDataKey } = require('../../redis-keys');
const { REDIS_PREFIX } = require('../../consts');
const { ACCOUNTS_KEY, CREATED_KEY, HELD_KEY } = require('../../account-cap');
const { HOLD_KEY } = require('../../account-hold');
const { webhooks: webhookRoutes } = require('../../webhooks');
const { writeIf } = require('../guarded-write');
const { readSecretRecord } = require('../secrets');
const { reencryptRecord, secretFormat } = require('../encryption');
const { accountIsGone, keyAccounts } = require('./keyspace');
const { parseGrant, decode, tokenIndexKey, appAccountsKey, appUsersKey, ROUTES_KEY, ROUTE_INDEX_KEY, TOKENS_KEY, TOKEN_ACCESS_KEY } = require('./checks');

const is = (command, equals) => ({ command, equals });

// The stored `oauth2` of an account, as the condition a decision about its grant was made on
async function grantOf(redis, account) {
    const key = accountDataKey(account);
    const stored = await redis.hget(key, 'oauth2');
    return { grant: parseGrant(stored), unchanged: is(['HGET', key, 'oauth2'], stored) };
}

async function routeOf(redis, route) {
    const raw = await redis.hgetBuffer(ROUTES_KEY, `${route}:meta`);
    return { raw, meta: raw && decode(raw), unchanged: is(['HGET', ROUTES_KEY, `${route}:meta`], raw) };
}

async function tokenOf(redis, token) {
    const raw = await redis.hgetBuffer(TOKENS_KEY, token);
    return { raw, data: raw && decode(raw), unchanged: is(['HGET', TOKENS_KEY, token], raw) };
}

// Each handler resolves to whether it changed anything
const REPAIRS = {
    unindexAccount: ({ redis }, { account }) =>
        writeIf(
            redis,
            [is(['EXISTS', accountDataKey(account)], 0), is(['SISMEMBER', ACCOUNTS_KEY, account], 1)],
            [
                ['SREM', ACCOUNTS_KEY, account],
                ['ZREM', CREATED_KEY, account],
                ['SREM', HELD_KEY, account],
                ['HDEL', HOLD_KEY, account]
            ]
        ),

    indexAccount: ({ redis }, { account }) =>
        writeIf(
            redis,
            [is(['HGET', accountDataKey(account), 'account'], account), is(['SISMEMBER', ACCOUNTS_KEY, account], 0)],
            [
                ['SADD', ACCOUNTS_KEY, account],
                // older than every account with a known age, as lib/account-cap.js counts it
                ['ZADD', CREATED_KEY, 'NX', 0, account]
            ]
        ),

    deleteKey: ({ redis }, { key }) => {
        // From the key and not from the item: every account the key can belong to has to be gone
        const accounts = keyAccounts(key);
        return accounts.length ? writeIf(redis, [is(['EXISTS', key], 1), ...accounts.flatMap(accountIsGone)], [['UNLINK', key]]) : false;
    },

    removeMember: ({ redis }, { key, member }) => {
        const command = { [CREATED_KEY]: 'ZREM', [HELD_KEY]: 'SREM', [HOLD_KEY]: 'HDEL' }[key];
        return command ? writeIf(redis, accountIsGone(member), [[command, key, member]]) : false;
    },

    addAppAccount: async ({ redis }, { app, account }) => {
        const { grant, unchanged } = await grantOf(redis, account);
        return grant.app === app && (await writeIf(redis, [unchanged], [['SADD', appAccountsKey(app), account]]));
    },

    removeAppAccount: async ({ redis }, { app, account }) => {
        const { grant, unchanged } = await grantOf(redis, account);
        return grant.app !== app && (await writeIf(redis, [unchanged], [['SREM', appAccountsKey(app), account]]));
    },

    setAppUser: async ({ redis }, { app, user, account }) => {
        const holder = await redis.hget(appUsersKey(app), user);
        const { grant, unchanged } = await grantOf(redis, account);
        const conditions = [unchanged, is(['HGET', appUsersKey(app), user], holder)];
        if (holder && holder !== account) {
            const other = await grantOf(redis, holder);
            if (other.grant.app === app && other.grant.user === user) {
                return false;
            }
            conditions.push(other.unchanged);
        }
        return (
            grant.app === app && grant.user === user && holder !== account && (await writeIf(redis, conditions, [['HSET', appUsersKey(app), user, account]]))
        );
    },

    removeAppUser: async ({ redis }, { app, user, account }) => {
        const { grant, unchanged } = await grantOf(redis, account);
        const wrong = grant.app !== app || grant.user !== user;
        return wrong && (await writeIf(redis, [unchanged, is(['HGET', appUsersKey(app), user], account)], [['HDEL', appUsersKey(app), user]]));
    },

    indexToken: async ({ redis }, { token }) => {
        const { data, unchanged } = await tokenOf(redis, token);
        return !!data && (await writeIf(redis, [unchanged], [['SADD', tokenIndexKey(data.account || null), token]]));
    },

    unindexToken: async ({ redis }, { token, account }) => {
        const { raw, data, unchanged } = await tokenOf(redis, token);
        const wrong = !raw || (data && (data.account || null) !== (account || null));
        return !!wrong && (await writeIf(redis, [unchanged], [['SREM', tokenIndexKey(account || null), token]]));
    },

    removeTokenAccess: ({ redis }, { token }) => writeIf(redis, [is(['HEXISTS', TOKENS_KEY, token], 0)], [['HDEL', TOKEN_ACCESS_KEY, token]]),

    addRouteEntry: async ({ redis }, { route, key }) => {
        const { meta, unchanged } = await routeOf(redis, route);
        return !!meta && webhookRoutes.indexEntries(meta).includes(key) && (await writeIf(redis, [unchanged], [['SADD', key, route]]));
    },

    removeRouteEntry: async ({ redis }, { route, key }) => {
        const { raw, meta, unchanged } = await routeOf(redis, route);
        const wrong = !raw || (meta && !webhookRoutes.indexEntries(meta).includes(key));
        return !!wrong && key.startsWith(`${REDIS_PREFIX}wh:`) && (await writeIf(redis, [unchanged], [['SREM', key, route]]));
    },

    unindexRoute: ({ redis }, { route }) => writeIf(redis, [is(['HEXISTS', ROUTES_KEY, `${route}:meta`], 0)], [['SREM', ROUTE_INDEX_KEY, route]]),

    rewriteSecrets: async ({ redis, secret }, { kind, id }) => {
        const record = await readSecretRecord(redis, kind, id);
        const select = value => secretFormat(value) === 'wd01';
        const { updated, failures } = await reencryptRecord({ redis, decryptSecrets: [], encryptSecret: secret, select }, record);
        if (!updated && failures.length) {
            throw failures[0].err;
        }
        return updated;
    }
};

module.exports = { REPAIRS };
