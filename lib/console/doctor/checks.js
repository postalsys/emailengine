'use strict';

// The checks of the doctor, grouped by the pass over the database that answers them. A pass is an
// async function that reports findings through the collectors it is given; the ones with a repair hand
// over the repair item itself, so what is found, what a preview lists and what a repair changes come
// from the same place. The repairs are in lib/console/doctor/repairs.js.

const msgpack = require('../../msgpack');
const { accountDataKey } = require('../../redis-keys');
const { REDIS_PREFIX } = require('../../consts');
const { ACCOUNTS_KEY } = require('../../account-cap');
const { listHeldAccounts } = require('../../account-hold');
const { getRedisStats } = require('../../tools');
const { redisMemoryWarnings } = require('../../redis-memory-warnings');
const { redisBackendWarnings } = require('../../redis-backend-warnings');
const { webhooks: webhookRoutes } = require('../../webhooks');
const { scanSet, scanHash, pipelined, progressCounter, throwIfAborted } = require('../scan');
const { accountGrant } = require('../account-record');
const { SECRET_KINDS, walkSecrets } = require('../secrets');
const { secretFormat, unreadableReason } = require('../encryption');
const { surveyKeyspace, AccountLookup } = require('./keyspace');

const APP_INDEX_KEY = `${REDIS_PREFIX}oapp:i`;
const ROUTES_KEY = `${REDIS_PREFIX}wh:c`;
const ROUTE_INDEX_KEY = `${REDIS_PREFIX}wh:i`;
const TOKENS_KEY = `${REDIS_PREFIX}tokens`;
const TOKEN_ACCESS_KEY = `${REDIS_PREFIX}tokens:access`;

const appAccountsKey = app => `${REDIS_PREFIX}oapp:a:${app}`;
const appUsersKey = app => `${REDIS_PREFIX}oapp:h:${app}`;
const tokenIndexKey = account => (account ? `${REDIS_PREFIX}iat:${account}` : `${REDIS_PREFIX}iat`);

const TOKEN_INDEX_HEAD = `${REDIS_PREFIX}iat:`;

const parseJson = stored => {
    try {
        return JSON.parse(stored || 'null');
    } catch (err) {
        return null;
    }
};

const decode = raw => {
    try {
        return msgpack.decode(raw);
    } catch (err) {
        return null;
    }
};

const plural = (count, noun) => `${count} ${noun}${count === 1 ? '' : 's'}`;

/**
 * The OAuth2 grant in a stored `oauth2` field
 * @param {string|null} stored
 * @returns {{app: string|null, user: string|null, delegate: string|null}}
 */
function parseGrant(stored) {
    const oauth2 = parseJson(stored) || false;
    const auth = oauth2 && oauth2.auth && typeof oauth2.auth === 'object' ? oauth2.auth : {};
    return { ...accountGrant({ oauth2 }), delegate: (!oauth2.provider && auth.delegatedAccount) || null };
}

const readGrants = async (redis, accounts) =>
    (await pipelined(redis, accounts, (pipeline, account) => pipeline.hget(accountDataKey(account), 'oauth2'))).map(parseGrant);

// ---- accounts and their OAuth2 apps

async function checkAccountRecords(redis, accounts, found) {
    const keys = await pipelined(redis, accounts, (pipeline, account) => pipeline.exists(accountDataKey(account)));
    const ids = await pipelined(redis, accounts, (pipeline, account) => pipeline.hget(accountDataKey(account), 'account'));
    accounts.forEach((account, i) => {
        if (!keys[i]) {
            found['account-records'].fix({ op: 'unindexAccount', account, text: `Remove "${account}" from the account list, it has no record` });
        } else if (ids[i] !== account) {
            found['account-records'].add({ account, text: `The record of "${account}" is incomplete` }, 'error');
        }
    });
}

async function checkAccountApps(redis, accounts, grants, apps, found) {
    const lookup = new AccountLookup(redis);
    const missing = new Set(await lookup.missing(grants.map(grant => grant.delegate).filter(Boolean)));
    grants.forEach(({ app, delegate }, i) => {
        const account = accounts[i];
        if (app && !apps.has(app)) {
            found['account-apps'].add({ account, app, text: `"${account}" uses the OAuth2 app "${app}", which does not exist` }, 'error');
        } else if (delegate && missing.has(delegate)) {
            found['account-apps'].add({ account, text: `"${account}" signs in through the account "${delegate}", which does not exist` }, 'error');
        }
    });
}

async function checkIndexedGrants(redis, accounts, grants, apps, found) {
    const entries = accounts.map((account, i) => ({ account, ...grants[i] })).filter(entry => entry.app && apps.has(entry.app));
    const members = await pipelined(redis, entries, (pipeline, entry) => pipeline.sismember(appAccountsKey(entry.app), entry.account));
    const users = await pipelined(redis, entries, (pipeline, entry) => pipeline.hget(appUsersKey(entry.app), entry.user || ''));
    const holders = users.map((account, i) => (account && account !== entries[i].account ? account : null));
    const holderGrants = await readGrants(
        redis,
        holders.map(account => account || '')
    );
    entries.forEach(({ account, app, user }, i) => {
        if (!members[i]) {
            found['oauth2-index'].fix({ op: 'addAppAccount', app, account, text: `List "${account}" under the OAuth2 app "${app}"` });
        }
        // Another account with the same login keeps its entry, there is one per login
        const taken = holders[i] && holderGrants[i].app === app && holderGrants[i].user === user;
        if (user && users[i] !== account && !taken) {
            found['oauth2-index'].fix({ op: 'setAppUser', app, user, account, text: `Point the login "${user}" of the OAuth2 app "${app}" to "${account}"` });
        }
    });
}

async function checkStaleGrants(ctx, apps, found) {
    const { redis, signal } = ctx;
    for (const app of apps) {
        for await (const accounts of scanSet(redis, appAccountsKey(app), { signal })) {
            const grants = await readGrants(redis, accounts);
            accounts
                .filter((account, i) => grants[i].app !== app)
                .forEach(account =>
                    found['oauth2-index'].fix({
                        op: 'removeAppAccount',
                        app,
                        account,
                        text: `Remove "${account}" from the OAuth2 app "${app}", it does not use it`
                    })
                );
        }
        for await (const entries of scanHash(redis, appUsersKey(app), { signal })) {
            const logins = entries.map(([user, account]) => ({ user, account: account.toString() }));
            const grants = await readGrants(
                redis,
                logins.map(login => login.account)
            );
            logins
                .filter(({ user }, i) => grants[i].app !== app || grants[i].user !== user)
                .forEach(({ user, account }) =>
                    found['oauth2-index'].fix({
                        op: 'removeAppUser',
                        app,
                        user,
                        account,
                        text: `Remove the login "${user}" of the OAuth2 app "${app}", "${account}" does not use it`
                    })
                );
        }
    }
}

async function accountsPass(ctx, found) {
    const { redis, signal, onProgress } = ctx;
    const apps = new Set(await redis.smembers(APP_INDEX_KEY));
    const progress = progressCounter(onProgress, 'accounts', await redis.scard(ACCOUNTS_KEY));
    // First, so a login held by an account that moved on is released before it is given to another
    await checkStaleGrants(ctx, apps, found);
    for await (const accounts of scanSet(redis, ACCOUNTS_KEY, { signal })) {
        const grants = await readGrants(redis, accounts);
        await checkAccountRecords(redis, accounts, found);
        await checkAccountApps(redis, accounts, grants, apps, found);
        await checkIndexedGrants(redis, accounts, grants, apps, found);
        progress(accounts.length);
    }
}

// ---- keys

async function keyspacePass(ctx, found) {
    const survey = await surveyKeyspace(ctx, {
        onLeftover: item =>
            found['account-leftovers'].fix({
                ...item,
                text: item.op === 'deleteKey' ? `Delete ${item.key}` : `Remove "${item.member}" from ${item.key}`
            })
    });
    for (const account of survey.unindexed) {
        found['account-index'].fix({ op: 'indexAccount', account, text: `Add "${account}" to the account list` });
    }
    await checkTokenIndexes(ctx, survey.indexKeys, found);
    await checkRouteIndexes(ctx, survey.indexKeys, found);
}

// ---- access tokens

async function checkTokenIndexes({ redis, signal }, indexKeys, found) {
    const heads = [tokenIndexKey(null), ...[...indexKeys].filter(key => key.startsWith(TOKEN_INDEX_HEAD))];
    for (const key of heads) {
        const account = key === tokenIndexKey(null) ? null : key.slice(TOKEN_INDEX_HEAD.length);
        for await (const ids of scanSet(redis, key, { signal })) {
            const records = await redis.hmgetBuffer(TOKENS_KEY, ...ids);
            ids.forEach((token, i) => {
                const data = records[i] && decode(records[i]);
                // One that does not parse is the access-tokens check's to report
                if (records[i] && (!data || (data.account || null) === account)) {
                    return;
                }
                found['token-index'].fix({ op: 'unindexToken', token, account, text: `Remove the token ${token.slice(0, 12)} from ${key}` });
            });
        }
    }
}

async function checkTokenBatch(redis, entries, found) {
    const tokens = entries.map(([token, raw]) => ({ token, data: decode(raw) }));
    tokens
        .filter(({ data }) => !data || typeof data !== 'object')
        .forEach(({ token }) => found['access-tokens'].add({ token, text: `The token ${token.slice(0, 12)} can not be read` }, 'error'));

    const readable = tokens.filter(({ data }) => data && typeof data === 'object').map(({ token, data }) => ({ token, account: data.account || null }));
    const missing = new Set(await new AccountLookup(redis).missing(readable.map(entry => entry.account).filter(Boolean)));
    const members = await pipelined(redis, readable, (pipeline, { token, account }) => pipeline.sismember(tokenIndexKey(account), token));
    readable.forEach(({ token, account }, i) => {
        if (missing.has(account)) {
            const text = `The token ${token.slice(0, 12)} belongs to the account "${account}", which does not exist`;
            found['access-tokens'].add({ token, account, text }, 'warn');
        }
        if (!members[i]) {
            found['token-index'].fix({
                op: 'indexToken',
                token,
                account,
                text: `Add the token ${token.slice(0, 12)} to the tokens of ${account ? `"${account}"` : 'the instance'}`
            });
        }
    });
}

async function tokensPass({ redis, signal, onProgress }, found) {
    const progress = progressCounter(onProgress, 'tokens', await redis.hlen(TOKENS_KEY));
    for await (const entries of scanHash(redis, TOKENS_KEY, { signal })) {
        await checkTokenBatch(redis, entries, found);
        progress(entries.length);
    }
    for await (const entries of scanHash(redis, TOKEN_ACCESS_KEY, { signal })) {
        const tokens = entries.map(([token]) => token);
        const known = await pipelined(redis, tokens, (pipeline, token) => pipeline.hexists(TOKENS_KEY, token));
        tokens
            .filter((token, i) => !known[i])
            .forEach(token =>
                found['token-index'].fix({ op: 'removeTokenAccess', token, text: `Remove the last use of the deleted token ${token.slice(0, 12)}` })
            );
    }
}

// ---- webhook routes

const readRoutes = async (redis, ids) => await redis.hmgetBuffer(ROUTES_KEY, ...ids.map(id => `${id}:meta`));

async function checkRouteIndexes({ redis, signal }, indexKeys, found) {
    for (const key of [...indexKeys].filter(name => name.startsWith(`${REDIS_PREFIX}wh:`))) {
        for await (const ids of scanSet(redis, key, { signal })) {
            const records = await readRoutes(redis, ids);
            ids.forEach((route, i) => {
                const meta = records[i] && decode(records[i]);
                if (records[i] && (!meta || webhookRoutes.indexEntries(meta).includes(key))) {
                    return;
                }
                found['webhook-index'].fix({ op: 'removeRouteEntry', route, key, text: `Remove the route ${route} from ${key}` });
            });
        }
    }
}

async function checkRouteBatch(redis, ids, found) {
    const records = await readRoutes(redis, ids);
    const routes = ids.map((route, i) => ({ route, raw: records[i], meta: records[i] && decode(records[i]) }));
    for (const { route, raw, meta } of routes) {
        if (!raw) {
            found['webhook-index'].fix({ op: 'unindexRoute', route, text: `Remove the route ${route} from the list, it has no record` });
        } else if (!meta || typeof meta !== 'object') {
            found['webhook-routes'].add({ route, text: `The webhook route ${route} can not be read` }, 'error');
        }
    }
    const readable = routes.filter(({ meta }) => meta && typeof meta === 'object');
    const missing = new Set(await new AccountLookup(redis).missing(readable.map(({ meta }) => meta.account).filter(Boolean)));
    readable
        .filter(({ meta }) => missing.has(meta.account))
        .forEach(({ route, meta }) => {
            const text = `The webhook route ${route} belongs to the account "${meta.account}", which does not exist`;
            found['webhook-routes'].add({ route, account: meta.account, text }, 'warn');
        });
    const entries = readable.flatMap(({ route, meta }) => webhookRoutes.indexEntries(meta).map(key => ({ route, key })));
    const members = await pipelined(redis, entries, (pipeline, { route, key }) => pipeline.sismember(key, route));
    entries
        .filter((entry, i) => !members[i])
        .forEach(({ route, key }) => found['webhook-index'].fix({ op: 'addRouteEntry', route, key, text: `Add the route ${route} to ${key}` }));
}

async function webhooksPass({ redis, signal }, found) {
    for await (const ids of scanSet(redis, ROUTE_INDEX_KEY, { signal })) {
        await checkRouteBatch(redis, ids, found);
    }
}

// ---- encryption

async function checkSecretRecord({ kind, id, slots }, secret, found) {
    const name = `${SECRET_KINDS[kind].label} - ${id}`;
    const old = [];
    for (const slot of slots) {
        if (slot.error) {
            found.credentials.add({ kind, id, field: slot.field, text: `${name}: "${slot.field}" can not be parsed` }, 'error');
        }
        for (const { path, value } of slot.values) {
            const format = secretFormat(value);
            const reason = await unreadableReason(value, secret);
            if (reason) {
                found.credentials.add({ kind, id, field: path, text: `${name}: "${path}": ${reason}` }, 'error');
            } else if (format === 'wd01') {
                old.push(path);
            } else if (format === 'cleartext') {
                found['cleartext-credentials'].add({ kind, id, field: path, text: `${name}: "${path}"` }, 'warn');
            }
        }
    }
    if (old.length) {
        found['old-encryption'].fix({ op: 'rewriteSecrets', kind, id, fields: old, text: `${name}: rewrite ${old.map(path => `"${path}"`).join(', ')}` });
    }
}

async function secretsPass({ redis, secret, signal, onProgress }, found) {
    const kinds = Object.keys(SECRET_KINDS);
    const counts = await Promise.all(kinds.map(kind => SECRET_KINDS[kind].count(redis)));
    const progress = progressCounter(
        onProgress,
        'credentials',
        counts.reduce((sum, count) => sum + count, 0)
    );
    for (const kind of kinds) {
        for await (const record of walkSecrets(redis, kind, { signal })) {
            throwIfAborted(signal);
            await checkSecretRecord(record, secret, found);
            progress();
        }
    }
}

// ---- the Redis server, and what is only worth a mention

async function redisPass({ redis }, found) {
    let info;
    try {
        info = await getRedisStats(redis);
    } catch (err) {
        found.redis.add({ text: `The Redis configuration could not be read: ${err.message}` }, 'warn');
        return;
    }
    for (const { key, color, title, details } of redisBackendWarnings(info).concat(redisMemoryWarnings(info))) {
        found.redis.add({ warning: key, text: `${title}. ${details.join(' ')}` }, color === 'danger' ? 'error' : 'warn');
    }
}

async function pausedPass({ redis }, found) {
    for (const { account, since, reason } of await listHeldAccounts(redis)) {
        const details = [since ? `since ${new Date(since).toISOString()}` : null, reason ? `reason: ${reason}` : null].filter(Boolean).join(', ');
        found['paused-accounts'].add({ account, since, reason, text: `"${account}" is paused${details ? ` (${details})` : ''}` }, 'ok');
    }
}

const PASSES = {
    accounts: accountsPass,
    keyspace: keyspacePass,
    tokens: tokensPass,
    webhooks: webhooksPass,
    secrets: secretsPass,
    redis: redisPass,
    paused: pausedPass
};

// In the order they are shown. `title` says what is right when nothing is found, `summary` what is
// wrong otherwise
const CHECKS = [
    {
        id: 'account-records',
        passes: ['accounts'],
        title: 'Every listed account has a record',
        summary: count => `${plural(count, 'listed account')} without a complete record`,
        advice: 'Entries without any record can be removed. An incomplete record can not be used: delete the account and add it again.',
        repair: 'Removes accounts without a record from the account list'
    },
    {
        id: 'account-index',
        passes: ['keyspace'],
        title: 'Every account record is listed',
        summary: count => `${plural(count, 'account record')} missing from the account list`,
        advice: 'These accounts are complete but never connected. The repair lists them again, and they start syncing.',
        repair: 'Adds complete account records to the account list'
    },
    {
        id: 'account-leftovers',
        passes: ['keyspace'],
        title: 'No keys are left from deleted accounts',
        summary: count => `${plural(count, 'key')} left from deleted accounts`,
        advice: 'Nothing reads these keys any more, they only take up memory.',
        repair: 'Deletes the keys of accounts that no longer exist'
    },
    {
        id: 'credentials',
        passes: ['secrets'],
        title: 'Stored credentials can be read',
        summary: count => `${plural(count, 'stored credential')} can not be read`,
        advice: 'Usually the secret was changed. Run "emailengine encrypt" with the current secret as --service.secret and the previous one as --decrypt, or enter the credentials again.'
    },
    {
        id: 'old-encryption',
        passes: ['secrets'],
        title: 'Credentials are stored in the current encryption format',
        summary: count => `${plural(count, 'record')} in the old encryption format`,
        advice: 'They still work, but not on a host in FIPS mode.',
        repair: 'Rewrites credentials in the old format in the current one'
    },
    {
        id: 'cleartext-credentials',
        passes: ['secrets'],
        title: 'Credentials are encrypted',
        summary: count => `${plural(count, 'credential')} stored without encryption`,
        advice: 'Start EmailEngine with a secret (--service.secret) if it has none, and run "emailengine encrypt" with the same one to encrypt what is stored already.'
    },
    {
        id: 'account-apps',
        passes: ['accounts'],
        title: 'Accounts refer to existing OAuth2 apps',
        summary: count => `${plural(count, 'account')} without a working sign-in`,
        advice: 'Add the OAuth2 app or the account again under the same id, or authenticate these accounts with another app.'
    },
    {
        id: 'oauth2-index',
        passes: ['accounts'],
        title: 'The account lists of the OAuth2 apps are right',
        summary: count => `${count} wrong ${count === 1 ? 'entry' : 'entries'} in the account lists of the OAuth2 apps`,
        advice: 'Push notifications from Gmail find their account through these lists.',
        repair: 'Rebuilds the account lists of the OAuth2 apps from the accounts'
    },
    {
        id: 'webhook-routes',
        passes: ['webhooks'],
        title: 'Webhook routes can be read',
        summary: count => `${plural(count, 'webhook route')} with a problem`,
        advice: 'Delete a route that can not be read and add it again. A route of an account that does not exist never delivers anything.'
    },
    {
        id: 'webhook-index',
        passes: ['webhooks', 'keyspace'],
        title: 'The lists of webhook routes are right',
        summary: count => `${count} wrong ${count === 1 ? 'entry' : 'entries'} in the lists of webhook routes`,
        advice: 'Account-bound access tokens find the webhook routes of their account through these lists.',
        repair: 'Rebuilds the lists of webhook routes from the routes'
    },
    {
        id: 'access-tokens',
        passes: ['tokens'],
        title: 'Access tokens belong to existing accounts',
        summary: count => `${plural(count, 'access token')} with a problem`,
        advice: 'Delete access tokens nobody needs. One issued for an account that is still to be added is fine.'
    },
    {
        id: 'token-index',
        passes: ['tokens', 'keyspace'],
        title: 'The lists of access tokens are right',
        summary: count => `${count} wrong ${count === 1 ? 'entry' : 'entries'} in the lists of access tokens`,
        advice: 'A token missing from its list works, but is not deleted together with its account.',
        repair: 'Rebuilds the lists of access tokens from the tokens'
    },
    {
        id: 'redis',
        passes: ['redis'],
        title: 'Redis is configured for EmailEngine',
        summary: count => `${plural(count, 'problem')} with the Redis configuration`,
        advice: 'EmailEngine uses Redis as its database, so nothing in it may be evicted.'
    },
    {
        id: 'paused-accounts',
        passes: ['paused'],
        title: 'Paused accounts',
        summary: count => `${plural(count, 'account')} paused`,
        advice: 'Start them with "emailengine accounts start" when they should sync.'
    }
];

module.exports = { CHECKS, PASSES, parseGrant, decode, tokenIndexKey, appAccountsKey, appUsersKey, ROUTES_KEY, ROUTE_INDEX_KEY, TOKENS_KEY, TOKEN_ACCESS_KEY };
