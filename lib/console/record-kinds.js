'use strict';

// What an export file is made of: one entry per kind of record, with how it is read from Redis, how
// a record from a file is checked, and which commands store it. The export and the import both go
// through this table, so what can be exported can be imported.
//
// A record is { id, data } in a file. read() returns for each id null (not stored) or
//   { id, data, guard, unreadable, name }
// where `guard` are the conditions (lib/console/guarded-write.js) under which what was read is still
// what is stored, and `unreadable` names the fields the secret does not open. Every key written is
// built here from an id that passed validId(), and every hash field from a fixed list or that id, so
// a file can not name a key of its own choosing.

const msgpack = require('../msgpack');
const settings = require('../settings');
const { settingsSchema } = require('../schemas');
const { accountDataKey } = require('../redis-keys');
const { REDIS_PREFIX, ENCRYPTED_APP_KEYS } = require('../consts');
const { HOLD_KEY, PAUSED_STATE, holdEntry } = require('../account-hold');
const { CREATED_KEY, ACCOUNTS_KEY } = require('../account-cap');
const { encryptField, decryptField } = require('../encrypt');
const { ENCRYPTED_ROUTE_FIELDS, webhooks: webhookRoutes } = require('../webhooks');
const { publishRevocation } = require('../revocation-events');
const { scanSet, scanHash, pipelined } = require('./scan');
const { toPortable, fromPortable, isPlainObject, consoleError } = require('./portable');
const { secretFormat } = require('./encryption');
const {
    ACCOUNT_FIELD_NAMES,
    decodeAccount,
    encodeAccount,
    checkAccount,
    comparableAccount,
    accountGrant,
    accountDelegate,
    isAccountSecret
} = require('./account-record');

const SETTINGS_KEY = `${REDIS_PREFIX}settings`;
const APPS_KEY = `${REDIS_PREFIX}oapp:c`;
const APP_INDEX_KEY = `${REDIS_PREFIX}oapp:i`;
const SUBSCRIBERS_KEY = `${REDIS_PREFIX}oapp:sub`;
const GATEWAY_INDEX_KEY = `${REDIS_PREFIX}gateways`;
const ROUTES_KEY = `${REDIS_PREFIX}wh:c`;
const ROUTE_INDEX_KEY = `${REDIS_PREFIX}wh:i`;
const TOKENS_KEY = `${REDIS_PREFIX}tokens`;

const appAccountsKey = app => `${REDIS_PREFIX}oapp:a:${app}`;
const appUsersKey = app => `${REDIS_PREFIX}oapp:h:${app}`;
const pubSubAppsKey = app => `${REDIS_PREFIX}oapp:pub:${app}`;
const gatewayKey = id => `${REDIS_PREFIX}gateway:${id}`;
const templateKey = (account, part) => `${REDIS_PREFIX}tpl:${account || ''}:${part}`;
const tokenIndexKey = account => (account ? `${REDIS_PREFIX}iat:${account}` : `${REDIS_PREFIX}iat`);

const SIMPLE_ID = /^[\w-]{1,256}$/;
const TOKEN_ID = /^[0-9a-f]{64}$/;
const FIELD_NAME = /^[a-zA-Z]\w{0,63}$/;

const isId = value => typeof value === 'string' && SIMPLE_ID.test(value);
const isAccountId = value => typeof value === 'string' && value.length > 0 && value.length <= 256 && value.trim() === value;

const hget = (key, field, equals) => ({ command: ['HGET', key, field], equals: equals === undefined ? null : equals });

/**
 * Decrypts the named string fields of an object in place
 * @returns {string[]} The fields that could not be read, removed from the object
 */
function decryptFields(holder, names, secret) {
    return names.filter(name => {
        if (typeof holder[name] !== 'string' || !holder[name]) {
            return false;
        }
        const value = decryptField(holder[name], secret, () => {});
        if (value === undefined || secretFormat(value) !== 'cleartext') {
            delete holder[name];
            return true;
        }
        holder[name] = value;
        return false;
    });
}

function encryptFields(holder, names, secret) {
    const result = Object.assign({}, holder);
    for (const name of names) {
        if (typeof result[name] === 'string') {
            result[name] = encryptField(result[name], secret);
        }
    }
    return result;
}

const without = (object, names) => Object.fromEntries(Object.entries(object || {}).filter(([name]) => !names.includes(name)));

function decodeOr(raw, fallback) {
    return raw && raw.length ? msgpack.decode(raw) : fallback;
}

// A record whose stored form does not even parse
const broken = (id, guard) => ({ id, data: {}, guard, unreadable: ['record'], name: id });

// ---- accounts

async function readAccounts({ redis, secret }, ids) {
    const rows = await pipelined(redis, ids, (pipeline, id) => pipeline.hmget(accountDataKey(id), 'account', ...ACCOUNT_FIELD_NAMES));
    const created = await pipelined(redis, ids, (pipeline, id) => pipeline.zscore(CREATED_KEY, id));
    return rows.map(([account, ...row], i) => {
        if (!account) {
            return null;
        }
        const { data, unreadable } = decodeAccount(row, secret);
        const key = accountDataKey(ids[i]);
        return {
            id: ids[i],
            data,
            unreadable,
            created: Number(created[i]) || null,
            name: data.name || data.email || ids[i],
            guard: [hget(key, 'account', account), ...ACCOUNT_FIELD_NAMES.map((name, pos) => hget(key, name, row[pos]))]
        };
    });
}

function accountIndexCommands(id, data, current) {
    const next = accountGrant(data);
    const previous = current ? accountGrant(current.data) : {};
    const commands = [];
    if (previous.app && previous.app !== next.app) {
        commands.push(['SREM', appAccountsKey(previous.app), id]);
    }
    if (previous.user && current.ownsLogin && (previous.app !== next.app || previous.user !== next.user)) {
        commands.push(['HDEL', appUsersKey(previous.app), previous.user]);
    }
    if (next.app) {
        commands.push(['SADD', appAccountsKey(next.app), id]);
    }
    if (next.user) {
        commands.push(['HSET', appUsersKey(next.app), next.user, id]);
    }
    return commands;
}

/**
 * Whether the OAuth2 login of an account is free on this server: an app has one account per login
 * @returns {Promise<Object>} The condition that it still is, or { boundTo } with the other account
 */
async function loginGuard({ redis }, id, { app, user }) {
    const bound = await redis.hget(appUsersKey(app), user);
    if (bound && bound !== id) {
        // The entry of an account that has moved on is stale, see Account.assertOAuth2UserUnbound()
        const [row] = await pipelined(redis, [bound], (pipeline, account) => pipeline.hget(accountDataKey(account), 'oauth2'));
        let other;
        try {
            other = accountGrant({ oauth2: JSON.parse(row || 'null') || false });
        } catch (err) {
            // whose login it is can not be told, so it is not taken away
            return { boundTo: bound };
        }
        if (other.app === app && other.user === user) {
            return { boundTo: bound };
        }
    }
    return { guard: hget(appUsersKey(app), user, bound) };
}

async function writeAccount(ctx, record, current) {
    const { id, data } = record;
    const key = accountDataKey(id);
    const stored = encodeAccount(data, ctx.secret);
    const guard = current ? [...current.guard] : [hget(key, 'account')];

    const grant = accountGrant(data);
    if (grant.user) {
        const login = await loginGuard(ctx, id, grant);
        if (login.boundTo) {
            throw consoleError(`the same OAuth2 login belongs to the account "${login.boundTo}"`, 'AccountAlreadyExists');
        }
        guard.push(login.guard);
    }
    const previous = current && accountGrant(current.data);
    if (previous && previous.user) {
        current.ownsLogin = (await ctx.redis.hget(appUsersKey(previous.app), previous.user)) === id;
    }

    const removed = ACCOUNT_FIELD_NAMES.filter(name => !Object.hasOwn(stored, name));
    return {
        guard,
        commands: [
            ...(removed.length ? [['HDEL', key, ...removed]] : []),
            ['HSET', key, 'account', id, 'state', PAUSED_STATE, ...Object.entries(stored).flat()],
            ['HSETNX', key, 'runIndex', '0'],
            // from 0, so the first connection sends accountInitialized
            ['HSETNX', key, 'state:count:connected', '0'],
            ['SADD', ACCOUNTS_KEY, id],
            ['ZADD', CREATED_KEY, 'NX', record.created || Date.now(), id],
            ['HSET', HOLD_KEY, id, holdEntry({ reason: 'import' })],
            ...accountIndexCommands(id, data, current)
        ]
    };
}

/**
 * The configuration as this import stores it: new messages are announced from the moment the file
 * was made. With the date of the first setup every message since then would be announced again,
 * because the server the account comes to has not seen any of them
 */
function prepareAccount(data, { fileCreated }) {
    const from = new Date(data.notifyFrom || 0);
    return Object.assign({}, data, { notifyFrom: from > fileCreated ? from.toISOString() : fileCreated.toISOString() });
}

// ---- OAuth2 apps

// The token cache of a service account app; the rest of the record is configuration
const APP_RUNTIME_FIELDS = ['id', 'accessToken', 'accessTokenExpires'];

async function readApps({ redis, secret }, ids) {
    const row = await redis.hmgetBuffer(APPS_KEY, ...ids.map(id => `${id}:data`));
    return row.map((raw, i) => {
        if (!raw) {
            return null;
        }
        const guard = [hget(APPS_KEY, `${ids[i]}:data`, raw)];
        let data;
        try {
            data = without(msgpack.decode(raw), APP_RUNTIME_FIELDS);
        } catch (err) {
            return broken(ids[i], guard);
        }
        const unreadable = decryptFields(data, ENCRYPTED_APP_KEYS, secret);
        return { id: ids[i], data: toPortable(data), unreadable, guard, name: data.name || ids[i] };
    });
}

function checkApp(data) {
    if (typeof data.provider !== 'string' || !SIMPLE_ID.test(data.provider)) {
        return 'invalid value for "provider"';
    }
    if (data.pubSubApp && !isId(data.pubSubApp)) {
        return 'invalid value for "pubSubApp"';
    }
    const secret = ENCRYPTED_APP_KEYS.find(name => data[name] !== undefined && data[name] !== null && typeof data[name] !== 'string');
    return secret ? `invalid value for "${secret}"` : null;
}

async function writeApp({ secret }, { id, data }, current) {
    const entry = Object.assign(encryptFields(fromPortable(without(data, APP_RUNTIME_FIELDS)), ENCRYPTED_APP_KEYS, secret), { id });
    const commands = [
        ['SADD', APP_INDEX_KEY, id],
        ['HSET', APPS_KEY, `${id}:data`, msgpack.encode(entry)],
        // the flags describe the configuration that was replaced
        ['HDEL', APPS_KEY, `${id}:meta`]
    ];
    if (data.pubSubSubscription || data.baseScopes === 'pubsub') {
        commands.push(['SADD', SUBSCRIBERS_KEY, id]);
    }
    if (current && current.data.pubSubApp && current.data.pubSubApp !== data.pubSubApp) {
        commands.push(['SREM', pubSubAppsKey(current.data.pubSubApp), id]);
    }
    if (data.pubSubApp) {
        commands.push(['SADD', pubSubAppsKey(data.pubSubApp), id]);
    }
    return { guard: current ? current.guard : [hget(APPS_KEY, `${id}:data`)], commands };
}

// ---- settings

// Stored settings that are configuration and have no place in the settings API
const INTERNAL_SETTINGS = ['disableTokens', 'enableOAuthTokensApi'];
// In the API schema for compatibility only
const RETIRED_SETTINGS = ['documentStoreEnabled'];
const SETTING_NAMES = Object.keys(settingsSchema)
    .concat(INTERNAL_SETTINGS)
    .filter(name => !RETIRED_SETTINGS.includes(name));
// JavaScript that this server runs
const SCRIPT_SETTINGS = ['openAiPreProcessingFn'];
const AI_HANDLER_SETTINGS = ['generateEmailSummary', 'openAiAPIKey', 'openAiPreProcessingFilter', 'openAiPreProcessingFn'];
const RESTRICTED_TARGET = 'webhooksRestrictedTarget';

function decodeSetting(name, stored, secret) {
    const holder = { value: stored };
    if (settings.encryptedKeys.includes(name) && decryptFields(holder, ['value'], secret).length) {
        return undefined;
    }
    try {
        return JSON.parse(holder.value);
    } catch (err) {
        return undefined;
    }
}

async function readSettings({ redis, secret }, ids) {
    const [row, restricted] = await Promise.all([redis.hmget(SETTINGS_KEY, ...ids), redis.hget(SETTINGS_KEY, RESTRICTED_TARGET)]);
    return row.map((stored, i) => {
        const name = ids[i];
        const value = stored === null ? null : decodeSetting(name, stored, secret);
        if (value === null) {
            // cleared reads the same as never stored
            return null;
        }
        const data = value === undefined ? {} : { value };
        if (name === 'webhooks' && restricted === 'true') {
            // A target a restricted credential set stays under its restrictions
            data.restrictedTarget = true;
        }
        return { id: name, data, unreadable: value === undefined ? ['value'] : [], guard: [hget(SETTINGS_KEY, name, stored)], name };
    });
}

function checkSetting(data, id) {
    if (!Object.hasOwn(data, 'value')) {
        return 'the value is missing';
    }
    if ([null, '', false].includes(data.value)) {
        // cleared, except for the one setting that must never be stored blank (see settings.set())
        return id === 'serviceSecret' ? 'the value is empty' : null;
    }
    if (INTERNAL_SETTINGS.includes(id)) {
        return typeof data.value === 'boolean' ? null : 'not a boolean';
    }
    // The message alone: a joi error quotes the value, which may be a credential
    return settingsSchema[id].validate(data.value).error ? 'the value is not valid for this setting' : null;
}

async function writeSetting({ redis, secret }, { id, data }, current) {
    const commands = [['HSET', SETTINGS_KEY, id, settings.encodeSettingValue(id, settings.formatSettingValue(id, data.value), secret)]];
    if (id === 'webhooks') {
        commands.push(['HSET', SETTINGS_KEY, RESTRICTED_TARGET, data.restrictedTarget ? 'true' : 'false']);
    }
    if (id === 'sentryEnabled') {
        // an explicit choice, see settings.set()
        commands.push(['HDEL', SETTINGS_KEY, 'sentryAutoEnabled']);
    }
    if (AI_HANDLER_SETTINGS.includes(id)) {
        commands.push(['HINCRBY', SETTINGS_KEY, 'openAiSettingsVersion', 1]);
    }
    // a cleared setting is stored as null, which read() reports as not set
    const guard = current ? current.guard : [hget(SETTINGS_KEY, id, await redis.hget(SETTINGS_KEY, id))];
    return { guard, commands };
}

// ---- gateways

const GATEWAY_RUNTIME_FIELDS = ['gateway', 'deliveries', 'lastUse', 'lastError'];

function decodeGateway(id, stored, secret) {
    const data = {};
    const unreadable = [];
    for (const [name, raw] of Object.entries(stored).filter(([name]) => !GATEWAY_RUNTIME_FIELDS.includes(name))) {
        try {
            data[name] = name === 'pass' ? raw.toString() : toPortable(msgpack.decode(raw));
        } catch (err) {
            unreadable.push(name);
        }
    }
    unreadable.push(...decryptFields(data, ['pass'], secret));
    return { data, unreadable };
}

async function readGateways({ redis, secret }, ids) {
    const rows = await pipelined(redis, ids, (pipeline, id) => pipeline.hgetallBuffer(gatewayKey(id)));
    return rows.map((stored, i) => {
        if (!stored || !stored.gateway) {
            return null;
        }
        const { data, unreadable } = decodeGateway(ids[i], stored, secret);
        const guard = Object.keys(stored)
            .filter(name => !GATEWAY_RUNTIME_FIELDS.includes(name))
            .map(name => hget(gatewayKey(ids[i]), name, stored[name]));
        return { id: ids[i], data, unreadable, guard, name: data.name || ids[i] };
    });
}

function checkGateway(data) {
    const name = Object.keys(data).find(field => !FIELD_NAME.test(field) || GATEWAY_RUNTIME_FIELDS.includes(field));
    if (name) {
        return `unknown field "${name}"`;
    }
    if (typeof data.host !== 'string' || !data.host || !Number.isInteger(data.port)) {
        return 'the host or the port is missing';
    }
    return data.pass === undefined || data.pass === null || typeof data.pass === 'string' ? null : 'invalid value for "pass"';
}

async function writeGateway({ secret }, { id, data }, current) {
    const key = gatewayKey(id);
    const fields = Object.entries(data).flatMap(([name, value]) => {
        if (name === 'pass') {
            return value ? [name, encryptField(value, secret)] : [];
        }
        return [name, msgpack.encode(fromPortable(value))];
    });
    const removed = Object.keys((current && current.data) || {}).filter(name => !Object.hasOwn(data, name) || (name === 'pass' && !data.pass));
    return {
        guard: current ? current.guard : [hget(key, 'gateway')],
        commands: [...(removed.length ? [['HDEL', key, ...removed]] : []), ['HSET', key, 'gateway', id, ...fields], ['SADD', GATEWAY_INDEX_KEY, id]]
    };
}

// ---- webhook routes

function decodeRoute(meta, secret) {
    if (typeof meta.customHeaders === 'string') {
        const holder = { value: meta.customHeaders };
        const failed = decryptFields(holder, ['value'], secret).length;
        try {
            meta.customHeaders = JSON.parse(failed ? '' : holder.value);
        } catch (err) {
            delete meta.customHeaders;
            return ['customHeaders', ...decryptFields(meta, ['targetUrl'], secret)];
        }
    }
    return decryptFields(meta, ['targetUrl'], secret);
}

async function readRoutes({ redis, secret }, ids) {
    const row = await redis.hmgetBuffer(ROUTES_KEY, ...ids.flatMap(id => [`${id}:meta`, `${id}:content`]));
    return ids.map((id, i) => {
        const [metaRaw, contentRaw] = row.slice(i * 2, i * 2 + 2);
        if (!metaRaw) {
            return null;
        }
        const guard = [hget(ROUTES_KEY, `${id}:meta`, metaRaw), hget(ROUTES_KEY, `${id}:content`, contentRaw)];
        try {
            const meta = without(msgpack.decode(metaRaw), ['id']);
            const unreadable = decodeRoute(meta, secret).map(name => `meta.${name}`);
            return { id, data: toPortable({ meta, content: decodeOr(contentRaw, {}) }), unreadable, guard, name: meta.name || id };
        } catch (err) {
            return broken(id, guard);
        }
    });
}

function checkRoute({ meta, content }) {
    if (!isPlainObject(meta) || !isPlainObject(content)) {
        return 'the route is incomplete';
    }
    if (typeof meta.targetUrl !== 'string' || (meta.customHeaders && !Array.isArray(meta.customHeaders))) {
        return 'invalid target URL or headers';
    }
    if ((meta.account && !isAccountId(meta.account)) || (meta.createdByToken && !TOKEN_ID.test(meta.createdByToken))) {
        return 'invalid account or token';
    }
    return null;
}

async function writeRoute({ secret }, { id, data }, current) {
    const meta = Object.assign(fromPortable(data.meta), { id });
    const stored = encryptFields(
        Object.assign({}, meta, Array.isArray(meta.customHeaders) ? { customHeaders: JSON.stringify(meta.customHeaders) } : {}),
        ENCRYPTED_ROUTE_FIELDS,
        secret
    );
    const entries = webhookRoutes.indexEntries(meta);
    const stale = current ? webhookRoutes.indexEntries(current.data.meta || {}).filter(key => !entries.includes(key)) : [];
    return {
        guard: current ? current.guard : [hget(ROUTES_KEY, `${id}:meta`)],
        commands: [
            ['SADD', ROUTE_INDEX_KEY, id],
            ['HSET', ROUTES_KEY, `${id}:meta`, msgpack.encode(stored), `${id}:content`, msgpack.encode(fromPortable(data.content))],
            ['HDEL', ROUTES_KEY, `${id}:webhookErrorFlag`],
            ['HINCRBY', ROUTES_KEY, `${id}:v`, 1],
            ['HINCRBY', ROUTES_KEY, 'v', 1],
            ...stale.map(key => ['SREM', key, id]),
            ...entries.map(key => ['SADD', key, id])
        ]
    };
}

// ---- templates

/**
 * The account a template id belongs to: the id is a 12 byte header and the account id
 * (lib/templates.js), '' for the shared templates. Null for an id no template can have
 * @param {string} id
 * @returns {string|null}
 */
function templateAccount(id) {
    if (!isIdOfLength(id, 1024)) {
        return null;
    }
    const decoded = Buffer.from(id, 'base64url');
    const account = decoded.subarray(12).toString();
    return decoded.length >= 12 && (account === '' || isAccountId(account)) ? account : null;
}

const isIdOfLength = (id, length) => typeof id === 'string' && id.length <= length && /^[\w-]+$/.test(id);

async function* templateIds({ redis }, { signal, accounts }) {
    const owners = async function* () {
        yield accounts ? [] : [''];
        yield* accounts ? [accounts] : scanSet(redis, ACCOUNTS_KEY, { signal });
    };
    for await (const batch of owners()) {
        const lists = await pipelined(redis, batch, (pipeline, account) => pipeline.smembers(templateKey(account, 'i')));
        yield lists.flat();
    }
}

async function readTemplates({ redis }, ids) {
    const rows = await pipelined(redis, ids, (pipeline, id) => pipeline.hmgetBuffer(templateKey(templateAccount(id), 'c'), `${id}:meta`, `${id}:content`));
    return rows.map(([metaRaw, contentRaw], i) => {
        const id = ids[i];
        const key = templateKey(templateAccount(id), 'c');
        if (!metaRaw) {
            return null;
        }
        const guard = [hget(key, `${id}:meta`, metaRaw), hget(key, `${id}:content`, contentRaw)];
        try {
            const meta = without(msgpack.decode(metaRaw), ['id']);
            const data = toPortable({ account: templateAccount(id) || null, meta, content: decodeOr(contentRaw, {}) });
            return { id, data, unreadable: [], guard, name: meta.name || id };
        } catch (err) {
            return broken(id, guard);
        }
    });
}

function checkTemplate(data, id) {
    if ((data.account || '') !== templateAccount(id)) {
        return 'the id belongs to another account';
    }
    return isPlainObject(data.meta) && isPlainObject(data.content) ? null : 'the template is incomplete';
}

async function writeTemplate(ctx, { id, data }, current) {
    const account = templateAccount(id);
    const meta = Object.assign(fromPortable(data.meta), { id });
    return {
        guard: current ? current.guard : [hget(templateKey(account, 'c'), `${id}:meta`)],
        commands: [
            ['SADD', templateKey(account, 'i'), id],
            ['HSET', templateKey(account, 'c'), `${id}:meta`, msgpack.encode(meta), `${id}:content`, msgpack.encode(fromPortable(data.content))]
        ]
    };
}

// ---- access tokens, as the records stored under their hash

async function readTokens({ redis }, ids) {
    const row = await redis.hmgetBuffer(TOKENS_KEY, ...ids);
    return row.map((raw, i) => {
        if (!raw) {
            return null;
        }
        const guard = [hget(TOKENS_KEY, ids[i], raw)];
        try {
            const data = toPortable(without(msgpack.decode(raw), ['id']));
            return { id: ids[i], data, unreadable: [], guard, name: data.description || ids[i].slice(0, 12) };
        } catch (err) {
            return broken(ids[i], guard);
        }
    });
}

async function* tokenIds({ redis }, { signal }) {
    for await (const entries of scanHash(redis, TOKENS_KEY, { signal })) {
        yield entries.map(([id]) => id).filter(id => TOKEN_ID.test(id));
    }
}

const isExpiredToken = data => typeof data.expires === 'number' && data.expires <= Date.now();

function checkToken(data) {
    if (data.account && !isAccountId(data.account)) {
        return 'invalid account';
    }
    if (data.expires !== undefined && data.expires !== null && !Number.isFinite(data.expires)) {
        // read as "never expires" otherwise, see tokens.provision()
        return 'invalid expiration time';
    }
    // Both narrow the token, and a malformed one must not end up as no limit at all
    for (const name of ['restrictions', 'permissions']) {
        if (data[name] !== undefined && data[name] !== null && !isPlainObject(data[name])) {
            return `invalid value for "${name}"`;
        }
    }
    return data.scopes === undefined || Array.isArray(data.scopes) ? null : 'invalid scopes';
}

async function writeToken(ctx, { id, data }, current) {
    const account = data.account || null;
    const previous = current ? current.data.account || null : null;
    return {
        guard: current ? current.guard : [hget(TOKENS_KEY, id)],
        commands: [
            ['HSET', TOKENS_KEY, id, msgpack.encode(fromPortable(without(data, ['id'])))],
            ['HSETNX', `${TOKENS_KEY}:access`, id, msgpack.encode({})],
            ...(current && previous !== account ? [['SREM', tokenIndexKey(previous), id]] : []),
            ['SADD', tokenIndexKey(account), id]
        ]
    };
}

// ---- the admin account, with its password hash and second factor

const ADMIN_FIELDS = ['authData', 'totpEnabled', 'totpSeed'];

async function readAdmin({ redis, secret }) {
    const row = await redis.hmget(SETTINGS_KEY, ...ADMIN_FIELDS);
    const [authData, totpEnabled, totpSeed] = row.map((stored, i) => (stored === null ? null : decodeSetting(ADMIN_FIELDS[i], stored, secret)));
    if (!authData || !authData.password) {
        return [null];
    }
    const data = { user: authData.user || 'admin', password: authData.password, totpEnabled: !!totpEnabled };
    if (totpEnabled && totpSeed) {
        data.totpSeed = totpSeed;
    }
    return [
        {
            id: 'admin',
            data,
            unreadable: totpEnabled && totpSeed === undefined ? ['totpSeed'] : [],
            guard: ADMIN_FIELDS.map((name, i) => hget(SETTINGS_KEY, name, row[i])),
            name: data.user
        }
    ];
}

function checkAdmin(data) {
    if (typeof data.user !== 'string' || !data.user || typeof data.password !== 'string' || !data.password.startsWith('$pbkdf2-')) {
        return 'the password hash is missing or not valid';
    }
    return data.totpEnabled && (typeof data.totpSeed !== 'string' || !data.totpSeed) ? 'two-factor authentication is on without its seed' : null;
}

async function writeAdmin({ redis, secret }, { data }, current) {
    const encode = (name, value) => settings.encodeSettingValue(name, value, secret);
    const row = current ? null : await redis.hmget(SETTINGS_KEY, ...ADMIN_FIELDS);
    return {
        guard: current ? current.guard : ADMIN_FIELDS.map((name, i) => hget(SETTINGS_KEY, name, row[i])),
        commands: [
            [
                'HSET',
                SETTINGS_KEY,
                // the version ends every session signed in with the password that was replaced
                'authData',
                encode('authData', { user: data.user, password: data.password, passwordVersion: Date.now() }),
                'totpEnabled',
                encode('totpEnabled', !!data.totpEnabled),
                'totpSeed',
                encode('totpSeed', data.totpEnabled ? data.totpSeed : false)
            ]
        ]
    };
}

// ---- the license key

async function readLicense({ redis }) {
    const stored = await redis.hget(SETTINGS_KEY, 'license');
    const license = stored ? await settings.exportLicense() : null;
    return [license ? { id: 'license', data: { license }, unreadable: [], guard: [hget(SETTINGS_KEY, 'license', stored)], name: 'License key' } : null];
}

const single = id =>
    async function* () {
        yield [id];
    };

const indexIds =
    key =>
    (ctx, { signal }) =>
        scanSet(ctx.redis, key, { signal });

/**
 * In the order an import writes them: what others refer to first
 */
const RECORD_KINDS = {
    settings: {
        label: 'Settings',
        async *ids() {
            yield SETTING_NAMES;
        },
        validId: id => SETTING_NAMES.includes(id),
        read: readSettings,
        check: checkSetting,
        write: writeSetting,
        isSecret: (field, id) => settings.encryptedKeys.includes(id) && field.startsWith('value'),
        after: async (ctx, { id }) => {
            if (id === 'imapProxyServerPassword') {
                await publishRevocation({ type: 'setting', key: id });
            }
        }
    },
    oauth2: {
        label: 'OAuth2 apps',
        ids: indexIds(APP_INDEX_KEY),
        validId: isId,
        read: readApps,
        check: checkApp,
        write: writeApp,
        isSecret: field => ENCRYPTED_APP_KEYS.includes(field),
        comparable: data => without(data, ['created', 'updated'])
    },
    gateways: {
        label: 'SMTP gateways',
        ids: indexIds(GATEWAY_INDEX_KEY),
        validId: isAccountId,
        read: readGateways,
        check: checkGateway,
        write: writeGateway,
        isSecret: field => field === 'pass'
    },
    accounts: {
        label: 'Accounts',
        ids: indexIds(ACCOUNTS_KEY),
        validId: isAccountId,
        read: readAccounts,
        check: checkAccount,
        prepare: prepareAccount,
        write: writeAccount,
        isSecret: isAccountSecret,
        comparable: comparableAccount
    },
    templates: {
        label: 'Templates',
        ids: templateIds,
        validId: id => templateAccount(id) !== null,
        read: readTemplates,
        check: checkTemplate,
        write: writeTemplate,
        isSecret: () => false,
        account: data => data.account || null,
        comparable: data => Object.assign({}, data, { meta: without(data.meta, ['created', 'updated']) })
    },
    webhooks: {
        label: 'Webhook routes',
        ids: indexIds(ROUTE_INDEX_KEY),
        validId: isId,
        read: readRoutes,
        check: checkRoute,
        write: writeRoute,
        isSecret: field => /^meta\.(?:targetUrl|customHeaders)$/.test(field),
        account: data => (data.meta && data.meta.account) || null,
        comparable: data => Object.assign({}, data, { meta: without(data.meta, ['created', 'updated']) })
    },
    tokens: {
        label: 'Access tokens',
        ids: tokenIds,
        validId: id => typeof id === 'string' && TOKEN_ID.test(id),
        read: readTokens,
        check: checkToken,
        write: writeToken,
        isSecret: () => false,
        account: data => data.account || null,
        skipExport: isExpiredToken
    },
    admin: {
        label: 'Admin password',
        ids: single('admin'),
        validId: id => id === 'admin',
        read: readAdmin,
        check: checkAdmin,
        write: writeAdmin,
        isSecret: field => ['password', 'totpSeed'].includes(field),
        after: async (ctx, { data }, current) => {
            if (current) {
                // a passkey signs in without the password, see setAdminPassword()
                await require('../passkeys').deleteAllCredentials(data.user);
            }
        }
    },
    license: {
        label: 'License key',
        ids: single('license'),
        validId: id => id === 'license',
        read: readLicense,
        check: data => (typeof data.license === 'string' && data.license ? null : 'the license key is missing'),
        // Checked and stored by the module that owns the license state
        store: async (ctx, { data }) => {
            await settings.importLicense(data.license, require('../tools').checkLicense);
        },
        isSecret: () => true
    }
};

/** How a record is named on the command line and in a choice */
const recordKey = (kind, id) => `${kind}:${id}`;

const KIND_NAMES = Object.keys(RECORD_KINDS);
const DEFAULT_KINDS = KIND_NAMES.filter(kind => !['admin', 'license'].includes(kind));

module.exports = {
    RECORD_KINDS,
    KIND_NAMES,
    INTERNAL_SETTINGS,
    SCRIPT_SETTINGS,
    DEFAULT_KINDS,
    recordKey,
    accountGrant,
    accountDelegate,
    appUsersKey,
    loginGuard
};
