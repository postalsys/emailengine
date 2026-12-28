'use strict';

// Read-only browsing of the database: keys grouped by what they hold, and single keys decoded. All
// of it runs on a client that has the read commands below and no others, so there is nothing here a
// caller could write with.

const msgpack = require('../msgpack');
const { REDIS_PREFIX, ENCRYPTED_APP_KEYS } = require('../consts');
const { encryptedKeys } = require('../settings');
const { ENCRYPTED_ACCOUNT_FIELDS } = require('../account');
const { decryptField } = require('../encrypt');
const { escapeRedisGlob } = require('../tools');
const { secretFormat } = require('./encryption');
const { scanKeys, pipelined, progressCounter, throwIfAborted } = require('./scan');
const { consoleError } = require('./portable');

const READ_COMMANDS = [
    'scan',
    'dbsize',
    'type',
    'ttl',
    'memory',
    'strlen',
    'getrangeBuffer',
    'hlen',
    'hscanBuffer',
    'llen',
    'lrangeBuffer',
    'scard',
    'sscanBuffer',
    'zcard',
    'zrangeBuffer',
    'xlen',
    'xrangeBuffer'
];

/**
 * A client that can only read. The pipeline queues the same commands
 * @param {Object} redis
 * @returns {Object}
 */
function readOnlyClient(redis) {
    const bind = target => Object.fromEntries(READ_COMMANDS.map(name => [name, (...args) => target[name](...args)]));
    const client = bind(redis);
    client.pipeline = () => {
        const pipeline = redis.pipeline();
        return Object.freeze({ ...bind(pipeline), exec: () => pipeline.exec() });
    };
    return Object.freeze(client);
}

// By the part of the key after the prefix, first match wins
const GROUPS = [
    { id: 'accounts', label: 'Accounts', match: /^(?:iad:|ia:|account:|idle:)/ },
    { id: 'folders', label: 'Folder lists', match: /^(?:ial|iah):/ },
    { id: 'messages', label: 'Message lists', match: /^(?:iam|iar|iac):/ },
    { id: 'oauth2', label: 'OAuth2 apps', match: /^oapp:/ },
    { id: 'settings', label: 'Settings', match: /^(?:settings|lstate|interfaces|smtp|imapProxy|migration:.*)$/ },
    { id: 'tokens', label: 'Access tokens', match: /^(?:tokens(?::|$)|iat(?::|$))/ },
    { id: 'webhooks', label: 'Webhook routes', match: /^(?:wh|webhook):/ },
    { id: 'gateways', label: 'SMTP gateways', match: /^gateways?(?::|$)/ },
    { id: 'templates', label: 'Templates', match: /^tpl:/ },
    { id: 'queues', label: 'Queues', match: /^(?:bull:|iaqf?(?::|$)|iap:|submit:)/ },
    { id: 'certificates', label: 'Certificates', match: /^(?:tls(?::|$)|:*certs:)/ },
    { id: 'exports', label: 'Exports', match: /^(?:exp|exq|expidx):/ },
    { id: 'sessions', label: 'Sign-in and sessions', match: /^(?:webauthn|totp|sess|dbsc|mcp|fl):/ },
    { id: 'stats', label: 'Statistics', match: /^stats:/ },
    { id: 'other', label: 'Other', match: /^/ }
];

/**
 * The group a key belongs to
 * @param {string} key
 * @returns {string}
 */
const keyGroup = key => GROUPS.find(({ match }) => match.test(key.slice(REDIS_PREFIX.length))).id;

/**
 * Counts the keys by group
 * @param {Object} opts
 * @param {Object} opts.redis
 * @param {Function} [opts.onProgress]
 * @param {AbortSignal} [opts.signal]
 * @returns {Promise<{total: number, groups: Array<{id: string, label: string, count: number}>}>}
 */
async function countKeyGroups({ redis, onProgress, signal }) {
    const client = readOnlyClient(redis);
    const counts = Object.fromEntries(GROUPS.map(({ id }) => [id, 0]));
    const progress = progressCounter(onProgress, 'keys', await client.dbsize());
    let total = 0;
    for await (const keys of scanKeys(client, { signal })) {
        keys.forEach(key => counts[keyGroup(key)]++);
        total += keys.length;
        progress(keys.length);
    }
    return { total, groups: GROUPS.map(({ id, label }) => ({ id, label, count: counts[id] })) };
}

// Keys looked at in one call before it returns with a cursor, found or not
const MAX_SCANNED = 100000;

/**
 * One page of keys. The order is the one of Redis, not alphabetical
 * @param {Object} opts
 * @param {Object} opts.redis
 * @param {string} [opts.group] - Id of a group
 * @param {string} [opts.filter] - Text the key contains
 * @param {string} [opts.cursor] - From the previous page
 * @param {number} [opts.limit] - The page ends when it has this many; it can hold somewhat more (100)
 * @param {AbortSignal} [opts.signal]
 * @returns {Promise<{keys: Array<{key: string, type: string, group: string}>, cursor: string|null}>}
 *   `cursor` is null after the last page. A page can be empty and still have a cursor
 */
async function listKeys({ redis, group, filter, cursor = '0', limit = 100, signal }) {
    if (group && !GROUPS.some(({ id }) => id === group)) {
        throw consoleError(`Unknown group of keys: ${group}`, 'UnknownGroup');
    }
    const client = readOnlyClient(redis);
    const match = `${escapeRedisGlob(REDIS_PREFIX)}*${filter ? `${escapeRedisGlob(filter)}*` : ''}`;
    const count = 500;
    const found = new Set();
    let next = cursor;
    for (let scanned = 0; scanned < MAX_SCANNED && found.size < limit; scanned += count) {
        throwIfAborted(signal);
        const [reply, keys] = await client.scan(next, 'MATCH', match, 'COUNT', count);
        keys.filter(key => !group || keyGroup(key) === group).forEach(key => found.add(key));
        next = reply;
        if (next === '0') {
            break;
        }
    }
    const keys = [...found];
    const types = await pipelined(client, keys, (pipeline, key) => pipeline.type(key));
    return { keys: keys.map((key, i) => ({ key, type: types[i], group: keyGroup(key) })), cursor: next === '0' ? null : next };
}

// ---- one key

// The longest text of one value that is returned
const MAX_VALUE_LENGTH = 256 * 1024;

const SECRET_NAMES = new Set([...ENCRYPTED_APP_KEYS, 'pass', 'password', 'refreshToken', 'privateKey', 'totpSeed', 'secret', 'targetUrl', 'customHeaders']);

// Top level hash fields that are secret as a whole, by the key they are in
const SECRET_FIELDS = [
    { match: /^settings$/, fields: new Set([...encryptedKeys, 'authData', 'license']) },
    { match: /^iad:/, fields: new Set(ENCRYPTED_ACCOUNT_FIELDS) }
];

// Gateway fields are msgpack without exception, also the ones that happen to read as text
const isMsgpackField = (name, field) => /^gateway:/.test(name) && !['gateway', 'deliveries', 'pass'].includes(field);

const isControlByte = byte => byte < 0x09 || (byte > 0x0d && byte < 0x20);
const isText = (buffer, text) => !text.includes('\ufffd') && !buffer.some(isControlByte);

function parseText(text) {
    if (/^\s*[[{"]/.test(text)) {
        try {
            return { format: 'json', value: JSON.parse(text) };
        } catch (err) {
            // only looks like JSON
        }
    }
    return { format: 'text', value: text };
}

function parseValue(buffer, msgpackOnly) {
    const text = buffer.toString();
    if (!msgpackOnly && isText(buffer, text)) {
        return parseText(text);
    }
    try {
        return { format: 'msgpack', value: msgpack.decode(buffer) };
    } catch (err) {
        return { format: 'binary', value: buffer.toString('base64') };
    }
}

/**
 * Replaces the encrypted strings of a decoded value by their cleartext, and lists where secrets are
 */
class SecretReader {
    constructor(secret) {
        this.secret = secret;
        this.paths = [];
        this.unreadable = false;
    }

    mark(path) {
        if (!this.paths.includes(path)) {
            this.paths.push(path);
        }
    }

    readString(value, path) {
        if (secretFormat(value) === 'cleartext') {
            return value;
        }
        this.mark(path);
        const cleartext = decryptField(value, this.secret, () => {});
        if (cleartext === undefined || secretFormat(cleartext) !== 'cleartext') {
            this.unreadable = true;
            return value;
        }
        // a setting is encrypted as its JSON form
        return parseText(cleartext).value;
    }

    read(value, path = '', name = '') {
        if (value && SECRET_NAMES.has(name)) {
            this.mark(path);
        }
        if (typeof value === 'string') {
            return this.readString(value, path);
        }
        if (Array.isArray(value)) {
            return value.map((entry, i) => this.read(entry, path ? `${path}.${i}` : `${i}`));
        }
        if (value && typeof value === 'object' && !(value instanceof Date) && !Buffer.isBuffer(value)) {
            return Object.fromEntries(Object.keys(value).map(key => [key, this.read(value[key], path ? `${path}.${key}` : key, key)]));
        }
        return value;
    }
}

/**
 * Decodes a stored value
 * @param {Buffer} buffer
 * @param {Object} opts
 * @param {string} opts.key
 * @param {string} [opts.field] - The hash field it is in
 * @param {string} [opts.secret]
 * @returns {{format: string, value: *, secret: boolean, secretPaths: string[], unreadable: boolean, truncated: boolean}}
 *   `format` is 'text', 'json', 'msgpack' or 'binary' (base64). `secretPaths` are the dotted paths of
 *   the secrets inside the value, '' for the value itself. `unreadable`: something in it does not
 *   decrypt and is returned as stored
 */
function decodeValue(buffer, { key, field, secret }) {
    if (buffer.length > MAX_VALUE_LENGTH) {
        const text = buffer.subarray(0, MAX_VALUE_LENGTH).toString();
        // cut, so what is in it can not be told; better hidden than shown by mistake
        return { format: 'text', value: text, secret: true, secretPaths: [''], unreadable: false, truncated: true };
    }
    const name = key.slice(REDIS_PREFIX.length);
    const { format, value } = parseValue(buffer, isMsgpackField(name, field));
    const reader = new SecretReader(secret);
    const decoded = reader.read(value, '', field || '');
    if (SECRET_FIELDS.some(({ match, fields }) => match.test(name) && fields.has(field)) && value) {
        reader.mark('');
    }
    return { format, value: decoded, secret: reader.paths.length > 0, secretPaths: reader.paths, unreadable: reader.unreadable, truncated: false };
}

function* pairs(flat) {
    for (let i = 0; i + 1 < flat.length; i += 2) {
        yield [flat[i], flat[i + 1]];
    }
}

// A page of a list or a sorted set, by position
async function readRange(size, cursor, limit, read) {
    const start = Number(cursor) || 0;
    const entries = await read(start, start + limit - 1);
    return { entries: entries.map((entry, i) => ({ index: start + i, ...entry })), cursor: start + limit < size ? String(start + limit) : null };
}

const endOfScan = cursor => (cursor.toString() === '0' ? null : cursor.toString());

const READERS = {
    async string(client, { key, decode }) {
        const buffer = await client.getrangeBuffer(key, 0, MAX_VALUE_LENGTH);
        return { entries: [{ value: decode(buffer) }], cursor: null };
    },
    async hash(client, { key, cursor, limit, decode }) {
        const [next, flat] = await client.hscanBuffer(key, cursor, 'COUNT', limit);
        const entries = [...pairs(flat)].map(([field, value]) => ({ field: field.toString(), value: decode(value, field.toString()) }));
        // Redis keeps a larger hash in no order, and the order differs from server to server
        entries.sort((a, b) => (a.field < b.field ? -1 : 1));
        return { entries, cursor: endOfScan(next) };
    },
    async set(client, { key, cursor, limit, decode }) {
        const [next, members] = await client.sscanBuffer(key, cursor, 'COUNT', limit);
        return { entries: members.map(member => ({ value: decode(member) })), cursor: endOfScan(next) };
    },
    async list(client, { key, size, cursor, limit, decode }) {
        return await readRange(size, cursor, limit, async (from, to) => (await client.lrangeBuffer(key, from, to)).map(value => ({ value: decode(value) })));
    },
    async zset(client, { key, size, cursor, limit, decode }) {
        return await readRange(size, cursor, limit, async (from, to) =>
            // flat with RESP2, pairs with RESP3
            [...pairs((await client.zrangeBuffer(key, from, to, 'WITHSCORES')).flat())].map(([value, score]) => ({
                value: decode(value),
                score: Number(score.toString())
            }))
        );
    },
    async stream(client, { key, cursor, limit, decode }) {
        const rows = await client.xrangeBuffer(key, cursor === '0' ? '-' : `(${cursor}`, '+', 'COUNT', limit);
        const entries = rows.map(([id, flat]) => ({
            id: id.toString(),
            fields: Object.fromEntries([...pairs(flat)].map(([field, value]) => [field.toString(), decode(value, field.toString())]))
        }));
        return { entries, cursor: rows.length < limit ? null : entries[entries.length - 1].id };
    }
};

const SIZES = { string: 'strlen', hash: 'hlen', set: 'scard', list: 'llen', zset: 'zcard', stream: 'xlen' };

async function memoryUsage(client, key) {
    try {
        return await client.memory('USAGE', key);
    } catch (err) {
        // not every Redis-compatible server has it
        return null;
    }
}

/**
 * Reads one key, decoded. Encrypted values come back decrypted and marked, so the caller can mask them
 * @param {Object} opts
 * @param {Object} opts.redis
 * @param {string} [opts.secret] - The instance secret
 * @param {string} opts.key
 * @param {string} [opts.cursor] - From the previous page of the same key
 * @param {number} [opts.limit] - Entries per page, a hash or set can return more (100)
 * @returns {Promise<{key: string, type: string, group: string, ttl: number|null, size: number, memory: number|null, entries: Array<Object>, cursor: string|null}|null>}
 *   null when there is no such key. `ttl` in seconds, null without one; `size` is the length of a
 *   string and the number of elements otherwise. Entries by type: string { value }; hash
 *   { field, value }, by name within a page; set { value }; list { index, value }; zset { index, value, score }; stream
 *   { id, fields }. Every value is { format, value, secret, secretPaths, unreadable, truncated }
 */
async function readKey({ redis, secret, key, cursor = '0', limit = 100 }) {
    const client = readOnlyClient(redis);
    const type = await client.type(key);
    if (type === 'none') {
        return null;
    }
    const [ttl, memory] = await Promise.all([client.ttl(key), memoryUsage(client, key)]);
    const result = { key, type, group: keyGroup(key), ttl: ttl < 0 ? null : ttl, size: 0, memory, entries: [], cursor: null };
    if (!READERS[type]) {
        // a module's type, which is listed and not opened
        return result;
    }
    result.size = await client[SIZES[type]](key);
    const decode = (buffer, field) => decodeValue(buffer, { key, field, secret });
    return Object.assign(result, await READERS[type](client, { key, size: result.size, cursor, limit, decode }));
}

module.exports = { readOnlyClient, countKeyGroups, listKeys, readKey, decodeValue, keyGroup, READ_COMMANDS };
