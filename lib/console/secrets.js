'use strict';

// Every encrypted value an instance stores, as one walk. The re-encryption (`emailengine encrypt`),
// the check whether a secret opens the database and the doctor's encryption checks all go through
// this module, so a new kind of stored credential is added here once.
//
// The walk yields records: { kind, id, slots }. A slot is one Redis hash field holding one or more
// secret values: { key, field, raw, error?, values, encode }. `raw` is what the decision was made on,
// for a guarded write; `error` is set when the field does not parse, and then it has no values. A
// value is { path, value, stored, set }, `value` being the string to decrypt and `stored` what is in
// the record now (they differ only for a header list stored before it was encrypted).

const msgpack = require('../msgpack');
const { accountDataKey } = require('../redis-keys');
const { encryptedKeys } = require('../settings');
const { ENCRYPTED_ACCOUNT_FIELDS, CREDENTIAL_SECTIONS, TLS_SECRETS } = require('../account');
const { ENCRYPTED_ROUTE_FIELDS } = require('../webhooks');
const { REDIS_PREFIX, ENCRYPTED_APP_KEYS } = require('../consts');
const { Settings: CertSettings } = require('@postalsys/certs/lib/settings');
const { TLS_KEY } = require('../tls/store');
const { scanSet, scanHash, pipelined } = require('./scan');

const SETTINGS_KEY = `${REDIS_PREFIX}settings`;
const APPS_KEY = `${REDIS_PREFIX}oapp:c`;
const ROUTES_KEY = `${REDIS_PREFIX}wh:c`;

// Asked from the library: its key is the namespace with a separator of its own, `certs:settings`
// without a prefix and `<prefix>::certs:settings` with one
const CERTS_KEY = CertSettings.create({ namespace: `${REDIS_PREFIX}` }).getKey('settings');
const CERT_FIELD = /^account:|^domain:.*:privateKey$/;

const AUTH_SECRETS = ['pass', 'accessToken', 'refreshToken'];
const SECTION_SECRETS = ['accessToken', 'refreshToken'];

function holderValue(holder, name, path) {
    return {
        path,
        value: holder[name],
        stored: holder[name],
        set: value => {
            holder[name] = value;
        }
    };
}

// The non-empty secret values of an object, as slot values
const holderValues = (holder, names, prefix = '') =>
    holder && typeof holder === 'object' ? names.filter(name => holder[name]).map(name => holderValue(holder, name, `${prefix}${name}`)) : [];

/**
 * Builds a slot from a stored field, or null for one that is not set
 * @param {string} key
 * @param {string} field
 * @param {Buffer|null} raw
 * @param {Object} codec - parse(raw), values(parsed), encode(parsed)
 * @returns {Object|null}
 */
function readSlot(key, field, raw, { parse, values, encode }) {
    if (!raw || !raw.length) {
        return null;
    }
    let parsed;
    try {
        parsed = parse(raw);
    } catch (error) {
        return { key, field, raw, error, values: [] };
    }
    return { key, field, raw, values: values(parsed), encode: () => encode(parsed) };
}

const plainCodec = path => ({
    parse: raw => ({ value: raw.toString() }),
    values: parsed => [holderValue(parsed, 'value', path)],
    encode: parsed => parsed.value
});

const sectionCodec = section => ({
    parse: raw => JSON.parse(raw.toString()),
    values: parsed =>
        parsed && typeof parsed === 'object'
            ? [
                  ...holderValues(parsed.auth, AUTH_SECRETS, `${section}.auth.`),
                  ...holderValues(parsed, SECTION_SECRETS, `${section}.`),
                  ...holderValues(parsed.tls, TLS_SECRETS, `${section}.tls.`)
              ]
            : [],
    encode: parsed => JSON.stringify(parsed)
});

const appCodec = {
    parse: msgpack.decode,
    values: parsed => holderValues(parsed, ENCRYPTED_APP_KEYS),
    encode: msgpack.encode
};

// A route written before its headers were encrypted holds them as an array, which is stored as the
// JSON string form lib/webhooks.js writes
function routeValue(meta, name) {
    const value = holderValue(meta, name, name);
    return Array.isArray(value.stored) ? Object.assign(value, { value: JSON.stringify(value.stored) }) : value;
}

const routeCodec = {
    parse: msgpack.decode,
    values: meta =>
        ENCRYPTED_ROUTE_FIELDS.filter(name => meta && meta[name])
            .map(name => routeValue(meta, name))
            .filter(entry => typeof entry.value === 'string'),
    encode: msgpack.encode
};

const acmeAccountCodec = {
    parse: msgpack.decode,
    values: parsed => holderValues(parsed, ['privateKey']),
    encode: msgpack.encode
};

const domainKeyCodec = {
    parse: raw => ({ value: msgpack.decode(raw) }),
    values: parsed => holderValues(parsed, ['value']).map(value => Object.assign(value, { path: 'privateKey' })),
    encode: parsed => msgpack.encode(parsed.value)
};

const tlsCodec = {
    parse: raw => JSON.parse(raw.toString()),
    values: parsed => holderValues(parsed, ['privateKey']),
    encode: parsed => JSON.stringify(parsed)
};

const ACCOUNT_FIELDS = CREDENTIAL_SECTIONS.concat(ENCRYPTED_ACCOUNT_FIELDS);

async function readAccounts(redis, ids) {
    const rows = await pipelined(redis, ids, (pipeline, id) => pipeline.hmgetBuffer(accountDataKey(id), ...ACCOUNT_FIELDS));
    return rows.map((row, i) =>
        ACCOUNT_FIELDS.map((field, pos) =>
            readSlot(accountDataKey(ids[i]), field, row[pos], CREDENTIAL_SECTIONS.includes(field) ? sectionCodec(field) : plainCodec(field))
        )
    );
}

// Kinds whose records are single fields of one hash
const hashReader = (key, fieldOf, codecOf) => async (redis, ids) => {
    const row = await redis.hmgetBuffer(key, ...ids.map(fieldOf));
    return ids.map((id, i) => [readSlot(key, fieldOf(id), row[i], codecOf(id))]);
};

const gatewayKey = id => `${REDIS_PREFIX}gateway:${id}`;

async function readGateways(redis, ids) {
    const rows = await pipelined(redis, ids, (pipeline, id) => pipeline.hgetBuffer(gatewayKey(id), 'pass'));
    return rows.map((raw, i) => [readSlot(gatewayKey(ids[i]), 'pass', raw, plainCodec('pass'))]);
}

async function* hashFields(redis, key, opts, filter) {
    for await (const entries of scanHash(redis, key, opts)) {
        yield entries.map(([field]) => field).filter(filter);
    }
}

const indexKind = (label, key, read, extra) => ({
    label,
    ids: (redis, opts) => scanSet(redis, `${REDIS_PREFIX}${key}`, opts),
    count: redis => redis.scard(`${REDIS_PREFIX}${key}`),
    read,
    ...extra
});

// In the order `emailengine encrypt` goes through them. `whole` marks the kinds a record of which is
// written only when every value of it could be processed
const SECRET_KINDS = {
    settings: {
        label: 'Settings',
        async *ids() {
            yield encryptedKeys;
        },
        count: async () => encryptedKeys.length,
        read: hashReader(SETTINGS_KEY, id => id, plainCodec)
    },
    accounts: indexKind('Accounts', 'ia:accounts', readAccounts),
    // NB: the index set is `gateways`, not `ia:gateways`, see lib/gateway.js
    gateways: indexKind('SMTP gateways', 'gateways', readGateways, { whole: true }),
    oauth2: indexKind(
        'OAuth2 apps',
        'oapp:i',
        hashReader(
            APPS_KEY,
            id => `${id}:data`,
            () => appCodec
        ),
        { whole: true }
    ),
    webhooks: indexKind(
        'Webhook routes',
        'wh:i',
        hashReader(
            ROUTES_KEY,
            id => `${id}:meta`,
            () => routeCodec
        ),
        { whole: true }
    ),
    // The ACME account keys and domain keys @postalsys/certs keeps in a hash of its own
    certificates: {
        label: 'TLS private keys',
        ids: (redis, opts) => hashFields(redis, CERTS_KEY, opts, field => CERT_FIELD.test(field)),
        count: redis => redis.hlen(CERTS_KEY),
        read: hashReader(
            CERTS_KEY,
            id => id,
            id => (id.startsWith('account:') ? acmeAccountCodec : domainKeyCodec)
        ),
        whole: true
    },
    // The uploaded certificate and the self-signed fallback, lib/tls/store.js
    tls: {
        label: 'Stored TLS certificates',
        ids: (redis, opts) => hashFields(redis, TLS_KEY, opts, () => true),
        count: redis => redis.hlen(TLS_KEY),
        read: hashReader(
            TLS_KEY,
            id => id,
            () => tlsCodec
        ),
        whole: true
    }
};

async function readRecords(redis, kind, ids) {
    if (!ids.length) {
        return [];
    }
    const slots = await SECRET_KINDS[kind].read(redis, ids);
    return ids.map((id, i) => ({ kind, id, slots: slots[i].filter(Boolean) }));
}

/**
 * Walks the records of one kind
 * @param {Object} redis
 * @param {string} kind - A key of SECRET_KINDS
 * @param {Object} [opts]
 * @param {AbortSignal} [opts.signal]
 * @returns {AsyncGenerator<Object>} records, those without a secret included
 */
async function* walkSecrets(redis, kind, { signal } = {}) {
    for await (const ids of SECRET_KINDS[kind].ids(redis, { signal })) {
        yield* await readRecords(redis, kind, ids);
    }
}

/**
 * Reads one record again, right before it is changed
 * @param {Object} redis
 * @param {string} kind
 * @param {string} id
 * @returns {Promise<Object>}
 */
async function readSecretRecord(redis, kind, id) {
    return (await readRecords(redis, kind, [id]))[0];
}

module.exports = { SECRET_KINDS, walkSecrets, readSecretRecord, CERTS_KEY };
