'use strict';

// The configuration of an account as an export file carries it. Only the fields below travel: the
// account hash also holds the connection state, the sync positions and the counters, which describe
// the account on one server and must not reach another.
//
// Read and written through the stored strings rather than through Account.unserializeAccountData():
// that one converts dates and fills in defaults, and an export has to give back what was stored.

const { encryptField, decryptField } = require('../encrypt');
const { AUTH_FAILURE_DISABLED_FIELD } = require('../consts');
const { isPlainObject } = require('./portable');
const { secretFormat } = require('./encryption');

const SECTION_SECRET = /^(?:imap|smtp|oauth2|dav)\.(?:auth\.)?(?:pass|accessToken|refreshToken)$/;
const FIELD_SECRETS = new Set(['webhooks', 'webhooksCustomHeaders', 'proxy']);
const SECRET_NAMES = ['pass', 'accessToken', 'refreshToken'];

// Where an access token and its lifetime are replaced on every renewal; not a difference between two
// servers that hold the same grant
const RENEWED_TOKEN_FIELDS = ['accessToken', 'expires', 'generated'];

const isString = value => typeof value === 'string';
const isDate = value => isString(value) && !isNaN(new Date(value));

// parse(stored, secret), encode(value, secret) and check(value) of each kind of field
const TYPES = {
    string: { parse: stored => stored, encode: value => value, check: value => isString(value) && value.length <= 4096 },
    date: { parse: stored => stored, encode: value => value, check: value => value === '' || value === 'null' || isDate(value) },
    bool: {
        parse: stored => (stored === 'true' ? true : stored === 'false' ? false : null),
        encode: value => (value === null ? 'null' : value ? 'true' : 'false'),
        check: value => value === null || typeof value === 'boolean'
    },
    path: {
        parse: stored => (stored.startsWith('[') ? JSON.parse(stored) : stored),
        encode: value => (Array.isArray(value) ? JSON.stringify(value) : value),
        check: value => isString(value) || (Array.isArray(value) && value.every(isString))
    },
    list: { parse: JSON.parse, encode: JSON.stringify, check: value => value === null || Array.isArray(value) },
    encrypted: { parse: decryptStored, encode: encryptField, check: value => isString(value) && value.length <= 65536 },
    encryptedJson: {
        parse: (stored, secret) => (stored === '' ? '' : JSON.parse(decryptStored(stored, secret))),
        encode: (value, secret) => (value === '' ? '' : encryptField(JSON.stringify(value), secret)),
        check: value => value === '' || value === null || Array.isArray(value)
    },
    section: { parse: parseSection, encode: encodeSection, check: checkSection }
};

const FIELDS = {
    name: 'string',
    email: 'string',
    expectedEmail: 'string',
    path: 'path',
    subconnections: 'list',
    webhooks: 'encrypted',
    webhooksCustomHeaders: 'encryptedJson',
    copy: 'bool',
    logs: 'bool',
    notifyFrom: 'date',
    syncFrom: 'date',
    proxy: 'encrypted',
    smtpEhloName: 'string',
    imapIndexer: 'string',
    locale: 'string',
    tz: 'string',
    calendarSync: 'bool',
    contactSync: 'bool',
    taskSync: 'bool',
    imap: 'section',
    smtp: 'section',
    oauth2: 'section',
    dav: 'section',
    // When the auth-failure safety net switched the account off. It goes along with the
    // `imap.disabled` it set, or the account would look switched off by the operator
    [AUTH_FAILURE_DISABLED_FIELD]: 'date'
};

const FIELD_NAMES = Object.keys(FIELDS);

function decryptStored(stored, secret) {
    let failure;
    const value = decryptField(stored, secret, err => {
        failure = err;
    });
    // without a secret an encrypted value comes back as it is stored
    if (failure || secretFormat(value) !== 'cleartext') {
        throw failure || new Error('Encrypted, and no secret is set');
    }
    return value;
}

// The objects a section keeps its credentials in
const secretHolders = section => [section, section.auth].filter(isPlainObject);

function mapSecrets(section, convert) {
    if (!isPlainObject(section)) {
        return section;
    }
    const result = structuredClone(section);
    for (const holder of secretHolders(result)) {
        for (const name of SECRET_NAMES) {
            if (isString(holder[name]) && holder[name]) {
                holder[name] = convert(holder[name]);
            }
        }
    }
    return result;
}

function parseSection(stored, secret) {
    return mapSecrets(JSON.parse(stored), value => decryptStored(value, secret));
}

function encodeSection(value, secret) {
    return JSON.stringify(mapSecrets(value, entry => encryptField(entry, secret)));
}

const optional = (value, check) => value === undefined || value === null || check(value);

function checkSection(value) {
    if (value === false || value === null) {
        return true;
    }
    return (
        isPlainObject(value) &&
        optional(value.host, host => isString(host) && host.length <= 255) &&
        optional(value.port, port => Number.isInteger(port) && port > 0 && port < 65536) &&
        optional(value.provider, provider => isString(provider) && /^[\w-]{1,256}$/.test(provider)) &&
        optional(value.auth, isPlainObject) &&
        secretHolders(value).every(holder => ['user', ...SECRET_NAMES].every(name => optional(holder[name], isString)))
    );
}

/**
 * Reads the configuration out of an account hash
 * @param {Array<string|null>} row - The values of FIELD_NAMES
 * @param {string} [secret]
 * @returns {{data: Object, unreadable: string[]}} `unreadable` names the fields that do not parse or
 *   decrypt; they are missing from `data`
 */
function decodeAccount(row, secret) {
    const data = {};
    const unreadable = [];
    FIELD_NAMES.forEach((name, i) => {
        if (row[i] === null || row[i] === undefined) {
            return;
        }
        try {
            data[name] = TYPES[FIELDS[name]].parse(row[i], secret);
        } catch (err) {
            unreadable.push(name);
        }
    });
    return { data, unreadable };
}

/**
 * The hash fields to store for a configuration
 * @param {Object} data - Passed checkAccount()
 * @param {string} [secret]
 * @returns {Object}
 */
function encodeAccount(data, secret) {
    return Object.fromEntries(FIELD_NAMES.filter(name => data[name] !== undefined).map(name => [name, TYPES[FIELDS[name]].encode(data[name], secret)]));
}

/**
 * Why a configuration from a file can not be used, or null
 * @param {Object} data
 * @returns {string|null}
 */
function checkAccount(data) {
    const unknown = Object.keys(data).find(name => !Object.hasOwn(FIELDS, name));
    if (unknown) {
        return `unknown field "${unknown}"`;
    }
    const invalid = FIELD_NAMES.find(name => data[name] !== undefined && !TYPES[FIELDS[name]].check(data[name]));
    return invalid ? `invalid value for "${invalid}"` : null;
}

/**
 * A configuration without what two servers holding the same account differ in anyway: the time new
 * messages are announced from, which an import sets itself, and the current access token, as long as
 * there is a refresh token to get another one with
 * @param {Object} stored
 * @returns {Object}
 */
function comparableAccount(stored) {
    const data = Object.assign({}, stored, { notifyFrom: null });
    if (!isPlainObject(data.oauth2) || !data.oauth2.refreshToken) {
        return data;
    }
    const oauth2 = Object.fromEntries(Object.entries(data.oauth2).filter(([name]) => !RENEWED_TOKEN_FIELDS.includes(name)));
    return Object.assign({}, data, { oauth2 });
}

/**
 * The OAuth2 app and login of an account configuration
 * @param {Object} data
 * @returns {{app: string|null, user: string|null}}
 */
function accountGrant(data) {
    const oauth2 = isPlainObject(data.oauth2) ? data.oauth2 : {};
    const user = isPlainObject(oauth2.auth) && isString(oauth2.auth.user) ? oauth2.auth.user.toLowerCase() : null;
    return { app: oauth2.provider || null, user: oauth2.provider ? user : null };
}

/**
 * The account a shared mailbox signs in through
 * @param {Object} data
 * @returns {string|null}
 */
function accountDelegate(data) {
    const { auth } = isPlainObject(data.oauth2) ? data.oauth2 : {};
    return (isPlainObject(auth) && isString(auth.delegatedAccount) && auth.delegatedAccount) || null;
}

const isAccountSecret = field => SECTION_SECRET.test(field) || FIELD_SECRETS.has(field);

module.exports = {
    ACCOUNT_FIELD_NAMES: FIELD_NAMES,
    decodeAccount,
    encodeAccount,
    checkAccount,
    comparableAccount,
    accountGrant,
    accountDelegate,
    isAccountSecret
};
