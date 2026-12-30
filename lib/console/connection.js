'use strict';

// What the console says about its Redis, and whether the secret it was given goes with the database

const os = require('os');
const net = require('net');
const { ACCOUNTS_KEY } = require('../account-cap');
const { REDIS_PREFIX } = require('../consts');
const { decryptAsync } = require('../encrypt');
const { readInstanceRecord, isSecretOf } = require('../instance-record');
const { readSecretRecord, walkSecrets } = require('./secrets');
const { secretFormat } = require('./encryption');

const DEFAULT_PORT = 6379;
// Account records looked at for an encrypted value. One is enough, but accounts without credentials exist
const SAMPLED_ACCOUNTS = 20;

/**
 * Whether a host is this machine
 * @param {string} [host]
 * @returns {boolean}
 */
function isLocalHost(host) {
    if (!host || host === 'localhost' || /^127\./.test(host) || host === '::1') {
        return true;
    }
    return (
        net.isIP(host) > 0 &&
        Object.values(os.networkInterfaces())
            .flat()
            .some(({ address }) => address === host)
    );
}

/**
 * What to call a connection. Never holds the credentials
 * @param {Object} options - ioredis options, as redis-url.js makes them
 * @returns {{address: string, remote: boolean}} `address` is host, port and database
 */
function describeConnection({ host, port, db, path } = {}) {
    if (path) {
        return { address: `${path}/${db || 0}`, remote: false, prefix: REDIS_PREFIX };
    }
    const name = net.isIPv6(host || '') ? `[${host}]` : host || '127.0.0.1';
    return { address: `${name}:${port || DEFAULT_PORT}/${db || 0}`, remote: !isLocalHost(host), prefix: REDIS_PREFIX };
}

// Only the credential values count: a user name or a setting may hold any text
const encryptedValue = ({ slots }) =>
    slots
        .flatMap(({ values }) => values)
        .map(({ value }) => value)
        .find(value => secretFormat(value) !== 'cleartext');

async function findEncrypted(redis) {
    const [, accounts] = await redis.sscan(ACCOUNTS_KEY, '0', 'COUNT', SAMPLED_ACCOUNTS);
    const records = await Promise.all(accounts.slice(0, SAMPLED_ACCOUNTS).map(account => readSecretRecord(redis, 'accounts', account)));
    // A setting may be left from before a change of the secret that was interrupted, an account is the better sample
    for await (const record of walkSecrets(redis, 'settings')) {
        records.push(record);
    }
    return records.map(encryptedValue).find(Boolean) || null;
}

async function opensSample(sample, secret) {
    try {
        return (await decryptAsync(sample, secret)) !== sample;
    } catch (err) {
        return false;
    }
}

/**
 * How the secret this process has goes with the database. What the server said at its last start
 * comes first (lib/instance-record.js): it is the one that has to read what a tool writes, and a
 * credential left under another secret says nothing about that. Without its word, from a version that
 * does not leave one or after a change of the secret, one stored credential is tried
 * @param {Object} redis
 * @param {Object} opts
 * @param {string} [opts.secret]
 * @returns {Promise<string>}
 *   - 'opens': it is the right one
 *   - 'wrong': it is not
 *   - 'missing': credentials are encrypted, and there is no secret here
 *   - 'none': neither has one, credentials are stored readable
 *   - 'extra': there is one here, and the server ran without: it could not read what is encrypted with it
 *   - 'unused': nothing is encrypted yet, and no server has said whether it will be
 */
async function testSecret(redis, { secret }) {
    const record = await readInstanceRecord(redis);
    if (record && record.encrypted) {
        return !secret ? 'missing' : (await isSecretOf(record, secret)) ? 'opens' : 'wrong';
    }
    if (record && secret) {
        return 'extra';
    }
    const sample = await findEncrypted(redis);
    if (!sample) {
        return record ? 'none' : 'unused';
    }
    return !secret ? 'missing' : (await opensSample(sample, secret)) ? 'opens' : 'wrong';
}

module.exports = { isLocalHost, describeConnection, testSecret };
