'use strict';

/**
 * What a running EmailEngine says about itself to the tools that work on its database (lib/console).
 * They run as a process of their own with an environment of their own, so what the server is
 * configured with they can not see: most of all whether it encrypts credentials. Written at every
 * start, so it also describes a server that is stopped now.
 *
 * The secret itself is never told. `proof` is a known text encrypted with it, which lets a tool find
 * out whether the secret it was given is the same one, and tells no more than any stored credential.
 *
 * A field of the settings hash next to the run counter. The record holds the run it was written in,
 * so one left by an earlier start, before a version that does not write it, is not taken for current.
 */

const { REDIS_PREFIX } = require('./consts');
const { encrypt, decryptAsync } = require('./encrypt');

const FIELD = 'instance';
const PROOF = 'emailengine';

const SETTINGS_KEY = `${REDIS_PREFIX}settings`;

/**
 * Stores the record of this start
 * @param {Object} redis
 * @param {Object} opts
 * @param {string} opts.version
 * @param {number} opts.run - The run counter of this start
 * @param {string} [opts.secret]
 * @returns {Promise<void>}
 */
async function writeInstanceRecord(redis, { version, run, secret }) {
    const record = { version, run: Number(run), started: new Date().toISOString(), encrypted: !!secret, proof: secret ? encrypt(PROOF, secret) : null };
    await redis.hset(SETTINGS_KEY, FIELD, JSON.stringify(record));
}

/**
 * The record of the last start
 * @param {Object} redis
 * @returns {Promise<{version: string, run: number, started: string, encrypted: boolean, proof: string|null}|null>}
 */
async function readInstanceRecord(redis) {
    const [stored, run] = await redis.hmget(SETTINGS_KEY, FIELD, 'run');
    let record;
    try {
        record = JSON.parse(stored || 'null');
    } catch (err) {
        return null;
    }
    return record && typeof record === 'object' && record.run === Number(run) ? record : null;
}

/**
 * Forgets the record, when the secret it speaks of is replaced
 * @param {Object} redis
 */
const dropInstanceRecord = async redis => await redis.hdel(SETTINGS_KEY, FIELD);

/**
 * Whether a secret is the one a server was started with
 * @param {Object} record
 * @param {string} secret
 * @returns {Promise<boolean>}
 */
async function isSecretOf(record, secret) {
    try {
        return (await decryptAsync(record.proof, secret)) === PROOF;
    } catch (err) {
        return false;
    }
}

module.exports = { writeInstanceRecord, readInstanceRecord, dropInstanceRecord, isSecretOf };
