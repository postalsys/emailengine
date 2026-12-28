'use strict';

// The encryption at rest as the console tools see it: what a change of the instance secret rewrites,
// whether a given secret opens the database, and the rewrite itself. `emailengine encrypt` is a
// printer on top of reencryptAll().

const { parseEncryptedData, decryptAsync, reencryptAsync } = require('../encrypt');
const { SECRET_KINDS, walkSecrets, readSecretRecord } = require('./secrets');
const { dropInstanceRecord } = require('../instance-record');
const { writeIf } = require('./guarded-write');
const { throwIfAborted, progressCounter } = require('./scan');

// Failures listed in a result; the count goes on past it
const MAX_LISTED_FAILURES = 1000;
// How often a record that changed under the rewrite is read and processed again
const WRITE_ATTEMPTS = 5;

/**
 * The format of a stored value: 'cleartext', 'wd01', 'wd02', or an unknown scheme id
 * @param {string} value
 * @returns {string}
 */
const secretFormat = value => parseEncryptedData(value).format;

/**
 * Whether a stored value cannot be read with a secret, and why
 * @param {string} value
 * @param {string} [secret]
 * @returns {Promise<string|null>} The reason, or null for a readable value
 */
async function unreadableReason(value, secret) {
    if (secretFormat(value) === 'cleartext') {
        return null;
    }
    if (!secret) {
        return 'the value is encrypted and no secret is set';
    }
    try {
        // a scheme decrypt does not know comes back as it was
        return secretFormat(await decryptAsync(value, secret)) === 'cleartext' ? null : 'unknown encryption format';
    } catch (err) {
        return 'the secret does not decrypt it';
    }
}

async function totalRecords(redis, kinds) {
    const counts = await Promise.all(kinds.map(kind => SECRET_KINDS[kind].count(redis)));
    return counts.reduce((sum, count) => sum + count, 0);
}

class FailureList {
    constructor() {
        this.count = 0;
        this.list = [];
    }

    add(failure) {
        this.count++;
        if (this.list.length < MAX_LISTED_FAILURES) {
            this.list.push(failure);
        }
    }
}

/**
 * Counts what a change of the secret would rewrite
 * @param {Object} opts
 * @param {Object} opts.redis
 * @param {Function} [opts.onProgress]
 * @param {AbortSignal} [opts.signal]
 * @returns {Promise<{kinds: Object, records: number, values: number, formats: Object}>} `kinds` maps
 *   a kind to { label, total, records, values }, records being the ones that hold a secret; `formats`
 *   counts the values by format (cleartext, wd01, wd02)
 */
async function countSecrets({ redis, onProgress, signal }) {
    const names = Object.keys(SECRET_KINDS);
    const progress = progressCounter(onProgress, 'count', await totalRecords(redis, names));
    const result = { kinds: {}, records: 0, values: 0, formats: { cleartext: 0, wd01: 0, wd02: 0 } };
    for (const kind of names) {
        const entry = { label: SECRET_KINDS[kind].label, total: 0, records: 0, values: 0 };
        result.kinds[kind] = entry;
        for await (const { slots } of walkSecrets(redis, kind, { signal })) {
            const values = slots.flatMap(slot => slot.values);
            // a setting or a certificate that is not stored is no record
            entry.total += slots.length || kind === 'accounts' || kind === 'gateways' ? 1 : 0;
            entry.records += values.length ? 1 : 0;
            entry.values += values.length;
            for (const { value } of values) {
                const format = secretFormat(value);
                result.formats[format] = (result.formats[format] || 0) + 1;
            }
            progress();
        }
        result.records += entry.records;
        result.values += entry.values;
    }
    return result;
}

// null when one of the secrets opens the value, otherwise the reason the first one does not
async function unreadableByAll(value, [secret, ...others]) {
    const reason = await unreadableReason(value, secret);
    for (const other of reason ? others : []) {
        if (!(await unreadableReason(value, other))) {
            return null;
        }
    }
    return reason;
}

async function verifyRecord({ kind, id, slots }, secrets, result, failures) {
    for (const slot of slots) {
        if (slot.error) {
            failures.add({ kind, id, field: slot.field, reason: 'the stored value can not be parsed' });
        }
        for (const { path, value } of slot.values) {
            result.checked++;
            result.encrypted += secretFormat(value) === 'cleartext' ? 0 : 1;
            const reason = await unreadableByAll(value, secrets);
            if (reason) {
                failures.add({ kind, id, field: path, reason });
            }
        }
    }
}

/**
 * Checks that a secret opens every encrypted value
 * @param {Object} opts
 * @param {Object} opts.redis
 * @param {string} [opts.secret]
 * @param {string} [opts.next] - The secret the values are being changed to: a change that was stopped
 *   halfway has left some under it, and is finished by running it again
 * @param {Function} [opts.onProgress]
 * @param {AbortSignal} [opts.signal]
 * @returns {Promise<{ok: boolean, checked: number, encrypted: number, failureCount: number, failures: Array<{kind: string, id: string, field: string, reason: string}>}>}
 *   At most 1000 failures are listed. With `encrypted` 0 any secret passes, nothing is encrypted
 */
async function verifySecret({ redis, secret, next, onProgress, signal }) {
    const names = Object.keys(SECRET_KINDS);
    const progress = progressCounter(onProgress, 'verify', await totalRecords(redis, names));
    const result = { checked: 0, encrypted: 0 };
    const secrets = next ? [secret, next] : [secret];
    const failures = new FailureList();
    for (const kind of names) {
        for await (const record of walkSecrets(redis, kind, { signal })) {
            throwIfAborted(signal);
            await verifyRecord(record, secrets, result, failures);
            progress();
        }
    }
    return { ok: !failures.count, ...result, failureCount: failures.count, failures: failures.list };
}

/**
 * Re-encrypts the values of one record in memory
 * @param {Object} record
 * @param {string[]} decryptSecrets
 * @param {string} [encryptSecret]
 * @param {Function} [select] - value => whether to process it, by default every value
 * @returns {Promise<{changed: Array<Object>, failures: Array<Object>}>} The slots to write
 */
async function processRecord(record, decryptSecrets, encryptSecret, select = () => true) {
    const changed = new Set();
    const failures = [];
    for (const slot of record.slots) {
        if (slot.error) {
            failures.push({ type: 'unreadable', field: slot.field, err: slot.error });
            continue;
        }
        for (const entry of slot.values.filter(({ value }) => select(value))) {
            try {
                const value = await reencryptAsync(entry.value, decryptSecrets, encryptSecret);
                if (value !== entry.stored) {
                    entry.set(value);
                    changed.add(slot);
                }
            } catch (err) {
                failures.push({ type: 'failed', field: entry.path, err });
                if (SECRET_KINDS[record.kind].whole) {
                    // never half a record under each secret
                    return { changed: [], failures };
                }
            }
        }
    }
    return { changed: [...changed], failures };
}

const writeSlots = (redis, slots) =>
    writeIf(
        redis,
        slots.map(({ key, field, raw }) => ({ command: ['HGET', key, field], equals: raw })),
        slots.map(slot => ['HSET', slot.key, slot.field, slot.encode()])
    );

/**
 * Re-encrypts one record in Redis. A record that changes meanwhile is read and processed again, so a
 * token a running server renews is not overwritten with the older one
 * @param {Object} opts - redis, decryptSecrets, encryptSecret, select (see processRecord())
 * @param {Object} record
 * @returns {Promise<{updated: boolean, failures: Array<Object>}>}
 */
async function reencryptRecord({ redis, decryptSecrets, encryptSecret, select }, record) {
    for (let attempt = 0; attempt < WRITE_ATTEMPTS; attempt++) {
        const { changed, failures } = await processRecord(record, decryptSecrets, encryptSecret, select);
        if (!changed.length) {
            return { updated: false, failures };
        }
        if (await writeSlots(redis, changed)) {
            return { updated: true, failures };
        }
        record = await readSecretRecord(redis, record.kind, record.id);
    }
    return { updated: false, failures: [{ type: 'failed', field: null, err: new Error('The record kept changing while it was being processed') }] };
}

/**
 * Rewrites every stored credential with another secret, or as cleartext when `encryptSecret` is
 * empty. Values no secret opens are left as they are and listed. Safe to repeat: a value already
 * under the new secret and the current format is not touched
 * @param {Object} opts
 * @param {Object} opts.redis
 * @param {string[]} [opts.decryptSecrets] - The secrets the stored values may be under
 * @param {string} [opts.encryptSecret] - The secret to write with
 * @param {Function} [opts.onProgress]
 * @param {Function} [opts.onEvent] - Called as it goes with { type, kind, id, field, err }: type
 *   'updated', 'failed' (a value no secret opens) or 'unreadable' (a field that does not parse), and
 *   with { type: 'kind', kind, total, updated } when a kind is done
 * @param {AbortSignal} [opts.signal]
 * @returns {Promise<{kinds: Object, updated: number, failureCount: number, failures: Array<{kind: string, id: string, field: string|null, reason: string}>}>}
 *   `kinds` maps a kind to { label, total, updated, failed }
 */
async function reencryptAll({ redis, decryptSecrets = [], encryptSecret, onProgress, onEvent = () => {}, signal }) {
    const names = Object.keys(SECRET_KINDS);
    const progress = progressCounter(onProgress, 'encrypt', await totalRecords(redis, names));
    const failures = new FailureList();
    const result = { kinds: {}, updated: 0 };

    for (const kind of names) {
        const entry = { label: SECRET_KINDS[kind].label, total: await SECRET_KINDS[kind].count(redis), updated: 0, failed: 0 };
        result.kinds[kind] = entry;
        for await (const record of walkSecrets(redis, kind, { signal })) {
            throwIfAborted(signal);
            const outcome = await reencryptRecord({ redis, decryptSecrets, encryptSecret }, record);
            entry.failed += outcome.failures.length ? 1 : 0;
            for (const { type, field, err } of outcome.failures) {
                failures.add({ kind, id: record.id, field, reason: type === 'unreadable' ? 'the stored value can not be parsed' : err.message });
                onEvent({ type, kind, id: record.id, field, err });
            }
            if (outcome.updated) {
                entry.updated++;
                onEvent({ type: 'updated', kind, id: record.id });
            }
            progress();
        }
        result.updated += entry.updated;
        onEvent({ type: 'kind', kind, total: entry.total, updated: entry.updated });
    }

    // What the server said about its secret is not true any more
    await dropInstanceRecord(redis);

    return { ...result, failureCount: failures.count, failures: failures.list };
}

module.exports = { secretFormat, unreadableReason, countSecrets, verifySecret, reencryptAll, reencryptRecord };
