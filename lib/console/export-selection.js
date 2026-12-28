'use strict';

// Choosing single records for an export: what there is, and what the chosen ones need that is not
// among them. Nothing is added by itself, since the other server may have it already.

const { RECORD_KINDS, KIND_NAMES, DEFAULT_KINDS, recordKey, accountGrant, accountDelegate } = require('./record-kinds');
const { readRecords, parseSelection } = require('./export');
const { consoleError } = require('./portable');
const { chunked, progressCounter } = require('./scan');

const READ_BATCH = 100;

const DETAILS = {
    accounts: data => (data.imap ? 'IMAP' : ''),
    oauth2: data => data.provider,
    gateways: data => data.host
};

/**
 * What a record does not work without. `why` is 'app' (signs in with it), 'login' (signs in through
 * that account), 'notifications' (the Pub/Sub app of a Gmail app) or 'owner' (belongs to the account)
 */
function needsOf(kind, data) {
    const { account } = RECORD_KINDS[kind];
    const needs = {
        accounts: () => [
            { kind: 'oauth2', id: accountGrant(data).app, why: 'app' },
            { kind: 'accounts', id: accountDelegate(data), why: 'login' }
        ],
        oauth2: () => [{ kind: 'oauth2', id: data.pubSubApp, why: 'notifications' }]
    };
    const list = needs[kind] ? needs[kind]() : [{ kind: 'accounts', id: account && account(data), why: 'owner' }];
    return list.filter(({ id }) => id);
}

/** A record without its credentials, as it is shown for choosing */
function summarize(kind, { id, name, data, unreadable }) {
    const needs = needsOf(kind, data || {});
    const owner = needs.find(({ why }) => why === 'owner');
    return {
        key: recordKey(kind, id),
        kind,
        id,
        name: String((kind === 'accounts' && data && data.email) || name || id),
        detail: String((data && DETAILS[kind] && DETAILS[kind](data)) || (owner && owner.id) || ''),
        unreadable: unreadable.length > 0,
        needs
    };
}

/**
 * Everything an export can hold, without the credentials
 * @param {Object} opts
 * @param {Object} opts.redis
 * @param {string} [opts.secret]
 * @param {Function} [opts.onProgress]
 * @param {AbortSignal} [opts.signal]
 * @returns {Promise<Array<{id: string, label: string, byDefault: boolean, records: Array<{key: string, kind: string, id: string, name: string, detail: string, unreadable: boolean, needs: Array<{kind: string, id: string, why: string}>}>}>>}
 *   `key` is what the option `only` of writeExportFile() takes
 */
async function listExportable({ redis, secret, onProgress, signal }) {
    const list = [];
    for (const kind of KIND_NAMES) {
        const progress = progressCounter(onProgress, kind);
        const records = [];
        for await (const record of readRecords({ redis, secret }, kind, { signal })) {
            records.push(summarize(kind, record));
            progress();
        }
        records.sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
        list.push({ id: kind, label: RECORD_KINDS[kind].label, byDefault: DEFAULT_KINDS.includes(kind), records });
    }
    return list;
}

/**
 * What the chosen records need that is not chosen. What does not exist here either is left out: it
 * can not be exported, and the doctor reports it
 * @param {Array<Object>} chosen - Records of listExportable()
 * @param {Map<string, Object>} known - Records by key, chosen or not
 * @returns {Array<{key: string, kind: string, id: string, name: string, why: string, neededBy: Array<Object>}>}
 */
function findGaps(chosen, known) {
    const keys = new Set(chosen.map(({ key }) => key));
    const gaps = new Map();
    for (const record of chosen) {
        for (const { kind, id, why } of record.needs) {
            const key = recordKey(kind, id);
            const target = known.get(key);
            if (keys.has(key) || !target) {
                continue;
            }
            const reason = `${why} ${key}`;
            if (!gaps.has(reason)) {
                gaps.set(reason, { key, kind, id, name: target.name, why, neededBy: [] });
            }
            gaps.get(reason).neededBy.push(record);
        }
    }
    return [...gaps.values()];
}

/** The records with these ids, by key. Those that do not exist are missing */
async function readSummaries(ctx, selection) {
    const found = new Map();
    for (const [kind, ids] of selection) {
        const valid = ids.filter(RECORD_KINDS[kind].validId);
        for (const batch of chunked(valid, READ_BATCH)) {
            for (const record of (await RECORD_KINDS[kind].read(ctx, batch)).filter(Boolean)) {
                const { skipExport } = RECORD_KINDS[kind];
                if (!skipExport || !skipExport(record.data || {})) {
                    found.set(recordKey(kind, record.id), summarize(kind, record));
                }
            }
        }
    }
    return found;
}

/**
 * Checks records that were named by hand: they have to exist, and what they need is looked up
 * @param {Object} opts
 * @param {Object} opts.redis
 * @param {string} [opts.secret]
 * @param {string[]} opts.only - As for writeExportFile()
 * @returns {Promise<Array<Object>>} As from findGaps()
 */
async function checkSelection({ redis, secret, only }) {
    const ctx = { redis, secret };
    const selection = parseSelection(only);
    const chosen = await readSummaries(ctx, selection);
    for (const [kind, ids] of selection) {
        const missing = ids.find(id => !chosen.has(recordKey(kind, id)));
        if (missing !== undefined) {
            throw consoleError(`"${recordKey(kind, missing)}" was not found, or has expired`, 'RecordNotFound');
        }
    }
    const records = [...chosen.values()];
    const targets = parseSelection(records.flatMap(({ needs }) => needs.map(({ kind, id }) => recordKey(kind, id))));
    return findGaps(records, await readSummaries(ctx, targets));
}

module.exports = { listExportable, findGaps, checkSelection };
