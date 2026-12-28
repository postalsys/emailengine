'use strict';

// The export of an instance: its configuration with the credentials in full, as one JSON document.
// What a document is made of is in lib/console/record-kinds.js. Records are read and written in
// batches, so the size of the instance does not decide how much memory an export takes.

const crypto = require('crypto');
const fs = require('fs');
const { once } = require('events');
const { finished } = require('stream/promises');
const packageData = require('../../package.json');
const { createEncryptStream } = require('../stream-encrypt');
const { RECORD_KINDS, KIND_NAMES, DEFAULT_KINDS, accountGrant } = require('./record-kinds');
const { consoleError } = require('./portable');
const { chunked, throwIfAborted, progressCounter } = require('./scan');

const EXPORT_FORMAT = 'emailengine-export';
const EXPORT_VERSION = 1;

// With accounts selected, what belongs to them is exported by default and nothing else
const ACCOUNT_KINDS = ['oauth2', 'accounts', 'templates', 'webhooks', 'tokens'];

const READ_BATCH = 100;

/**
 * The kinds of record an export covers
 * @param {string[]} [include]
 * @param {string[]} [accounts]
 * @param {string[]} [fallback] - What is exported when nothing is named
 * @returns {string[]} In export order
 */
function resolveKinds(include, accounts, fallback = accounts && accounts.length ? ACCOUNT_KINDS : DEFAULT_KINDS) {
    const requested = include && include.length ? include : fallback;
    const unknown = requested.find(kind => !KIND_NAMES.includes(kind));
    if (unknown) {
        throw consoleError(`Unknown kind of data: ${unknown}. Known kinds: ${KIND_NAMES.join(', ')}`, 'UnknownKind');
    }
    return KIND_NAMES.filter(kind => requested.includes(kind));
}

async function assertAccountsExist(ctx, accounts) {
    for (const ids of chunked(accounts, READ_BATCH)) {
        const records = await RECORD_KINDS.accounts.read(ctx, ids);
        const missing = records.findIndex(record => !record);
        if (missing >= 0) {
            throw consoleError(`Account "${ids[missing]}" was not found`, 'AccountNotFound');
        }
    }
}

/**
 * The apps the selected accounts sign in with, and the Pub/Sub apps those are linked to
 */
async function appsOfAccounts(ctx, accounts) {
    const apps = new Set();
    for (const ids of chunked(accounts, READ_BATCH)) {
        for (const record of await RECORD_KINDS.accounts.read(ctx, ids)) {
            const { app } = accountGrant(record ? record.data : {});
            if (app) {
                apps.add(app);
            }
        }
    }
    const linked = apps.size ? await RECORD_KINDS.oauth2.read(ctx, [...apps]) : [];
    linked.filter(record => record && record.data.pubSubApp).forEach(record => apps.add(record.data.pubSubApp));
    return [...apps];
}

/**
 * Single records by kind, in export order
 * @param {string[]} only - Records as 'kind:id'. An id can hold colons
 * @returns {Map<string, string[]>}
 */
function parseSelection(only) {
    const selection = new Map();
    for (const entry of new Set(only)) {
        const [, kind, id] = /^([^:]*):(.+)$/s.exec(entry) || [];
        if (!id) {
            throw consoleError(`"${entry}" does not name a record. Use KIND:ID, for example accounts:support`, 'InvalidRecord');
        }
        if (!selection.has(kind)) {
            selection.set(kind, []);
        }
        selection.get(kind).push(id);
    }
    return new Map(resolveKinds([...selection.keys()], null, []).map(kind => [kind, selection.get(kind)]));
}

/**
 * The ids of one kind, narrowed to the chosen records or the selected accounts
 */
async function* selectIds(ctx, kind, { selection, accounts, signal }) {
    if (selection) {
        yield selection.get(kind).filter(RECORD_KINDS[kind].validId);
    } else if (accounts && kind === 'accounts') {
        yield accounts;
    } else if (accounts && kind === 'oauth2') {
        yield await appsOfAccounts(ctx, accounts);
    } else {
        yield* RECORD_KINDS[kind].ids(ctx, { accounts, signal });
    }
}

/**
 * The records of one kind as they are stored, one at a time, also those that can not be read
 */
async function* readRecords(ctx, kind, { selection, accounts, signal }) {
    const { read, account, skipExport } = RECORD_KINDS[kind];
    const seen = new Set();
    for await (const batch of selectIds(ctx, kind, { selection, accounts, signal })) {
        // SSCAN may return a member twice
        const fresh = batch.filter(id => !seen.has(id) && seen.add(id));
        for (const ids of chunked(fresh, READ_BATCH)) {
            throwIfAborted(signal);
            for (const record of (await read(ctx, ids)).filter(Boolean)) {
                const foreign = accounts && account && !accounts.includes(account(record.data));
                if (!foreign && !(skipExport && skipExport(record.data))) {
                    yield record;
                }
            }
        }
    }
}

/**
 * The records of one kind as they are exported
 * @returns {AsyncGenerator<{record: Object}|{failure: Object}>}
 */
async function* readKind(ctx, kind, opts) {
    const missing = new Set(opts.selection ? opts.selection.get(kind) : []);
    for await (const { id, data, created, unreadable } of readRecords(ctx, kind, opts)) {
        missing.delete(id);
        yield unreadable.length
            ? { failure: { kind, id, fields: unreadable, reason: 'the stored value can not be read with this secret' } }
            : { record: { id, ...(created ? { created } : {}), data } };
    }
    for (const id of missing) {
        yield { failure: { kind, id, fields: [], reason: 'it does not exist, or has expired' } };
    }
}

/**
 * The document as a stream of JSON text. The counts come last, once they are known
 */
async function* documentText(ctx, kinds, { selection, accounts, onProgress, signal }, result) {
    const header = {
        format: EXPORT_FORMAT,
        version: EXPORT_VERSION,
        emailengine: packageData.version,
        created: result.created,
        // whether the credentials were encrypted where they come from
        encryptedAtSource: !!ctx.secret,
        include: kinds
    };
    yield `${JSON.stringify(header).slice(0, -1)},"records":{`;
    for (const [i, kind] of kinds.entries()) {
        const progress = progressCounter(onProgress, kind);
        result.counts[kind] = 0;
        yield `${i ? ',' : ''}\n${JSON.stringify(kind)}:[`;
        for await (const { record, failure } of readKind(ctx, kind, { selection, accounts, signal })) {
            if (failure) {
                result.failures.push(failure);
                continue;
            }
            yield `${result.counts[kind]++ ? ',' : ''}\n${JSON.stringify(record)}`;
            progress();
        }
        yield ']';
    }
    yield `},\n"counts":${JSON.stringify(result.counts)}}\n`;
}

async function startExport({ redis, secret, include, accounts, only }) {
    const selection = only ? parseSelection(only) : null;
    if (selection && !selection.size) {
        throw consoleError('Nothing is chosen for the export', 'NothingChosen');
    }
    const selected = !selection && accounts && accounts.length ? [...new Set(accounts)] : null;
    const kinds = selection ? [...selection.keys()] : resolveKinds(include, selected);
    const ctx = { redis, secret };
    if (selected) {
        await assertAccountsExist(ctx, selected);
    }
    return { ctx, kinds, narrowed: { selection, accounts: selected }, result: { created: new Date().toISOString(), counts: {}, failures: [] } };
}

/**
 * Collects an export in memory
 * @param {Object} opts - As for writeExportFile(), without the file options
 * @returns {Promise<{document: Object, counts: Object, failures: Array<Object>}>}
 */
async function collectExport(opts) {
    const { ctx, kinds, narrowed, result } = await startExport(opts);
    let text = '';
    for await (const chunk of documentText(ctx, kinds, { ...opts, ...narrowed }, result)) {
        text += chunk;
    }
    return { document: JSON.parse(text), counts: result.counts, failures: result.failures };
}

/**
 * Opens the file the export is written to. It is written next to its final name and renamed when it
 * is complete, so a failed export leaves no half a file, and replaces no good one. The name itself is
 * taken first, exclusively, unless replacing was asked for
 */
async function openTarget(file, force) {
    if (!force) {
        try {
            await (await fs.promises.open(file, 'wx', 0o600)).close();
        } catch (err) {
            throw err.code === 'EEXIST' ? consoleError(`The file "${file}" already exists`, 'FileExists') : err;
        }
    }
    const partial = `${file}.${crypto.randomBytes(6).toString('hex')}.partial`;
    const cleanup = async () => {
        await fs.promises.rm(partial, { force: true });
        if (!force) {
            await fs.promises.rm(file, { force: true });
        }
    };
    try {
        return { partial, cleanup, handle: await fs.promises.open(partial, 'wx', 0o600) };
    } catch (err) {
        await cleanup();
        throw err;
    }
}

async function writeStream(source, handle, passphrase) {
    const output = handle.createWriteStream();
    const input = passphrase ? await createEncryptStream(passphrase) : output;
    if (passphrase) {
        input.pipe(output);
        input.on('error', err => output.destroy(err));
    }
    const done = finished(output);
    done.catch(() => {});
    try {
        for await (const chunk of source) {
            if (!input.write(chunk)) {
                // a failed write never drains
                await Promise.race([once(input, 'drain'), done]);
            }
        }
        input.end();
    } catch (err) {
        output.destroy();
        input.destroy();
        throw err;
    }
    await done;
}

/**
 * Exports an instance to a file, readable by its owner only
 * @param {Object} opts
 * @param {Object} opts.redis - The client of lib/db.js
 * @param {string} [opts.secret] - The instance secret
 * @param {string} opts.file - Path to write to
 * @param {string} [opts.passphrase] - Encrypts the file. Required unless `plain` is set
 * @param {boolean} [opts.plain] - Write readable JSON, with every credential in it
 * @param {boolean} [opts.force] - Replace an existing file
 * @param {string[]} [opts.include] - Kinds of record: settings, oauth2, gateways, accounts,
 *   templates, webhooks, tokens, admin, license. Everything but the last two by default
 * @param {string[]} [opts.accounts] - Only these accounts, and by default only what belongs to them:
 *   their OAuth2 apps, templates, webhook routes and access tokens
 * @param {string[]} [opts.only] - Exactly these records, as 'kind:id'. `include` and `accounts` do not
 *   count then, and nothing the records need is added, see findGaps() in export-selection.js
 * @param {Function} [opts.onProgress] - { done, total: null, step: kind }
 * @param {AbortSignal} [opts.signal]
 * @returns {Promise<{file: string, size: number, encrypted: boolean, created: string, counts: Object, failures: Array<{kind: string, id: string, fields: string[], reason: string}>}>}
 *   `failures` are the records left out because the secret does not open them, or that `only` names
 *   and that do not exist
 */
async function writeExportFile(opts) {
    const { file, passphrase, plain, force } = opts;
    if (!file) {
        throw consoleError('A file to write to is required', 'FileRequired');
    }
    if (!passphrase && !plain) {
        throw consoleError('A passphrase is required to encrypt the file', 'PassphraseRequired');
    }
    const { ctx, kinds, narrowed, result } = await startExport(opts);
    const { partial, handle, cleanup } = await openTarget(file, force);
    try {
        await writeStream(documentText(ctx, kinds, { ...opts, ...narrowed }, result), handle, plain ? null : passphrase);
        await fs.promises.rename(partial, file);
    } catch (err) {
        await handle.close().catch(() => {});
        await cleanup();
        throw err;
    }
    return { file, size: (await fs.promises.stat(file)).size, encrypted: !plain, ...result };
}

module.exports = { EXPORT_FORMAT, EXPORT_VERSION, resolveKinds, parseSelection, readRecords, collectExport, writeExportFile };
