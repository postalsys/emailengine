'use strict';

// The import of an export file, in two steps. planImport() reads the file, checks every record and
// compares it with what is stored, and writes nothing. applyImport() stores what the plan and the
// caller's choices say, one record per atomic write, and only while the database still holds what
// the plan was made on. Accounts arrive paused (lib/account-hold.js).

const fs = require('fs');
const { Readable } = require('stream');
const { createDecryptStream, MAGIC } = require('../stream-encrypt');
const { announceHolds } = require('../account-hold');
const { PRIVILEGED_SETTINGS_KEYS } = require('../privileged-settings');
const { EXPORT_FORMAT, EXPORT_VERSION } = require('./export');
const { RECORD_KINDS, KIND_NAMES, INTERNAL_SETTINGS, SCRIPT_SETTINGS, recordKey, accountGrant, accountDelegate, loginGuard } = require('./record-kinds');
const { consoleError, assertSafeTree, canonical, diffRecords, isPlainObject } = require('./portable');
const { writeIf } = require('./guarded-write');
const { chunked, throwIfAborted, progressCounter } = require('./scan');

// Below the longest string Node.js can hold, which the parsed text has to fit in
const MAX_FILE_SIZE = 400 * 1024 * 1024;
const READ_BATCH = 100;
const WRITE_ATTEMPTS = 5;

// The records of a plan and the target they were compared with. Kept off the plan object itself, so
// a plan can be logged or sent on without the credentials of every new record going along
const PLAN_STATE = new WeakMap();

// ---- reading the file

async function readChunks(stream) {
    const chunks = [];
    let size = 0;
    for await (const chunk of stream) {
        size += chunk.length;
        if (size > MAX_FILE_SIZE) {
            throw consoleError('The file is too large to be imported', 'InvalidFile');
        }
        chunks.push(chunk);
    }
    return Buffer.concat(chunks);
}

async function decryptFile(content, passphrase) {
    if (!passphrase) {
        throw consoleError('The file is encrypted, a passphrase is required', 'PassphraseRequired');
    }
    const decrypt = await createDecryptStream(passphrase);
    const source = Readable.from([content]);
    source.on('error', err => decrypt.destroy(err));
    try {
        return await readChunks(source.pipe(decrypt));
    } catch (err) {
        if (/invalid secret|unable to authenticate/i.test(err.message)) {
            throw consoleError('The passphrase is wrong, or the file is damaged', 'PassphraseWrong');
        }
        throw consoleError(err.message, 'InvalidFile');
    }
}

function assertDocument(document) {
    if (!isPlainObject(document) || document.format !== EXPORT_FORMAT) {
        throw consoleError('This is not an EmailEngine export file', 'InvalidFile');
    }
    if (!Number.isInteger(document.version) || document.version < 1) {
        throw consoleError('The export file has no valid format version', 'InvalidFile');
    }
    if (document.version > EXPORT_VERSION) {
        throw consoleError(
            `The file was made by a newer EmailEngine (${String(document.emailengine).slice(0, 32)}, format ${document.version}). Upgrade this server first`,
            'UnsupportedVersion'
        );
    }
    if (isNaN(new Date(document.created)) || !isPlainObject(document.records) || !isPlainObject(document.counts)) {
        throw consoleError('The export file is incomplete', 'InvalidFile');
    }
    for (const kind of Object.keys(document.records)) {
        if (!KIND_NAMES.includes(kind) || !Array.isArray(document.records[kind])) {
            throw consoleError(`The file holds an unknown kind of data: ${kind.slice(0, 64)}`, 'InvalidFile');
        }
        if (document.counts[kind] !== document.records[kind].length) {
            throw consoleError(`The file is incomplete: the number of records under "${kind}" is not the one it was written with`, 'InvalidFile');
        }
    }
}

/**
 * Checks that a parsed document is an export this version can read
 * @param {Object} document
 * @returns {Object} The document
 */
function validateDocument(document) {
    assertSafeTree(document);
    assertDocument(document);
    return document;
}

/**
 * Reads an export file
 * @param {Object} opts
 * @param {string} opts.file
 * @param {string} [opts.passphrase] - Required for an encrypted file (error code PassphraseRequired;
 *   PassphraseWrong when it does not open the file)
 * @returns {Promise<{document: Object, encrypted: boolean}>}
 */
async function readExportFile({ file, passphrase }) {
    let content = await readChunks(fs.createReadStream(file));
    const encrypted = content.subarray(0, MAGIC.length).equals(MAGIC);
    if (encrypted) {
        content = await decryptFile(content, passphrase);
    }
    let document;
    try {
        document = JSON.parse(content.toString());
    } catch (err) {
        // the parser's message quotes the file, which holds credentials
        throw consoleError('This is not an EmailEngine export file', 'InvalidFile');
    }
    return { document: validateDocument(document), encrypted };
}

// ---- planning

function checkRecord(kind, record, seen) {
    if (!isPlainObject(record) || !isPlainObject(record.data)) {
        return 'the record is incomplete';
    }
    if (!RECORD_KINDS[kind].validId(record.id)) {
        return 'the id is not valid';
    }
    if (seen.has(record.id)) {
        return 'the file holds this id twice';
    }
    seen.add(record.id);
    if (record.created !== undefined && (!Number.isInteger(record.created) || record.created < 0 || record.created > Date.now())) {
        return 'invalid creation time';
    }
    return RECORD_KINDS[kind].check(record.data, record.id);
}

// Ids of a file are shown to the operator; one that is not even a string is shown by its position
const displayId = (record, position) => (record && typeof record.id === 'string' ? record.id.slice(0, 256) : `#${position + 1}`);

/**
 * The usable records of one kind, prepared the way this import stores them
 */
function acceptRecords(kind, records, options, invalid) {
    const seen = new Set();
    const { prepare } = RECORD_KINDS[kind];
    const accepted = new Map();
    records.forEach((record, position) => {
        const reason = checkRecord(kind, record, seen);
        if (reason) {
            invalid.push({ kind, id: displayId(record, position), reason });
            return;
        }
        accepted.set(record.id, prepare ? { ...record, data: prepare(record.data, options) } : record);
    });
    return accepted;
}

const comparableOf = kind => RECORD_KINDS[kind].comparable || (data => data);

/**
 * Compares one record of the file with the stored one
 * @returns {{status: string, differences: Array<Object>}}
 */
function compareRecord(kind, record, current) {
    if (!current) {
        return { status: 'new', differences: [] };
    }
    const { isSecret } = RECORD_KINDS[kind];
    const comparable = comparableOf(kind);
    const differences = diffRecords(comparable(current.data), comparable(record.data)).map(entry => ({ ...entry, secret: isSecret(entry.field, record.id) }));
    for (const field of current.unreadable) {
        if (!differences.some(entry => entry.field === field || entry.field.startsWith(`${field}.`))) {
            differences.push({ field, current: null, incoming: null, secret: true });
        }
    }
    return { status: differences.length ? 'different' : 'same', differences };
}

class Plan {
    constructor(document) {
        this.format = document.format;
        this.version = document.version;
        this.emailengine = String(document.emailengine);
        this.created = document.created;
        this.kinds = {};
        this.new = [];
        this.different = [];
        this.invalid = [];
        this.warnings = [];
        this.notices = [];
        this.blocked = null;
    }
}

/**
 * Whether what a record refers to is there after the import: stored already, or in the file
 */
class References {
    constructor(ctx, accepted) {
        this.ctx = ctx;
        this.accepted = accepted;
        this.known = new Map();
    }

    async has(kind, id) {
        if (this.accepted[kind] && this.accepted[kind].has(id)) {
            return true;
        }
        const key = recordKey(kind, id);
        if (!this.known.has(key)) {
            const valid = RECORD_KINDS[kind].validId(id);
            this.known.set(key, valid && !!(await RECORD_KINDS[kind].read(this.ctx, [id]))[0]);
        }
        return this.known.get(key);
    }
}

async function accountProblem(ctx, record, refs, logins) {
    const grant = accountGrant(record.data);
    if (grant.app && !(await refs.has('oauth2', grant.app))) {
        return `it uses the OAuth2 app "${grant.app}", which is neither in the file nor on this server`;
    }
    if (!grant.user) {
        return null;
    }
    const login = `${grant.app}:${grant.user}`;
    if (logins.has(login)) {
        return `the same OAuth2 login belongs to the account "${logins.get(login)}"`;
    }
    logins.set(login, record.id);
    const { boundTo } = await loginGuard(ctx, record.id, grant);
    return boundTo ? `the same OAuth2 login belongs to the account "${boundTo}"` : null;
}

/**
 * A shared mailbox signs in with the credentials of another account
 */
async function warnAboutDelegation(record, refs, plan) {
    const delegate = accountDelegate(record.data);
    if (delegate && !(await refs.has('accounts', delegate))) {
        plan.warnings.push({
            code: 'DelegateMissing',
            kind: 'accounts',
            id: record.id,
            message: `The account "${record.id}" signs in through the account "${delegate}", which is neither in the file nor on this server`
        });
    }
}

async function boundProblem(kind, record, refs) {
    const { account } = RECORD_KINDS[kind];
    const owner = account ? account(record.data) : null;
    return owner && !(await refs.has('accounts', owner)) ? `it belongs to the account "${owner}", which is neither in the file nor on this server` : null;
}

/**
 * Drops the records that would point at nothing after the import. Accounts come before the kinds
 * that refer to them
 */
async function dropDangling(ctx, accepted, plan, signal) {
    const refs = new References(ctx, accepted);
    const logins = new Map();
    for (const kind of KIND_NAMES.filter(name => accepted[name])) {
        for (const record of accepted[kind].values()) {
            throwIfAborted(signal);
            const reason = kind === 'accounts' ? await accountProblem(ctx, record, refs, logins) : await boundProblem(kind, record, refs);
            if (reason) {
                plan.invalid.push({ kind, id: record.id, reason });
                accepted[kind].delete(record.id);
            } else if (kind === 'accounts') {
                await warnAboutDelegation(record, refs, plan);
            }
        }
    }
}

function addToPlan(plan, state, kind, record, current) {
    const { status, differences } = compareRecord(kind, record, current);
    plan.kinds[kind][status]++;
    if (status === 'same') {
        return;
    }
    const name = String((current && current.name) || record.data.name || (record.data.meta && record.data.meta.name) || record.id);
    if (status === 'new') {
        plan.new.push({ kind, id: record.id, name, action: 'add' });
    } else {
        plan.different.push({ kind, id: record.id, name, action: 'skip', fields: differences.map(entry => entry.field), differences });
    }
    state.records.set(recordKey(kind, record.id), {
        kind,
        record,
        status,
        basis: current ? canonical(comparableOf(kind)(current.data)) : null
    });
}

/**
 * Accounts whose tokens belong to another OAuth2 application than the one this server has under the
 * same id: legacy ids ("gmail", "outlook") are the same on every old instance
 */
function addAppWarnings(plan, accepted) {
    const changed = new Set(plan.different.filter(entry => entry.kind === 'oauth2' && entry.fields.includes('clientId')).map(entry => entry.id));
    for (const app of changed) {
        const accounts = [...((accepted.accounts && accepted.accounts.values()) || [])].filter(record => accountGrant(record.data).app === app);
        if (accounts.length) {
            plan.warnings.push({
                code: 'AppDiffers',
                kind: 'oauth2',
                id: app,
                message: `The OAuth2 app "${app}" on this server is another application than the one in the file, and ${accounts.length} account${accounts.length === 1 ? '' : 's'} in the file use${accounts.length === 1 ? 's' : ''} it. Their tokens only work with the app from the file: replace the app, or authenticate the accounts again`
            });
        }
    }
}

// What gives access to this server or runs code on it, and so has to be seen before it is imported
const NOTICES = [
    {
        code: 'OpensApi',
        text: 'Settings that open the API',
        test: ({ kind, record }) => kind === 'settings' && INTERNAL_SETTINGS.includes(record.id) && record.data.value === true
    },
    { code: 'AdminAccount', text: 'The admin sign-in of the other server', test: ({ kind }) => kind === 'admin' },
    {
        code: 'InstanceTokens',
        text: 'Access tokens for the whole instance',
        test: ({ kind, record }) => kind === 'tokens' && !RECORD_KINDS.tokens.account(record.data)
    },
    {
        code: 'AccountTokens',
        text: 'Access tokens for accounts that are already on this server',
        test: ({ kind, record }, records) => {
            const account = kind === 'tokens' && RECORD_KINDS.tokens.account(record.data);
            // an account that is the same on both sides has no entry in the plan
            const planned = account && records.get(recordKey('accounts', account));
            return !!account && !(planned && planned.status === 'new');
        },
        name: ({ record }, name) => `${name} (account ${RECORD_KINDS.tokens.account(record.data)})`
    },
    { code: 'WebhookRoutes', text: 'Webhook routes, which send account events to another server', test: ({ kind }) => kind === 'webhooks' },
    {
        code: 'PrivilegedSettings',
        text: 'Settings that decide about access, connections or credentials',
        test: ({ kind, record }) =>
            kind === 'settings' &&
            PRIVILEGED_SETTINGS_KEYS.includes(record.id) &&
            !SCRIPT_SETTINGS.includes(record.id) &&
            ![null, ''].includes(record.data.value),
        // a closed list, and one left out would be the one that matters
        max: PRIVILEGED_SETTINGS_KEYS.length
    },
    {
        code: 'Scripts',
        text: 'Scripts that this server will run',
        test: ({ kind, record }) =>
            (kind === 'webhooks' && Object.values(record.data.content || {}).some(Boolean)) ||
            (kind === 'settings' && SCRIPT_SETTINGS.includes(record.id) && !!record.data.value)
    }
];
const MAX_NOTICE_NAMES = 20;

/**
 * Names the records that are more than data, new and different ones alike: the plan lists only what
 * differs, and a file that was tampered with adds
 */
function addNotices(plan, state) {
    const names = new Map([...plan.new, ...plan.different].map(entry => [recordKey(entry.kind, entry.id), entry.name]));
    for (const { code, text, test, name = (entry, label) => label, max = MAX_NOTICE_NAMES } of NOTICES) {
        const found = [...state.records]
            .filter(([, entry]) => test(entry, state.records))
            .map(([key, entry]) => name(entry, String(names.get(key)).slice(0, 100)));
        if (found.length) {
            const more = found.length > max ? ` and ${found.length - max} more` : '';
            plan.notices.push({ code, count: found.length, message: `${text}: ${found.slice(0, max).join(', ')}${more}` });
        }
    }
}

/**
 * Compares an export file with this instance. Writes nothing
 * @param {Object} opts
 * @param {Object} opts.redis - The client of lib/db.js
 * @param {string} [opts.secret] - The secret of this instance
 * @param {string} [opts.file] - The file, or `document`
 * @param {string} [opts.passphrase]
 * @param {Object} [opts.document] - A document already read
 * @param {Function} [opts.onProgress] - { done, total, step: 'compare' }
 * @param {AbortSignal} [opts.signal]
 * @returns {Promise<Object>} The plan: { format, version, emailengine, created, kinds, new, different, invalid, warnings, notices, blocked }
 *   - kinds: { <kind>: { label, total, new, same, different, invalid } }
 *   - new: [{ kind, id, name, action: 'add' }]
 *   - different: [{ kind, id, name, action: 'skip', fields, differences: [{ field, current, incoming, secret }] }]
 *   - invalid: [{ kind, id, reason }], records of the file that are never imported
 *   - warnings: [{ code, kind, id, message }]
 *   - notices: [{ code, count, message }], what in the file gives access to this server or runs on it
 *   - blocked: { code, message } when applyImport() refuses without an explicit choice, or null
 */
async function planImport({ redis, secret, file, passphrase, document, onProgress, signal }) {
    document = document ? validateDocument(document) : (await readExportFile({ file, passphrase })).document;
    const ctx = { redis, secret };
    const plan = new Plan(document);
    const state = { ctx, records: new Map() };
    PLAN_STATE.set(plan, state);

    const kinds = KIND_NAMES.filter(kind => document.records[kind]);
    const accepted = {};
    const options = { fileCreated: new Date(Math.min(new Date(document.created), Date.now())) };
    for (const kind of kinds) {
        accepted[kind] = acceptRecords(kind, document.records[kind], options, plan.invalid);
    }
    await dropDangling(ctx, accepted, plan, signal);

    const progress = progressCounter(
        onProgress,
        'compare',
        kinds.reduce((sum, kind) => sum + accepted[kind].size, 0)
    );
    for (const kind of kinds) {
        const { label, read } = RECORD_KINDS[kind];
        const invalid = plan.invalid.filter(entry => entry.kind === kind).length;
        plan.kinds[kind] = { label, total: document.records[kind].length, new: 0, same: 0, different: 0, invalid };
        for (const ids of chunked([...accepted[kind].keys()], READ_BATCH)) {
            throwIfAborted(signal);
            const stored = await read(ctx, ids);
            ids.forEach((id, i) => addToPlan(plan, state, kind, accepted[kind].get(id), stored[i]));
            progress(ids.length);
        }
    }
    addAppWarnings(plan, accepted);
    addNotices(plan, state);

    if (document.encryptedAtSource && !secret && [...state.records.values()].length) {
        plan.blocked = {
            code: 'SecretRequired',
            message:
                'The credentials in the file were encrypted where they come from, and this server has no secret set (--service.secret), so they would be stored readable. Set a secret first'
        };
    }
    return plan;
}

// ---- applying

/**
 * Reads the caller's choices into a test for one record that differs
 */
function replaceTest(plan, replace) {
    const list = [].concat(replace || []).map(entry => (isPlainObject(entry) ? recordKey(entry.kind, entry.id) : String(entry)));
    const known = new Set(plan.different.map(entry => recordKey(entry.kind, entry.id)));
    const unknown = list.find(entry => entry !== 'all' && !known.has(entry));
    if (unknown) {
        throw consoleError(`"${unknown}" is not among the records that differ`, 'UnknownRecord');
    }
    const named = new Set(list);
    // the address of the new server is its own; it takes an explicit choice to give that up
    return key => named.has(key) || (named.has('all') && key !== 'settings:serviceUrl');
}

/**
 * Stores one record, while the database still holds what the plan compared it with
 * @returns {Promise<string>} 'added' or 'replaced'
 */
async function storeRecord(ctx, { kind, record, basis }) {
    const { read, write, store, after } = RECORD_KINDS[kind];
    for (let attempt = 0; attempt < WRITE_ATTEMPTS; attempt++) {
        const [current] = await read(ctx, [record.id]);
        if ((current ? canonical(comparableOf(kind)(current.data)) : null) !== basis) {
            throw consoleError('it changed on this server after the comparison', 'Changed');
        }
        if (store) {
            await store(ctx, record, current);
            return current ? 'replaced' : 'added';
        }
        const { guard, commands } = await write(ctx, record, current);
        if (await writeIf(ctx.redis, guard, commands)) {
            if (after) {
                await after(ctx, record, current);
            }
            return current ? 'replaced' : 'added';
        }
        // Something the comparison ignores moved (a renewed access token): read it again
    }
    throw consoleError('it kept changing on this server during the import', 'Changed');
}

/**
 * Stores what a plan and the choices say: every new record, and the different ones chosen for
 * replacement. Imported accounts, replaced ones included, are paused. A record that fails, or that
 * changed since the plan, is reported and does not stop the others
 * @param {Object} plan - From planImport(), in the same process
 * @param {Object} [choices]
 * @param {string|Array<string|{kind: string, id: string}>} [choices.replace] - 'all' for every record
 *   that differs except the service URL, or the ones to replace as 'kind:id' or { kind, id }
 * @param {boolean} [choices.allowUnencrypted] - Store credentials readable on a server without a secret
 * @param {Object} [opts]
 * @param {Function} [opts.onProgress] - { done, total, step: 'import' }
 * @param {AbortSignal} [opts.signal]
 * @returns {Promise<{kinds: Object, added: number, replaced: number, skipped: number, failures: Array<{kind: string, id: string, reason: string}>, pausedAccounts: number, serverRunning: boolean}>}
 *   `kinds` maps a kind to { added, replaced, skipped, failed }. With `serverRunning` true the server
 *   has to be restarted to pick everything up
 */
async function applyImport(plan, choices = {}, { onProgress, signal } = {}) {
    const state = PLAN_STATE.get(plan);
    if (!state) {
        throw consoleError('The plan was not made by planImport()', 'InvalidPlan');
    }
    if (plan.blocked && !choices.allowUnencrypted) {
        throw consoleError(plan.blocked.message, plan.blocked.code);
    }
    const replace = replaceTest(plan, choices.replace);
    const progress = progressCounter(onProgress, 'import', state.records.size);
    const result = { kinds: {}, added: 0, replaced: 0, skipped: 0, failures: [], pausedAccounts: 0, serverRunning: false };
    for (const kind of Object.keys(plan.kinds)) {
        result.kinds[kind] = { added: 0, replaced: 0, skipped: 0, failed: 0 };
    }

    const count = (kind, outcome) => {
        result.kinds[kind][outcome]++;
        if (outcome !== 'failed') {
            result[outcome]++;
        }
        if (kind === 'accounts' && ['added', 'replaced'].includes(outcome)) {
            result.pausedAccounts++;
        }
    };

    try {
        for (const [key, entry] of state.records) {
            throwIfAborted(signal);
            if (entry.status === 'different' && !replace(key)) {
                count(entry.kind, 'skipped');
            } else {
                try {
                    count(entry.kind, await storeRecord(state.ctx, entry));
                } catch (err) {
                    count(entry.kind, 'failed');
                    result.failures.push({ kind: entry.kind, id: entry.record.id, reason: err.message });
                }
            }
            progress();
        }
    } finally {
        // also after an import that was stopped half way: what it stored is held
        result.serverRunning = await announceHolds(state.ctx.redis);
    }
    return result;
}

module.exports = { readExportFile, validateDocument, planImport, applyImport };
