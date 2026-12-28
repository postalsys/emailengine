'use strict';

// The doctor: read-only checks of an instance's database, and the repairs for the findings that have
// a safe one. A repair is always previewed first, and applying it goes through the previewed items
// one by one, each of them checked again right before it is written.

const { CHECKS, PASSES } = require('./checks');
const { REPAIRS } = require('./repairs');
const { consoleError } = require('../portable');
const { announceHolds } = require('../../account-hold');
const { surveyKeyspace } = require('./keyspace');
const { throwIfAborted, progressCounter } = require('../scan');

// Findings listed in a result; `found` goes on counting
const MAX_DETAILS = 100;
// Items one preview holds, which bounds the memory of a repair. What is past it is left for the next
const MAX_PREVIEW_ITEMS = 100000;

const SEVERITY = ['ok', 'fix', 'warn', 'error'];
const worst = (a, b) => (SEVERITY.indexOf(a) >= SEVERITY.indexOf(b) ? a : b);

/**
 * Collects the findings of one check
 */
class Findings {
    constructor(limit) {
        this.limit = limit;
        this.status = 'ok';
        this.found = 0;
        this.repairable = 0;
        this.items = [];
        // SCAN can return an element twice
        this.seen = new Set();
    }

    add(entry, status) {
        this.status = worst(this.status, status);
        this.found++;
        if (this.items.length < this.limit) {
            this.items.push(entry);
        }
    }

    fix(item) {
        if (this.seen.has(item.text)) {
            return;
        }
        if (this.seen.size < MAX_PREVIEW_ITEMS) {
            this.seen.add(item.text);
        }
        this.repairable++;
        this.add(item, 'fix');
    }
}

// What a repair would change, whatever else the check has to say
class RepairItems extends Findings {
    add(entry, status) {
        if (status === 'fix') {
            super.add(entry, status);
        }
    }
}

const collectors = limit => Object.fromEntries(CHECKS.map(check => [check.id, new Findings(limit)]));

async function runPasses(ctx, names, found) {
    for (const name of Object.keys(PASSES).filter(pass => names.has(pass))) {
        throwIfAborted(ctx.signal);
        await PASSES[name](ctx, found);
    }
}

function checkById(id) {
    const check = CHECKS.find(entry => entry.id === id);
    if (!check) {
        throw consoleError(`Unknown check: ${id}. Known checks: ${CHECKS.map(entry => entry.id).join(', ')}`, 'UnknownCheck');
    }
    return check;
}

function toResult(check, { status, found, repairable, items }) {
    return {
        id: check.id,
        status,
        title: found ? check.summary(found) : check.title,
        found,
        repairable,
        repair: repairable ? check.repair : null,
        details: items,
        advice: found ? check.advice : null
    };
}

/**
 * The checks there are
 * @returns {Array<{id: string, title: string, repair: string|null}>} `repair` says what the repair of
 *   the check does, null when there is none
 */
const listChecks = () => CHECKS.map(({ id, title, repair }) => ({ id, title, repair: repair || null }));

/**
 * Runs the checks. Reads only
 * @param {Object} opts
 * @param {Object} opts.redis - The client of lib/db.js
 * @param {string} [opts.secret] - The instance secret
 * @param {string[]} [opts.checks] - Ids of the checks to run, by default all
 * @param {Function} [opts.onProgress] - { done, total, step }, step being the part of the database
 * @param {AbortSignal} [opts.signal]
 * @returns {Promise<{status: string, results: Array<{id: string, status: string, title: string, found: number, repairable: number, repair: string|null, details: Array<Object>, advice: string|null}>}>}
 *   `status` is the worst of the results: 'ok', 'fix' (there is a repair for everything wrong),
 *   'warn' or 'error'. `details` lists at most 100 findings, each with a `text`; `found` counts all
 */
async function runDoctor({ redis, secret, checks, onProgress, signal }) {
    const selected = checks && checks.length ? checks.map(checkById) : CHECKS;
    const found = collectors(MAX_DETAILS);
    await runPasses({ redis, secret, onProgress, signal }, new Set(selected.flatMap(check => check.passes)), found);
    const results = selected.map(check => toResult(check, found[check.id]));
    return { status: results.reduce((status, result) => worst(status, result.status), 'ok'), results };
}

/**
 * Lists exactly what the repair of a check would change. Reads only
 * @param {Object} opts
 * @param {Object} opts.redis
 * @param {string} [opts.secret]
 * @param {string} opts.id - Id of the check
 * @param {number} [opts.limit] - Items to list at most (100000)
 * @param {Function} [opts.onProgress]
 * @param {AbortSignal} [opts.signal]
 * @returns {Promise<{id: string, title: string, repair: string, items: Array<Object>, total: number, truncated: boolean}>}
 *   Each item has an `op` and a `text`, and names what it changes (`account`, `key`, `token`, ...).
 *   With `truncated` there is more to repair than one preview holds; preview again after applying it
 */
async function previewRepair({ redis, secret, id, limit = MAX_PREVIEW_ITEMS, onProgress, signal }) {
    const check = checkById(id);
    if (!check.repair) {
        throw consoleError(`There is no automatic repair for "${id}". ${check.advice}`, 'NoRepair');
    }
    const found = collectors(0);
    const listed = new RepairItems(Math.min(limit, MAX_PREVIEW_ITEMS));
    found[id] = listed;
    await runPasses({ redis, secret, onProgress, signal }, new Set(check.passes), found);
    const { items, repairable } = listed;
    return {
        id,
        title: repairable ? check.summary(repairable) : check.title,
        repair: check.repair,
        items,
        total: repairable,
        truncated: repairable > items.length
    };
}

/**
 * Applies a previewed repair. An item that is no longer wrong is left alone and counted as skipped
 * @param {Object} opts
 * @param {Object} opts.redis
 * @param {string} [opts.secret]
 * @param {Object} opts.preview - From previewRepair()
 * @param {Function} [opts.onProgress] - { done, total, step: 'repair' }
 * @param {AbortSignal} [opts.signal]
 * @returns {Promise<{id: string, applied: number, skipped: number, failures: Array<{text: string, reason: string}>}>}
 */
async function applyRepair({ redis, secret, preview, onProgress, signal }) {
    if (!preview || !checkById(preview.id).repair || !Array.isArray(preview.items)) {
        throw consoleError('A preview from previewRepair() is required', 'InvalidPreview');
    }
    const progress = progressCounter(onProgress, 'repair', preview.items.length);
    const result = { id: preview.id, applied: 0, skipped: 0, failures: [] };
    for (const item of preview.items) {
        throwIfAborted(signal);
        try {
            const changed = await REPAIRS[item.op]({ redis, secret }, item);
            result[changed ? 'applied' : 'skipped']++;
        } catch (err) {
            result.failures.push({ text: item.text, reason: err.message });
        }
        progress();
    }
    if (preview.id === 'account-records' || preview.id === 'account-leftovers') {
        // they can drop holds, which a running server follows
        await announceHolds(redis);
    }
    return result;
}

/**
 * The leftover keys by deleted account, for a view that lists them on demand
 * @param {Object} opts
 * @param {Object} opts.redis
 * @param {string} [opts.account] - Only this account, with its keys
 * @param {number} [opts.limit] - Accounts, or keys of the one account, to list at most (1000)
 * @param {Function} [opts.onProgress]
 * @param {AbortSignal} [opts.signal]
 * @returns {Promise<{accounts: Array<{account: string, keys: number}>, keys: string[], total: number, truncated: boolean}>}
 *   `total` counts the keys, `keys` are listed only with `account`
 */
async function listLeftovers({ redis, account, limit = 1000, onProgress, signal }) {
    const accounts = new Map();
    const keys = new Set();
    let total = 0;
    let truncated = false;
    await surveyKeyspace(
        { redis, signal, onProgress },
        {
            onLeftover: item => {
                if (account !== undefined && !item.accounts.includes(account)) {
                    return;
                }
                total++;
                if (!accounts.has(item.account) && accounts.size >= limit) {
                    truncated = true;
                    return;
                }
                accounts.set(item.account, (accounts.get(item.account) || 0) + 1);
                if (account !== undefined) {
                    truncated = truncated || keys.size >= limit;
                    keys.size < limit && keys.add(item.key);
                }
            }
        }
    );
    return { accounts: [...accounts].map(([name, count]) => ({ account: name, keys: count })), keys: [...keys], total, truncated };
}

module.exports = { listChecks, runDoctor, previewRepair, applyRepair, listLeftovers };
