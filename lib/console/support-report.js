'use strict';

// A report to send to support: what runs here, how much of everything there is, and what the checks
// found. Without addresses, names, account IDs or credentials, so nobody has to read it first.

const { version } = require('../../package.json');
const { countKeyGroups } = require('./browse');
const { listAccounts } = require('./accounts');
const { getStatus } = require('./status');
const { runDoctor } = require('./doctor');

const countBy = (items, name) =>
    items.reduce((counts, item) => {
        const key = name(item);
        counts[key] = (counts[key] || 0) + 1;
        return counts;
    }, {});

/**
 * @param {Object} opts
 * @param {Object} opts.redis
 * @param {string} [opts.secret]
 * @param {Object} [opts.queues]
 * @param {Object} [opts.report] - What runDoctor() returned, when the checks have just run
 * @param {Function} [opts.onProgress]
 * @param {AbortSignal} [opts.signal]
 * @returns {Promise<Object>}
 */
async function createSupportReport({ report, onProgress, signal, ...context }) {
    const { redis } = context;
    const [status, accounts] = await Promise.all([getStatus(context), listAccounts({ redis, signal })]);
    const checks = report || (await runDoctor({ ...context, onProgress, signal }));
    const { groups, total } = await countKeyGroups({ redis, onProgress, signal });
    const { running, started, admin, paused, tokens, license, memory } = status;
    return {
        created: new Date().toISOString(),
        console: { version, node: process.version, platform: `${process.platform} ${process.arch}` },
        server: { version: status.version, running, started },
        redis: memory,
        signIn: { password: admin.passwordSet, twoFactor: admin.twoFactor, passkeys: admin.passkeys },
        license: { status: license.status, tier: (license.details && license.details.tier) || null, trial: !!(license.details && license.details.trial) },
        accounts: { total: accounts.length, paused, states: countBy(accounts, ({ state }) => state || 'none') },
        tokens,
        keys: { total, groups: Object.fromEntries(groups.map(({ id, count }) => [id, count])) },
        checks: checks.results.map(({ id, status: result, found, repairable }) => ({ id, result, found, repairable }))
    };
}

module.exports = { createSupportReport };
