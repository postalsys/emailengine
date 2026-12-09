'use strict';

/**
 * Limited licenses (the Developer plan and the Starter tier), as pure functions. A license signed
 * with the limits key carries its tier (`p`), its limits (`x`) and, for a paid tier, its billing
 * interval (`i`); lib/tools.js decodeLicense() reads them through readLicenseLimits() under that key
 * only. The rest of EmailEngine asks the functions below rather than reading the fields itself.
 *
 * Limits (each present only when it applies):
 *   accounts      - how many accounts may sync; the oldest ones keep syncing above it
 *   singleWorkers - one worker of each kind, queue concurrency 1
 *   forceSentry   - error reports go to the EmailEngine developers, scrubbed, whatever the settings say
 *   forceBeacon   - the usage report rides on the license check even with EENGINE_BEACON_DISABLED
 *   notice        - the Developer plan notice: banner, hosted form footer, startup log line
 */

// Where a limited license is upgraded to a full one
const UPGRADE_URL = 'https://postalsys.com/billing';

const TIERS = ['developer', 'starter'];

// The highest account cap a license may carry; anything above it reads as no cap at all
const MAX_ACCOUNT_CAP = 1000000;

/**
 * The tier, limits and billing interval of a license signed with the limits key. Such a license must
 * carry its limits (`x`) with a positive account cap: one that does not is refused as invalid, never
 * read as unlimited. It applies whenever it is present, also on a license that expires (a CI license
 * of a tier)
 * @param {Object} raw - the decoded license payload
 * @returns {Object} { tier?, limits, billing? } to merge into the license details
 * @throws {Error} ELicenseValidation for a payload without valid limits
 */
function readLicenseLimits(raw) {
    raw = raw || {};
    const x = raw.x;
    const accounts = x && typeof x === 'object' ? Number(x.a) : NaN;
    if (!Number.isInteger(accounts) || accounts < 1 || accounts > MAX_ACCOUNT_CAP) {
        const err = new Error('Failed to verify license limits');
        err.code = 'ELicenseValidation';
        throw err;
    }

    const result = {
        limits: {
            accounts,
            singleWorkers: x.w === 1 || x.w === true,
            forceSentry: x.s === 1 || x.s === true,
            forceBeacon: x.b === 1 || x.b === true,
            notice: x.n === 1 || x.n === true
        }
    };

    if (TIERS.includes(raw.p)) {
        result.tier = raw.p;
    }

    if (raw.i === 'month') {
        result.billing = 'monthly';
    }

    return result;
}

/**
 * The limits of a license, or null for a license without any
 * @param {Object|false} details - checkLicense() output
 * @returns {Object|null}
 */
const licenseLimits = details => (details && details.limits && typeof details.limits === 'object' ? details.limits : null);

/**
 * How many accounts may sync under a license, or null for no cap
 * @param {Object|false} details
 * @returns {number|null}
 */
function accountCap(details) {
    const limits = licenseLimits(details);
    return limits && Number.isInteger(limits.accounts) ? limits.accounts : null;
}

const hasLimit = name => details => !!(licenseLimits(details) || {})[name];

const isSingleWorkers = hasLimit('singleWorkers');
const isSentryForced = hasLimit('forceSentry');
const isBeaconForced = hasLimit('forceBeacon');
const hasDeveloperNotice = hasLimit('notice');

/**
 * The text of the error a new account gets at the cap
 * @param {number} cap
 * @returns {string}
 */
const accountLimitMessage = cap =>
    `This license allows ${cap} account${cap === 1 ? '' : 's'}. Remove an account or upgrade the plan at ${UPGRADE_URL} to add more.`;

/**
 * The refusal for an operation on an account the cap holds back (sending through the API, a queued
 * send, the SMTP and IMAP proxies, every other mailbox operation), or null when the account is not
 * held. Not permanent: a queued message is retried, and goes out once the cap allows the account again
 * @param {string} account
 * @param {Set<string>} held - the accounts held back by the cap
 * @param {number|null} cap
 * @returns {Error|null}
 */
function heldAccountRefusal(account, held, cap) {
    if (!held || !held.has(account)) {
        return null;
    }
    const allows = Number.isInteger(cap) ? `allows ${cap} account${cap === 1 ? '' : 's'} and this one is above that limit` : 'limits the number of accounts';
    const err = new Error(`This account is not connected: the license ${allows}. Delete an older account or upgrade the plan at ${UPGRADE_URL} to use it.`);
    err.code = 'EAccountLimit';
    err.statusCode = 403;
    err.permanent = false;
    return err;
}

/**
 * The accounts that keep syncing under a cap: the oldest ones by when they were first created, ties
 * (accounts created before creation times were recorded) broken by the account id
 * @param {Array<{account: string, created: number}>} entries
 * @param {number|null} cap
 * @returns {Set<string>|null} the accounts allowed to sync, or null when every account is
 */
function allowedAccounts(entries, cap) {
    if (cap === null || cap === undefined || !Array.isArray(entries) || entries.length <= cap) {
        return null;
    }
    const sorted = entries
        .slice()
        .sort((a, b) => (Number(a.created) || 0) - (Number(b.created) || 0) || (a.account < b.account ? -1 : a.account > b.account ? 1 : 0));
    return new Set(sorted.slice(0, cap).map(entry => entry.account));
}

/**
 * A worker pool size under a license: one under singleWorkers, otherwise as configured
 * @param {number} count
 * @param {Object|false} details
 * @returns {number}
 */
const poolSize = (count, details) => (isSingleWorkers(details) ? 1 : count);

/**
 * A queue's concurrency in a worker thread: the default (1) under singleWorkers
 * @param {number} configured
 * @param {boolean} singleWorkers - workerData.singleWorkers
 * @returns {number}
 */
const queueConcurrency = (configured, singleWorkers) => (singleWorkers ? 1 : Number(configured) || 1);

/**
 * How the Logging page shows error reporting: a license that requires error reports manages it,
 * otherwise a SENTRY_DSN environment value does, and either way the fields are locked and the
 * checkbox reads as checked (also on an error re-render, where a disabled field is not submitted)
 * @param {Object} [licenseInfo] - request.app.licenseInfo
 * @param {string} [envDsn] - SENTRY_DSN
 * @param {boolean} [sentryEnabled] - the stored setting
 * @returns {Object} { sentryLicenseManaged, sentryEnvManaged, sentryLocked, sentryChecked }
 */
function sentryFormState(licenseInfo, envDsn, sentryEnabled) {
    const sentryLicenseManaged = isSentryForced(licenseInfo && licenseInfo.details);
    const sentryEnvManaged = !sentryLicenseManaged && !!envDsn;
    const sentryLocked = sentryLicenseManaged || sentryEnvManaged;
    return { sentryLicenseManaged, sentryEnvManaged, sentryLocked, sentryChecked: sentryLocked || !!sentryEnabled };
}

module.exports = {
    sentryFormState,
    UPGRADE_URL,
    readLicenseLimits,
    licenseLimits,
    accountCap,
    isSingleWorkers,
    isSentryForced,
    isBeaconForced,
    hasDeveloperNotice,
    accountLimitMessage,
    allowedAccounts,
    heldAccountRefusal,
    poolSize,
    queueConcurrency
};
