'use strict';

// Timers that run for minutes, hours or days in production, made shorter through the environment so
// a test suite reaches what they lead to (a resync, a renewal, a retry, an expiry) in seconds. Each
// is an EENGINE_* duration ("30s", "5m", or milliseconds) documented in ENVIRONMENT.md, read where
// the timer is defined, with the production value when the variable is not set.
//
// A variable only shortens its timer: a value above the production one is refused, since several of
// these feed setTimeout (which overflows past 24.8 days) or are bounded by another timer.
//
// Environment only, never settings: these exist for test runs and the odd debugging session, and a
// value in an admin form would invite an operator to tune internals that have no reason to move. A
// malformed value, or one below the timer's floor, is an error naming the variable, never a silent
// fallback, the rule EENGINE_GCP_METADATA_HOST follows too. lib/consts.js loads this module, so it
// stops the start of every process.

// read at require time, which may come before lib/consts.js loads the .env file
require('./load-env').loadEnvOnce();

const { readEnvValue } = require('./read-env-value');
const { parseDuration } = require('./utils/duration');

const SECOND = 1000;
const MINUTE = 60 * SECOND;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

// name -> { env, value: production default in ms, min: the smallest value that keeps the timer sane }
const DURATIONS = {
    imapFullSyncDelay: { env: 'EENGINE_IMAP_FULL_SYNC_DELAY', value: 30 * MINUTE, min: SECOND },
    imapStableConnectionTime: { env: 'EENGINE_IMAP_STABLE_CONNECTION_TIME', value: 5 * MINUTE, min: SECOND },
    imapPhantomReprobeInterval: { env: 'EENGINE_IMAP_PHANTOM_REPROBE_INTERVAL', value: 6 * HOUR, min: SECOND },
    gmailWatchRenewInterval: { env: 'EENGINE_GMAIL_WATCH_RENEW_INTERVAL', value: HOUR, min: SECOND },
    gmailWatchMinTtl: { env: 'EENGINE_GMAIL_WATCH_MIN_TTL', value: DAY, min: SECOND },
    outlookSubscriptionRenewInterval: { env: 'EENGINE_OUTLOOK_SUBSCRIPTION_RENEW_INTERVAL', value: HOUR, min: SECOND },
    outlookSubscriptionRenewLead: { env: 'EENGINE_OUTLOOK_SUBSCRIPTION_RENEW_LEAD', value: DAY, min: SECOND },
    outlookSubscriptionRetryDelay: { env: 'EENGINE_OUTLOOK_SUBSCRIPTION_RETRY_DELAY', value: 30 * SECOND, min: SECOND },
    smtpSendDeadline: { env: 'EENGINE_SMTP_SEND_DEADLINE', value: 8 * MINUTE, min: SECOND },
    submitPenalty: { env: 'EENGINE_SUBMIT_PENALTY', value: 10 * MINUTE, min: SECOND },
    exportLockDuration: { env: 'EENGINE_EXPORT_LOCK_DURATION', value: 2 * MINUTE, min: 5 * SECOND },
    exportStalledInterval: { env: 'EENGINE_EXPORT_STALLED_INTERVAL', value: MINUTE, min: SECOND },
    licenseCheckInterval: { env: 'EENGINE_LICENSE_CHECK_INTERVAL', value: DAY, min: SECOND },
    tlsRenewCheckInterval: { env: 'EENGINE_TLS_RENEW_CHECK_INTERVAL', value: 10 * MINUTE, min: SECOND },
    tlsRenewBlock: { env: 'EENGINE_TLS_RENEW_BLOCK', value: 8 * HOUR, min: SECOND },
    formTtl: { env: 'EENGINE_FORM_TTL', value: DAY, min: SECOND },
    mcpOauthCodeTtl: { env: 'EENGINE_MCP_OAUTH_CODE_TTL', value: 10 * MINUTE, min: SECOND },
    mcpSendConfirmationTtl: { env: 'EENGINE_MCP_SEND_CONFIRMATION_TTL', value: 10 * MINUTE, min: SECOND },
    proxyAuthFailureWindow: { env: 'EENGINE_PROXY_AUTH_FAILURE_WINDOW', value: 5 * MINUTE, min: SECOND }
};

// The retries of a failed change event of the API backends, in order
const CHANGE_EVENT_RETRY_DELAYS = { env: 'EENGINE_CHANGE_EVENT_RETRY_DELAYS', value: [1, 4, 16, 60, 60, 60].map(minutes => minutes * MINUTE), min: SECOND };

function parseOne(name, raw, min, max) {
    const text = String(raw).trim();
    // an empty entry of a list would parse as 0
    const value = text ? parseDuration(text) : NaN;
    if (typeof value !== 'number' || !Number.isFinite(value)) {
        throw new Error(`${name} is not a duration: "${raw}". Use milliseconds or a value such as "30s" or "5m"`);
    }
    if (value < min) {
        throw new Error(`${name} is ${value} ms, below its floor of ${min} ms`);
    }
    if (value > max) {
        throw new Error(`${name} is ${value} ms, above the production value of ${max} ms: it can only shorten the timer`);
    }
    return value;
}

/**
 * A timer in milliseconds: its environment value, or the production default
 * @param {string} name - Key of DURATIONS
 * @param {Function} [read] - Reads an environment variable, for tests
 * @returns {number}
 * @throws {Error} naming the variable, when it is malformed or below its floor
 */
function duration(name, read = readEnvValue) {
    const entry = DURATIONS[name];
    if (!entry) {
        throw new Error(`Unknown duration ${name}`);
    }
    const raw = (read(entry.env) || '').toString().trim();
    return raw ? parseOne(entry.env, raw, entry.min, entry.value) : entry.value;
}

/**
 * The retry delays of a failed change event: a comma-separated list of durations, one per retry
 * @param {Function} [read] - Reads an environment variable, for tests
 * @returns {number[]}
 */
function changeEventRetryDelays(read = readEnvValue) {
    const { env, value, min } = CHANGE_EVENT_RETRY_DELAYS;
    const raw = (read(env) || '').toString().trim();
    if (!raw) {
        return value.slice();
    }
    // each retry at most as long as the longest production one
    return raw.split(',').map(part => parseOne(env, part, min, Math.max(...value)));
}

/**
 * Reads every override once, so a malformed one stops the start rather than the first timer
 * @param {Function} [read] - Reads an environment variable, for tests
 */
function validateDurations(read = readEnvValue) {
    for (const name of Object.keys(DURATIONS)) {
        duration(name, read);
    }
    changeEventRetryDelays(read);
}

/** The environment variables this module reads, for ENVIRONMENT.md and its guardrail */
const DURATION_ENV_NAMES = [...Object.values(DURATIONS).map(entry => entry.env), CHANGE_EVENT_RETRY_DELAYS.env];

module.exports = { duration, changeEventRetryDelays, validateDurations, DURATIONS, DURATION_ENV_NAMES };
