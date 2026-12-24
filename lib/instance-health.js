'use strict';

// What GET /v1/instance/health answers: the state the admin dashboard, the Workers page and the
// certificates page show an operator, as one document. The caller needs only the `diagnostics`
// read, so nothing here may repeat what the other groups and the privileged settings protect:
// no webhook target, no hostname, no app name, no key, and no error text, which quotes hosts and
// key fragments. A failure is described by its code and HTTP status.
//
// Pure: the route (lib/api-routes/instance-routes.js) reads the state, this describes it.

const { WORKER_STATUSES, mainOnlineTime, workerStatus, groupThreads, expectedCount, worstStatus } = require('./worker-health');
const { severityRank, worstBy } = require('./utils/severity');
const { secretExpiryAlert } = require('./oauth/secret-expiry');
const { isSuspended } = require('./license-subscription');

const plural = (count, noun) => `${count} ${noun}${count === 1 ? '' : 's'}`;

function describeLicense(licenseInfo) {
    const paused = isSuspended(licenseInfo);
    // a subscription state other than paused is a payment deadline (lib/license-subscription.js)
    return { active: !!(licenseInfo && licenseInfo.active), paused, overdue: !paused && !!(licenseInfo && licenseInfo.subscription) };
}

function describeWorkers(threads, now) {
    const times = { mainOnline: mainOnlineTime(threads), now };
    return groupThreads(threads).map(({ type, threads: list }) => ({
        type,
        running: list.length,
        expected: expectedCount(list),
        status: worstStatus(list.map(threadInfo => workerStatus(threadInfo, times))).code
    }));
}

// The recorded failure without its message or URL
function describeError(flag, time) {
    return flag && flag.message ? { code: flag.code || null, statusCode: flag.statusCode || null, time: time ? new Date(time).toISOString() : null } : null;
}

function describeWebhooks(settingsValues) {
    const { webhooksEnabled, webhooks, webhookErrorFlag } = settingsValues;
    const error = describeError(webhookErrorFlag, webhookErrorFlag && webhookErrorFlag.time);
    return {
        enabled: !!webhooksEnabled,
        targetSet: !!webhooks,
        lastError: error && Object.assign({ event: webhookErrorFlag.event || null }, error)
    };
}

function describeAi(settingsValues, aiError) {
    return {
        enabled: !!settingsValues.generateEmailSummary,
        keySet: !!settingsValues.openAiAPIKey,
        lastError: describeError(aiError, aiError && aiError.created)
    };
}

// A certificate is told apart by its place in the list and whether it is the service URL's own:
// the hostnames are a protected setting
function describeTls(tlsStatus) {
    return {
        provisioning: tlsStatus.mode,
        certificates: tlsStatus.certificates.map(entry => ({
            serviceHostname: entry.isServiceHostname,
            source: (entry.certificate && entry.certificate.source) || null,
            status: entry.label.text,
            severity: entry.label.type,
            validTo: (entry.certificate && entry.certificate.validToIso) || null
        }))
    };
}

function describeServer(server, enabled, serverState) {
    return { server, enabled: !!enabled, state: serverState.state };
}

function describeQueue(queue, stats) {
    return { queue, paused: stats.isPaused, waiting: stats.waiting, delayed: stats.delayed, active: stats.active, failed: stats.failed };
}

// The things to act on, each rule returning the problems of its area
const ISSUE_RULES = [
    ({ license }) => {
        if (license.paused) {
            return { area: 'license', severity: 'error', message: 'EmailEngine is paused by its license, get_license says why' };
        }
        if (license.overdue) {
            return { area: 'license', severity: 'error', message: 'The subscription payment is overdue, get_license says when EmailEngine pauses' };
        }
        return license.active ? [] : { area: 'license', severity: 'warning', message: 'No active license' };
    },

    ({ workers }) =>
        workers.flatMap(({ type, running, expected, status }) => {
            const issues = [];
            if (expected !== null && running < expected) {
                issues.push({ area: 'workers', severity: 'error', message: `${running} of ${expected} ${type} workers are running` });
            }
            if (status !== 'healthy' && status !== 'unknown') {
                const severity = ['critical', 'unresponsive'].includes(status) ? 'error' : 'warning';
                const words = { recentlyRestarted: 'restarted recently, most likely after a crash' }[status] || `is ${status}`;
                issues.push({ area: 'workers', severity, message: `An ${type} worker ${words}`.replace(/^An (?![aeiou])/, 'A ') });
            }
            return issues;
        }),

    ({ queues }) =>
        queues
            .filter(entry => entry.paused)
            .map(({ queue }) => ({
                area: 'queues',
                severity: 'warning',
                message: queue === 'notify' ? 'The notify queue is paused, no webhooks are sent' : 'The submit queue is paused, no emails are sent'
            })),

    ({ webhooks }) =>
        webhooks.enabled && webhooks.lastError ? { area: 'webhooks', severity: 'error', message: 'Deliveries to the global webhook target are failing' } : [],

    ({ aiProcessing }) =>
        aiProcessing.enabled && aiProcessing.lastError ? { area: 'aiProcessing', severity: 'warning', message: 'The last AI processing request failed' } : [],

    ({ servers }) =>
        servers
            .filter(entry => entry.enabled && ['failed', 'exited'].includes(entry.state))
            .map(({ server }) => ({
                area: 'servers',
                severity: 'error',
                message: `The ${server === 'smtp' ? 'SMTP server' : 'IMAP proxy'} is enabled but not running`
            })),

    ({ tls }) =>
        tls.certificates
            .filter(entry => severityRank(entry.severity) >= severityRank('warning'))
            .map(({ severity, status, serviceHostname }) => ({
                area: 'tls',
                severity,
                message: `TLS certificate of ${serviceHostname ? 'the service URL' : 'an additional hostname'}: ${status}`
            })),

    ({ oauth2Apps }) => {
        const issues = [];
        if (oauth2Apps.failing) {
            issues.push({
                area: 'oauth2Apps',
                severity: 'error',
                message: `Token requests of ${plural(oauth2Apps.failing, 'OAuth2 application')} are refused`
            });
        }
        if (oauth2Apps.secretsExpiring) {
            issues.push({
                area: 'oauth2Apps',
                severity: 'warning',
                message: `The client secret of ${plural(oauth2Apps.secretsExpiring, 'OAuth2 application')} has expired or expires soon`
            });
        }
        return issues;
    }
];

/**
 * Describes the health of the instance
 *
 * @param {Object} state
 * @param {number} state.now - Current time, epoch ms
 * @param {Array<Object>} state.threads - The main thread's `threads` answer
 * @param {Object} state.licenseInfo - The main thread's `license` answer
 * @param {Object} state.settingsValues - The HEALTH_SETTINGS values
 * @param {Object|null} state.aiError - The recorded AI request failure
 * @param {Object} state.tlsStatus - buildCertificateStatus()
 * @param {Object} state.servers - `{ smtp, imapProxy }`, getServerStatus() of each
 * @param {Object} state.queues - `{ notify, submit }`, queueStats() of each with the failed count
 * @param {Array} state.oauthAuthFlags - OAuth2 apps whose token requests fail
 * @param {Array} state.oauthSecretApps - Microsoft OAuth2 apps, for their client secret expiry
 * @returns {Object} The response of GET /v1/instance/health
 */
function describeHealth(state) {
    const { now, settingsValues, licenseInfo, servers, queues } = state;

    const health = {
        license: describeLicense(licenseInfo),
        workers: describeWorkers(state.threads, now),
        queues: [describeQueue('notify', queues.notify), describeQueue('submit', queues.submit)],
        webhooks: describeWebhooks(settingsValues),
        aiProcessing: describeAi(settingsValues, state.aiError),
        servers: [
            describeServer('smtp', settingsValues.smtpServerEnabled, servers.smtp),
            describeServer('imapProxy', settingsValues.imapProxyServerEnabled, servers.imapProxy)
        ],
        tls: describeTls(state.tlsStatus),
        oauth2Apps: {
            failing: state.oauthAuthFlags.length,
            secretsExpiring: state.oauthSecretApps.filter(app => secretExpiryAlert(app, now)).length
        }
    };

    const issues = ISSUE_RULES.flatMap(rule => rule(health));
    const status = issues.length ? worstBy(issues, issue => issue.severity).severity : 'ok';
    return Object.assign({ status, issues }, health);
}

const HEALTH_SETTINGS = [
    'webhooksEnabled',
    'webhooks',
    'webhookErrorFlag',
    'generateEmailSummary',
    'openAiAPIKey',
    'smtpServerEnabled',
    'imapProxyServerEnabled'
];

module.exports = { describeHealth, HEALTH_SETTINGS, WORKER_STATUSES };
