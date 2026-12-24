'use strict';

const Joi = require('joi');
const { redis, notifyQueue, submitQueue } = require('../db');
const { REDIS_PREFIX } = require('../consts');
const settings = require('../settings');
const { oauth2Apps } = require('../oauth2-apps');
const { queueStats } = require('../queue-stats');
const { getServerStatus } = require('../ui-routes/route-helpers');
const { describeHealth, HEALTH_SETTINGS, WORKER_STATUSES } = require('../instance-health');
const { apiResponses } = require('../schemas');
const { handleError } = require('./route-helpers');

async function readAiError() {
    try {
        return JSON.parse(await redis.get(`${REDIS_PREFIX}:openai:error`));
    } catch (err) {
        // an unreadable record is no record
        return null;
    }
}

const errorFields = {
    code: Joi.string().allow(null).example('ECONNREFUSED').description('Error code, when the failure carried one'),
    statusCode: Joi.number().integer().allow(null).example(503).description('HTTP status of the answer, when there was one'),
    time: Joi.date().iso().allow(null).example('2026-10-21T09:40:43.301Z').description('When it failed')
};

const healthSchema = Joi.object({
    status: Joi.string()
        .valid('ok', 'warning', 'error')
        .example('warning')
        .description('The worst severity among the issues, `ok` without any')
        .label('InstanceHealthStatus'),
    issues: Joi.array()
        .items(
            Joi.object({
                area: Joi.string().example('webhooks').description('The part of this response the issue is about'),
                severity: Joi.string().valid('warning', 'error').example('error').description('How serious it is').label('InstanceHealthSeverity'),
                message: Joi.string().example('Deliveries to the global webhook target are failing').description('What is wrong')
            }).label('InstanceHealthIssue')
        )
        .description('What needs attention')
        .label('InstanceHealthIssues'),
    license: Joi.object({
        active: Joi.boolean().example(true).description('Is there an active license'),
        paused: Joi.boolean().example(false).description('Is EmailEngine paused by its license'),
        overdue: Joi.boolean().example(false).description('Is the subscription payment overdue, so EmailEngine pauses unless it is paid')
    }).label('InstanceHealthLicense'),
    workers: Joi.array()
        .items(
            Joi.object({
                type: Joi.string().example('imap').description('Worker kind'),
                running: Joi.number().integer().example(4).description('Workers running'),
                expected: Joi.number().integer().allow(null).example(4).description('Workers configured. Null for a kind without a configured count'),
                status: Joi.string()
                    .valid(...WORKER_STATUSES)
                    .example('healthy')
                    .description('State of the worst worker of the kind')
                    .label('InstanceHealthWorkerStatus')
            }).label('InstanceHealthWorker')
        )
        .description('Worker threads by kind')
        .label('InstanceHealthWorkers'),
    queues: Joi.array()
        .items(
            Joi.object({
                queue: Joi.string().example('notify').description('`notify` holds webhooks, `submit` holds emails to send'),
                paused: Joi.boolean().example(false).description('Is the queue paused'),
                waiting: Joi.number().integer().example(3).description('Jobs waiting for a worker'),
                delayed: Joi.number().integer().example(1).description('Jobs waiting for their time'),
                active: Joi.number().integer().example(1).description('Jobs being processed'),
                failed: Joi.number().integer().example(0).description('Jobs given up on that are still kept')
            }).label('InstanceHealthQueue')
        )
        .label('InstanceHealthQueues'),
    webhooks: Joi.object({
        enabled: Joi.boolean().example(true).description('Are webhooks enabled'),
        targetSet: Joi.boolean().example(true).description('Is a global webhook target set'),
        lastError: Joi.object({ event: Joi.string().allow(null).example('messageNew').description('Event that was not delivered'), ...errorFields })
            .allow(null)
            .description('The last failed delivery to the global target. Null once a delivery succeeds')
            .label('InstanceHealthWebhookError')
    }).label('InstanceHealthWebhooks'),
    aiProcessing: Joi.object({
        enabled: Joi.boolean().example(false).description('Is AI processing of new emails enabled'),
        keySet: Joi.boolean().example(false).description('Is an API key set'),
        lastError: Joi.object(errorFields)
            .allow(null)
            .description('The last failed request to the AI provider. Null once a request succeeds')
            .label('InstanceHealthAiError')
    }).label('InstanceHealthAi'),
    servers: Joi.array()
        .items(
            Joi.object({
                server: Joi.string().valid('smtp', 'imapProxy').example('smtp').description('Built-in server').label('InstanceHealthServerName'),
                enabled: Joi.boolean().example(true).description('Is the server enabled'),
                state: Joi.string().example('listening').description('Listener state')
            }).label('InstanceHealthServer')
        )
        .label('InstanceHealthServers'),
    tls: Joi.object({
        provisioning: Joi.string().example('acme').description('Where certificates come from'),
        certificates: Joi.array()
            .items(
                Joi.object({
                    serviceHostname: Joi.boolean().example(true).description('Is it for the hostname of the service URL'),
                    source: Joi.string().allow(null).example('acme').description('Kind of certificate. Null when there is none'),
                    status: Joi.string().example('Valid').description('State of the certificate'),
                    severity: Joi.string().example('success').description('Severity of the state').label('InstanceHealthCertificateSeverity'),
                    validTo: Joi.date().iso().allow(null).example('2027-01-21T09:40:43.000Z').description('When it expires')
                }).label('InstanceHealthCertificate')
            )
            .description('One entry per configured hostname. The hostnames themselves are not included')
            .label('InstanceHealthCertificates')
    }).label('InstanceHealthTls'),
    oauth2Apps: Joi.object({
        failing: Joi.number().integer().example(0).description('OAuth2 applications whose token requests are refused'),
        secretsExpiring: Joi.number().integer().example(0).description('Microsoft OAuth2 applications whose client secret has expired or expires soon')
    }).label('InstanceHealthOAuth2Apps')
}).label('InstanceHealthResponse');

async function init(args) {
    const { server, call, CORS_CONFIG } = args;

    async function readState(h) {
        const [threads, licenseInfo, settingsValues, aiError, tlsStatus, smtp, imapProxy, notify, submit, oauthAuthFlags, oauthSecretApps] = await Promise.all([
            call({ cmd: 'threads' }),
            call({ cmd: 'license' }),
            settings.getMulti(...HEALTH_SETTINGS),
            readAiError(),
            h.tlsStatus(),
            getServerStatus('smtp'),
            getServerStatus('imapProxy'),
            queueStats(notifyQueue, { failed: true }),
            queueStats(submitQueue, { failed: true }),
            oauth2Apps.listAuthFlags(),
            oauth2Apps.listSecretExpiryApps()
        ]);
        return {
            now: Date.now(),
            threads,
            licenseInfo,
            settingsValues,
            aiError,
            tlsStatus,
            servers: { smtp, imapProxy },
            queues: { notify, submit },
            oauthAuthFlags,
            oauthSecretApps
        };
    }

    server.route({
        method: 'GET',
        path: '/v1/instance/health',

        async handler(request, h) {
            try {
                return describeHealth(await readState(h));
            } catch (err) {
                handleError(request, err);
            }
        },

        options: {
            description: 'Return instance health',
            notes: 'Returns what needs attention on this instance, and the state behind it: worker threads, queues, webhook delivery, AI processing, the built-in SMTP and IMAP servers, TLS certificates and OAuth2 applications. It names no webhook target, hostname or key; a failure is described by its code and HTTP status. For a liveness probe use `/health` instead.',
            tags: ['api', 'Stats'],

            plugins: {
                mcp: {
                    name: 'get_instance_health',
                    title: 'Get instance health',
                    description:
                        'Check what is wrong with the instance: `issues` lists what needs attention, the rest is the state of the workers, queues, webhook delivery, AI processing, SMTP and IMAP servers, TLS certificates and OAuth2 applications. The first call when something is not working. Account connection problems are in get_instance_stats and list_accounts.'
                },
                openapi: {
                    responses: apiResponses('Returns the health of this instance.', 400, 401, 403, 429, 500)
                }
            },

            auth: { strategy: 'api-token', mode: 'required' },
            cors: CORS_CONFIG,

            response: { schema: healthSchema, failAction: 'log' }
        }
    });
}

module.exports = init;
