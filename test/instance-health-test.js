'use strict';

// GET /v1/instance/health (lib/api-routes/instance-routes.js, lib/instance-health.js): what needs
// attention, and that nothing a protected setting or another group holds leaks into the answer.

const test = require('node:test');
const assert = require('node:assert').strict;

// Own key prefix, set before any module reads it, so parallel suites never see these keys
process.env.EENGINE_REDIS_PREFIX = 'test_instance_health';

const { redis } = require('../lib/db');
const { REDIS_PREFIX } = require('../lib/consts');
const settings = require('../lib/settings');
const instanceRoutes = require('../lib/api-routes/instance-routes');
const { describeHealth } = require('../lib/instance-health');
const { ACTION, GROUP, routeGrant } = require('../lib/api-routes/permission-map');
const registerRedisTeardown = require('./helpers/redis-teardown');
const { createRouteTestServer } = require('./helpers/route-test-server');

const clearKeys = async () => {
    const keys = await redis.keys(`${REDIS_PREFIX}*`);
    if (keys.length) {
        await redis.del(keys);
    }
};
registerRedisTeardown(redis, clearKeys);

const now = Date.now();
const online = now - 3600 * 1000;
const stats = extra => Object.assign({ isPaused: false, waiting: 0, delayed: 0, active: 0, failed: 0 }, extra);

const certificate = (text, type, extra) =>
    Object.assign(
        { hostname: 'secret-host.example.com', isServiceHostname: true, certificate: false, label: { text, type, title: 'secret-host.example.com' } },
        extra
    );

// A healthy instance, with parts replaced
const state = extra =>
    Object.assign(
        {
            now,
            threads: [
                { type: 'main', isMain: true, online },
                { type: 'imap', online, healthStatus: 'healthy', config: { key: 'EENGINE_WORKERS', value: 1 } }
            ],
            licenseInfo: { active: true },
            settingsValues: { webhooksEnabled: true, webhooks: 'https://user:pass@hooks.example.com/' },
            aiError: null,
            tlsStatus: { mode: 'acme', certificates: [certificate('Valid', 'success')] },
            servers: { smtp: { state: 'disabled' }, imapProxy: { state: 'disabled' } },
            queues: { notify: stats(), submit: stats() },
            oauthAuthFlags: [],
            oauthSecretApps: []
        },
        extra
    );

const issues = extra => describeHealth(state(extra)).issues.map(issue => `${issue.area}:${issue.severity}`);

test('instance health', async t => {
    await t.test('a healthy instance has no issues', () => {
        const health = describeHealth(state());
        assert.equal(health.status, 'ok');
        assert.deepEqual(health.issues, []);
        assert.deepEqual(health.workers, [
            { type: 'main', running: 1, expected: null, status: 'healthy' },
            { type: 'imap', running: 1, expected: 1, status: 'healthy' }
        ]);
        assert.deepEqual(health.webhooks, { enabled: true, targetSet: true, lastError: null });
    });

    await t.test('each area reports its own problem', () => {
        assert.deepEqual(issues({ licenseInfo: { active: false } }), ['license:warning']);
        assert.deepEqual(issues({ licenseInfo: { active: false, subscription: { status: 'suspended' } } }), ['license:error']);
        assert.deepEqual(issues({ licenseInfo: { active: true, subscription: { status: 'overdue' } } }), ['license:error']);
        assert.deepEqual(issues({ threads: [{ type: 'imap', healthStatus: 'healthy', config: { value: 4 } }] }), ['workers:error']);
        assert.deepEqual(issues({ threads: [{ type: 'imap', healthStatus: 'unhealthy' }] }), ['workers:warning']);
        assert.deepEqual(issues({ queues: { notify: stats({ isPaused: true }), submit: stats({ isPaused: true }) } }), ['queues:warning', 'queues:warning']);
        assert.deepEqual(issues({ settingsValues: { smtpServerEnabled: true }, servers: { smtp: { state: 'failed' }, imapProxy: { state: 'failed' } } }), [
            'servers:error'
        ]);
        assert.deepEqual(issues({ tlsStatus: { mode: 'acme', certificates: [certificate('Expired', 'error'), certificate('Self-signed', 'neutral')] } }), [
            'tls:error'
        ]);
        assert.deepEqual(issues({ oauthAuthFlags: [{ app: 'app1' }] }), ['oauth2Apps:error']);
        const expiring = { id: 'app1', provider: 'outlook', clientSecretExpiresAt: new Date(now + 3 * 24 * 3600 * 1000).toISOString() };
        assert.deepEqual(issues({ oauthSecretApps: [expiring] }), ['oauth2Apps:warning']);
    });

    await t.test('a recorded failure counts only while its feature is on', () => {
        const webhookErrorFlag = { message: 'failed', event: 'messageNew', statusCode: 500, time: now };
        assert.deepEqual(issues({ settingsValues: { webhooksEnabled: true, webhookErrorFlag } }), ['webhooks:error']);
        assert.deepEqual(issues({ settingsValues: { webhooksEnabled: false, webhookErrorFlag } }), []);
        const aiError = { message: 'failed', code: 'invalid_api_key', created: now };
        assert.deepEqual(issues({ aiError, settingsValues: { generateEmailSummary: true } }), ['aiProcessing:warning']);
        assert.deepEqual(issues({ aiError }), []);
    });

    await t.test('the status is the worst severity', () => {
        const paused = { notify: stats({ isPaused: true }), submit: stats() };
        assert.equal(describeHealth(state({ queues: paused })).status, 'warning');
        assert.equal(describeHealth(state({ queues: paused, oauthAuthFlags: [{ app: 'app1' }] })).status, 'error');
    });

    await t.test('the route reads the instance, and names no target, hostname or key', async () => {
        await clearKeys();
        await settings.setMulti({
            webhooksEnabled: true,
            webhooks: 'https://user:pass@secret-target.example.com/',
            generateEmailSummary: true,
            openAiAPIKey: 'sk-secret-key',
            webhookErrorFlag: {
                event: 'messageNew',
                message: 'getaddrinfo ENOTFOUND secret-target.example.com',
                url: 'https://secret-target.example.com/',
                code: 'ENOTFOUND',
                time: now
            }
        });
        await redis.set(
            `${REDIS_PREFIX}:openai:error`,
            JSON.stringify({ message: 'Incorrect API key provided: sk-secret-key', statusCode: 401, created: now })
        );

        const commands = { threads: state().threads, license: { active: true, details: { hostname: 'secret-license' } } };
        const server = await createRouteTestServer(async routeServer => {
            routeServer.decorate('toolkit', 'tlsStatus', async () => ({ mode: 'acme', certificates: [certificate('Failed', 'error')] }));
            await instanceRoutes({ server: routeServer, call: async ({ cmd }) => commands[cmd], CORS_CONFIG: false });
        });

        assert.deepEqual(routeGrant(server.table()[0]), { action: ACTION.READ, group: GROUP.DIAGNOSTICS });

        const res = await server.inject({ method: 'GET', url: '/v1/instance/health' });
        assert.equal(res.statusCode, 200, res.payload);
        assert.equal(res.result.status, 'error');
        assert.deepEqual(res.result.issues.map(issue => issue.area).sort(), ['aiProcessing', 'tls', 'webhooks']);
        assert.equal(res.result.webhooks.lastError.code, 'ENOTFOUND');
        assert.equal(res.result.aiProcessing.lastError.statusCode, 401);
        assert.ok(!/secret/i.test(res.payload.replaceAll('secretsExpiring', '')), res.payload);
        assert.equal(server.table()[0].settings.response.schema.validate(res.result).error, undefined);
    });
});
