'use strict';

// PUT /v1/webhooks/target (lib/api-routes/webhook-target-routes.js): what a restricted credential
// may set, and the marker that limits deliveries to a target it set.

const net = require('node:net');
const test = require('node:test');
const assert = require('node:assert').strict;

// Own key prefix, set before any module reads it, so parallel suites never see these settings
process.env.EENGINE_REDIS_PREFIX = 'test_webhook_target';

const { redis } = require('../lib/db');
const { REDIS_PREFIX } = require('../lib/consts');
const settings = require('../lib/settings');
const webhookTargetRoutes = require('../lib/api-routes/webhook-target-routes');
const webhookRouteRoutes = require('../lib/api-routes/webhook-route-routes');
const { targetFailureMessage } = require('../lib/api-routes/webhook-writer');
const webhookDeliveryRoutes = require('../lib/api-routes/webhook-delivery-routes');
const webhookFailures = require('../lib/webhook-failures');
const { check } = require('../lib/token-permissions');
const { ACTION, GROUP, GRANTABLE_GROUPS, IMPLICIT_GROUPS, routeGrant, perRequestSurfaceAdmits } = require('../lib/api-routes/permission-map');
const { routeAdmitsBoundToken } = require('../lib/api-routes/account-binding');
const { mcpGrantsFor } = require('../lib/token-permission-view');
const registerRedisTeardown = require('./helpers/redis-teardown');
const { createRouteTestServer } = require('./helpers/route-test-server');

const clearKeys = async () => {
    const keys = await redis.keys(`${REDIS_PREFIX}*`);
    if (keys.length) {
        await redis.del(keys);
    }
};
registerRedisTeardown(redis, clearKeys);

const SET_TARGET = { action: ACTION.WRITE, group: GROUP.WEBHOOK_TARGET };
const CREDENTIALS = {
    unrestricted: { id: 'a'.repeat(64), scopes: ['api'] },
    mcp: { id: 'b'.repeat(64), scopes: ['mcp-manage'], permissions: { grants: [SET_TARGET] } }
};
const OPERATOR_TARGET = 'https://operator.example.com/in';
const ALLOWED = 'https://hooks.example.com/in';

test('setting the global webhook target', async t => {
    const server = await createRouteTestServer(
        async routeServer => {
            await webhookTargetRoutes({ server: routeServer, CORS_CONFIG: false });
            await webhookRouteRoutes({ server: routeServer, CORS_CONFIG: false });
            await webhookDeliveryRoutes({ server: routeServer, CORS_CONFIG: false });
        },
        { authenticate: (request, h) => h.authenticated({ credentials: { token: 'test' }, artifacts: CREDENTIALS[request.headers['x-test-credential']] }) }
    );
    const targetRoute = server.table().find(route => route.path === '/v1/webhooks/target');
    const setTarget = async (credential, targetUrl) => {
        const res = await server.inject({ method: 'PUT', url: '/v1/webhooks/target', payload: { targetUrl }, headers: { 'x-test-credential': credential } });
        return { status: res.statusCode, body: res.result };
    };
    const stored = () => settings.getMulti('webhooks', 'webhooksRestrictedTarget', 'webhookErrorFlag');

    t.beforeEach(async () => {
        await clearKeys();
        await settings.setMulti({
            webhooksEnabled: true,
            webhooks: OPERATOR_TARGET,
            serviceUrl: 'https://ee.example.com',
            webhookRouteTargetHosts: ['hooks.example.com', 'ee.example.com']
        });
    });

    await t.test('has a group of its own that nothing issued before reaches, and is Administer only', () => {
        assert.deepEqual(routeGrant(targetRoute), SET_TARGET);
        assert.ok(GRANTABLE_GROUPS.includes(GROUP.WEBHOOK_TARGET));
        assert.ok(!IMPLICIT_GROUPS.includes(GROUP.WEBHOOK_TARGET));
        assert.ok(!routeAdmitsBoundToken('PUT', '/v1/webhooks/target'), 'an account-bound token never moves the instance target');
        assert.ok(!perRequestSurfaceAdmits(['mcp-manage'], SET_TARGET), 'a record-less token does not gain it');
        assert.ok(!perRequestSurfaceAdmits(['mcp'], SET_TARGET, { hasRecord: true }));

        for (const [manage, reaches] of [
            ['observe', false],
            ['operate', false],
            ['administer', true]
        ]) {
            const minted = mcpGrantsFor({ manage, mail: 'full' });
            assert.equal(check({ tokenData: { scopes: minted.scopes, permissions: minted.permissions }, operation: SET_TARGET }).allowed, reaches, manage);
        }
    });

    await t.test('a restricted credential sets an allowed host, marked as its own', async () => {
        await settings.set('webhookErrorFlag', { message: 'the old receiver failed' });
        const res = await setTarget('mcp', ALLOWED);
        assert.deepEqual([res.status, res.body], [200, { updated: true, webhooksEnabled: true }]);
        const after = await stored();
        assert.equal(after.webhooks, ALLOWED);
        assert.equal(after.webhooksRestrictedTarget, true);
        assert.ok(!after.webhookErrorFlag, 'the failure of the old receiver is gone');
    });

    await t.test('is held to the allowlist, https and not this instance', async () => {
        for (const [url, code] of [
            ['https://other.example.com/in', 'TargetHostNotAllowed'],
            ['http://hooks.example.com/in', 'TargetHostNotAllowed'],
            ['https://hooks.example.com@other.example.com/in', 'TargetHostNotAllowed'],
            ['https://ee.example.com/in', 'SelfTarget']
        ]) {
            const res = await setTarget('mcp', url);
            assert.deepEqual([res.status, res.body.code], [403, code], url);
        }
        await settings.set('webhookRouteTargetHosts', []);
        assert.equal((await setTarget('mcp', ALLOWED)).body.code, 'TargetHostNotAllowed', 'an empty list allows nothing');
        assert.equal((await stored()).webhooks, OPERATOR_TARGET);
    });

    await t.test('is refused while custom headers are set, without naming them', async () => {
        await settings.set('webhooksCustomHeaders', [{ key: 'Authorization', value: 'Bearer secret-value' }]);
        const res = await setTarget('mcp', ALLOWED);
        assert.deepEqual([res.status, res.body.code], [403, 'CustomHeadersSet']);
        assert.ok(!JSON.stringify(res.body).includes('secret-value'));
        assert.equal((await stored()).webhooks, OPERATOR_TARGET);
        assert.equal((await setTarget('unrestricted', ALLOWED)).status, 200, 'an unrestricted token is not limited');
    });

    await t.test('naming the current target again does not restrict it', async () => {
        await settings.set('webhooks', ALLOWED);
        assert.equal((await setTarget('mcp', ALLOWED)).body.updated, false);
        assert.ok(!(await stored()).webhooksRestrictedTarget);
    });

    await t.test('every operator write of the target ends the restriction', async () => {
        for (const write of [
            () => settings.set('webhooks', ALLOWED),
            () => settings.setMulti({ webhooks: ALLOWED, webhooksEnabled: true }),
            () => setTarget('unrestricted', ALLOWED)
        ]) {
            await setTarget('mcp', `${ALLOWED}/${Math.random()}`);
            assert.equal((await stored()).webhooksRestrictedTarget, true);
            await write();
            const after = await stored();
            assert.equal(after.webhooks, ALLOWED);
            assert.equal(after.webhooksRestrictedTarget, false);
        }
        await setTarget('mcp', `${ALLOWED}/again`);
        await settings.setMulti({ webhooksEnabled: false });
        assert.equal((await stored()).webhooksRestrictedTarget, true, 'a write of something else does not');
    });

    await t.test('a failed test does not name the target to a credential that may not read it', async () => {
        // a port nothing listens on any more, so the connection error quotes the address
        const listener = net.createServer();
        await new Promise(resolve => listener.listen(0, '127.0.0.1', resolve));
        const { port } = listener.address();
        await new Promise(resolve => listener.close(resolve));
        await settings.set('webhooks', `http://127.0.0.1:${port}/in`);
        const sendTest = async credential =>
            (await server.inject({ method: 'POST', url: '/v1/webhooks/test', payload: {}, headers: { 'x-test-credential': credential } })).result;
        const restricted = await sendTest('mcp');
        assert.equal(restricted.success, false);
        assert.equal(restricted.code, 'ECONNREFUSED');
        assert.ok(!JSON.stringify(restricted).includes('127.0.0.1'), restricted.error);
        assert.match((await sendTest('unrestricted')).error, /127\.0\.0\.1/);
    });

    await t.test('the delivery listings do not name it either', async t => {
        const message = 'getaddrinfo ENOTFOUND operator.example.com';
        const listing = async () => ({
            total: 2,
            page: 0,
            pages: 1,
            scanLimited: false,
            deliveries: [
                { id: '1', route: null, error: { message, code: 'ENOTFOUND', statusCode: null } },
                { id: '2', route: { id: 'r1', name: 'One' }, error: { message, code: 'ENOTFOUND', statusCode: null } }
            ]
        });
        t.mock.method(webhookFailures, 'list', listing);
        t.mock.method(webhookFailures, 'listQueued', listing);

        for (const url of ['/v1/webhooks/failed', '/v1/webhooks/queued']) {
            const messages = async credential =>
                (await server.inject({ method: 'GET', url, headers: { 'x-test-credential': credential } })).result.deliveries.map(entry => entry.error.message);
            const [global, route] = await messages('mcp');
            assert.ok(!global.includes('operator.example.com') && global.includes('ENOTFOUND'), url);
            assert.equal(route, message, 'the target of a route is readable, so its failure is too');
            assert.deepEqual(await messages('unrestricted'), [message, message]);
        }

        const request = { auth: { artifacts: CREDENTIALS.mcp } };
        assert.equal(targetFailureMessage(request, 'anything', { statusCode: 503 }), 'Request failed with status 503');
    });

    await t.test('refuses a masked URL', async () => {
        assert.equal((await setTarget('unrestricted', 'https://user:******@hooks.example.com/in')).status, 400);
    });
});
