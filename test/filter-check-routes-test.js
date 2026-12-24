'use strict';

// The dry runs of the webhook route filter and the AI processing filter
// (lib/api-routes/filter-check-routes.js) on a bare Hapi server.

const test = require('node:test');
const assert = require('node:assert').strict;

// Own key prefix, set before any module reads it, so parallel suites never see these routes
process.env.EENGINE_REDIS_PREFIX = 'test_filter_check';

const { redis, notifyQueue } = require('../lib/db');
const { REDIS_PREFIX } = require('../lib/consts');
const settings = require('../lib/settings');
const { webhooks } = require('../lib/webhooks');
const filterCheckRoutes = require('../lib/api-routes/filter-check-routes');
const { ACTION, GROUP, routeGrant } = require('../lib/api-routes/permission-map');
const { boundRouteBinding } = require('../lib/api-routes/account-binding');
const registerRedisTeardown = require('./helpers/redis-teardown');
const { createRouteTestServer } = require('./helpers/route-test-server');

const clearKeys = async () => {
    const keys = await redis.keys(`${REDIS_PREFIX}*`);
    if (keys.length) {
        await redis.del(keys);
    }
};

registerRedisTeardown(redis, clearKeys);

const queued = [];
notifyQueue.add = async name => {
    queued.push(name);
    return { id: '1' };
};

test('filter checks', async t => {
    const server = await createRouteTestServer(routeServer => filterCheckRoutes({ server: routeServer, CORS_CONFIG: false }), {
        // held to an account the way the api-token strategy does it for a bound token
        authenticate(request, h) {
            request.app.enforceAccount = request.headers['x-test-account'] || undefined;
            return h.authenticated({ credentials: { token: 'test' }, artifacts: {} });
        }
    });

    const createRoute = async (meta, content) =>
        (await webhooks.create(Object.assign({ name: 'Route', enabled: true, targetUrl: 'https://hooks.example.com/in' }, meta), content)).id;
    const checkRoute = async (id, payload, account) => {
        const res = await server.inject({
            method: 'POST',
            url: `/v1/webhookRoutes/webhookRoute/${id}/check`,
            payload,
            headers: account ? { 'x-test-account': account } : {}
        });
        return { status: res.statusCode, body: res.result };
    };
    const checkAi = async message => {
        const res = await server.inject({ method: 'POST', url: '/v1/settings/aiFilter/check', payload: { message } });
        return { status: res.statusCode, body: res.result };
    };

    t.beforeEach(async () => {
        await clearKeys();
        await settings.setMulti({ webhooksEnabled: true, serviceUrl: 'https://ee.example.com' });
    });

    await t.test('both are reads, and a bound token is held to its own routes', () => {
        const grants = server.table().map(route => [route.path, routeGrant(route)]);
        assert.deepEqual(Object.fromEntries(grants), {
            '/v1/webhookRoutes/webhookRoute/{webhookRoute}/check': { action: ACTION.READ, group: GROUP.WEBHOOK },
            '/v1/settings/aiFilter/check': { action: ACTION.READ, group: GROUP.SETTINGS }
        });
        assert.equal(boundRouteBinding('post', '/v1/webhookRoutes/webhookRoute/{webhookRoute}/check'), 'record');
        assert.equal(boundRouteBinding('post', '/v1/settings/aiFilter/check'), null);
    });

    await t.test('a route answers with the reason, or with the body the receiver would get', async () => {
        const id = await createRoute(
            {},
            { filter: { events: ['messageNew'], conditions: [{ field: 'data.subject', op: 'contains', values: ['invoice'] }], fields: ['data.subject'] } }
        );
        const event = subject => ({ payload: { event: 'messageNew', account: 'acc1', path: 'INBOX', data: { subject, text: 'body' } } });

        const miss = await checkRoute(id, event('Hello'));
        assert.equal(miss.status, 200, JSON.stringify(miss.body));
        assert.equal(miss.body.matches, false);
        assert.match(miss.body.reason, /condition 1 does not hold/);
        assert.ok(!('body' in miss.body));

        const hit = await checkRoute(id, event('Your invoice'));
        assert.equal(hit.body.matches, true);
        assert.equal(hit.body.body.data.subject, 'Your invoice');
        assert.ok(!('text' in hit.body.body.data), 'the body went through the field selection');
        assert.equal(hit.body.enabled, true);
        assert.equal(hit.body.webhooksEnabled, true);
        assert.equal(queued.length, 0, 'nothing is queued');
    });

    await t.test('a sample comes from an account the route covers', async () => {
        const bound = await createRoute({ account: 'acc1' }, { filter: { events: ['messageNew'] } });
        assert.equal((await checkRoute(bound, { event: 'messageNew' })).body.body.account, 'acc1');
        const listed = await createRoute({}, { filter: { events: ['messageNew'], accounts: ['acc2'] } });
        assert.equal((await checkRoute(listed, { event: 'messageNew' })).body.matches, true);
        assert.match((await checkRoute(listed, { event: 'messageDeleted' })).body.reason, /does not take messageDeleted/);

        const foreign = await checkRoute(bound, { payload: { event: 'messageNew', account: 'acc2' } });
        assert.equal(foreign.body.matches, false);
        assert.match(foreign.body.reason, /bound to another account/);
    });

    await t.test('says when the route or the webhooks are off', async () => {
        const id = await createRoute({ enabled: false }, { filter: { events: ['messageNew'] } });
        await settings.set('webhooksEnabled', false);
        const { body } = await checkRoute(id, { event: 'messageNew' });
        assert.deepEqual([body.matches, body.enabled, body.webhooksEnabled], [true, false, false]);
    });

    await t.test('refuses scripts, unknown routes, foreign routes and an unclear request', async () => {
        const scripted = await createRoute({}, { fn: 'throw new Error("ran")', map: null });
        const refused = await checkRoute(scripted, { event: 'messageNew' });
        assert.equal(refused.status, 400);
        assert.match(refused.body.message, /runs scripts/);

        const id = await createRoute({ account: 'acc1' }, { filter: { events: ['messageNew'] } });
        assert.equal((await checkRoute(id, { event: 'messageNew' }, 'acc2')).status, 404);
        assert.equal((await checkRoute(id, { event: 'messageNew' }, 'acc1')).status, 200);
        assert.equal((await checkRoute('missing', { event: 'messageNew' })).status, 404);
        assert.equal((await checkRoute(id, {})).status, 400);
        assert.equal((await checkRoute(id, { event: 'noSuchEvent' })).status, 400);
        assert.equal((await checkRoute(id, { event: 'messageNew', payload: { event: 'messageNew' } })).status, 400);
    });

    await t.test('the AI filter answers for a message', async () => {
        const message = { account: 'acc1', path: 'INBOX', subject: 'Hello' };
        assert.deepEqual((await checkAi(message)).body, { matches: true, hasFilter: false, processingEnabled: false });

        await settings.setMulti({ generateEmailSummary: true, openAiAPIKey: 'test-key', openAiPreProcessingFilter: { accounts: ['acc1'] } });
        assert.deepEqual((await checkAi(message)).body, { matches: true, hasFilter: true, processingEnabled: true });
        const miss = (await checkAi(Object.assign({}, message, { account: 'acc2' }))).body;
        assert.equal(miss.matches, false);
        assert.match(miss.reason, /acc2/);
    });

    await t.test('the AI filter check refuses a script, unless a filter overrides it', async () => {
        await settings.setMulti({ openAiPreProcessingFn: 'throw new Error("ran")' });
        const refused = await checkAi({ account: 'acc1' });
        assert.equal(refused.status, 400);
        assert.match(refused.body.message, /script/);
        await settings.set('openAiPreProcessingFilter', { accounts: ['acc1'] });
        assert.equal((await checkAi({ account: 'acc1' })).status, 200);
    });
});
