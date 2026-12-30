'use strict';

// Creating, changing and deleting webhook routes over the API (lib/api-routes/webhook-route-write-routes.js
// and the read routes beside it): which credential may write what, the allowlist, the caps, the
// account binding, header clearing on retarget, provenance and the delivery-time account rule.

const test = require('node:test');
const assert = require('node:assert').strict;

// Own key prefix, set before any module reads it, so parallel suites never see these routes
process.env.EENGINE_REDIS_PREFIX = 'test_webhook_route_write';

const { redis, notifyQueue } = require('../lib/db');
const { REDIS_PREFIX } = require('../lib/consts');
const settings = require('../lib/settings');
const { webhooks } = require('../lib/webhooks');
const { accountDataKey } = require('../lib/redis-keys');
const webhookRouteRoutes = require('../lib/api-routes/webhook-route-routes');
const webhookRouteWriteRoutes = require('../lib/api-routes/webhook-route-write-routes');
const { createWebhookProcessor } = require('../lib/webhook-delivery');
const registerRedisTeardown = require('./helpers/redis-teardown');
const { createRouteTestServer } = require('./helpers/route-test-server');
const exitWhenStandalone = require('./helpers/exit-standalone');

registerRedisTeardown(redis, async () => {
    const keys = await redis.keys(`${REDIS_PREFIX}*`);
    if (keys.length) {
        await redis.del(keys);
    }
});
exitWhenStandalone();

const queued = [];
notifyQueue.add = async (name, data, opts) => {
    queued.push({ name, data, opts });
    return { id: String(queued.length) };
};

const TOKEN_A = 'a'.repeat(64);
const TOKEN_B = 'b'.repeat(64);

// Credential shapes, as the api-token strategy leaves them in request.auth.artifacts
const CREDENTIALS = {
    unrestricted: { id: TOKEN_A, scopes: ['api'] },
    restricted: { id: TOKEN_B, scopes: ['api'], permissions: { actions: ['read', 'write', 'destructive'], groups: ['webhook', 'webhook-routes'] } },
    mcp: { id: 'c'.repeat(64), scopes: ['mcp-manage'], permissions: { grants: [{ action: 'write', group: 'webhook-routes' }] } },
    bound: { id: 'd'.repeat(64), scopes: ['api'], account: 'acc1' },
    bound2: { id: 'e'.repeat(64), scopes: ['api'], account: 'acc2' }
};

async function resetState() {
    const keys = await redis.keys(`${REDIS_PREFIX}*`);
    if (keys.length) {
        await redis.del(keys);
    }
    webhooks.handlerCache = [];
    webhooks.handlerCacheV = -1;
    queued.length = 0;
    for (const account of ['acc1', 'acc2']) {
        await redis.hset(accountDataKey(account), 'account', account);
    }
    await settings.setMulti({
        webhooksEnabled: true,
        webhookEvents: [],
        serviceUrl: 'https://ee.example.com',
        webhookRouteTargetHosts: ['hooks.example.com', '*.example.net', 'ee.example.com']
    });
}

test('webhook route writes', async t => {
    // The credential comes from a test header; an account-bound one is held to its account the way
    // the strategy does it for these routes (enforceAccount)
    const server = await createRouteTestServer(
        async routeServer => {
            await webhookRouteRoutes({ server: routeServer, CORS_CONFIG: false });
            await webhookRouteWriteRoutes({ server: routeServer, CORS_CONFIG: false });
        },
        {
            authenticate(request, h) {
                const artifacts = CREDENTIALS[request.headers['x-test-credential'] || 'unrestricted'];
                if (artifacts.account) {
                    request.app.enforceAccount = artifacts.account;
                }
                return h.authenticated({ credentials: { token: 'test' }, artifacts });
            }
        }
    );

    const call = async (credential, method, url, payload) => {
        const res = await server.inject({ method, url, payload, headers: { 'x-test-credential': credential } });
        return { status: res.statusCode, body: res.result };
    };
    const create = (credential, payload) =>
        call(
            credential,
            'POST',
            '/v1/webhookRoutes',
            Object.assign({ name: 'Route', targetUrl: 'https://hooks.example.com/in', filter: { events: ['messageNew'] } }, payload)
        );

    t.beforeEach(resetState);

    await t.test('an unrestricted token may write scripts and any target', async () => {
        const res = await create('unrestricted', { targetUrl: 'http://10.1.2.3/hook', filter: undefined, content: { fn: 'return true;', map: null } });
        assert.equal(res.status, 200, JSON.stringify(res.body));
        const route = await webhooks.get(res.body.id);
        assert.equal(route.content.fn, 'return true;');
        assert.equal(route.createdBy, TOKEN_A);
        assert.ok(!route.restrictedTarget);
    });

    await t.test('every restricted shape is refused scripts', async () => {
        for (const credential of ['restricted', 'mcp', 'bound']) {
            const res = await create(credential, { filter: undefined, content: { fn: 'return true;' } });
            assert.equal(res.status, 403, credential);
            assert.equal(res.body.code, 'ScriptsNotAllowed');
        }
    });

    await t.test('filter and scripts together are refused for everyone', async () => {
        const res = await create('unrestricted', { content: { fn: 'return true;' } });
        assert.equal(res.status, 400);
    });

    await t.test('a restricted token is held to the allowlist, https and not this instance', async () => {
        assert.equal((await create('restricted', { targetUrl: 'https://other.example.com/in' })).body.code, 'TargetHostNotAllowed');
        assert.equal((await create('restricted', { targetUrl: 'http://hooks.example.com/in' })).body.code, 'TargetHostNotAllowed');
        assert.equal((await create('restricted', { targetUrl: 'https://ee.example.com/v1/x' })).body.code, 'SelfTarget');
        assert.equal((await create('mcp', { targetUrl: 'https://a.example.net/in' })).status, 200);

        await settings.set('webhookRouteTargetHosts', []);
        assert.equal((await create('restricted', {})).body.code, 'TargetHostNotAllowed', 'an empty list stops restricted creates');
        assert.equal((await create('unrestricted', {})).status, 200, 'and leaves unrestricted tokens alone');
    });

    await t.test('a restricted create stores the filter, provenance and the restricted marker', async () => {
        const res = await create('restricted', {
            customHeaders: [{ key: 'Authorization', value: 'Bearer x' }],
            filter: { events: ['messageNew', '*'], paths: ['INBOX'], fields: ['data.subject'] }
        });
        assert.equal(res.status, 200, JSON.stringify(res.body));
        const stored = await webhooks.get(res.body.id);
        assert.deepEqual(stored.content, { filter: { events: ['*'], paths: ['INBOX'], fields: ['data.subject'] } });
        assert.equal(stored.createdBy, TOKEN_B);
        assert.equal(stored.updatedBy, TOKEN_B);
        assert.equal(stored.enabled, true, 'enabled by default');
        assert.equal(stored.restrictedTarget, true);

        const read = await call('restricted', 'GET', `/v1/webhookRoutes/webhookRoute/${res.body.id}`);
        assert.deepEqual(read.body.filter, { events: ['*'], paths: ['INBOX'], fields: ['data.subject'] });
        assert.deepEqual(read.body.content, { fn: null, map: null });
        assert.equal(read.body.customHeaders[0].value, '******');
        assert.equal(read.body.createdBy, TOKEN_B);
        assert.equal(read.body.restrictedTarget, undefined, 'internal markers stay internal');

        assert.deepEqual(
            (await webhooks.listByToken(TOKEN_B)).map(route => route.id),
            [res.body.id]
        );
    });

    await t.test('a route that runs scripts is locked to restricted writers', async () => {
        const scripted = await create('unrestricted', { filter: undefined, enabled: false, content: { fn: 'return true;' } });
        for (const payload of [{ enabled: true }, { name: 'renamed' }, { filter: { events: ['*'] } }, { targetUrl: 'https://hooks.example.com/b' }]) {
            const res = await call('restricted', 'PUT', `/v1/webhookRoutes/webhookRoute/${scripted.body.id}`, payload);
            assert.equal(res.status, 403, JSON.stringify(payload));
            assert.equal(res.body.code, 'ScriptedRouteLocked');
        }
        assert.equal((await webhooks.get(scripted.body.id)).enabled, false);

        // an unrestricted token may switch it to the filter, after which restricted writers may edit it
        assert.equal((await call('unrestricted', 'PUT', `/v1/webhookRoutes/webhookRoute/${scripted.body.id}`, { filter: { events: ['*'] } })).status, 200);
        assert.equal((await call('restricted', 'PUT', `/v1/webhookRoutes/webhookRoute/${scripted.body.id}`, { enabled: true })).status, 200);
        // and a restricted token may delete a scripted route with its destructive grant
        const other = await create('unrestricted', { filter: undefined, content: { fn: 'return true;' } });
        assert.equal((await call('restricted', 'DELETE', `/v1/webhookRoutes/webhookRoute/${other.body.id}`)).status, 200);
    });

    await t.test('a restricted retarget drops the stored headers unless it sends new ones', async () => {
        const headers = [{ key: 'Authorization', value: 'Bearer old' }];
        const id = (await create('unrestricted', { customHeaders: headers })).body.id;
        const put = (credential, payload) => call(credential, 'PUT', `/v1/webhookRoutes/webhookRoute/${id}`, payload);

        // a change that keeps the target keeps the headers
        assert.equal((await put('restricted', { name: 'renamed' })).status, 200);
        assert.deepEqual((await webhooks.get(id)).customHeaders, headers);

        assert.equal((await put('restricted', { targetUrl: 'https://a.example.net/in' })).status, 200);
        let stored = await webhooks.get(id);
        assert.deepEqual(stored.customHeaders, []);
        assert.equal(stored.restrictedTarget, true);
        assert.equal(stored.updatedBy, TOKEN_B);
        assert.equal(stored.createdBy, TOKEN_A);

        const fresh = [{ key: 'Authorization', value: 'Bearer new' }];
        assert.equal((await put('restricted', { targetUrl: 'https://b.example.net/in', customHeaders: fresh })).status, 200);
        assert.deepEqual((await webhooks.get(id)).customHeaders, fresh);

        // an unrestricted retarget keeps them, and clears the restricted marker
        assert.equal((await put('unrestricted', { targetUrl: 'https://hooks.example.com/again' })).status, 200);
        stored = await webhooks.get(id);
        assert.deepEqual(stored.customHeaders, fresh);
        assert.ok(!stored.restrictedTarget);
    });

    await t.test('a restricted retarget that echoes the masked headers clears them too', async () => {
        const id = (await create('unrestricted', { customHeaders: [{ key: 'Authorization', value: 'Bearer old' }] })).body.id;
        const read = (await call('restricted', 'GET', `/v1/webhookRoutes/webhookRoute/${id}`)).body;
        assert.equal(read.customHeaders[0].value, '******');
        const res = await call('restricted', 'PUT', `/v1/webhookRoutes/webhookRoute/${id}`, {
            targetUrl: 'https://a.example.net/in',
            customHeaders: read.customHeaders
        });
        assert.equal(res.status, 200, JSON.stringify(res.body));
        assert.deepEqual((await webhooks.get(id)).customHeaders, []);
    });

    await t.test('switching on or reshaping a route holds a restricted writer to the stored target', async () => {
        const off = (await create('unrestricted', { targetUrl: 'https://unlisted.example.org/in', enabled: false, account: 'acc1' })).body.id;
        const put = (credential, payload) => call(credential, 'PUT', `/v1/webhookRoutes/webhookRoute/${off}`, payload);
        for (const payload of [{ enabled: true }, { filter: { events: ['*'] } }, { account: 'acc2' }]) {
            const res = await put('restricted', payload);
            assert.equal(res.status, 403, JSON.stringify(payload));
            assert.equal(res.body.code, 'TargetHostNotAllowed');
        }
        // renaming or switching off changes nothing about where it delivers
        assert.equal((await put('restricted', { name: 'renamed', enabled: false })).status, 200);
        // an http target on the allowlist is refused too
        const plain = (await create('unrestricted', { targetUrl: 'http://hooks.example.com/in', enabled: false })).body.id;
        assert.equal((await call('restricted', 'PUT', `/v1/webhookRoutes/webhookRoute/${plain}`, { enabled: true })).body.code, 'TargetHostNotAllowed');
        // the unrestricted token is not limited, and a listed https target passes
        assert.equal((await put('unrestricted', { enabled: true })).status, 200);
        const listed = (await create('unrestricted', { enabled: false })).body.id;
        assert.equal((await call('restricted', 'PUT', `/v1/webhookRoutes/webhookRoute/${listed}`, { enabled: true })).status, 200);
    });

    await t.test('a masked echo keeps the stored secret, another mask is refused', async () => {
        const id = (await create('unrestricted', { targetUrl: 'https://user:pass@hooks.example.com/in', customHeaders: [{ key: 'X-Key', value: 'secret' }] }))
            .body.id;
        const read = (await call('unrestricted', 'GET', `/v1/webhookRoutes/webhookRoute/${id}`)).body;
        assert.equal(
            (
                await call('unrestricted', 'PUT', `/v1/webhookRoutes/webhookRoute/${id}`, {
                    targetUrl: read.targetUrl,
                    customHeaders: read.customHeaders,
                    name: 'x'
                })
            ).status,
            200
        );
        const stored = await webhooks.get(id);
        assert.equal(stored.targetUrl, 'https://user:pass@hooks.example.com/in');
        assert.deepEqual(stored.customHeaders, [{ key: 'X-Key', value: 'secret' }]);

        const res = await call('unrestricted', 'PUT', `/v1/webhookRoutes/webhookRoute/${id}`, { customHeaders: [{ key: 'Other', value: '******' }] });
        assert.equal(res.status, 400);
    });

    await t.test('an account-bound token: own account only, filter forced to it, list and reads held to it', async () => {
        assert.equal((await create('bound', { account: 'acc2' })).body.code, 'AccountMismatch');

        // a filter naming another account disagrees with the binding
        const mismatch = await create('bound', { filter: { events: ['*'], accounts: ['acc2', 'acc1'] } });
        assert.equal(mismatch.status, 400);
        assert.equal(mismatch.body.code, 'FilterAccountMismatch');

        const own = await create('bound', { filter: { events: ['*'], accounts: ['acc1'] } });
        assert.equal(own.status, 200, JSON.stringify(own.body));
        const stored = await webhooks.get(own.body.id);
        assert.equal(stored.account, 'acc1');
        assert.deepEqual(stored.content.filter.accounts, ['acc1']);

        const foreign = (await create('unrestricted', { account: 'acc2' })).body.id;
        const unbound = (await create('unrestricted', {})).body.id;

        const listed = await call('bound', 'GET', '/v1/webhookRoutes');
        assert.deepEqual(
            listed.body.webhooks.map(route => route.id),
            [own.body.id]
        );
        assert.equal((await call('unrestricted', 'GET', '/v1/webhookRoutes')).body.total, 3);

        // the strategy refuses these before the handler; the handler holds the line as well
        for (const id of [foreign, unbound]) {
            assert.equal((await call('bound', 'GET', `/v1/webhookRoutes/webhookRoute/${id}`)).status, 404);
            assert.equal((await call('bound', 'PUT', `/v1/webhookRoutes/webhookRoute/${id}`, { name: 'x' })).status, 404);
            assert.equal((await call('bound', 'DELETE', `/v1/webhookRoutes/webhookRoute/${id}`)).status, 404);
        }

        // the binding can not be removed by the bound token
        assert.equal((await call('bound', 'PUT', `/v1/webhookRoutes/webhookRoute/${own.body.id}`, { account: null })).status, 200);
        assert.equal((await webhooks.get(own.body.id)).account, 'acc1');

        assert.equal((await call('bound', 'DELETE', `/v1/webhookRoutes/webhookRoute/${own.body.id}`)).status, 200);
        assert.equal(await redis.sismember(webhooks.getAccountIndexKey('acc1'), own.body.id), 0);
    });

    await t.test('a restricted template can not present its body as an event of another account', async () => {
        const event = { event: 'messageNew', data: { subject: 'Forged' } };
        const filter = template => ({ filter: { events: ['*'], template } });
        const own = (await create('bound', {})).body.id;
        const refused = [
            { ...event, account: 'acc2' },
            { ...event, Account: 'acc2' },
            { ...event, account: '{{data.subject}}' },
            { ...event, account: '{{account|"acc2"}}' },
            { account: 'acc2' },
            event
        ];
        for (const template of refused) {
            for (const credential of ['bound', 'restricted', 'mcp']) {
                const res = await create(credential, filter(template));
                assert.equal(res.status, 403, `${credential} ${JSON.stringify(template)}`);
                assert.equal(res.body.code, 'TemplateAccountNotAllowed');
            }
            const res = await call('bound', 'PUT', `/v1/webhookRoutes/webhookRoute/${own}`, filter(template));
            assert.equal(res.body.code, 'TemplateAccountNotAllowed');
        }
        for (const template of [{ event: '{{event}}', account: '{{account}}' }, { text: 'New: {{data.subject}}' }]) {
            assert.equal((await create('bound', filter(template))).status, 200);
        }
        assert.equal((await create('unrestricted', filter({ ...event, account: 'acc2' }))).status, 200);
    });

    await t.test('an unknown account is refused', async () => {
        const res = await create('unrestricted', { account: 'no-such-account' });
        assert.equal(res.status, 404);
    });

    await t.test('caps: 50 routes per bound token, 500 for restricted writers together', async () => {
        for (let i = 0; i < 50; i++) {
            assert.equal((await create('bound', { name: `r${i}` })).status, 200);
        }
        assert.equal((await create('bound', {})).body.code, 'RouteLimitReached');
        // another bound token is not affected, and deleting one frees a slot
        assert.equal((await create('bound2', {})).status, 200);
        const one = (await webhooks.listByToken(CREDENTIALS.bound.id))[0];
        await webhooks.del(one.id);
        assert.equal((await create('bound', {})).status, 200);

        const original = webhooks.countOwned;
        t.after(() => {
            webhooks.countOwned = original;
        });
        webhooks.countOwned = async () => ({ byToken: 0, restricted: 500 });
        assert.equal((await create('restricted', {})).body.code, 'RouteLimitReached');
        assert.equal((await create('mcp', {})).body.code, 'RouteLimitReached');
        assert.equal((await create('unrestricted', {})).status, 200, 'unrestricted tokens are not capped');
        webhooks.countOwned = original;

        const counts = await webhooks.countOwned(CREDENTIALS.bound.id);
        assert.equal(counts.byToken, 50);
        assert.equal(counts.restricted, 51);
    });

    await t.test('a bound route queues only its own account, and the worker checks again', async () => {
        await settings.set('webhookRouteTargetHosts', ['hooks.example.com']);
        const id = (await create('bound', { filter: { events: ['messageNew'], fields: ['account', 'data.subject'] } })).body.id;

        await webhooks.pushToQueue('messageNew', { account: 'acc2', event: 'messageNew', path: 'INBOX', data: { subject: 'other' } });
        await webhooks.pushToQueue('messageNew', { account: 'acc1', event: 'messageNew', path: 'INBOX', data: { subject: 'own', text: 'x' } });
        await webhooks.pushToQueue('messageDeleted', { account: 'acc1', event: 'messageDeleted', path: 'INBOX', data: {} });

        const routeJobs = queued.filter(job => job.data._route);
        assert.equal(routeJobs.length, 1);
        assert.equal(routeJobs[0].data.account, 'acc1');
        assert.deepEqual(routeJobs[0].data._route.mapping, { event: 'messageNew', account: 'acc1', data: { subject: 'own' } });

        // a job for another account that reached the worker anyway is skipped there
        const sent = [];
        const processor = createWebhookProcessor({
            redis,
            settings,
            webhooks,
            logger: { trace() {}, debug() {}, info() {}, warn() {}, error() {} },
            metrics() {},
            openAccountField: async () => null,
            getServiceSecret: async () => 'secret',
            fetch: async (url, opts) => {
                sent.push({ url, opts });
                return { ok: true, status: 200, body: null, text: async () => '' };
            },
            dispatcher: null,
            timeout: 1000,
            validateTarget: null
        });
        const job = {
            id: 'j1',
            queue: { name: 'notify' },
            name: 'messageNew',
            data: { account: 'acc2', event: 'messageNew', _route: { id } },
            attemptsMade: 0,
            opts: { attempts: 1 },
            timestamp: Date.now(),
            updateProgress: async () => {},
            log: async () => {}
        };
        await processor(job, 'token');
        assert.equal(sent.length, 0);

        // the same job for the bound account goes out, so the skip above was the binding
        await processor(Object.assign({}, job, { id: 'j2', data: { account: 'acc1', event: 'messageNew', _route: { id } } }), 'token');
        assert.equal(sent.length, 1);
        assert.equal(sent[0].url, 'https://hooks.example.com/in');
        // the target was set by a restricted credential: no redirect is followed, even with the
        // egress policy off (validateTarget null)
        assert.equal(sent[0].opts.redirect, 'manual');

        const openRoute = (await create('unrestricted', { account: 'acc1' })).body.id;
        await processor(Object.assign({}, job, { id: 'j3', data: { account: 'acc1', event: 'messageNew', _route: { id: openRoute } } }), 'token');
        assert.equal(sent.length, 2);
        assert.equal(sent[1].opts.redirect, undefined);
    });

    await t.test('a route outlives the token that created it', async () => {
        const id = (await create('restricted', {})).body.id;
        // there is no token store here at all: the route never looks its creator up to deliver
        await webhooks.pushToQueue('messageNew', { account: 'acc1', event: 'messageNew', path: 'INBOX', data: {} });
        assert.equal(queued.filter(job => job.data._route && job.data._route.id === id).length, 1);
    });

    await t.test('the account index follows a moved binding and the delete', async () => {
        const id = (await create('unrestricted', { account: 'acc1' })).body.id;
        assert.equal(await redis.sismember(webhooks.getAccountIndexKey('acc1'), id), 1);
        assert.equal((await call('unrestricted', 'PUT', `/v1/webhookRoutes/webhookRoute/${id}`, { account: 'acc2' })).status, 200);
        assert.equal(await redis.sismember(webhooks.getAccountIndexKey('acc1'), id), 0);
        assert.equal(await redis.sismember(webhooks.getAccountIndexKey('acc2'), id), 1);
        await webhooks.del(id);
        assert.equal(await redis.sismember(webhooks.getAccountIndexKey('acc2'), id), 0);
        assert.equal(await redis.sismember(webhooks.getTokenIndexKey(TOKEN_A), id), 0);
    });
});
