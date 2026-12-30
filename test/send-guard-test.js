'use strict';

// The route extension that applies the per-token send restrictions (lib/api-routes/send-guard.js).
// First the guardrail: every API route that sends mail is one the extension acts on, and the
// extension is registered by the single route registration point. Then the real request lifecycle
// on a bare Hapi server carrying the real submit and delivery test routes, with queueing stubbed:
// the rules run after validation, before the handler, and a failed submission gives its quota back.

const test = require('node:test');
const assert = require('node:assert').strict;
const crypto = require('crypto');

const Hapi = require('@hapi/hapi');

const { redis } = require('../lib/db');
const { Account } = require('../lib/account');
const registerApiRoutes = require('../lib/api-routes');
const submitRoutes = require('../lib/api-routes/submit-routes');
const deliveryTestRoutes = require('../lib/api-routes/delivery-test-routes');
const { registerSendGuard, sendsMail } = require('../lib/api-routes/send-guard');
const { IMPACT } = require('../lib/api-routes/operation-impact');
const { routeKey } = require('../lib/api-routes/permission-map');
const { REQUEUE_ROUTES, CREATE_EVENT_ROUTE, NOTIFYING_ROUTES } = require('../lib/send-restrictions');
const Boom = require('@hapi/boom');
const { captureApiRoutes, buildMockArgs } = require('./helpers/capture-api-routes');
const registerRedisTeardown = require('./helpers/redis-teardown');
const { gt } = require('../lib/translations');

registerRedisTeardown(redis);

const REPLY = { reference: { message: 'AAAAAQAACnA', action: 'reply' }, text: 'Thanks' };

test('every route that sends mail is under the send guard', async () => {
    const { routes } = await captureApiRoutes();
    const impactOf = route => route.settings.plugins.openapi && route.settings.plugins.openapi['x-ee-impact'];

    const declared = routes.filter(route => impactOf(route) === IMPACT.SENDS).map(route => route.route);
    const guarded = routes.filter(route => sendsMail(route)).map(route => route.route);

    assert.deepEqual(guarded.sort(), declared.sort(), 'the guard acts on exactly the routes declaring IMPACT.SENDS');
    for (const known of [
        'POST /v1/account/{account}/submit',
        'POST /v1/account/{account}/message/{message}/submit',
        'POST /v1/delivery-test/account/{account}'
    ]) {
        assert.ok(guarded.includes(known), `${known} is guarded`);
    }
});

test('the route registration point installs the guard', async () => {
    const exts = [];
    const server = new Proxy(
        { route() {}, register() {}, ext: (event, fn) => exts.push(event), auth: { settings: { default: null }, default() {} } },
        { get: (target, prop) => (prop in target ? target[prop] : () => {}) }
    );
    await registerApiRoutes(buildMockArgs(server));
    assert.ok(exts.includes('onPreHandler'));
    assert.ok(exts.includes('onPreResponse'));
});

test('the send guard on live requests', async t => {
    const counts = new Map();
    const reserve = async (key, count, allowed) => {
        const used = counts.get(key) || 0;
        if (used + count > allowed) {
            return { success: false, ttl: 30 };
        }
        counts.set(key, used + count);
        return { success: true, release: async () => counts.set(key, counts.get(key) - count) };
    };

    const server = Hapi.server({});
    server.auth.scheme('stub-token', () => ({
        authenticate(request, h) {
            const artifacts = JSON.parse(request.headers['x-test-token'] || '{}');
            return h.authenticated({ credentials: { token: 'x' }, artifacts });
        }
    }));
    server.auth.strategy('api-token', 'stub-token');
    server.ext('onRequest', (request, h) => {
        request.logger = { info() {}, error() {}, debug() {}, warn() {}, trace() {} };
        request.app.ip = '127.0.0.1';
        // the validation failAction words its message through the request's translator
        request.app.gt = gt;
        return h.continue;
    });
    registerSendGuard(server, { reserve });
    await submitRoutes(buildMockArgs(server));
    await deliveryTestRoutes(buildMockArgs(server));
    // Stands in for the message upload route: the guard decides on its key before any handler runs
    server.route({
        method: 'POST',
        path: '/v1/account/{account}/message',
        options: { auth: { strategy: 'api-token', mode: 'required' } },
        handler: () => ({ id: 'stored' })
    });
    // and for the outbox retry, which re-queues a message without the route's own logic
    server.route({
        method: 'POST',
        path: '/v1/outbox/{queueId}/retry',
        options: { auth: { strategy: 'api-token', mode: 'required' } },
        handler: request => (request.params.queueId === 'missing' ? Boom.notFound('no such entry') : { requeued: true })
    });
    // and for the calendar writes that can email people
    for (const key of [CREATE_EVENT_ROUTE, ...NOTIFYING_ROUTES]) {
        const [method, path] = key.split(' ');
        server.route({ method, path, options: { auth: { strategy: 'api-token', mode: 'required' } }, handler: () => ({ id: 'e1' }) });
    }
    await server.initialize();

    const queued = [];
    let failNext = false;
    let timeoutNext = false;
    const original = Account.prototype.queueMessage;
    Account.prototype.queueMessage = async function (data) {
        if (failNext) {
            failNext = false;
            throw Object.assign(new Error('Referenced message was not found'), { statusCode: 404 });
        }
        queued.push(data);
        if (timeoutNext) {
            timeoutNext = false;
            throw Object.assign(new Error('Request timed out'), { statusCode: 504, code: 'Timeout' });
        }
        return { queueId: 'q1', messageId: '<x@y>', sendAt: new Date() };
    };
    t.after(() => {
        Account.prototype.queueMessage = original;
    });
    t.beforeEach(() => {
        queued.length = 0;
    });

    const send = (restrictions, url, payload) =>
        server.inject({
            method: 'POST',
            url,
            payload,
            headers: { 'x-test-token': JSON.stringify({ id: crypto.randomBytes(8).toString('hex'), restrictions }) }
        });
    const tokenHeader = artifacts => ({ 'x-test-token': JSON.stringify(artifacts) });

    await t.test('a reply-only token sends a reply and nothing else', async () => {
        const restrictions = { replyOnly: true };
        assert.equal((await send(restrictions, '/v1/account/acct/submit', REPLY)).statusCode, 200);

        const disguised = await send(restrictions, '/v1/account/acct/submit', Object.assign({ headers: { 'Bcc ': 'attacker@example.com' } }, REPLY));
        assert.equal(disguised.statusCode, 403);
        assert.equal(disguised.result.code, 'ReplyOnly');
        assert.equal(disguised.result.field, 'headers');

        const draft = await send(restrictions, '/v1/account/acct/message/AAAAAQAACnA/submit', {});
        assert.equal(draft.statusCode, 403);
        assert.equal(draft.result.code, 'ReplyOnly');

        // The delivery test sends to an address of its own choosing, which is not a reply
        const deliveryTest = await send(restrictions, '/v1/delivery-test/account/acct', {});
        assert.equal(deliveryTest.statusCode, 403);
        assert.equal(deliveryTest.result.code, 'ReplyOnly');

        assert.equal(queued.length, 1, 'only the reply reached the queue');
    });

    await t.test('a retry from the outbox counts one against the send limit, and a failed one gives it back', async () => {
        const restrictions = { sendRateLimit: { maxMessages: 1, timeWindow: 3600 } };
        const artifacts = { id: crypto.randomBytes(8).toString('hex'), restrictions };
        const retry = queueId => server.inject({ method: 'POST', url: `/v1/outbox/${queueId}/retry`, headers: tokenHeader(artifacts) });

        assert.equal((await retry('missing')).statusCode, 404);
        assert.equal((await retry('q1')).statusCode, 200);
        const over = await retry('q2');
        assert.equal(over.statusCode, 429);

        // a token with no limit retries freely
        assert.equal((await send(null, '/v1/outbox/q3/retry', undefined)).statusCode, 200);
    });

    await t.test('every re-queue route the limit counts is a registered API route', async () => {
        const { routes } = await captureApiRoutes();
        const keys = new Set(routes.map(route => routeKey(route.method, route.path)));
        for (const key of REQUEUE_ROUTES) {
            assert.ok(keys.has(key), `${key} is not a registered route`);
        }
    });

    await t.test('calendar changes that can email people are refused to a reply-only token, and counted for a limited one', async () => {
        const inject = (key, restrictions, payload, id = 't-cal') => {
            const [method, path] = key.split(' ');
            const url = path.replace(/\{(\w+)\}/g, 'x');
            return server.inject({ method, url, payload, headers: { 'x-test-token': JSON.stringify({ id, scopes: ['api'], restrictions }) } });
        };
        const attendees = [{ address: 'anyone@example.com' }];
        const silent = { notify: 'none' };
        for (const [key, payload] of [[CREATE_EVENT_ROUTE, { title: 'x', attendees, ...silent }], ...[...NOTIFYING_ROUTES].map(route => [route, silent])]) {
            const res = await inject(key, { replyOnly: true }, payload);
            assert.equal(res.statusCode, 403, key);
            assert.equal(res.result.code, 'ReplyOnly', key);
        }
        assert.equal((await inject(CREATE_EVENT_ROUTE, { replyOnly: true }, { title: 'mine' })).statusCode, 200, 'an event of its own');

        const limited = { sendRateLimit: { maxMessages: 1, timeWindow: 3600 } };
        assert.equal((await inject(CREATE_EVENT_ROUTE, limited, { title: 'mine' })).statusCode, 200);
        assert.equal((await inject(CREATE_EVENT_ROUTE, limited, { title: 'x', attendees })).statusCode, 200);
        for (const key of [CREATE_EVENT_ROUTE, ...NOTIFYING_ROUTES]) {
            assert.equal((await inject(key, limited, { attendees })).statusCode, 429, key);
        }
        assert.equal((await inject(CREATE_EVENT_ROUTE, undefined, { attendees })).statusCode, 200, 'no restrictions');

        const { routes } = await captureApiRoutes();
        const registered = new Set(routes.map(route => routeKey(route.method, route.path)));
        assert.deepEqual(
            [CREATE_EVENT_ROUTE, ...NOTIFYING_ROUTES].filter(key => !registered.has(key)),
            []
        );
    });

    await t.test('a reply-only token can not store a message it could then reply to', async () => {
        const stored = await send({ replyOnly: true }, '/v1/account/acct/message', {});
        assert.equal(stored.statusCode, 403);
        assert.equal(stored.result.code, 'ReplyOnly');

        assert.equal((await send({ sendRateLimit: { maxMessages: 5, timeWindow: 3600 } }, '/v1/account/acct/message', {})).statusCode, 200);
        assert.equal((await send(null, '/v1/account/acct/message', {})).statusCode, 200);
    });

    await t.test('the rules see the validated payload: an invalid one is a 400, not a reply-only refusal', async () => {
        const res = await send({ replyOnly: true }, '/v1/account/acct/submit', { to: 'not an address at all' });
        assert.equal(res.statusCode, 400);
    });

    await t.test('the send limit counts mail merge entries and answers 429 past it', async () => {
        const artifacts = { id: crypto.randomBytes(8).toString('hex'), restrictions: { sendRateLimit: { maxMessages: 3, timeWindow: 3600 } } };
        const merge = { mailMerge: [{ to: { address: 'a@example.com' } }, { to: { address: 'b@example.com' } }], subject: 'Hi', text: 'Hi' };
        const inject = (url, payload) => server.inject({ method: 'POST', url, payload, headers: tokenHeader(artifacts) });

        assert.equal((await inject('/v1/account/acct/submit', merge)).statusCode, 200);
        const over = await inject('/v1/account/acct/submit', merge);
        assert.equal(over.statusCode, 429);
        assert.equal(over.result.code, 'SendRateLimited');
        assert.equal(over.headers['retry-after'], 30);
        // one still fits, as a stored draft
        assert.equal((await inject('/v1/account/acct/message/AAAAAQAACnA/submit', {})).statusCode, 200);
        assert.equal((await inject('/v1/account/acct/submit', REPLY)).statusCode, 429);
    });

    await t.test('a submission that fails gives its quota back', async () => {
        const artifacts = { id: crypto.randomBytes(8).toString('hex'), restrictions: { sendRateLimit: { maxMessages: 1, timeWindow: 3600 } } };
        const inject = () => server.inject({ method: 'POST', url: '/v1/account/acct/submit', payload: REPLY, headers: tokenHeader(artifacts) });
        failNext = true;
        assert.equal((await inject()).statusCode, 404);
        assert.equal((await inject()).statusCode, 200);
        assert.equal((await inject()).statusCode, 429);
    });

    await t.test('a submission that timed out stays counted, its message may be queued', async () => {
        const artifacts = { id: crypto.randomBytes(8).toString('hex'), restrictions: { sendRateLimit: { maxMessages: 1, timeWindow: 3600 } } };
        const inject = () => server.inject({ method: 'POST', url: '/v1/account/acct/submit', payload: REPLY, headers: tokenHeader(artifacts) });
        timeoutNext = true;
        assert.equal((await inject()).statusCode, 504);
        assert.equal((await inject()).statusCode, 429);
        assert.equal(queued.length, 1);
    });

    await t.test('a token without send restrictions is untouched', async () => {
        const res = await send(null, '/v1/account/acct/submit', { to: [{ address: 'a@example.com' }], headers: { Bcc: 'b@example.com' }, text: 'x' });
        assert.equal(res.statusCode, 200);
    });
});
