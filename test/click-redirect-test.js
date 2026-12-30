'use strict';

// The click tracking redirect: a tracked link with characters outside of ASCII used to answer 500,
// because Node refuses them in a Location header.

const test = require('node:test');
const assert = require('node:assert').strict;
const Hapi = require('@hapi/hapi');

process.env.EENGINE_REDIS_PREFIX = 'test_click_redirect';

const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const { registerCoreRoutes } = require('../lib/core-routes');
const settings = require('../lib/settings');
const { getServiceSecret, signServiceData, SIGNING_PURPOSE } = require('../lib/tools');

registerRedisTeardown(redis, () => settings.clear('serviceSecret'));

test('a tracked link with characters outside of ASCII redirects', async t => {
    const server = Hapi.server({ port: 0, debug: false });
    server.ext('onRequest', (request, h) => {
        request.app.ip = '203.0.113.5';
        request.logger = { debug() {}, error() {}, warn() {}, info() {}, trace() {} };
        return h.continue;
    });
    // the tracking routes only: the static file routes need plugins this server has not
    const target = { route: config => [].concat(config).forEach(entry => entry.path === '/redirect' && server.route(entry)), app: {} };
    registerCoreRoutes({ server: target, call: async () => {}, sendWebhook: async () => {}, healthChecks: {}, handleOAuthCallback: async () => {} });

    const secret = await getServiceSecret();
    const cases = {
        'https://example.com/caf\u00e9?q=\u4f60': 'https://example.com/caf%C3%A9?q=%E4%BD%A0',
        'https://b\u00fccher.example/x': 'https://xn--bcher-kva.example/x',
        'https://example.com/a%20b?c=d#e': 'https://example.com/a%20b?c=d#e',
        '/relative/caf\u00e9': '/relative/caf%C3%A9'
    };
    for (const [url, expected] of Object.entries(cases)) {
        await t.test(expected, async () => {
            const data = JSON.stringify({ act: 'click', url, acc: 'a', msg: '<m@example.com>' });
            const sig = signServiceData(secret, data, SIGNING_PURPOSE.TRACKING);
            const res = await server.inject(`/redirect?data=${Buffer.from(data).toString('base64url')}&sig=${sig}`);
            assert.equal(res.statusCode, 302, res.payload);
            assert.equal(res.headers.location, expected);
        });
    }
});
