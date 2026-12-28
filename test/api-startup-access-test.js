'use strict';

// What an API server that just started lets through: the license check and the sign-in of the admin
// interface are both decided before the first request. workers/api.js boots on load, so it runs in a
// worker thread, with its own key prefix and port.

const PREFIX = `ee-api-startup-${process.pid}`;
const PORT = 20000 + (process.pid % 20000);
process.env.EENGINE_REDIS_PREFIX = PREFIX;
process.env.EENGINE_PORT = String(PORT);
// SSO as the only way in: a provider that can not be reached, and no admin password
process.env.OIDC_ISSUER = 'http://127.0.0.1:1/realm';
process.env.OIDC_CLIENT_ID = 'client';
process.env.OIDC_CLIENT_SECRET = 'secret';
// config/test.toml puts the license check off for the tiers that run without a license
process.env.APPCONF_service_deferLicenseCheck = 'false';

const test = require('node:test');
const assert = require('node:assert').strict;

const { redis } = require('../lib/db');
const settings = require('../lib/settings');
const tokens = require('../lib/tokens');
const { startWorker } = require('./helpers/worker-rpc');
const registerRedisTeardown = require('./helpers/redis-teardown');

registerRedisTeardown(redis, async () => {
    const keys = await redis.keys(`${PREFIX}*`);
    if (keys.length) {
        await redis.del(keys);
    }
});

test('an API server that just started', async t => {
    // the main thread creates it before it starts the workers
    await settings.set('cookiePassword', 'c'.repeat(64));
    const { worker, ready } = startWorker('api.js');
    t.after(() => worker.terminate());
    await ready;
    const base = `http://127.0.0.1:${PORT}`;
    const get = (path, headers) => fetch(base + path, { headers, redirect: 'manual' });

    await t.test('refuses API requests without a license from the first one', async () => {
        const token = await tokens.provision({ description: 'startup test', scopes: ['*'] });
        const res = await get('/v1/accounts', { authorization: `Bearer ${token}` });
        const body = await res.json();
        assert.equal(res.status, 403, JSON.stringify(body));
        assert.equal(body.code, 'LicenseRequired');
    });

    await t.test('asks for a sign-in when SSO is configured, with no admin password set', async () => {
        const res = await get('/admin');
        assert.equal(res.status, 302);
        assert.match(res.headers.get('location'), /^\/admin\/login/);
    });

    await t.test('the login page offers no form that could not work, and says what to do', async () => {
        const page = await (await get('/admin/login')).text();
        assert.doesNotMatch(page, /name="password"/);
        assert.match(page, /emailengine password/);
    });

    await t.test('an unknown API path is a JSON 404, not a redirect to the login page', async () => {
        const res = await get('/v1/nope');
        assert.equal(res.status, 404);
        assert.equal((await res.json()).message, 'Requested API endpoint not found');
    });
});
