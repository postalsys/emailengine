'use strict';

// What an API server that just started lets through: the license check and the sign-in of the admin
// interface are both decided before the first request. workers/api.js boots on load, so it runs in a
// worker thread, with its own key prefix and port.

const PREFIX = `ee-api-startup-${process.pid}`;
// Below the ports the system gives to outgoing connections (32768 and up on Linux), one of which may be this one
const PORT = 20000 + (process.pid % 12000);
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
const iron = require('@hapi/iron');
const { deriveCookiePassword } = require('../lib/session-default');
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

    // The state cookie of the SSO flow goes to anybody who asks, and used to open as a session
    await t.test('accepts no other sealed cookie as the session', async () => {
        const login = await get('/admin/login/oidc');
        const state = login.headers.getSetCookie().find(cookie => cookie.startsWith('bell-'));
        assert.ok(state, 'the sign-in sets its state cookie');
        const cookiePassword = await settings.get('cookiePassword');
        const seal = (data, password = cookiePassword) => iron.seal(data, password, iron.defaults);
        const session = { provider: 'oidc', sid: 'sid1', profile: { id: 'u1', username: 'ann' }, passwordVersion: 0, issuedAt: Date.now() };
        const values = {
            state: state.split(';')[0].split('=').slice(1).join('='),
            'no provider': await seal({ sid: 'sid1', id: 'x', exp: Date.now() + 60000 }),
            'local user': await seal({ sid: 'sid1', user: 'admin', passwordVersion: 0, issuedAt: Date.now() }),
            'provider that is not configured': await seal({ ...session, provider: 'okta' }),
            expired: await seal({ ...session, issuedAt: Date.now() - 31 * 24 * 3600 * 1000 }),
            'key of another cookie': await seal(session, deriveCookiePassword(cookiePassword, 'dbsc'))
        };
        for (const [name, value] of Object.entries(values)) {
            assert.equal((await get('/admin/tokens', { cookie: `ee=${value}` })).status, 302, name);
        }
        const cookie = `ee=${await seal(session)}`;
        // the dashboard itself asks the main thread, which this test does not run
        assert.equal((await get('/admin/tokens', { cookie })).status, 200, 'a session from the provider');

        // ended by its own version, as there is no password to carry one
        await settings.set('adminSessionVersion', Date.now());
        assert.equal((await get('/admin/tokens', { cookie })).status, 302);
        await settings.clear('adminSessionVersion');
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
