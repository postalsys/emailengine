'use strict';

// lib/csrf.js: a request to a route that opts out of the CSRF check must not replace the crumb
// the browser holds. It did, and the device-bound session refresh (a crumb-less route the browser
// calls on its own) then broke whichever admin form was open: the MCP consent page refused an
// approval with a 403 that a retry cured.

const test = require('node:test');
const assert = require('node:assert').strict;
const Hapi = require('@hapi/hapi');

const { registerCsrfProtection, skipsCrumb } = require('../lib/csrf');

async function startServer() {
    const server = Hapi.server();
    await registerCsrfProtection(server, false);
    server.route([
        { method: 'GET', path: '/page', handler: (request, h) => h.response(request.plugins.crumb) },
        { method: 'POST', path: '/form', handler: () => 'saved' },
        { method: 'POST', path: '/refresh', options: { plugins: { crumb: false } }, handler: () => 'refreshed' },
        { method: 'POST', path: '/v1/thing', options: { tags: ['api'] }, handler: () => 'done' }
    ]);
    await server.initialize();
    return server;
}

const crumbCookies = res => [].concat(res.headers['set-cookie'] || []).filter(cookie => cookie.startsWith('crumb='));

test('a route without the check leaves the crumb of an open form alone', async t => {
    const server = await startServer();
    t.after(() => server.stop());

    const page = await server.inject({ method: 'GET', url: '/page' });
    const crumb = page.result;
    assert.ok(crumb);
    assert.strictEqual(crumbCookies(page).length, 1);
    const cookie = `crumb=${crumb}`;

    // the browser's own refresh request, between the form being shown and being submitted
    const refresh = await server.inject({ method: 'POST', url: '/refresh', headers: { cookie } });
    assert.strictEqual(refresh.statusCode, 200);
    assert.deepStrictEqual(crumbCookies(refresh), [], 'no new crumb replaces the one the form carries');

    const submit = await server.inject({ method: 'POST', url: '/form', headers: { cookie }, payload: { crumb } });
    assert.strictEqual(submit.statusCode, 200);
    assert.strictEqual(submit.result, 'saved');
});

test('the check itself is unchanged', async t => {
    const server = await startServer();
    t.after(() => server.stop());

    const crumb = (await server.inject({ method: 'GET', url: '/page' })).result;
    const cookie = `crumb=${crumb}`;

    // a wrong or missing token is refused, with or without the cookie
    for (const request of [{ headers: { cookie }, payload: { crumb: 'not-the-crumb' } }, { headers: { cookie }, payload: {} }, { payload: { crumb } }]) {
        assert.strictEqual((await server.inject({ method: 'POST', url: '/form', ...request })).statusCode, 403);
    }

    // a browser without a crumb still gets one, from a page and from a crumb-less route alike
    assert.strictEqual(crumbCookies(await server.inject({ method: 'POST', url: '/refresh' })).length, 1);
    // an empty or repeated cookie is not taken for a held crumb
    assert.strictEqual(crumbCookies(await server.inject({ method: 'POST', url: '/refresh', headers: { cookie: 'crumb=' } })).length, 1);

    // a page keeps answering with the crumb the browser holds
    const again = await server.inject({ method: 'GET', url: '/page', headers: { cookie } });
    assert.strictEqual(again.result, crumb);
    assert.deepStrictEqual(crumbCookies(again), []);
});

test('machine routes are skipped unless they also take the session cookie', () => {
    const route = (tags, auth) => ({ route: { settings: { tags, auth } } });
    assert.strictEqual(skipsCrumb(route(['api'], { strategies: ['api-token'] })), true);
    assert.strictEqual(skipsCrumb(route(['external'], false)), true);
    assert.strictEqual(skipsCrumb(route(['api'], { strategies: ['api-token', 'session'] })), false);
    assert.strictEqual(skipsCrumb(route([], { strategies: ['session'] })), false);
    assert.strictEqual(skipsCrumb({}), false);
});
