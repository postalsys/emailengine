'use strict';

// The fetch of CalDAV and CardDAV requests (lib/pim/dav-fetch.js): the login is sent only after a
// 401 that offers its scheme, only to the origin that asked, and over https unless the operator
// configured that http server.

const test = require('node:test');
const assert = require('node:assert').strict;

const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const exitWhenStandalone = require('./helpers/exit-standalone');
const { challengeFetch, offersScheme } = require('../lib/pim/dav-fetch');

registerRedisTeardown(redis);
exitWhenStandalone();

function server(respond) {
    const seen = [];
    const fetch = async (url, init) => {
        seen.push({ url, authorization: init.headers.Authorization || null });
        const out = respond(url, init) || {};
        const res = new Response('', { status: out.status || 207, headers: out.headers || {} });
        Object.defineProperty(res, 'url', { value: out.url || url });
        return res;
    };
    return { seen, fetch };
}

const challenge = { status: 401, headers: { 'www-authenticate': 'Basic realm="dav"' } };
const login = 'Basic YW5uOnNlY3JldA==';
const init = { method: 'PROPFIND', headers: { Authorization: login } };

test('the login goes only where a server asks for it', async () => {
    const asks = server((url, opts) => (opts.headers.Authorization ? { status: 207 } : challenge));
    const fetch = challengeFetch(asks.fetch);
    assert.equal((await fetch('https://dav.example.com/', init)).status, 207);
    assert.deepEqual(
        asks.seen.map(entry => entry.authorization),
        [null, login]
    );
    // the origin asked once, so later requests carry the login at once
    await fetch('https://dav.example.com/cal/', init);
    assert.equal(asks.seen[2].authorization, login);

    const silent = server(() => ({ status: 200 }));
    await challengeFetch(silent.fetch)('https://www.example.com/.well-known/caldav', init);
    assert.deepEqual(
        silent.seen.map(entry => entry.authorization),
        [null],
        'a website answering without a challenge never sees the login'
    );
});

test('not over http, not to another scheme, not after a redirect', async () => {
    const http = server(() => challenge);
    assert.equal((await challengeFetch(http.fetch)('http://dav.example.com/', init)).status, 401);
    assert.deepEqual(
        http.seen.map(entry => entry.authorization),
        [null]
    );

    const configured = server((url, opts) => (opts.headers.Authorization ? { status: 207 } : challenge));
    await challengeFetch(configured.fetch, { insecureOrigins: ['http://127.0.0.1:5232'] })('http://127.0.0.1:5232/', init);
    assert.equal(configured.seen[1].authorization, login, 'an http server the operator configured');

    const bearerOnly = server(() => ({ status: 401, headers: { 'www-authenticate': 'Bearer realm="x"' } }));
    await challengeFetch(bearerOnly.fetch)('https://dav.example.com/', init);
    assert.equal(bearerOnly.seen.length, 1, 'a challenge for another scheme');

    const redirected = server(() => Object.assign({ url: 'https://elsewhere.example/dav/' }, challenge));
    await challengeFetch(redirected.fetch)('https://dav.example.com/', init);
    assert.equal(redirected.seen.length, 1, 'a challenge from where a redirect led is not answered here');
});

test('offersScheme()', () => {
    assert.ok(offersScheme('Basic realm="x"', 'Basic abc'));
    assert.ok(offersScheme('Negotiate, Basic realm="x"', 'Basic abc'));
    assert.ok(!offersScheme('Negotiate', 'Basic abc'));
    assert.ok(!offersScheme(null, 'Basic abc'));
});
