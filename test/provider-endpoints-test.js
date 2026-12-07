'use strict';

// lib/provider-endpoints.js: EENGINE_GOOGLE_API_URL, EENGINE_MICROSOFT_LOGIN_URL and EENGINE_MICROSOFT_GRAPH_URL move
// the Google and Microsoft API hosts to another origin (an emulator in the conformance suite). The dispatchers of
// lib/tools.js read the variables when the module loads, so the wiring is checked in a child process of its own.

const test = require('node:test');
const assert = require('node:assert').strict;
const http = require('node:http');
const { spawn } = require('node:child_process');
const path = require('node:path');

const { loadProviderOverrides, providerUrl } = require('../lib/provider-endpoints');

const env = values => name => values[name];

test('each variable moves every host of its group, and nothing is moved without one', () => {
    assert.equal(loadProviderOverrides(env({})).size, 0);
    assert.equal(loadProviderOverrides(env({}))('https://gmail.googleapis.com'), undefined);

    const overrides = loadProviderOverrides(env({ EENGINE_GOOGLE_API_URL: 'http://127.0.0.1:9999/', EENGINE_MICROSOFT_LOGIN_URL: 'https://login.test' }));
    for (const host of [
        'accounts.google.com',
        'oauth2.googleapis.com',
        'www.googleapis.com',
        'gmail.googleapis.com',
        'pubsub.googleapis.com',
        'sts.googleapis.com',
        'sts.europe-west1.rep.googleapis.com'
    ]) {
        assert.equal(overrides(`https://${host}`), 'http://127.0.0.1:9999', host);
    }
    assert.equal(overrides('https://login.microsoftonline.us'), 'https://login.test');
    assert.equal(overrides('https://graph.microsoft.com'), undefined, 'Graph has its own variable');
    // only the provider itself: not a look-alike host, plain http or another port
    for (const other of ['https://googleapis.com.evil.test', 'https://notgoogleapis.com', 'http://gmail.googleapis.com', 'https://gmail.googleapis.com:8443']) {
        assert.equal(overrides(other), undefined, other);
    }
});

test('a value that is not an http(s) origin stops the start', () => {
    const load = value => () => loadProviderOverrides(env({ EENGINE_MICROSOFT_GRAPH_URL: value }));
    assert.throws(load('ftp://graph.test'), /EENGINE_MICROSOFT_GRAPH_URL must be an http:\/\/ or https:\/\/ URL/);
    assert.throws(load('https://graph.test/v1.0'), /leave out the path/);
    assert.throws(load('https://user:pass@graph.test'), /can not carry a user name or password/);
    assert.throws(load('https://graph.test/?a=1'), /leave out the query/);
    assert.throws(load('not a url'), /is not a URL/);
});

test('a consent page URL is moved with its path and query, any other URL is left alone', () => {
    const overrides = loadProviderOverrides(env({ EENGINE_GOOGLE_API_URL: 'http://127.0.0.1:9999' }));
    assert.equal(
        providerUrl('https://accounts.google.com/o/oauth2/v2/auth?client_id=a&scope=b', overrides),
        'http://127.0.0.1:9999/o/oauth2/v2/auth?client_id=a&scope=b'
    );
    assert.equal(
        providerUrl('https://login.microsoftonline.com/common/oauth2/v2.0/authorize', overrides),
        'https://login.microsoftonline.com/common/oauth2/v2.0/authorize'
    );
    assert.equal(providerUrl('https://accounts.google.com/x', loadProviderOverrides(env({}))), 'https://accounts.google.com/x');
});

const CHILD = `
const { fetch } = require('undici');
const { httpAgent } = require(${JSON.stringify(path.join(__dirname, '..', 'lib', 'tools.js'))});
const routed = httpAgent.forRoute({ localAddress: '127.0.0.1' });
(async () => {
    const out = [];
    for (const [url, dispatcher] of [
        ['https://gmail.googleapis.com/gmail/v1/users/me/profile', httpAgent.fetch],
        ['https://oauth2.googleapis.com/token', httpAgent.retry],
        ['https://graph.microsoft.com/v1.0/me?$select=id', routed.fetch]
    ]) {
        const res = await fetch(url, { method: 'POST', body: 'x', dispatcher });
        out.push(await res.text());
    }
    process.stdout.write(JSON.stringify(out) + '\\n');
})().catch(err => {
    process.stdout.write(JSON.stringify({ error: String(err && err.stack) }) + '\\n');
});
`;

test('the shared and per-route dispatchers send a moved request to the replacement origin', async t => {
    const server = http.createServer((req, res) => res.end(`${req.headers.host} ${req.method} ${req.url}`));
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    t.after(() => server.close());
    const origin = `http://127.0.0.1:${server.address().port}`;

    // lib/tools.js keeps handles open for the life of a worker, so the child answers with one line and is stopped
    const child = spawn(process.execPath, ['-e', CHILD], {
        env: Object.assign({}, process.env, { EENGINE_GOOGLE_API_URL: origin, EENGINE_MICROSOFT_GRAPH_URL: origin })
    });
    t.after(() => child.kill());
    const stdout = await new Promise((resolve, reject) => {
        let out = '';
        let err = '';
        child.stdout.on('data', chunk => {
            out += chunk;
            if (out.includes('\n')) {
                resolve(out);
            }
        });
        child.stderr.on('data', chunk => (err += chunk));
        child.on('close', code => reject(new Error(`the child ended (${code}) without an answer:\n${err}`)));
    });
    const host = new URL(origin).host;
    assert.deepEqual(JSON.parse(stdout), [`${host} POST /gmail/v1/users/me/profile`, `${host} POST /token`, `${host} POST /v1.0/me?$select=id`]);
});
