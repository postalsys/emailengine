'use strict';

// Starting a trial (lib/license-trial.js) and POST /v1/license/trial, against a local stand-in for the
// license server: what it is asked, and what a client is told when there is no trial to be had.

const http = require('node:http');
const test = require('node:test');
const assert = require('node:assert').strict;

// Own key prefix, set before any module reads it, so parallel suites never see these settings
process.env.EENGINE_REDIS_PREFIX = 'test_license_trial';

const { redis } = require('../lib/db');
const { REDIS_PREFIX } = require('../lib/consts');
const settings = require('../lib/settings');
const licenseRoutes = require('../lib/api-routes/license-routes');
const { requestTrial } = require('../lib/license-trial');
const { licensePreconditionApplies, LICENSE_REQUIRED_MESSAGE } = require('../lib/license-precondition');
const registerRedisTeardown = require('./helpers/redis-teardown');
const { createRouteTestServer } = require('./helpers/route-test-server');

const SETTINGS_KEY = `${REDIS_PREFIX}settings`;
registerRedisTeardown(redis, () => redis.del(SETTINGS_KEY));

const CONTENT = Buffer.from('a license');

test('starting a trial', async t => {
    let answer;
    let requests;
    const licenseServer = http.createServer((req, res) => {
        let body = '';
        req.on('data', chunk => (body += chunk));
        req.on('end', () => {
            requests.push({ url: req.url, body: JSON.parse(body) });
            res.writeHead(answer.status, { 'Content-Type': 'application/json' });
            res.end(answer.raw || JSON.stringify(answer.body));
        });
    });
    await new Promise(resolve => licenseServer.listen(0, '127.0.0.1', resolve));
    const address = `http://127.0.0.1:${licenseServer.address().port}`;

    let licenseInfo;
    let registered;
    const call = async message => {
        if (message.cmd === 'license') {
            return licenseInfo;
        }
        assert.equal(message.cmd, 'updateLicense');
        registered.push(message.license);
        return registered.accepted ? { active: true, type: 'EmailEngine License', details: { trial: true } } : false;
    };
    const server = await createRouteTestServer(async routeServer => licenseRoutes({ server: routeServer, call, CORS_CONFIG: false }));
    const start = async () => {
        const res = await server.inject({ method: 'POST', url: '/v1/license/trial', headers: { host: 'mail.example.com:3000' } });
        return { status: res.statusCode, body: res.result };
    };

    t.beforeEach(async () => {
        process.env.EENGINE_LICENSE_SERVER_URL = address;
        answer = { status: 200, body: { content: CONTENT.toString('base64url') } };
        requests = [];
        registered = Object.assign([], { accepted: true });
        licenseInfo = { active: false, details: false, type: 'LICENSE_EMAILENGINE' };
        await redis.del(SETTINGS_KEY);
    });
    t.after(async () => {
        delete process.env.EENGINE_LICENSE_SERVER_URL;
        await server.stop();
        licenseServer.closeAllConnections();
        licenseServer.close();
    });

    await t.test('registers the trial, for the address of the request when no Service URL is set', async () => {
        const { status, body } = await start();
        assert.equal(status, 200);
        assert.equal(body.active, true);
        assert.equal(requests.length, 1);
        assert.equal(requests[0].url, '/licenses/trial');
        assert.equal(requests[0].body.url, 'http://mail.example.com:3000');
        assert.deepEqual([...registered], [`-----BEGIN LICENSE-----\n${CONTENT.toString('base64')}\n-----END LICENSE-----`]);
    });

    await t.test('prefers the Service URL', async () => {
        await settings.set('serviceUrl', 'https://ee.example.com');
        assert.equal((await start()).status, 200);
        assert.equal(requests[0].body.url, 'https://ee.example.com');
    });

    await t.test('leaves an active license alone', async () => {
        licenseInfo = { active: true, details: { trial: false } };
        const { status, body } = await start();
        assert.deepEqual([status, body.code], [409, 'LicenseActive']);
        assert.equal(requests.length, 0, 'no trial is issued for nothing');
    });

    await t.test('is for an instance that has had no license', async () => {
        await redis.hset(SETTINGS_KEY, 'tract', JSON.stringify({ key: 'abc', expires: '2026-01-01T00:00:00.000Z' }));
        const { status, body } = await start();
        assert.deepEqual([status, body.code], [409, 'TrialNotAvailable']);
        assert.equal(requests.length, 0);
    });

    await t.test('passes on why the license server refused', async () => {
        answer = { status: 400, body: { error: 'Too many trial licenses provisioned for this EmailEngine server' } };
        const { status, body } = await start();
        assert.deepEqual([status, body.code, body.message], [403, 'TrialRefused', answer.body.error]);
        assert.equal(registered.length, 0);
    });

    for (const [name, unusable] of [
        ['a page in place of an answer', { status: 200, raw: '<html>' }],
        ['an answer without a license', { status: 200, body: {} }]
    ]) {
        await t.test(`does not register ${name}`, async () => {
            answer = unusable;
            const { status, body } = await start();
            assert.deepEqual([status, body.code], [503, 'LicenseServerUnavailable']);
            assert.equal(registered.length, 0);
        });
    }

    await t.test('says so when the license can not be registered', async () => {
        registered.accepted = false;
        // a 5xx body hides the message, as everywhere in the API
        const { status, body } = await start();
        assert.deepEqual([status, body.code], [500, 'TrialActivationFailed']);
    });

    await t.test('requestTrial() names the missing Service URL without asking the license server', async () => {
        for (const serviceUrl of [undefined, null, '']) {
            await assert.rejects(requestTrial({ serviceUrl }), { code: 'MissingServiceURLSetup', message: /Service URL/ });
        }
        assert.equal(requests.length, 0);
    });

    await t.test('is open without a license, and the refusal of every other route names it', () => {
        const route = server.table().find(entry => entry.path === '/v1/license/trial');
        assert.equal(licensePreconditionApplies(route.settings), false);
        assert.match(LICENSE_REQUIRED_MESSAGE, /POST \/v1\/license\/trial/);
    });
});
