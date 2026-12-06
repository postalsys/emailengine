'use strict';

// The code-free AI pre-processing filter through POST /v1/settings, on a bare Hapi server with the
// real route, schema and settings: what it stores, that an empty filter is stored as none, and that
// a request may not set it together with the deprecated script it replaces.

const test = require('node:test');
const assert = require('node:assert').strict;

const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const { createRouteTestServer } = require('./helpers/route-test-server');
const settings = require('../lib/settings');
const settingsRoutes = require('../lib/api-routes/settings-routes');

const KEYS = ['openAiPreProcessingFilter', 'openAiPreProcessingFn'];
registerRedisTeardown(redis, () => Promise.all(KEYS.map(key => settings.set(key, null))));

let server;

const NARROWED = { permissions: { grants: [{ action: 'write', group: 'settings' }] } };
const post = (payload, tokenData = {}) =>
    server.inject({ method: 'POST', url: '/v1/settings', payload, headers: { 'x-test-token': JSON.stringify(tokenData) } });

test('openAiPreProcessingFilter', async t => {
    t.before(async () => {
        server = await createRouteTestServer(
            routeServer => settingsRoutes({ server: routeServer, call: async () => ({}), notify: () => {}, CORS_CONFIG: false }),
            {
                authenticate(request, h) {
                    return h.authenticated({ credentials: { token: 'test' }, artifacts: JSON.parse(request.headers['x-test-token'] || '{}') });
                }
            }
        );
    });

    await t.test('is stored normalized', async () => {
        const res = await post({
            openAiPreProcessingFilter: {
                accounts: [],
                paths: ['\\Inbox'],
                conditions: [{ field: 'data.subject', op: 'contains', values: ['Invoice'], caseSensitive: false }]
            }
        });
        assert.equal(res.statusCode, 200);
        assert.deepEqual(await settings.get('openAiPreProcessingFilter'), {
            paths: ['\\Inbox'],
            conditions: [{ field: 'data.subject', op: 'contains', values: ['Invoice'] }]
        });
    });

    await t.test('an empty filter is stored as no filter', async () => {
        assert.equal((await post({ openAiPreProcessingFilter: {} })).statusCode, 200);
        assert.equal(await settings.get('openAiPreProcessingFilter'), null);
    });

    await t.test('refuses a shape the filter does not have', async () => {
        for (const openAiPreProcessingFilter of [
            { events: ['messageNew'] },
            { template: {} },
            { conditions: [{ field: 'data.subject', op: 'regex', values: ['.'] }] }
        ]) {
            assert.equal((await post({ openAiPreProcessingFilter })).statusCode, 400, JSON.stringify(openAiPreProcessingFilter));
        }
    });

    await t.test('may not be set together with the script it replaces', async () => {
        const res = await post({ openAiPreProcessingFilter: { paths: ['INBOX'] }, openAiPreProcessingFn: 'return true;' });
        assert.equal(res.statusCode, 400);
        assert.match(res.result.message, /not both/);
        assert.equal(await settings.get('openAiPreProcessingFn'), null, 'nothing was written');
    });

    await t.test('clearing the script beside a filter is fine', async () => {
        const res = await post({ openAiPreProcessingFilter: { paths: ['INBOX'] }, openAiPreProcessingFn: '' });
        assert.equal(res.statusCode, 200);
        assert.deepEqual(await settings.get('openAiPreProcessingFilter'), { paths: ['INBOX'] });
    });

    await t.test('a restricted token may set it, but not over a stored operator script', async () => {
        await settings.set('openAiPreProcessingFilter', null);
        await settings.set('openAiPreProcessingFn', '');
        assert.equal((await post({ openAiPreProcessingFilter: { paths: ['INBOX'] } }, NARROWED)).statusCode, 200);

        await settings.set('openAiPreProcessingFilter', null);
        await settings.set('openAiPreProcessingFn', 'return payload.account === "sales";');
        const res = await post({ openAiPreProcessingFilter: { paths: ['INBOX'] } }, NARROWED);
        assert.equal(res.statusCode, 403);
        assert.match(res.result.message, /openAiPreProcessingFn script is stored/);
        assert.equal(await settings.get('openAiPreProcessingFilter'), null, 'nothing was written');

        // clearing it is still fine, and an unrestricted token replaces the script
        assert.equal((await post({ openAiPreProcessingFilter: null }, NARROWED)).statusCode, 200);
        assert.equal((await post({ openAiPreProcessingFilter: { paths: ['INBOX'] } })).statusCode, 200);
    });
});
