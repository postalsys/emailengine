'use strict';

// GET /v1/account/{account} reports the last failed delivery to the account's own webhook URL, which
// only the admin page of the account used to show.

const test = require('node:test');
const assert = require('node:assert').strict;

const { redis } = require('../lib/db');
const { Account } = require('../lib/account');
const getSecret = require('../lib/get-secret');
const { REDIS_PREFIX } = require('../lib/consts');
const { buildMockArgs } = require('./helpers/capture-api-routes');
const { createMockLogger } = require('./helpers/mock-logger');
const registerRedisTeardown = require('./helpers/redis-teardown');

const account = `webhook-error-${process.pid}`;
const accountKey = `${REDIS_PREFIX}iad:${account}`;

registerRedisTeardown(redis, async () => {
    await redis.del(accountKey);
    await redis.srem(`${REDIS_PREFIX}ia:accounts`, account);
});

test('GET /v1/account/{account} returns the webhook error of the account', async () => {
    const routes = [];
    await require('../lib/api-routes/account-routes')(buildMockArgs({ route: cfg => routes.push(cfg) }));
    const route = routes.find(entry => entry.method === 'GET' && entry.path === '/v1/account/{account}');
    const read = async () => {
        const response = await route.handler({ params: { account }, query: {}, headers: {}, auth: { artifacts: {} }, app: {}, logger: createMockLogger() });
        const { error } = route.options.response.schema.validate(response);
        assert.ok(!error || !/webhookErrorFlag/.test(error.message), error?.message);
        return response.webhookErrorFlag;
    };

    await new Account({ redis, secret: await getSecret(), call: async () => 0 }).create({
        account,
        name: 'Webhook error',
        email: 'user@example.com',
        webhooks: 'https://hooks.example.com/',
        imap: { host: '127.0.0.1', port: 1, disabled: true, auth: { user: 'u', pass: 'p' } }
    });
    assert.equal(await read(), null);

    // as lib/webhook-delivery.js stores one; an older release kept the credentials of the URL in it
    const flag = { event: 'messageNew', message: 'Request failed with status 500', statusCode: 500, url: 'https://user:hunter2@hooks.example.com/' };
    await redis.hset(accountKey, 'webhookErrorFlag', JSON.stringify(flag));
    const reported = await read();
    assert.equal(reported.message, flag.message);
    assert.equal(reported.statusCode, 500);
    assert.doesNotMatch(JSON.stringify(reported), /hunter2/);

    // the cleared marker an update of the URL leaves
    await redis.hset(accountKey, 'webhookErrorFlag', '{}');
    assert.equal(await read(), null);
});
