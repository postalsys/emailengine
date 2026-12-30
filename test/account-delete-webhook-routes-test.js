'use strict';

// Deleting an account removes the webhook routes bound to it. The binding is the account id, and an
// id can be registered again, so a route left behind sent the new account's events to the old target.

const test = require('node:test');
const assert = require('node:assert').strict;

process.env.EENGINE_REDIS_PREFIX = 'test_account_delete_routes';

const { redis, notifyQueue } = require('../lib/db');
const { REDIS_PREFIX } = require('../lib/consts');
const settings = require('../lib/settings');
const { Account } = require('../lib/account');
const { webhooks } = require('../lib/webhooks');
const { accountDataKey } = require('../lib/redis-keys');
const { createMockLogger } = require('./helpers/mock-logger');
const registerRedisTeardown = require('./helpers/redis-teardown');

registerRedisTeardown(redis, async () => {
    const keys = await redis.keys(`${REDIS_PREFIX}*`);
    if (keys.length) {
        await redis.del(keys);
    }
});

const queued = [];
notifyQueue.add = async (name, data) => {
    queued.push(data);
    return { id: String(queued.length) };
};

test('account delete removes the webhook routes bound to the account', async () => {
    await settings.setMulti({ webhooksEnabled: true, webhookEvents: [] });
    const create = (name, account) =>
        webhooks.create({ name, enabled: true, targetUrl: `https://hooks.example.com/${name}`, account }, { filter: { events: ['*'] } });
    for (const account of ['acc1', 'acc2']) {
        await redis.hset(accountDataKey(account), 'account', account);
    }
    const bound = await create('bound', 'acc1');
    const other = await create('other', 'acc2');
    const unbound = await create('unbound');

    const accountObject = new Account({ account: 'acc1', redis, logger: createMockLogger(), timeout: 1000, call: async () => true });
    assert.deepEqual(await accountObject.delete(), { account: 'acc1', deleted: true });

    assert.equal(await webhooks.get(bound.id), false);
    assert.deepEqual(await redis.smembers(webhooks.getAccountIndexKey('acc1')), []);

    // the id is registered again
    await redis.hset(accountDataKey('acc1'), 'account', 'acc1');
    for (const account of ['acc1', 'acc2']) {
        await webhooks.enqueue('messageNew', { account, event: 'messageNew', data: { id: '1' } });
    }
    assert.deepEqual(queued.map(data => `${data.account}:${data._route.id}`).sort(), [`acc1:${unbound.id}`, `acc2:${other.id}`, `acc2:${unbound.id}`].sort());
});
