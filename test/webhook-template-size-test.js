'use strict';

// How much a webhook route template may render, and what a template that does not render takes with it:
// its own route only.

process.env.EENGINE_REDIS_PREFIX = 'test_webhook_template_size';
const test = require('node:test');
const assert = require('node:assert').strict;
const { compileFilter } = require('../lib/webhook-filter');
const { webhooks } = require('../lib/webhooks');
const { redis, notifyQueue } = require('../lib/db');
const settings = require('../lib/settings');
const { REDIS_PREFIX } = require('../lib/consts');
const registerRedisTeardown = require('./helpers/redis-teardown');

const E = 'messageNew';
const tpl = n => Object.fromEntries(Array.from({ length: n }, (_, i) => ['k' + i, '{{data}}']));
const ev = n => ({ event: E, account: 'acc', path: 'INBOX', data: { id: '1', text: { plain: 'x'.repeat(n) } } });
const queued = [];
notifyQueue.add = async (name, data) => {
    queued.push(data);
    return { id: '1' };
};
registerRedisTeardown(redis, async () => {
    const keys = await redis.keys(`${REDIS_PREFIX}*`);
    if (keys.length) {
        await redis.del(keys);
    }
});

test('a template can hold the whole event once, at any size', () => {
    for (const n of [10, 2 * 1024 * 1024]) {
        const p = ev(n);
        assert.deepEqual(compileFilter({ events: ['*'], template: { d: '{{data}}' } }).project(p).d, p.data);
    }
});
test('200 placeholders over one field do not render past the budget', () => {
    for (const template of [tpl(200), { t: '{{data}}'.repeat(200) }]) {
        assert.throws(() => compileFilter({ events: ['*'], template }).project(ev(10240)), { code: 'TemplateOutputTooLarge', statusCode: 400 });
        assert.doesNotThrow(() => compileFilter({ events: ['*'], template }).project(ev(100)));
    }
});
test('a route whose template does not render is skipped alone, in either route order', async () => {
    await settings.setMulti({ webhooksEnabled: true, webhookEvents: ['*'], notifyText: true });
    const mk = (name, filter) => webhooks.create({ name, enabled: true, targetUrl: 'https://hooks.example.com/' }, { filter });
    const a = await mk('good 1', { events: [E] });
    const b = await mk('bad', { events: [E], template: tpl(200) });
    const c = await mk('good 2', { events: [E] });
    webhooks.handlerCacheV = -1;
    await webhooks.getWebhookHandlers();
    await webhooks.enqueue(E, ev(10240));
    const ids = queued.map(q => (q._route ? q._route.id : 'default'));
    assert.deepEqual(ids.sort(), [a.id, c.id, 'default'].sort());
    assert.equal(await redis.llen(webhooks.getWebhooksLogKey(b.id)), 1, 'the failure is in the route log');
});
