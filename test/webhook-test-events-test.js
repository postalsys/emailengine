'use strict';

// What a "test webhook" action can send (lib/webhook-test.js): the plain `test` probe, or a sample
// of a real event that a receiver can be checked against before any mailbox produces one.

const test = require('node:test');
const assert = require('node:assert').strict;

const { testEventBody, testEventPayload, routeTestBody, samplePayloads, testEventSchema, SAMPLE_EVENTS, TEST_EVENT_CHOICES } = require('../lib/webhook-test');
const { compileFilter } = require('../lib/webhook-filter');
const consts = require('../lib/consts');

const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');

// lib/webhook-test.js loads lib/tools.js, which opens the Redis client
registerRedisTeardown(redis);

const SERVICE_URL = 'https://ee.example.com';

test('the plain probe is the default and keeps its shape', () => {
    for (const event of [undefined, null, '', 'test']) {
        const payload = JSON.parse(testEventBody(SERVICE_URL, 'acc1', event));
        assert.deepStrictEqual(Object.keys(payload), ['serviceUrl', 'account', 'date', 'event', 'data']);
        assert.strictEqual(payload.event, 'test');
        assert.strictEqual(payload.account, 'acc1');
        assert.ok(payload.data.nonce);
        assert.ok(!('test' in payload));
    }
    assert.strictEqual(JSON.parse(testEventBody(SERVICE_URL)).account, null);
});

test('every sample is a real event of this build, sent as from this instance now, and marked as a test', () => {
    const known = new Set(consts.listWebhookEvents().map(entry => entry.name));
    assert.ok(SAMPLE_EVENTS.includes('messageNew'));
    assert.strictEqual(new Set(SAMPLE_EVENTS).size, SAMPLE_EVENTS.length, 'one sample per event, or the choice is ambiguous');
    assert.deepStrictEqual(TEST_EVENT_CHOICES, ['test'].concat(SAMPLE_EVENTS));

    const before = Date.now();
    for (const event of SAMPLE_EVENTS) {
        assert.ok(known.has(event), `${event} is an event this build sends`);
        // a real account is never named: the ids of a sample must not look fetchable on one
        const payload = testEventPayload(SERVICE_URL, 'a-real-account', event);
        assert.strictEqual(payload.event, event);
        assert.strictEqual(payload.test, true);
        assert.notStrictEqual(payload.account, 'a-real-account');
        assert.ok(Date.parse(payload.date) >= before - 1000, `${event} is dated now`);
        if ('serviceUrl' in payload) {
            assert.strictEqual(payload.serviceUrl, SERVICE_URL);
        }
    }

    // what a messageNew receiver reads
    const messageNew = testEventPayload(SERVICE_URL, null, 'messageNew');
    for (const key of ['id', 'subject', 'from', 'to', 'messageId', 'seemsLikeNew', 'messageSpecialUse']) {
        assert.ok(key in messageNew.data, key);
    }
});

test('a sample is a copy: one test never changes the next, nor the examples the admin pages show', () => {
    const first = testEventPayload(SERVICE_URL, null, 'messageNew');
    first.data.subject = 'changed';
    delete first.data.from;
    const second = testEventPayload(SERVICE_URL, null, 'messageNew');
    assert.notStrictEqual(second.data.subject, 'changed');
    assert.ok(second.data.from);
    assert.ok(!samplePayloads(SERVICE_URL).some(entry => 'test' in entry.content), 'the form examples carry no test marker');
});

test('an event without a sample is refused, by the schema before anything is built', () => {
    assert.throws(() => testEventPayload(SERVICE_URL, null, 'accountDeleted'), /No sample/);
    assert.ok(testEventSchema.validate('accountDeleted').error);
    assert.ok(testEventSchema.validate('constructor').error);
    assert.strictEqual(testEventSchema.validate(undefined).value, 'test');
    assert.strictEqual(testEventSchema.validate('messageNew').value, 'messageNew');
});

test('a route sends a sample through its own output, and the plain probe as it is', async () => {
    const sample = () => testEventPayload(SERVICE_URL, null, 'messageNew');

    // no output of its own: the event as it is
    assert.deepStrictEqual(JSON.parse(await routeTestBody(null, sample())).event, 'messageNew');
    assert.deepStrictEqual(JSON.parse(await routeTestBody({}, sample())).test, true);

    // a template, as a chat webhook needs. The filter is not asked: it selects another event here
    const compiled = compileFilter({ events: ['messageDeleted'], template: { text: 'New: {{data.subject}}' } });
    const handler = { filterFn: async payload => compiled.matches(payload), mapFn: async payload => compiled.project(payload) };
    const body = JSON.parse(await routeTestBody(handler, sample()));
    assert.deepStrictEqual(Object.keys(body), ['text']);
    assert.match(body.text, /^New: .+/);

    // a map that opts out leaves nothing to send
    for (const nothing of [null, undefined, false]) {
        assert.strictEqual(await routeTestBody({ mapFn: async () => nothing }, sample()), null);
    }

    // the probe is not an event the route's output was written for
    const probe = testEventPayload(SERVICE_URL, 'acc1');
    assert.deepStrictEqual(JSON.parse(await routeTestBody(handler, probe)), probe);
});
