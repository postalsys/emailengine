'use strict';

// What a "test webhook" action can send (lib/webhook-test.js): the plain `test` probe, or a sample
// of a real event that a receiver can be checked against before any mailbox produces one.

const test = require('node:test');
const assert = require('node:assert').strict;

const {
    sendTestWebhook,
    testEventPayload,
    routeTestPayload,
    samplePayloads,
    sampleOptions,
    testEventSchema,
    SAMPLE_EVENTS,
    TEST_EVENT_CHOICES
} = require('../lib/webhook-test');
const { eventSchema, contactSchema, taskSchema } = require('../lib/pim/schemas');
const { compileFilter } = require('../lib/webhook-filter');
const consts = require('../lib/consts');

const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const { withCapturingServer } = require('./helpers/capture-http-server');

// lib/webhook-test.js loads lib/tools.js, which opens the Redis client
registerRedisTeardown(redis);

const SERVICE_URL = 'https://ee.example.com';

test('the plain probe is the default and keeps its shape', () => {
    for (const event of [undefined, null, '', 'test']) {
        const payload = testEventPayload(SERVICE_URL, 'acc1', event);
        assert.deepStrictEqual(Object.keys(payload), ['serviceUrl', 'account', 'date', 'event', 'data']);
        assert.strictEqual(payload.event, 'test');
        assert.strictEqual(payload.account, 'acc1');
        assert.ok(payload.data.nonce);
        assert.ok(!('test' in payload));
    }
    assert.strictEqual(testEventPayload(SERVICE_URL).account, null);
});

test('every sample is a real event of this build, sent as from this instance now, and marked as a test', () => {
    const known = new Set(consts.listWebhookEvents().map(entry => entry.name));
    assert.deepStrictEqual(
        [...known].filter(name => !SAMPLE_EVENTS.includes(name)),
        [],
        'every event has a sample'
    );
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
        assert.strictEqual(payload.serviceUrl, SERVICE_URL);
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
    assert.throws(() => testEventPayload(SERVICE_URL, null, 'noSuchEvent'), /No sample/);
    assert.ok(testEventSchema.validate('noSuchEvent').error);
    assert.ok(testEventSchema.validate('constructor').error);
    assert.strictEqual(testEventSchema.validate(undefined).value, 'test');
    assert.strictEqual(testEventSchema.validate('messageNew').value, 'messageNew');
});

test('a route sends a sample through its own output, and the plain probe as it is', async () => {
    const sample = () => testEventPayload(SERVICE_URL, null, 'messageNew');

    // no output of its own: the event as it is
    assert.deepStrictEqual((await routeTestPayload(null, sample())).event, 'messageNew');
    assert.deepStrictEqual((await routeTestPayload({}, sample())).test, true);

    // a template, as a chat webhook needs. The filter is not asked: it selects another event here
    const compiled = compileFilter({ events: ['messageDeleted'], template: { text: 'New: {{data.subject}}' } });
    const handler = { filterFn: async payload => compiled.matches(payload), mapFn: async payload => compiled.project(payload) };
    const body = await routeTestPayload(handler, sample());
    assert.deepStrictEqual(Object.keys(body), ['text']);
    assert.match(body.text, /^New: .+/);

    // a map that opts out leaves nothing to send
    for (const nothing of [null, undefined, false]) {
        assert.strictEqual(await routeTestPayload({ mapFn: async () => nothing }, sample()), null);
    }

    // the probe is not an event the route's output was written for
    const probe = testEventPayload(SERVICE_URL, 'acc1');
    assert.deepStrictEqual(await routeTestPayload(handler, probe), probe);
});

test('the dates of a sample move with it', () => {
    const now = Date.parse('2031-03-04T05:06:07.089Z');
    const sample = key => samplePayloads(SERVICE_URL, now).find(entry => entry.key === key).content;

    const message = sample('messageNew');
    assert.strictEqual(message.date, new Date(now).toISOString());
    const age = now - Date.parse(message.data.date);
    assert.ok(age > 0 && age < 60 * 1000, 'the message arrived moments before its event');

    // a meeting stays in the future and on the minute
    const meeting = sample('calendarEventNew').data;
    assert.match(meeting.start.dateTime, /^2031-03-0[56]T09:00:00\.000Z$/);
    assert.strictEqual(Date.parse(meeting.end.dateTime) - Date.parse(meeting.start.dateTime), 30 * 60 * 1000);
    assert.match(meeting.created, /^2031-03-04T05:05:59Z$/, 'the precision is kept');
    assert.match(sample('taskNew').data.due.date, /^2031-03-0[56]$/);
    assert.ok(Date.parse(sample('messageDeliveryError').data.job.nextAttempt) > now);
    assert.ok(Date.parse(sample('exportCompleted').data.expiresAt) > now);
});

test('the samples name nobody and nothing real', () => {
    const text = JSON.stringify(samplePayloads(SERVICE_URL));
    const hosts = [...text.matchAll(/(?:@|https?:\/\/)([a-z0-9.-]+\.[a-z]+)/gi)].map(match => match[1]);
    assert.ok(hosts.length > 10);
    assert.deepStrictEqual(
        hosts.filter(host => !/(^|\.)example\.(com|net|org)$/.test(host)),
        []
    );
    for (const [address] of text.matchAll(/\b\d{1,3}(?:\.\d{1,3}){3}\b(?! Safari)/g)) {
        assert.match(address, /^(192\.0\.2|198\.51\.100|203\.0\.113)\.|^142\.0\.0\.0$/, address);
    }
});

test('calendar, contact and task samples have the shape the API documents', () => {
    const data = key => samplePayloads(SERVICE_URL).find(entry => entry.key === key).content.data;
    for (const [schema, keys] of [
        [eventSchema, ['calendarEventNew', 'calendarEventUpdated']],
        [contactSchema, ['contactNew', 'contactUpdated']],
        [taskSchema, ['taskNew', 'taskUpdated']]
    ]) {
        for (const key of keys) {
            assert.ifError(schema.validate(data(key), { convert: false }).error);
        }
    }
});

test('the sample choices are grouped like the event pickers, variants only where a key can be used', () => {
    const values = variants => sampleOptions(variants).flatMap(group => group.options.map(option => option.value));
    assert.deepStrictEqual(values().sort(), [...SAMPLE_EVENTS].sort());
    assert.deepStrictEqual(
        values(true).sort(),
        samplePayloads(SERVICE_URL)
            .map(entry => entry.key)
            .sort()
    );
    assert.strictEqual(values(true)[0], 'messageNew', 'the plain new email is what the form opens with');
    assert.ok(!('summary' in testEventPayload(SERVICE_URL, null, 'messageNew').data));
});

test('a sample carries an event id, in the header and not in the body, as a real delivery does', async () => {
    await withCapturingServer(null, async ({ baseUrl, getCaptured }) => {
        const send = payload => sendTestWebhook({ url: baseUrl, payload, logger: { warn() {} } });

        assert.strictEqual((await send(testEventPayload(SERVICE_URL, null, 'messageNew'))).success, true);
        assert.match(getCaptured().headers['x-ee-wh-event-id'], /^[0-9a-f-]{36}$/);
        assert.ok(!('eventId' in JSON.parse(getCaptured().body)));

        // through a template that asks for it
        const compiled = compileFilter({ events: ['*'], template: { eventId: '{{eventId}}', text: '{{data.subject}}' } });
        const sample = testEventPayload(SERVICE_URL, null, 'messageNew');
        const { eventId } = sample;
        await send(await routeTestPayload({ mapFn: async payload => compiled.project(payload) }, sample));
        assert.strictEqual(getCaptured().headers['x-ee-wh-event-id'], eventId);
        assert.deepStrictEqual(Object.keys(JSON.parse(getCaptured().body)), ['text']);
    });
});
