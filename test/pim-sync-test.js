'use strict';

// The calendar and contacts sync round (lib/pim/sync.js) against a scripted backend and the real
// Redis index (lib/pim/index-store.js). Pins the rules the webhooks follow: the first round is
// silent, a recurring series is one item, Graph's occurrence-only change feed makes the series be
// compared, deletions are reported from the index, a rejected cursor resets the collection, and an
// index over its limit stops the feature.

const test = require('node:test');
const assert = require('node:assert').strict;

const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const exitWhenStandalone = require('./helpers/exit-standalone');
const { PimIndex } = require('../lib/pim/index-store');
const { syncFeature, windowFor } = require('../lib/pim/sync');

registerRedisTeardown(redis);
exitWhenStandalone();

const NOW = Date.parse('2027-01-10T12:00:00Z');

function event(id, extra = {}) {
    return Object.assign(
        { id, type: 'single', status: 'confirmed', title: `Event ${id}`, start: { dateTime: '2027-01-12T07:00:00.000Z', timeZone: 'Etc/UTC' }, etag: 'v1' },
        extra
    );
}

// A backend whose change feed is a queue of scripted answers per calendar
function fakeCalendarBackend(opts = {}) {
    const backend = {
        calendars: opts.calendars || [{ id: 'cal1', name: 'Calendar', primary: true }],
        feeds: {},
        series: opts.series || {},
        calls: [],
        windowBoundCursor: !!opts.windowBoundCursor,
        async listCalendars() {
            return backend.calendars;
        },
        async calendarChanges(calendar, args) {
            backend.calls.push(Object.assign({ calendar }, args));
            const queue = backend.feeds[calendar] || [];
            return queue.length ? queue.shift() : { changes: [], removed: [], cursor: args.cursor || 'c0', reset: false };
        },
        async getEvent(calendar, id) {
            if (!backend.series[id]) {
                const err = new Error('gone');
                err.statusCode = 404;
                throw err;
            }
            return backend.series[id];
        }
    };
    return backend;
}

let counter = 0;

function setup(backend, feature = 'calendar', extra = {}) {
    const account = `pim-sync-test-${process.pid}-${++counter}`;
    const index = new PimIndex(redis, account);
    const emitted = [];
    const run = (overrides = {}) =>
        syncFeature(Object.assign({ backend, index, feature, now: NOW, emit: (name, data) => emitted.push({ name, data }) }, extra, overrides));
    return { index, emitted, run, account };
}

test('calendar sync', async t => {
    t.after(async () => {
        const keys = await redis.keys('*pim-sync-test-*');
        if (keys.length) {
            await redis.del(...keys);
        }
    });

    await t.test('the first round seeds the index silently, later rounds report changes', async () => {
        const backend = fakeCalendarBackend();
        backend.feeds.cal1 = [
            { changes: [event('a'), event('b')], removed: [], cursor: 'c1' },
            { changes: [event('a', { etag: 'v2', title: 'Renamed' }), event('c')], removed: ['b'], cursor: 'c2' },
            { changes: [event('a', { etag: 'v2', title: 'Renamed' })], removed: ['unknown'], cursor: 'c3' }
        ];
        const { emitted, run, index } = setup(backend);

        await run();
        assert.deepEqual(emitted, [], 'the first round is silent');
        assert.equal((await index.getItems('calendar', 'cal1')).size, 2);

        await run();
        assert.deepEqual(
            emitted.map(entry => [entry.name, entry.data.id]),
            [
                ['calendarEventUpdated', 'a'],
                ['calendarEventNew', 'c'],
                ['calendarEventDeleted', 'b']
            ]
        );
        assert.equal(emitted[0].data.calendar, 'cal1');
        assert.equal(emitted[0].data.title, 'Renamed', 'the payload is the full event');
        assert.equal(emitted[2].data.title, 'Event b', 'a deletion carries what the index last saw');
        assert.equal(backend.calls[1].cursor, 'c1');

        emitted.length = 0;
        await run();
        assert.deepEqual(emitted, [], 'an unchanged item and an unknown removal report nothing');
    });

    await t.test('a series is one item; occurrences make the series be compared once', async () => {
        const series = event('s', { type: 'series', recurrence: ['RRULE:FREQ=DAILY'], etag: 'v1' });
        const backend = fakeCalendarBackend({ series: { s: series } });
        const occurrence = id => event(id, { type: 'occurrence', seriesId: 's' });
        backend.feeds.cal1 = [
            { changes: [occurrence('s1'), occurrence('s2')], removed: [], cursor: 'c1' },
            { changes: [occurrence('s1'), occurrence('s2'), occurrence('s3')], removed: [], cursor: 'c2' },
            {
                changes: [occurrence('s1'), event('x1', { type: 'exception', seriesId: 's', recurrenceId: { dateTime: '2027-01-13T07:00:00.000Z' } })],
                removed: [],
                cursor: 'c3'
            }
        ];
        const { emitted, run, index } = setup(backend);

        await run();
        assert.deepEqual([...(await index.getItems('calendar', 'cal1')).keys()], ['s'], 'plain occurrences are not indexed');

        await run();
        assert.deepEqual(emitted, [], 'occurrences of an unchanged series report nothing');

        series.etag = 'v2';
        await run();
        assert.deepEqual(
            emitted.map(entry => [entry.name, entry.data.id]),
            [
                ['calendarEventNew', 'x1'],
                ['calendarEventUpdated', 's']
            ]
        );
    });

    await t.test('a cancelled occurrence is reported as deleted with its series', async () => {
        const backend = fakeCalendarBackend();
        backend.feeds.cal1 = [
            { changes: [event('s', { type: 'series' })], removed: [], cursor: 'c1' },
            {
                changes: [event('s_1', { type: 'exception', seriesId: 's', status: 'cancelled', recurrenceId: { dateTime: '2027-01-14T07:00:00.000Z' } })],
                removed: [],
                cursor: 'c2'
            }
        ];
        const { emitted, run } = setup(backend);
        await run();
        await run();
        assert.equal(emitted.length, 1);
        assert.equal(emitted[0].name, 'calendarEventDeleted');
        assert.equal(emitted[0].data.seriesId, 's');
        assert.deepEqual(emitted[0].data.recurrenceId, { dateTime: '2027-01-14T07:00:00.000Z' });
    });

    await t.test('a series that disappeared is reported deleted when its occurrences change', async () => {
        const backend = fakeCalendarBackend({ series: { s: event('s', { type: 'series' }) } });
        backend.feeds.cal1 = [
            { changes: [event('o1', { type: 'occurrence', seriesId: 's' })], removed: [], cursor: 'c1' },
            { changes: [event('o2', { type: 'occurrence', seriesId: 's' })], removed: [], cursor: 'c2' }
        ];
        const { emitted, run } = setup(backend);
        await run();
        delete backend.series.s;
        await run();
        assert.deepEqual(
            emitted.map(entry => [entry.name, entry.data.id]),
            [['calendarEventDeleted', 's']]
        );
    });

    await t.test('a rejected cursor resets the collection and reseeds it silently', async () => {
        const backend = fakeCalendarBackend();
        backend.feeds.cal1 = [
            { changes: [event('a')], removed: [], cursor: 'c1' },
            { changes: [], removed: [], cursor: null, reset: true },
            { changes: [event('b')], removed: [], cursor: 'fresh' }
        ];
        const { emitted, run, index } = setup(backend);
        await run();
        await run();
        assert.deepEqual(
            emitted.map(entry => entry.name),
            ['calendarReset']
        );
        assert.deepEqual([...(await index.getItems('calendar', 'cal1')).keys()], ['b']);
        assert.equal((await index.getState('calendar', 'cal1')).cursor, 'fresh');
        assert.equal(backend.calls[2].cursor, null, 'the reseed starts without a cursor');
    });

    await t.test('calendars that appear and disappear are reported, the first listing is not', async () => {
        const backend = fakeCalendarBackend();
        const { emitted, run, index } = setup(backend);
        await run();
        assert.deepEqual(emitted, []);

        backend.calendars = [{ id: 'cal2', name: 'Projects' }];
        await run();
        assert.deepEqual(
            emitted.map(entry => [entry.name, entry.data.calendar]),
            [
                ['calendarNew', 'cal2'],
                ['calendarDeleted', 'cal1']
            ]
        );
        assert.equal(await index.getState('calendar', 'cal1'), null, 'a removed calendar drops its cursor');
    });

    await t.test('a moved window restarts a window-bound cursor and stays quiet about what moved in', async () => {
        const backend = fakeCalendarBackend({ windowBoundCursor: true });
        const later = event('late', { start: { dateTime: '2028-01-12T07:00:00.000Z' } });
        backend.feeds.cal1 = [
            { changes: [event('a')], removed: [], cursor: 'c1' },
            { changes: [event('a'), later, event('new', { start: { dateTime: '2027-02-01T07:00:00.000Z' } })], removed: [], cursor: 'c2' }
        ];
        const { emitted, run } = setup(backend);
        await run();
        await run({ now: NOW + 3 * 86400000 });
        assert.equal(backend.calls[1].cursor, null, 'the window moved, so the delta starts again');
        assert.equal(backend.calls[1].start, windowFor(NOW + 3 * 86400000).start);
        assert.deepEqual(
            emitted.map(entry => entry.data.id),
            ['new'],
            'only the event inside the old window is reported'
        );
    });

    await t.test('the limit counts all collections, before anything is reported or stored', async () => {
        const calendars = ['a', 'b'].map(id => ({ id, name: id }));
        const changes = (...ids) => ({ changes: ids.map(id => event(id)), removed: [], cursor: 'c', reset: false });
        const backend = fakeCalendarBackend({ calendars });
        backend.feeds = { a: [changes('a1', 'a2')], b: [changes('b1', 'b2')] };
        const { run } = setup(backend, 'calendar', { limit: 3 });
        await assert.rejects(run(), { code: 'IndexLimitExceeded' }, 'each is under the limit, together they are not');

        const growing = fakeCalendarBackend();
        growing.feeds = { cal1: [changes('e1', 'e2'), changes('e3', 'e4')] };
        const second = setup(growing, 'calendar', { limit: 3 });
        await second.run();
        await assert.rejects(second.run(), { code: 'IndexLimitExceeded' });
        assert.deepEqual(second.emitted, [], 'nothing of the change that went over is announced');
        assert.deepEqual([...(await second.index.getItems('calendar', 'cal1')).keys()].sort(), ['e1', 'e2']);
    });

    await t.test('an index over its limit stops the feature', async () => {
        const backend = fakeCalendarBackend();
        backend.feeds.cal1 = [{ changes: [event('a'), event('b'), event('c')], removed: [], cursor: 'c1' }];
        const { run } = setup(backend, 'calendar', { limit: 2 });
        await assert.rejects(run(), err => err.code === 'IndexLimitExceeded');
    });
});

test('contacts sync', async t => {
    t.after(async () => {
        const keys = await redis.keys('*pim-sync-test-*');
        if (keys.length) {
            await redis.del(...keys);
        }
    });

    const contact = (id, extra = {}) => Object.assign({ id, name: { full: `Person ${id}` }, etag: 'e1' }, extra);

    await t.test('reports changes from a change feed and from a full listing', async () => {
        const feeds = {
            book: [
                { changes: [contact('a'), contact('b')], removed: [], cursor: 'k1' },
                { changes: [contact('a', { etag: 'e2' })], removed: ['b'], cursor: 'k2' }
            ],
            group: [
                { changes: [contact('x'), contact('y')], full: true, cursor: null },
                { changes: [contact('x'), contact('z')], full: true, cursor: null }
            ]
        };
        const backend = {
            async listAddressBooks() {
                return [
                    { id: 'book', name: 'Contacts' },
                    { id: 'group', name: 'Friends' }
                ];
            },
            async contactChanges(id) {
                return feeds[id].shift();
            }
        };
        const { emitted, run } = setup(backend, 'contacts');
        await run();
        assert.deepEqual(emitted, []);
        await run();
        assert.deepEqual(
            emitted.map(entry => [entry.name, entry.data.addressBook, entry.data.id]),
            [
                ['contactUpdated', 'book', 'a'],
                ['contactDeleted', 'book', 'b'],
                ['contactNew', 'group', 'z'],
                ['contactDeleted', 'group', 'y']
            ]
        );
        assert.equal(emitted[1].data.name, 'Person b');
    });
});
