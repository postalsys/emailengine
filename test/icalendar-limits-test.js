'use strict';

// Calendar data somebody else wrote can not hold the thread that reads it: lib/utils/icalendar.js
// (which time zone definitions are accepted, and the time limit around every read), lib/utils/deadline.js
// (the limit itself) and the listing of a CalDAV calendar that holds such an event.
//
// Without the limits these files never return, and no test timeout can end a blocked thread, so they
// are read in a process of their own that is killed when it takes too long.

const { execFile } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const lines = (...entries) => entries.flat().join('\r\n') + '\r\n';

const zone = (rules, start = '19700101T000000') =>
    lines(
        'BEGIN:VTIMEZONE',
        'TZID:X',
        'BEGIN:STANDARD',
        `DTSTART:${start}`,
        'TZOFFSETFROM:+0200',
        'TZOFFSETTO:+0300',
        rules,
        'END:STANDARD',
        'END:VTIMEZONE'
    ).trim();

const event = (...props) => lines('BEGIN:VEVENT', 'UID:a', 'SUMMARY:x', props, 'END:VEVENT').trim();

const calendar = (...parts) => lines('BEGIN:VCALENDAR', 'METHOD:REQUEST', parts, 'END:VCALENDAR');

const EU_ZONE = lines(
    'BEGIN:VTIMEZONE',
    'TZID:X',
    ['BEGIN:DAYLIGHT', 'DTSTART:19700329T030000', 'TZOFFSETFROM:+0200', 'TZOFFSETTO:+0300', 'RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU', 'END:DAYLIGHT'],
    ['BEGIN:STANDARD', 'DTSTART:19701025T040000', 'TZOFFSETFROM:+0300', 'TZOFFSETTO:+0200', 'RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU', 'END:STANDARD'],
    'END:VTIMEZONE'
).trim();

const AT = 'DTSTART;TZID=X:20270112T090000';

const HOSTILE_ZONES = {
    'a day that never comes': calendar(zone('RRULE:FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30', '20260101T000000'), event(AT)),
    'every second': calendar(zone('RRULE:FREQ=SECONDLY'), event(AT)),
    'every Sunday, many times': calendar(zone(Array(20).fill('RRULE:FREQ=YEARLY;BYDAY=SU')), event(AT, 'DURATION:P3650D')),
    'Sunday 30 February': calendar(zone('RRULE:FREQ=YEARLY;BYMONTH=2;BYDAY=SU;BYMONTHDAY=30'), event(AT)),
    'a duration of 300 million days': calendar(EU_ZONE, event(AT, 'DURATION:P300000000D')),
    'thousands of rules': calendar(zone(Array(2000).fill('RRULE:FREQ=YEARLY;BYMONTH=3')), event(AT)),
    'the year 9999': calendar(EU_ZONE, event('DTSTART;TZID=X:99990112T090000'))
};

const HOSTILE_RULES = {
    'daily on 30 February': ['RRULE:FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30'],
    'secondly on 30 February': ['RRULE:FREQ=SECONDLY;BYMONTH=2;BYMONTHDAY=30'],
    'a fifth Monday in every 48th month': ['RRULE:FREQ=MONTHLY;INTERVAL=48;BYDAY=5MO'],
    'a position that does not exist': ['RRULE:FREQ=YEARLY;BYDAY=MO,TU,WE,TH,FR;BYMONTH=1,2,3,4,5,6,7,8,9,10,11,12;BYSETPOS=366'],
    'huge intervals in a time zone': Array.from({ length: 20 }, (_, i) => `RRULE:FREQ=YEARLY;INTERVAL=${50000 + i * 10000}`)
};

if (process.argv[2] === 'read') {
    readHostileFiles().then(result => {
        fs.writeSync(1, JSON.stringify(result));
        process.exit(0);
    });
} else {
    defineTests();
}

// In the process of its own: how long each file took and what came of it
async function readHostileFiles() {
    const { parseCalendarEvent } = require('../lib/calendar-event');
    const { parseInvitation, buildReply } = require('../lib/calendar/invitation');
    const { eventsFromICalendar } = require('../lib/pim/ical');
    const Ev = require('../lib/pim/dav/events');
    const { continueRules } = require('../lib/pim/recurrence-split');
    const { DavBackend } = require('../lib/pim/backends/dav');
    const ctx = { resourceId: 'x', calendar: 'c', ownAddresses: [] };

    const results = {};
    const read = (name, fn) => {
        const start = Date.now();
        let outcome;
        try {
            outcome = fn() ? 'read' : 'empty';
        } catch (err) {
            outcome = err.code === 'UnsupportedRecurrence' ? 'stopped' : 'refused';
        }
        results[name] = { outcome, ms: Date.now() - start };
    };

    for (const [name, text] of Object.entries(HOSTILE_ZONES)) {
        read(`${name}: webhook`, () => parseCalendarEvent(text));
        read(`${name}: invitation`, () => parseInvitation(text));
        read(`${name}: reply`, () => buildReply(text, { status: 'accepted', address: 'ann@example.com' }));
        read(`${name}: import`, () => eventsFromICalendar(text));
        read(`${name}: CalDAV`, () => Ev.readResource(text, ctx));
    }
    read('split series', () => continueRules(['RRULE:FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30;COUNT=5'], { date: '2027-01-01' }, { date: '2027-03-01' }));

    // a calendar with two ordinary series around the hostile ones
    const daily = uid => calendar(EU_ZONE, event('DTSTART;TZID=X:20270201T090000', 'RRULE:FREQ=DAILY;COUNT=5')).replace('UID:a', `UID:${uid}`);
    const hostile = Object.values(HOSTILE_RULES).map(rules => calendar(EU_ZONE, event('DTSTART;TZID=X:20270201T090000', rules)));
    const skipped = [];
    const backend = new DavBackend({ accountData: {}, logger: { warn: entry => skipped.push(entry.err.code) } });
    backend.service = async () => ({});
    backend.ownAddresses = () => [];
    const resources = [daily('first'), ...hostile, HOSTILE_ZONES['every second'], daily('last')].map((text, i) => ({
        href: `/${i}.ics`,
        props: { 'calendar-data': text, getetag: `"${i}"` }
    }));
    backend.fetchResources = async () => resources;
    let turns = 0;
    const timer = setInterval(() => turns++, 1);
    const start = Date.now();
    const events = await backend.listEvents('L2NhbA', { start: '2027-02-01T00:00:00Z', end: '2027-03-01T00:00:00Z' });
    const changes = await backend.readChanged(resources, 'calendar', (text, entry) => Ev.readResource(text, backend.ctxFor({}, 'c', entry)).events);
    clearInterval(timer);
    const listing = { uids: events.map(entry => entry.uid), skipped, changed: changes.map(entry => entry.uid), turns, ms: Date.now() - start };
    return { results, listing };
}

function defineTests() {
    const test = require('node:test');
    const assert = require('node:assert').strict;
    const ical = require('ical.js');
    const { buildVTimezone } = require('@postalsys/dav-client');
    const { parseICalendar } = require('../lib/utils/icalendar');
    const { runWithDeadline, createBudget } = require('../lib/utils/deadline');
    const Ev = require('../lib/pim/dav/events');
    const { redis } = require('../lib/db');
    const registerRedisTeardown = require('./helpers/redis-teardown');
    const exitWhenStandalone = require('./helpers/exit-standalone');

    registerRedisTeardown(redis);
    exitWhenStandalone();

    test('hostile calendar data ends in time', async () => {
        const { results, listing } = await new Promise((resolve, reject) => {
            execFile(process.execPath, [__filename, 'read'], { timeout: 50000, killSignal: 'SIGKILL', maxBuffer: 1024 * 1024 }, (err, stdout, stderr) =>
                err ? reject(new Error(`${err.message}\n${stderr}`)) : resolve(JSON.parse(stdout))
            );
        });
        for (const [name, { outcome, ms }] of Object.entries(results)) {
            assert.notEqual(outcome, 'read', name);
            assert.ok(ms < 4000, `${name} took ${ms} ms`);
        }
        // the ordinary series on both sides of the hostile events are listed in full
        assert.deepEqual(listing.uids, [...Array(5).fill('first'), ...Array(5).fill('last')]);
        assert.ok(listing.skipped.length >= Object.keys(HOSTILE_RULES).length, listing.skipped.join());
        assert.ok(listing.changed.includes('first') && listing.changed.includes('last'));
        assert.ok(listing.turns >= 5, 'other work runs between two resources');
        assert.ok(listing.ms < 20000, `${listing.ms} ms`);
    });

    test('the time zones calendars really define are accepted', () => {
        const usual = {
            EU: EU_ZONE,
            Exchange: zone('RRULE:FREQ=YEARLY;INTERVAL=1;BYDAY=1SU;BYMONTH=11', '16010101T020000'),
            libical: zone('RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=SU;BYMONTHDAY=8,9,10,11,12,13,14'),
            yearly: zone('RRULE:FREQ=YEARLY'),
            fixed: zone('RDATE:19700101T000000')
        };
        for (const [name, definition] of Object.entries(usual)) {
            assert.doesNotThrow(() => parseICalendar(calendar(definition, event(AT))), name);
        }
        for (const tzid of Intl.supportedValuesOf('timeZone')) {
            const text = calendar(buildVTimezone(tzid, 2025, 2032), event(`DTSTART;TZID=${tzid}:20270112T090000`));
            assert.doesNotThrow(() => parseICalendar(text), tzid);
        }
    });

    test('ordinary recurrence rules are not affected', () => {
        const ctx = { resourceId: 'x', calendar: 'c', ownAddresses: [] };
        const count = (rule, end = '2028-01-01T00:00:00Z') =>
            Ev.expandResource(calendar(EU_ZONE, event('DTSTART;TZID=X:20270104T090000', rule)), ctx, '2027-01-01T00:00:00Z', end).length;
        assert.equal(count('RRULE:FREQ=WEEKLY;BYDAY=MO,WE'), 104);
        assert.equal(count('RRULE:FREQ=MONTHLY;BYMONTHDAY=-1'), 12);
        assert.equal(count('RRULE:FREQ=DAILY;BYMONTH=2;BYMONTHDAY=29', '2033-01-01T00:00:00Z'), 3, 'the start and two leap days');
        assert.equal(count('RRULE:FREQ=SECONDLY'), 5000, 'the number of occurrences has a limit of its own');
    });

    test('runWithDeadline()', async t => {
        await t.test('returns and throws what the function does', () => {
            assert.equal(
                runWithDeadline(100, () => 5),
                5
            );
            const err = new Error('mine');
            assert.throws(
                () =>
                    runWithDeadline(100, () => {
                        throw err;
                    }),
                thrown => thrown === err
            );
        });

        const forever = () => {
            for (;;) {
                // until it is stopped
            }
        };

        await t.test('stops a function that does not return, inside another limit too', () => {
            assert.throws(() => runWithDeadline(50, forever), { code: 'DeadlineExceeded' });
            const outer = runWithDeadline(5000, () => {
                assert.throws(() => runWithDeadline(50, forever), { code: 'DeadlineExceeded' });
                return 'went on';
            });
            assert.equal(outer, 'went on');
            assert.throws(() => runWithDeadline(50, () => runWithDeadline(5000, forever)), { code: 'DeadlineExceeded' });
        });

        await t.test('a budget is shared, and its floor lets short work through', () => {
            const budget = createBudget(100, { each: 60 });
            assert.throws(() => budget.run(forever), { code: 'DeadlineExceeded' });
            assert.throws(() => budget.run(forever), { code: 'DeadlineExceeded' });
            assert.throws(() => budget.run(() => 1), { code: 'DeadlineExceeded' }, 'spent');

            const open = createBudget(50, { floor: 20 });
            assert.throws(() => open.run(forever), { code: 'DeadlineExceeded' });
            assert.equal(
                open.run(() => 1),
                1
            );
        });
    });

    // A document parsed in any other way has unbounded time zone rules
    test('calendar documents are parsed in one place', () => {
        const allowed = {
            'lib/utils/icalendar.js': 1,
            // a zone EmailEngine wrote itself, and one property at a time
            'lib/pim/dav/events.js': 2,
            // vCards, which carry no time zones
            'lib/pim/vcard.js': 1,
            'lib/pim/backends/dav.js': 3
        };
        const found = {};
        const root = path.join(__dirname, '..');
        for (const dir of ['lib', 'workers']) {
            for (const name of fs.readdirSync(path.join(root, dir), { recursive: true })) {
                const file = path.join(dir, name).replaceAll(path.sep, '/');
                if (file.endsWith('.js')) {
                    const hits = (fs.readFileSync(path.join(root, file), 'utf8').match(/\bical\.parse\b/g) || []).length;
                    if (hits) {
                        found[file] = hits;
                    }
                }
            }
        }
        assert.deepEqual(found, allowed);
        assert.equal(typeof ical.parse, 'function');
    });
}
