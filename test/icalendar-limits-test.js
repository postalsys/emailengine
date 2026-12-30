'use strict';

// Calendar data somebody else wrote can not hold the thread that reads it: lib/utils/icalendar.js
// (which time zone definitions are accepted, and the time limit around every read), lib/utils/deadline.js
// (the limit itself) and the listing of a CalDAV calendar that holds such an event.

const { execFile } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const assert = require('node:assert').strict;
const ical = require('ical.js');
const { buildVTimezone } = require('@postalsys/dav-client');
const { parseICalendar } = require('../lib/utils/icalendar');
const { runWithDeadline, createBudget } = require('../lib/utils/deadline');
const Ev = require('../lib/pim/dav/events');
const { zone, event, calendar, EU_ZONE, AT, HOSTILE_RULES } = require('./helpers/hostile-calendars');
const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const exitWhenStandalone = require('./helpers/exit-standalone');

registerRedisTeardown(redis);
exitWhenStandalone();

test('hostile calendar data ends in time', async () => {
    const { results, listing } = await new Promise((resolve, reject) => {
        execFile(
            process.execPath,
            [require.resolve('./helpers/hostile-calendars')],
            { timeout: 50000, killSignal: 'SIGKILL', maxBuffer: 1024 * 1024 },
            (err, stdout, stderr) => (err ? reject(new Error(`${err.message}\n${stderr}`)) : resolve(JSON.parse(stdout)))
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
