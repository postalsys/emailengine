'use strict';

// Calendar files built to hold the thread that reads them, and a process that reads them all and prints
// how long each took and what came of it. Used by test/icalendar-limits-test.js: without the limits these
// files never return, and no test timeout can end a blocked thread, so the process is killed instead.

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

// In the process of its own: how long each file took and what came of it
async function readHostileFiles() {
    const { parseCalendarEvent } = require('../../lib/calendar-event');
    const { parseInvitation, buildReply } = require('../../lib/calendar/invitation');
    const { eventsFromICalendar } = require('../../lib/pim/ical');
    const Ev = require('../../lib/pim/dav/events');
    const { continueRules } = require('../../lib/pim/recurrence-split');
    const { DavBackend } = require('../../lib/pim/backends/dav');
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
    backend.collectionPath = async () => '/cal/';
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

module.exports = { zone, event, calendar, EU_ZONE, AT, HOSTILE_RULES };

if (require.main === module) {
    // A process of its own, not a test file: nothing it reports can be lost by ending it
    readHostileFiles().then(
        result => process.stdout.write(JSON.stringify(result), () => process.exit(0)),
        err => process.stderr.write(err.stack, () => process.exit(1))
    );
}
