'use strict';

// The pure building blocks of calendar and contacts support (lib/pim): OAuth2 scope sets, event
// times, Graph recurrence to and from RRULE, iCalendar and vCard conversion, and request input.
// None of them touch Redis or the network.

// A zone far from every zone used below, so a time read in the server zone would be off by hours
process.env.TZ = 'Pacific/Kiritimati';

const test = require('node:test');
const assert = require('node:assert').strict;

const { pimScopes, grantedAccess, accessOf, graphTokenScopes } = require('../lib/pim/scopes');
const { toIanaZone, toLocalDateTime, fromLocalDateTime, normalizeBoundary, addDays } = require('../lib/pim/time');
const { graphToRrule, rruleToGraph } = require('../lib/pim/recurrence-graph');
const { eventToICalendar, eventsFromICalendar } = require('../lib/pim/ical');
const { vcardToContact, contactToVCard, patchVCard, splitVCards } = require('../lib/pim/vcard');
const { prepareEventInput, filterByMetadata, paginate, matchesContact } = require('../lib/pim/input');

test('scopes', async t => {
    await t.test('adds the read or write scopes each feature asks for', () => {
        assert.deepEqual(pimScopes('gmail', { calendarAccess: 'write', contactsAccess: 'read' }), [
            'https://www.googleapis.com/auth/calendar',
            'https://www.googleapis.com/auth/contacts.readonly'
        ]);
        assert.deepEqual(pimScopes('outlook', { calendarAccess: 'read', cloud: 'gcc-high' }), ['https://graph.microsoft.us/Calendars.Read']);
        assert.deepEqual(pimScopes('outlook', {}), []);
        assert.deepEqual(pimScopes('mailRu', { calendarAccess: 'write' }), []);
    });

    await t.test('an unknown access level reads as none', () => {
        assert.equal(accessOf({ calendarAccess: 'everything' }, 'calendar'), 'none');
        assert.equal(accessOf(null, 'contacts'), 'none');
    });

    await t.test('a Graph token is asked for with the Graph scopes and offline access', () => {
        assert.deepEqual(graphTokenScopes({ calendarAccess: 'write', contactsAccess: 'write' }), [
            'https://graph.microsoft.com/Calendars.ReadWrite',
            'https://graph.microsoft.com/Contacts.ReadWrite',
            'offline_access'
        ]);
    });

    await t.test('reads the access a granted scope list carries', () => {
        assert.equal(grantedAccess('outlook', ['https://graph.microsoft.com/Calendars.ReadWrite', 'Mail.Send'], 'calendar'), 'write');
        assert.equal(grantedAccess('outlook', ['Calendars.Read'], 'calendar'), 'read');
        assert.equal(grantedAccess('outlook', ['Mail.ReadWrite'], 'contacts'), 'none');
        assert.equal(grantedAccess('gmail', ['https://www.googleapis.com/auth/contacts.readonly'], 'contacts'), 'read');
        assert.equal(grantedAccess('gmail', ['https://mail.google.com/'], 'calendar'), 'none');
    });
});

test('times', async t => {
    await t.test('maps Windows zone names and keeps IANA ones', () => {
        assert.equal(toIanaZone('W. Europe Standard Time'), 'Europe/Berlin');
        assert.equal(toIanaZone('FLE Standard Time'), 'Europe/Kiev');
        assert.equal(toIanaZone('Europe/Tallinn'), 'Europe/Tallinn');
        assert.equal(toIanaZone('tzone://Microsoft/Utc'), 'Etc/UTC');
        assert.equal(toIanaZone('Not A Zone'), null);
    });

    await t.test('converts between wall times and instants, across DST', () => {
        assert.equal(fromLocalDateTime('2027-01-12T09:00:00', 'Europe/Tallinn'), '2027-01-12T07:00:00.000Z');
        assert.equal(fromLocalDateTime('2027-07-12T09:00', 'Europe/Tallinn'), '2027-07-12T06:00:00.000Z');
        assert.equal(toLocalDateTime('2027-07-12T06:00:00Z', 'Europe/Tallinn'), '2027-07-12T09:00:00');
        // 03:30 does not exist on the spring-forward night; it moves to 04:30 local
        assert.equal(fromLocalDateTime('2027-03-28T03:30:00', 'Europe/Tallinn'), '2027-03-28T01:30:00.000Z');
        assert.throws(
            () => fromLocalDateTime('not a time', 'Europe/Tallinn'),
            err => err.code === 'InvalidDateTime'
        );
    });

    await t.test('normalizes request boundaries', () => {
        assert.deepEqual(normalizeBoundary({ dateTime: '2027-01-12T09:00:00+02:00' }), { dateTime: '2027-01-12T07:00:00.000Z', timeZone: 'Etc/UTC' });
        assert.deepEqual(normalizeBoundary({ dateTime: '2027-01-12T09:00', timeZone: 'W. Europe Standard Time' }), {
            dateTime: '2027-01-12T08:00:00.000Z',
            timeZone: 'Europe/Berlin'
        });
        assert.deepEqual(normalizeBoundary({ dateTime: '2027-01-12T09:00' }, 'Europe/Tallinn'), {
            dateTime: '2027-01-12T07:00:00.000Z',
            timeZone: 'Europe/Tallinn'
        });
        assert.deepEqual(normalizeBoundary({ date: '2027-01-12' }), { date: '2027-01-12' });
        assert.throws(
            () => normalizeBoundary({ dateTime: '2027-01-12T09:00', timeZone: 'Mars/Base' }),
            err => err.code === 'InvalidTimeZone'
        );
        assert.equal(addDays('2027-02-28', 1), '2027-03-01');
    });
});

test('Graph recurrence', async t => {
    const start = { dateTime: '2027-01-12T09:00:00.000Z' };

    const roundTrip = rule => graphToRrule(rruleToGraph([rule], start, 'Europe/Tallinn'));

    await t.test('converts the rules Graph can express both ways', () => {
        assert.deepEqual(roundTrip('RRULE:FREQ=DAILY;INTERVAL=2;COUNT=10'), ['RRULE:FREQ=DAILY;INTERVAL=2;COUNT=10']);
        assert.deepEqual(roundTrip('RRULE:FREQ=WEEKLY;BYDAY=TU,TH;UNTIL=20270601'), ['RRULE:FREQ=WEEKLY;BYDAY=TU,TH;UNTIL=20270601']);
        assert.deepEqual(roundTrip('RRULE:FREQ=MONTHLY;BYMONTHDAY=15'), ['RRULE:FREQ=MONTHLY;BYMONTHDAY=15']);
        assert.deepEqual(roundTrip('RRULE:FREQ=MONTHLY;BYDAY=-1FR'), ['RRULE:FREQ=MONTHLY;BYDAY=-1FR']);
        assert.deepEqual(roundTrip('RRULE:FREQ=MONTHLY;BYDAY=MO,TU;BYSETPOS=2'), ['RRULE:FREQ=MONTHLY;BYDAY=MO,TU;BYSETPOS=2']);
        assert.deepEqual(roundTrip('RRULE:FREQ=YEARLY;BYMONTH=3;BYMONTHDAY=8'), ['RRULE:FREQ=YEARLY;BYMONTH=3;BYMONTHDAY=8']);
        assert.deepEqual(roundTrip('RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=4TH'), ['RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=4TH']);
    });

    await t.test('fills in what the rule leaves to the start', () => {
        const weekly = rruleToGraph(['RRULE:FREQ=WEEKLY'], start, 'UTC');
        assert.deepEqual(weekly.pattern.daysOfWeek, ['tuesday']);
        assert.equal(weekly.range.type, 'noEnd');
        assert.equal(weekly.range.startDate, '2027-01-12');
        assert.equal(rruleToGraph(['RRULE:FREQ=MONTHLY'], start, 'UTC').pattern.dayOfMonth, 12);
    });

    await t.test('refuses what Graph can not store instead of approximating it', () => {
        for (const rule of [
            'RRULE:FREQ=MONTHLY;BYDAY=1MO,-1FR',
            'RRULE:FREQ=DAILY;BYHOUR=9',
            'RRULE:FREQ=HOURLY',
            'RRULE:FREQ=MONTHLY;BYDAY=MO;BYSETPOS=1,3',
            'RRULE:FREQ=MONTHLY;BYMONTHDAY=1,15'
        ]) {
            assert.throws(
                () => rruleToGraph([rule], start, 'UTC'),
                err => err.code === 'UnsupportedRecurrence' && err.statusCode === 400,
                rule
            );
        }
        assert.throws(
            () => rruleToGraph(['RRULE:FREQ=DAILY', 'EXDATE:20270113T090000Z'], start, 'UTC'),
            err => err.code === 'UnsupportedRecurrence'
        );
    });

    await t.test('an empty rule list is no recurrence', () => {
        assert.equal(rruleToGraph([], start, 'UTC'), null);
        assert.deepEqual(graphToRrule(null), []);
    });
});

test('iCalendar', async t => {
    const event = {
        uid: 'u1@example.com',
        title: 'Planning',
        description: 'Notes',
        location: 'Room 1',
        start: { dateTime: '2027-01-12T07:00:00.000Z', timeZone: 'Europe/Tallinn' },
        end: { dateTime: '2027-01-12T08:00:00.000Z' },
        recurrence: ['RRULE:FREQ=WEEKLY;BYDAY=TU', 'EXDATE:20270119T070000Z'],
        organizer: { name: 'Ann', address: 'ann@example.com' },
        attendees: [{ address: 'bob@example.com', role: 'optional', status: 'accepted' }],
        reminders: [{ minutesBefore: 15 }],
        busy: false,
        visibility: 'private'
    };

    await t.test('round-trips an event through iCalendar', () => {
        const [read] = eventsFromICalendar(eventToICalendar(event));
        assert.equal(read.uid, 'u1@example.com');
        assert.equal(read.title, 'Planning');
        assert.equal(read.start.dateTime, '2027-01-12T07:00:00.000Z');
        assert.deepEqual(read.recurrence, ['RRULE:FREQ=WEEKLY;BYDAY=TU', 'EXDATE:20270119T070000Z']);
        assert.deepEqual(read.organizer, { name: 'Ann', address: 'ann@example.com' });
        assert.deepEqual(read.attendees, [{ address: 'bob@example.com', role: 'optional', status: 'accepted' }]);
        assert.deepEqual(read.reminders, [{ minutesBefore: 15 }]);
        assert.equal(read.busy, false);
        assert.equal(read.visibility, 'private');
    });

    await t.test('keeps an all-day event a date and lists the series before its exceptions', () => {
        const ics = [
            'BEGIN:VCALENDAR',
            'VERSION:2.0',
            'BEGIN:VEVENT',
            'UID:x',
            'RECURRENCE-ID;VALUE=DATE:20270302',
            'DTSTART;VALUE=DATE:20270303',
            'DTEND;VALUE=DATE:20270304',
            'END:VEVENT',
            'BEGIN:VEVENT',
            'UID:x',
            'DTSTART;VALUE=DATE:20270301',
            'DTEND;VALUE=DATE:20270302',
            'RRULE:FREQ=DAILY;COUNT=5',
            'END:VEVENT',
            'END:VCALENDAR'
        ].join('\r\n');
        const [series, exception] = eventsFromICalendar(ics);
        assert.deepEqual(series.start, { date: '2027-03-01' });
        assert.equal(series.allDay, true);
        assert.deepEqual(exception.recurrenceId, { date: '2027-03-02' });
    });

    await t.test('refuses data that is not an event', () => {
        assert.throws(
            () => eventsFromICalendar('nope'),
            err => err.code === 'InvalidICalendar'
        );
        assert.throws(
            () => eventsFromICalendar('BEGIN:VCALENDAR\r\nVERSION:2.0\r\nEND:VCALENDAR'),
            err => err.code === 'InvalidICalendar'
        );
    });
});

test('vCard', async t => {
    const card = [
        'BEGIN:VCARD',
        'VERSION:3.0',
        'UID:abc',
        'FN:Ann Example',
        'N:Example;Ann;;Dr.;',
        'EMAIL;TYPE=INTERNET,WORK,pref:ann@example.com',
        'TEL;TYPE=CELL:+372 555',
        'item1.X-ABLabel:Portfolio',
        'item1.URL:https://ann.example',
        'ADR;TYPE=HOME:;;Main 1;Tallinn;;10111;Estonia',
        'ORG:ACME;Sales',
        'TITLE:Boss',
        'BDAY:1990-04-01',
        'NOTE:Met at a fair',
        'CATEGORIES:Friends,Work',
        'X-CUSTOM:kept',
        'END:VCARD'
    ].join('\r\n');

    await t.test('reads a card into the normalized shape', () => {
        const contact = vcardToContact(card);
        assert.equal(contact.uid, 'abc');
        assert.deepEqual(contact.name, { family: 'Example', given: 'Ann', prefix: 'Dr.', full: 'Ann Example' });
        assert.deepEqual(contact.emails, [{ type: 'work', address: 'ann@example.com', pref: true }]);
        assert.deepEqual(contact.phones, [{ type: 'cell', number: '+372 555' }]);
        assert.deepEqual(contact.addresses, [{ type: 'home', street: 'Main 1', locality: 'Tallinn', postalCode: '10111', country: 'Estonia' }]);
        assert.deepEqual(contact.organization, { name: 'ACME', department: 'Sales', title: 'Boss' });
        assert.equal(contact.birthday, '1990-04-01');
        assert.equal(contact.notes, 'Met at a fair');
        assert.deepEqual(contact.groups, ['Friends', 'Work']);
    });

    await t.test('a patch keeps what the model does not carry and what did not change', () => {
        const contact = vcardToContact(card);
        contact.phones.push({ type: 'work', number: '+1 222' });
        const patched = patchVCard(card, contact);
        assert.match(patched, /X-CUSTOM:kept/);
        assert.match(patched, /ITEM1\.URL:https:\/\/ann\.example/i, 'an unchanged grouped property keeps its group');
        assert.match(patched, /ITEM1\.X-ABLABEL:Portfolio/i);
        assert.match(patched, /TEL;TYPE=work:\+1 222/);
        assert.deepEqual(vcardToContact(patched).phones.length, 2);
    });

    await t.test('writes a new card with a display name even when no name was given', () => {
        const text = contactToVCard({ emails: [{ address: 'x@example.com' }] });
        assert.match(text, /FN:x@example\.com/);
        assert.equal(vcardToContact(text).emails[0].address, 'x@example.com');
    });

    await t.test('splits a document of several cards and refuses data that is not a card', () => {
        assert.equal(splitVCards(`${card}\r\n${card}`).length, 2);
        assert.throws(
            () => splitVCards('nothing'),
            err => err.code === 'InvalidVCard'
        );
        assert.throws(
            () => vcardToContact('BEGIN:VCALENDAR\r\nEND:VCALENDAR'),
            err => err.code === 'InvalidVCard'
        );
    });
});

test('request input', async t => {
    await t.test('fills in a missing end and refuses one before the start', () => {
        const timed = prepareEventInput({ start: { dateTime: '2027-01-12T09:00', timeZone: 'Europe/Tallinn' } }, { create: true });
        assert.deepEqual(timed.end, { dateTime: '2027-01-12T08:00:00.000Z', timeZone: 'Europe/Tallinn' });
        assert.equal(timed.allDay, false);

        const allDay = prepareEventInput({ start: { date: '2027-01-12' } }, { create: true });
        assert.deepEqual(allDay.end, { date: '2027-01-13' });
        assert.equal(allDay.allDay, true);

        assert.throws(
            () => prepareEventInput({ start: { dateTime: '2027-01-12T09:00Z' }, end: { dateTime: '2027-01-12T08:00Z' } }),
            err => err.code === 'InvalidEventTimes'
        );
        assert.throws(
            () => prepareEventInput({ start: { date: '2027-01-12' }, end: { dateTime: '2027-01-12T08:00Z' } }),
            err => err.code === 'InvalidEventTimes'
        );
        assert.deepEqual(prepareEventInput({ title: 'x' }), { title: 'x' });
    });

    await t.test('filters by metadata, pages and matches contacts', () => {
        const items = [{ metadata: { crm: '1' } }, { metadata: { crm: '2' } }, {}];
        assert.equal(filterByMetadata(items, 'crm').length, 2);
        assert.equal(filterByMetadata(items, 'crm', '2').length, 1);
        assert.equal(filterByMetadata(items).length, 3);
        assert.deepEqual(paginate([1, 2, 3, 4, 5], 1, 2), { total: 5, page: 1, pages: 3, items: [3, 4] });
        assert.ok(matchesContact({ name: { full: 'Ann Example' }, emails: [{ address: 'ann@x.y' }] }, 'ann@'));
        assert.ok(!matchesContact({ name: { full: 'Ann' } }, 'bob'));
    });
});

test('text built to be slow or to pile up', async t => {
    await t.test('vCard BEGIN lines without an END are read in one pass', () => {
        const begins = 'BEGIN:VCARD\r\n'.repeat(16000);
        const card = 'BEGIN:VCARD\r\nFN:Ada\r\nEND:VCARD';
        const start = Date.now();
        assert.throws(() => splitVCards(begins), { code: 'InvalidVCard' });
        assert.deepEqual(splitVCards(`${card}\r\n${begins}`), [card]);
        assert.ok(Date.now() - start < 300, `${Date.now() - start} ms`);
        assert.deepEqual(splitVCards(`END:VCARD ${card} x begin:vcard y end:vcard`), [card, 'begin:vcard y end:vcard']);
    });

    await t.test('every spelling of a time zone shares one formatter, and their number is limited', () => {
        const { DateTimeFormat } = Intl;
        let built = 0;
        Intl.DateTimeFormat = function (locale, options) {
            built += options && options.hourCycle ? 1 : 0;
            return new DateTimeFormat(locale, options);
        };
        const read = timeZone => normalizeBoundary({ dateTime: '2027-01-12T10:00:00', timeZone });
        const offset = i => `+${String(Math.floor(i / 60) % 24).padStart(2, '0')}:${String(i % 60).padStart(2, '0')}`;
        try {
            const spellings = ['Pacific/Chatham', 'pacific/chatham', 'PACIFIC/CHATHAM', 'Pacific/CHATHAM'].map(read);
            assert.equal(built, 1);
            assert.equal(new Set(spellings.map(entry => entry.dateTime)).size, 1);
            // 1100 others push it out
            for (let i = 0; i < 1100; i++) {
                read(offset(i));
            }
            built = 0;
            read('Pacific/Chatham');
            assert.equal(built, 1);
        } finally {
            Intl.DateTimeFormat = DateTimeFormat;
        }
    });
});
