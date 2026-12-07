'use strict';

// Meeting invitations received by email: lib/calendar/invitation.js reads an invitation and builds
// the iCalendar REPLY that answers it, lib/calendar/message-invitations.js finds the calendar
// parts of a stored message and works out which attendee is the account. The reply is what the
// organizer's calendar acts on, so the rules RFC 5546 3.2.3 sets for it are pinned here: the
// method, one ATTENDEE carrying the answer, the identifying properties kept and the organizer's
// own data (description, other attendees, alarms) left out.

// A zone far from the invitation's own, so a time read as floating would be off by hours
process.env.TZ = 'Pacific/Kiritimati';

const test = require('node:test');
const assert = require('node:assert').strict;
const { Readable } = require('node:stream');
const ical = require('ical.js');

const { parseInvitation, assertAnswerable, buildReply, replySubject, replyText, calAddress } = require('../lib/calendar/invitation');
const { calendarParts, ownAddresses, ownAttendeeOf, loadMessageInvitations, pickInvitation, prepareRsvp } = require('../lib/calendar/message-invitations');
const { readCapped } = require('../lib/utils/read-capped');

const CRLF = '\r\n';

function calendar(method, events) {
    return [
        'BEGIN:VCALENDAR',
        'PRODID:-//Test//EN',
        'VERSION:2.0',
        method ? `METHOD:${method}` : null,
        'BEGIN:VTIMEZONE',
        'TZID:Europe/Tallinn',
        'BEGIN:STANDARD',
        'DTSTART:19701025T040000',
        'RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU',
        'TZOFFSETFROM:+0300',
        'TZOFFSETTO:+0200',
        'END:STANDARD',
        'BEGIN:DAYLIGHT',
        'DTSTART:19700329T030000',
        'RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU',
        'TZOFFSETFROM:+0200',
        'TZOFFSETTO:+0300',
        'END:DAYLIGHT',
        'END:VTIMEZONE',
        ...events.flat(),
        'END:VCALENDAR'
    ]
        .filter(line => line !== null)
        .join(CRLF);
}

const SERIES = [
    'BEGIN:VEVENT',
    'UID:series-1@example.com',
    'SEQUENCE:2',
    'DTSTAMP:20261201T100000Z',
    'DTSTART;TZID=Europe/Tallinn:20270112T090000',
    'DTEND;TZID=Europe/Tallinn:20270112T100000',
    'RRULE:FREQ=WEEKLY;BYDAY=TU',
    'SUMMARY:Quarterly planning',
    'DESCRIPTION:The organizer notes',
    'LOCATION:Room 4.12',
    'STATUS:CONFIRMED',
    'ORGANIZER;CN=Ann:mailto:ann@example.com',
    'ATTENDEE;CN=Bob;ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:Bob@Example.com',
    'ATTENDEE;CN=Cee;ROLE=OPT-PARTICIPANT;PARTSTAT=ACCEPTED:mailto:cee@example.com',
    'BEGIN:VALARM',
    'TRIGGER:-PT15M',
    'ACTION:DISPLAY',
    'END:VALARM',
    'END:VEVENT'
];

const EXCEPTION = [
    'BEGIN:VEVENT',
    'UID:series-1@example.com',
    'SEQUENCE:2',
    'DTSTAMP:20261201T100000Z',
    'RECURRENCE-ID;TZID=Europe/Tallinn:20270119T090000',
    'DTSTART;TZID=Europe/Tallinn:20270119T110000',
    'DTEND;TZID=Europe/Tallinn:20270119T120000',
    'SUMMARY:Quarterly planning (moved)',
    'ORGANIZER;CN=Ann:mailto:ann@example.com',
    'ATTENDEE;CN=Bob;PARTSTAT=NEEDS-ACTION:mailto:Bob@Example.com',
    'END:VEVENT'
];

const ALL_DAY = [
    'BEGIN:VEVENT',
    'UID:offsite@example.com',
    'DTSTAMP:20261201T100000Z',
    'DTSTART;VALUE=DATE:20270301',
    'DTEND;VALUE=DATE:20270303',
    'SUMMARY:Offsite',
    'ORGANIZER:mailto:ann@example.com',
    'ATTENDEE:mailto:bob@example.com',
    'END:VEVENT'
];

const REQUEST = calendar('REQUEST', [SERIES, EXCEPTION]);

function readReply(text) {
    return new ical.Component(ical.parse(text));
}

test('parseInvitation', async t => {
    await t.test('reads the method and every event, the series and its exception', () => {
        const invitation = parseInvitation(REQUEST);
        assert.equal(invitation.method, 'REQUEST');
        assert.equal(invitation.events.length, 2);

        const [series, exception] = invitation.events;
        assert.equal(series.uid, 'series-1@example.com');
        assert.equal(series.sequence, 2);
        assert.equal(series.status, 'confirmed');
        assert.equal(series.title, 'Quarterly planning');
        assert.equal(series.location, 'Room 4.12');
        assert.deepEqual(series.recurrence, ['RRULE:FREQ=WEEKLY;BYDAY=TU']);
        assert.equal(series.recurrenceId, null);
        assert.deepEqual(series.organizer, { name: 'Ann', address: 'ann@example.com' });

        assert.equal(exception.recurrenceId.dateTime, '2027-01-19T07:00:00.000Z');
        assert.equal(exception.recurrence, undefined);
    });

    await t.test('resolves a time against the invitation time zone, not the server zone', () => {
        const [series] = parseInvitation(REQUEST).events;
        assert.deepEqual(series.start, { dateTime: '2027-01-12T07:00:00.000Z', timeZone: 'Europe/Tallinn' });
        assert.deepEqual(series.end, { dateTime: '2027-01-12T08:00:00.000Z', timeZone: 'Europe/Tallinn' });
        assert.equal(series.allDay, false);
    });

    await t.test('keeps an all-day event a calendar date', () => {
        const [event] = parseInvitation(calendar('REQUEST', [ALL_DAY])).events;
        assert.deepEqual(event.start, { date: '2027-03-01' });
        assert.deepEqual(event.end, { date: '2027-03-03' });
        assert.equal(event.allDay, true);
    });

    await t.test('lowercases addresses and reads the answer of each attendee', () => {
        const [series] = parseInvitation(REQUEST).events;
        assert.deepEqual(series.attendees, [
            { name: 'Bob', address: 'bob@example.com', role: 'req-participant', status: 'needs-action', rsvp: true },
            { name: 'Cee', address: 'cee@example.com', role: 'opt-participant', status: 'accepted' }
        ]);
    });

    await t.test('returns null for a calendar with no event', () => {
        assert.equal(parseInvitation(calendar('PUBLISH', [])), null);
    });

    await t.test('throws on data that is not iCalendar', () => {
        assert.throws(() => parseInvitation('not a calendar'));
    });

    await t.test('reads a calendar address', () => {
        assert.equal(calAddress('mailto:Ann@Example.com'), 'ann@example.com');
        assert.equal(calAddress('MAILTO:x@y.z'), 'x@y.z');
        assert.equal(calAddress('urn:uuid:1234'), null);
        assert.equal(calAddress(null), null);
    });
});

test('ownAttendeeOf and assertAnswerable', async t => {
    const invitation = parseInvitation(REQUEST);

    await t.test('matches an attendee whatever the case of the address', () => {
        assert.equal(ownAttendeeOf(invitation, { email: 'BOB@example.com' }, {}).name, 'Bob');
        assert.equal(ownAttendeeOf(invitation, { email: 'dan@example.com' }, {}), null);
    });

    await t.test('answers only a REQUEST and returns its organizer', () => {
        assert.deepEqual(assertAnswerable(invitation), { name: 'Ann', address: 'ann@example.com' });
        for (const method of ['CANCEL', 'REPLY', 'PUBLISH', null]) {
            assert.throws(
                () => assertAnswerable(Object.assign({}, invitation, { method })),
                err => err.code === 'NotAnInvitation' && err.statusCode === 400
            );
        }
    });

    await t.test('refuses an invitation without an organizer', () => {
        const events = invitation.events.map(event => Object.assign({}, event, { organizer: null }));
        assert.throws(
            () => assertAnswerable({ method: 'REQUEST', events }),
            err => err.code === 'NoOrganizer'
        );
    });
});

test('buildReply', async t => {
    const now = new Date('2026-12-07T10:00:00Z');

    await t.test('writes a REPLY with one attendee carrying the answer', () => {
        const reply = readReply(buildReply(REQUEST, { status: 'accepted', address: 'bob@example.com', now }));
        assert.equal(reply.getFirstPropertyValue('method'), 'REPLY');

        const vevents = reply.getAllSubcomponents('vevent');
        assert.equal(vevents.length, 2, 'the series and its exception are both answered');
        for (const vevent of vevents) {
            const attendees = vevent.getAllProperties('attendee');
            assert.equal(attendees.length, 1);
            assert.equal(attendees[0].getParameter('partstat'), 'ACCEPTED');
            assert.equal(vevent.getFirstPropertyValue('uid'), 'series-1@example.com');
            assert.equal(vevent.getFirstPropertyValue('sequence'), 2);
            assert.equal(vevent.getFirstPropertyValue('dtstamp').toString(), '2026-12-07T10:00:00Z');
            assert.equal(calAddress(vevent.getFirstPropertyValue('organizer')), 'ann@example.com');
        }
        assert.ok(vevents[1].getFirstProperty('recurrence-id'), 'an exception keeps its RECURRENCE-ID');
    });

    await t.test('echoes the attendee address and name as the organizer wrote them', () => {
        const reply = readReply(buildReply(REQUEST, { status: 'declined', address: 'bob@example.com', now }));
        const attendee = reply.getFirstSubcomponent('vevent').getFirstProperty('attendee');
        assert.equal(attendee.getFirstValue(), 'mailto:Bob@Example.com');
        assert.equal(attendee.getParameter('cn'), 'Bob');
        assert.equal(attendee.getParameter('partstat'), 'DECLINED');
    });

    await t.test("leaves out the organizer's own data", () => {
        const text = buildReply(REQUEST, { status: 'tentative', address: 'bob@example.com', now });
        assert.ok(!text.includes('The organizer notes'), 'no DESCRIPTION');
        assert.ok(!text.includes('cee@example.com'), 'no other attendee');
        assert.ok(!text.includes('VALARM'), 'no alarm');
        assert.ok(text.includes('BEGIN:VTIMEZONE'), 'the time zone the start refers to is kept');
    });

    await t.test('adds the comment and answers only the requested UID', () => {
        const text = buildReply(calendar('REQUEST', [SERIES, ALL_DAY]), {
            status: 'accepted',
            address: 'bob@example.com',
            comment: 'Joining remotely',
            uid: 'offsite@example.com',
            now
        });
        const vevents = readReply(text).getAllSubcomponents('vevent');
        assert.equal(vevents.length, 1);
        assert.equal(vevents[0].getFirstPropertyValue('uid'), 'offsite@example.com');
        assert.equal(vevents[0].getFirstPropertyValue('comment'), 'Joining remotely');
    });

    await t.test('answers for an address the organizer did not list', () => {
        const reply = readReply(buildReply(REQUEST, { status: 'accepted', address: 'alias@example.com', name: 'Bob B', now }));
        const attendee = reply.getFirstSubcomponent('vevent').getFirstProperty('attendee');
        assert.equal(attendee.getFirstValue(), 'mailto:alias@example.com');
        assert.equal(attendee.getParameter('cn'), 'Bob B');
    });

    await t.test('refuses an unknown answer, a missing address and a UID that is not there', () => {
        assert.throws(
            () => buildReply(REQUEST, { status: 'maybe', address: 'bob@example.com' }),
            err => err.code === 'InvalidStatus'
        );
        assert.throws(
            () => buildReply(REQUEST, { status: 'accepted' }),
            err => err.code === 'NoAttendee'
        );
        assert.throws(
            () => buildReply(REQUEST, { status: 'accepted', address: 'bob@example.com', uid: 'other' }),
            err => err.code === 'EventNotFound' && err.statusCode === 404
        );
    });

    await t.test('writes the subject and text a reply email carries', () => {
        assert.equal(replySubject('accepted', 'Planning'), 'Accepted: Planning');
        assert.equal(replySubject('tentative', null), 'Tentatively accepted: Invitation');
        assert.equal(replySubject('declined', 'X'), 'Declined: X');
        assert.equal(replyText('declined', { address: 'bob@example.com', title: 'Planning' }), 'bob@example.com has declined this invitation: Planning.');
        assert.equal(replyText('accepted', { name: 'Bob', comment: 'See you' }), 'Bob has accepted this invitation.\n\nSee you');
    });
});

test('message invitations', async t => {
    await t.test('readCapped reads a stream whole, or gives up past the limit', async () => {
        assert.equal((await readCapped(Readable.from([Buffer.from('abc'), Buffer.from('def')]), 6)).toString(), 'abcdef');

        const big = Readable.from([Buffer.alloc(4), Buffer.alloc(4)]);
        assert.equal(await readCapped(big, 6), null);
        assert.ok(big.destroyed, 'a stream given up on is released');
    });

    await t.test('calendarParts keeps the calendar types, text/calendar first, and skips oversized parts', () => {
        const parts = calendarParts([
            { id: 'a', contentType: 'application/ics' },
            { id: 'b', contentType: 'image/png' },
            { id: 'c', contentType: 'text/calendar' },
            { id: 'd', contentType: 'text/calendar', encodedSize: 2 * 1024 * 1024 }
        ]);
        assert.deepEqual(
            parts.map(part => part.id),
            ['c', 'a']
        );
    });

    await t.test('the account address wins over a recipient address', () => {
        const invitation = parseInvitation(REQUEST);
        const message = { to: [{ address: 'cee@example.com' }], cc: [{ address: 'bob@example.com' }] };
        assert.deepEqual(ownAddresses({ email: 'Bob@Example.com' }, message), ['bob@example.com', 'cee@example.com', 'bob@example.com']);
        assert.equal(ownAttendeeOf(invitation, { email: 'bob@example.com' }, message).address, 'bob@example.com');
        // an invitation sent to an alias is matched through the recipients
        assert.equal(ownAttendeeOf(invitation, { email: 'robert@example.com' }, message).address, 'cee@example.com');
        assert.equal(ownAttendeeOf(invitation, { email: 'robert@example.com' }, {}), null);
    });

    function fakeAccount(attachments, contents) {
        return {
            account: 'test',
            loadAccountData: async () => ({ account: 'test', email: 'bob@example.com', name: 'Bob' }),
            getMessage: async () => ({ id: 'msg1', to: [{ address: 'bob@example.com' }], attachments }),
            getAttachment: async id => Readable.from([Buffer.from(contents[id])])
        };
    }

    await t.test('loads, parses and dedupes the calendar parts of a message', async () => {
        const accountObject = fakeAccount(
            [
                { id: 'ics', contentType: 'application/ics', filename: 'invite.ics' },
                { id: 'cal', contentType: 'text/calendar', method: 'REQUEST' },
                { id: 'broken', contentType: 'text/calendar' }
            ],
            { ics: REQUEST, cal: REQUEST, broken: 'garbage' }
        );

        const warnings = [];
        const { invitations } = await loadMessageInvitations(accountObject, 'msg1', { logger: { warn: entry => warnings.push(entry) } });
        assert.equal(invitations.length, 1, 'the .ics copy of the same invitation is not listed again');
        assert.equal(invitations[0].attachment, 'cal');
        assert.equal(invitations[0].method, 'REQUEST');
        assert.equal(invitations[0].attendee.address, 'bob@example.com');
        assert.equal(invitations[0].events.length, 2);
        assert.equal(warnings.length, 1, 'an unparseable part is logged and skipped');
    });

    await t.test('pickInvitation prefers a REQUEST and honours the part and UID asked for', () => {
        const cancel = { attachment: 'x', method: 'CANCEL', events: [{ uid: 'a' }] };
        const request = { attachment: 'y', method: 'REQUEST', events: [{ uid: 'a' }] };
        const other = { attachment: 'z', method: 'REQUEST', events: [{ uid: 'b' }] };
        const list = [cancel, request, other];

        assert.equal(pickInvitation(list, {}), request);
        assert.equal(pickInvitation(list, { uid: 'b' }), other);
        assert.equal(pickInvitation(list, { attachment: 'x' }), cancel);
        assert.equal(pickInvitation(list, { uid: 'c' }), null);
        assert.equal(pickInvitation([], {}), null);
    });
});

test('prepareRsvp', async t => {
    const accountData = { email: 'bob@example.com', name: 'Bob Account' };
    const invitations = [
        {
            attachment: 'cal',
            method: 'REQUEST',
            events: parseInvitation(REQUEST).events,
            attendee: { name: 'Bob', address: 'bob@example.com' },
            content: REQUEST
        }
    ];

    await t.test('builds a reply to the organizer, threaded under the invitation', () => {
        const { data, result } = prepareRsvp(invitations, accountData, { message: 'msg1', status: 'tentative', comment: 'Maybe late' });

        assert.deepEqual(data.reference, { message: 'msg1', action: 'reply' });
        assert.deepEqual(data.to, [{ name: 'Ann', address: 'ann@example.com' }]);
        assert.equal(data.subject, 'Tentatively accepted: Quarterly planning');
        assert.equal(data.text, 'Bob has tentatively accepted this invitation: Quarterly planning.\n\nMaybe late');
        assert.equal(data.icalEvent.method, 'REPLY');
        assert.match(data.icalEvent.content, /PARTSTAT=TENTATIVE/);
        assert.deepEqual(result, { uid: 'series-1@example.com', status: 'tentative', attendee: 'bob@example.com', organizer: 'ann@example.com' });
    });

    await t.test('answers from the account address when the account is not an attendee', () => {
        const { result, data } = prepareRsvp([Object.assign({}, invitations[0], { attendee: null })], accountData, { message: 'msg1', status: 'declined' });
        assert.equal(result.attendee, 'bob@example.com');
        assert.match(data.text, /^Bob Account has declined/);
    });

    await t.test('refuses when the message holds no matching invitation, or only a cancellation', () => {
        assert.throws(
            () => prepareRsvp([], accountData, { message: 'm', status: 'accepted' }),
            err => err.code === 'InvitationNotFound' && err.statusCode === 404
        );
        assert.throws(
            () => prepareRsvp([Object.assign({}, invitations[0], { method: 'CANCEL' })], accountData, { message: 'm', status: 'accepted' }),
            err => err.code === 'NotAnInvitation'
        );
    });
});
