'use strict';

// The Graph and Google backends of calendar and contacts support, against a recording request
// function: what each operation sends (path, method, body, query) and how a provider answer is
// normalized. The provider rules the backends encode are pinned here: Graph reads times in UTC and
// keeps the event's own zone, refuses notify=none for a meeting, renames calendars only; Google
// chooses the event id from the idempotency key, answers an invitation by patching the attendee,
// and lists contact groups as address books.

process.env.TZ = 'Pacific/Kiritimati';

const test = require('node:test');
const assert = require('node:assert').strict;

const { GraphBackend, normalizeEvent: graphEvent, normalizeContact: graphContact, toGraphContact, METADATA_PROPERTY } = require('../lib/pim/backends/graph');
const { GoogleBackend, normalizeEvent: googleEvent, normalizeContact: googleContact, toGooglePerson, eventIdFor } = require('../lib/pim/backends/google');

function recorder(answers) {
    const calls = [];
    const request = async (url, method, payload, options) => {
        calls.push({ url, method, payload, options });
        for (const [pattern, answer] of answers) {
            if (pattern.test(`${method.toUpperCase()} ${url}`)) {
                return typeof answer === 'function' ? answer(url, payload) : answer;
            }
        }
        return {};
    };
    return { calls, request };
}

const GRAPH_EVENT = {
    id: 'AAMk1',
    iCalUId: 'uid-1',
    type: 'seriesMaster',
    subject: 'Planning',
    body: { contentType: 'text', content: 'Agenda' },
    location: { displayName: 'Room 1' },
    start: { dateTime: '2027-01-12T07:00:00.0000000', timeZone: 'UTC' },
    end: { dateTime: '2027-01-12T08:00:00.0000000', timeZone: 'UTC' },
    originalStartTimeZone: 'FLE Standard Time',
    recurrence: {
        pattern: { type: 'weekly', interval: 1, daysOfWeek: ['tuesday'], firstDayOfWeek: 'sunday' },
        range: { type: 'noEnd', startDate: '2027-01-12' }
    },
    organizer: { emailAddress: { name: 'Ann', address: 'Ann@Example.com' } },
    attendees: [
        { type: 'required', status: { response: 'accepted' }, emailAddress: { name: 'Bob', address: 'bob@example.com' } },
        { type: 'resource', status: { response: 'none' }, emailAddress: { address: 'room@example.com' } }
    ],
    isOrganizer: false,
    responseStatus: { response: 'tentativelyAccepted' },
    showAs: 'busy',
    sensitivity: 'private',
    isReminderOn: true,
    reminderMinutesBeforeStart: 10,
    onlineMeeting: { joinUrl: 'https://teams.example/join' },
    onlineMeetingProvider: 'teamsForBusiness',
    changeKey: 'ck1',
    singleValueExtendedProperties: [{ id: METADATA_PROPERTY, value: '{"crm":"7"}' }]
};

test('Graph backend', async t => {
    await t.test('normalizes an event: UTC instants in the event zone, RRULE, people, metadata', () => {
        const event = graphEvent(GRAPH_EVENT, 'cal1');
        assert.equal(event.type, 'series');
        assert.deepEqual(event.start, { dateTime: '2027-01-12T07:00:00.000Z', timeZone: 'Europe/Kiev' });
        assert.deepEqual(event.recurrence, ['RRULE:FREQ=WEEKLY;BYDAY=TU;WKST=SU']);
        assert.deepEqual(event.organizer, { name: 'Ann', address: 'ann@example.com' });
        assert.deepEqual(event.attendees, [
            { name: 'Bob', address: 'bob@example.com', role: 'required', status: 'accepted' },
            { address: 'room@example.com', role: 'resource', status: 'needs-action' }
        ]);
        assert.deepEqual(event.self, { organizer: false, status: 'tentative' });
        assert.equal(event.visibility, 'private');
        assert.deepEqual(event.reminders, [{ minutesBefore: 10 }]);
        assert.deepEqual(event.conference, { provider: 'teamsForBusiness', url: 'https://teams.example/join' });
        assert.deepEqual(event.metadata, { crm: '7' });
        assert.equal(event.etag, 'ck1');
    });

    await t.test('reads an all-day event as dates in its own zone', () => {
        // midnight in Tallinn is 22:00 UTC the day before
        const event = graphEvent(
            {
                id: 'x',
                type: 'singleInstance',
                isAllDay: true,
                originalStartTimeZone: 'FLE Standard Time',
                start: { dateTime: '2027-02-28T22:00:00.0000000' },
                end: { dateTime: '2027-03-01T22:00:00.0000000' }
            },
            'cal1'
        );
        assert.deepEqual(event.start, { date: '2027-03-01' });
        assert.deepEqual(event.end, { date: '2027-03-02' });
    });

    await t.test('creates an event in the account zone with an idempotency key', async () => {
        const { calls, request } = recorder([
            [/^POST \/me\/calendars\/cal1\/events$/, { id: 'new1' }],
            [/^GET \/me\/events\/new1$/, Object.assign({}, GRAPH_EVENT, { id: 'new1' })]
        ]);
        const backend = new GraphBackend({ request });
        const created = await backend.createEvent(
            'cal1',
            {
                title: 'Planning',
                start: { dateTime: '2027-01-12T07:00:00.000Z', timeZone: 'Europe/Tallinn' },
                end: { dateTime: '2027-01-12T08:00:00.000Z', timeZone: 'Europe/Tallinn' },
                recurrence: ['RRULE:FREQ=WEEKLY;BYDAY=TU'],
                attendees: [{ address: 'bob@example.com', role: 'optional' }],
                metadata: { crm: '7' }
            },
            { idempotencyKey: 'key-1' }
        );
        assert.equal(created.id, 'new1');
        const body = calls[0].payload;
        assert.deepEqual(body.start, { dateTime: '2027-01-12T09:00:00', timeZone: 'Europe/Tallinn' });
        assert.equal(body.recurrence.pattern.type, 'weekly');
        assert.deepEqual(body.attendees, [{ emailAddress: { address: 'bob@example.com' }, type: 'optional' }]);
        assert.equal(body.transactionId, 'key-1');
        assert.deepEqual(body.singleValueExtendedProperties, [{ id: METADATA_PROPERTY, value: '{"crm":"7"}' }]);
        assert.match(calls[0].options.headers.Prefer, /outlook\.timezone="UTC"/);
    });

    await t.test('refuses notify=none for a meeting and only renames calendars', async () => {
        const backend = new GraphBackend({ request: recorder([]).request });
        await assert.rejects(
            backend.createEvent('cal1', { start: { date: '2027-01-12' }, attendees: [{ address: 'b@x.y' }] }, { notify: 'none' }),
            err => err.code === 'NotifyNotSupported'
        );
        await assert.rejects(backend.updateCalendar('cal1', { description: 'x' }), err => err.code === 'UnsupportedOperation');
    });

    await t.test('a scope=series change targets the series of an occurrence', async () => {
        const { calls, request } = recorder([
            [/^GET \/me\/events\/occ1$/, { id: 'occ1', type: 'occurrence', seriesMasterId: 'master1', start: GRAPH_EVENT.start, end: GRAPH_EVENT.end }],
            [/^GET \/me\/events\/master1$/, Object.assign({}, GRAPH_EVENT, { id: 'master1' })]
        ]);
        const backend = new GraphBackend({ request });
        await backend.updateEvent('cal1', 'occ1', { title: 'New' }, { scope: 'series' });
        const patch = calls.find(call => call.method === 'patch');
        assert.equal(patch.url, '/me/events/master1');
        assert.deepEqual(patch.payload, { subject: 'New' });
    });

    await t.test('the organizer cancels a meeting rather than deleting it', async () => {
        const { calls, request } = recorder([
            [/^GET \/me\/events\/m1$/, Object.assign({}, GRAPH_EVENT, { id: 'm1', type: 'singleInstance', isOrganizer: true })]
        ]);
        await new GraphBackend({ request }).deleteEvent('cal1', 'm1', { comment: 'Sorry' });
        const cancel = calls.find(call => call.method === 'post');
        assert.equal(cancel.url, '/me/events/m1/cancel');
        assert.deepEqual(cancel.payload, { comment: 'Sorry' });
    });

    await t.test('answers an invitation with the event action', async () => {
        const { calls, request } = recorder([[/^GET/, GRAPH_EVENT]]);
        await new GraphBackend({ request }).respondToEvent('cal1', 'e1', { status: 'tentative', comment: 'maybe', notify: 'none' });
        assert.equal(calls[0].url, '/me/events/e1/tentativelyAccept');
        assert.deepEqual(calls[0].payload, { comment: 'maybe', sendResponse: false });
    });

    await t.test('follows a calendarView delta to the end and reports removals', async () => {
        const { calls, request } = recorder([
            [/calendarView\/delta$/, { value: [GRAPH_EVENT], '@odata.nextLink': 'https://graph.microsoft.com/v1.0/me/calendarView/delta?$skiptoken=2' }],
            [
                /skiptoken=2/,
                {
                    value: [{ id: 'gone', '@removed': { reason: 'deleted' } }],
                    '@odata.deltaLink': 'https://graph.microsoft.com/v1.0/me/calendarView/delta?$deltatoken=9'
                }
            ]
        ]);
        const result = await new GraphBackend({ request }).calendarChanges('cal1', { start: '2026-10-12T00:00:00.000Z', end: '2028-01-10T00:00:00.000Z' });
        assert.deepEqual(calls[0].payload, { startDateTime: '2026-10-12T00:00:00.000Z', endDateTime: '2028-01-10T00:00:00.000Z' });
        assert.equal(result.changes.length, 1);
        assert.deepEqual(result.removed, ['gone']);
        assert.match(result.cursor, /deltatoken=9/);

        const expired = new GraphBackend({
            request: async () => {
                const err = new Error('expired');
                err.oauthRequest = { status: 410 };
                throw err;
            }
        });
        assert.deepEqual(await expired.calendarChanges('cal1', { cursor: 'old' }), { changes: [], removed: [], cursor: null, reset: true });
    });

    await t.test('maps contacts to and from Graph slots', () => {
        const contact = graphContact({
            id: 'p1',
            parentFolderId: 'f1',
            givenName: 'Ann',
            surname: 'Example',
            displayName: 'Ann Example',
            emailAddresses: [{ address: 'ann@example.com' }],
            businessPhones: ['+1 1'],
            mobilePhone: '+1 2',
            homeAddress: { street: 'Main 1', city: 'Tallinn' },
            companyName: 'ACME',
            birthday: '1990-04-01T00:00:00Z',
            changeKey: 'c1'
        });
        assert.deepEqual(contact.phones, [
            { type: 'work', number: '+1 1' },
            { type: 'cell', number: '+1 2' }
        ]);
        assert.deepEqual(contact.addresses, [{ type: 'home', street: 'Main 1', locality: 'Tallinn' }]);
        assert.equal(contact.birthday, '1990-04-01');

        const body = toGraphContact({
            phones: [
                { type: 'home', number: '1' },
                { type: 'mobile', number: '2' }
            ],
            birthday: '--04-01'
        });
        assert.deepEqual(body.homePhones, ['1']);
        assert.equal(body.mobilePhone, '2');
        assert.equal(body.birthday, null, 'Graph can not store a birthday without a year');
    });
});

const GOOGLE_EVENT = {
    id: 'g1',
    iCalUID: 'uid-g1@google.com',
    status: 'confirmed',
    summary: 'Standup',
    start: { dateTime: '2027-01-12T09:00:00+02:00', timeZone: 'Europe/Tallinn' },
    end: { dateTime: '2027-01-12T09:15:00+02:00', timeZone: 'Europe/Tallinn' },
    recurrence: ['RRULE:FREQ=DAILY'],
    organizer: { email: 'ann@example.com', displayName: 'Ann' },
    attendees: [
        { email: 'ann@example.com', organizer: true, responseStatus: 'accepted' },
        { email: 'bob@example.com', self: true, responseStatus: 'needsAction', optional: true }
    ],
    transparency: 'transparent',
    reminders: { useDefault: false, overrides: [{ method: 'popup', minutes: 5 }] },
    hangoutLink: 'https://meet.google.com/abc',
    extendedProperties: { private: { emailengine: '{"crm":"1"}' } },
    eventType: 'default',
    etag: '"e1"'
};

test('Google backend', async t => {
    await t.test('normalizes an event', () => {
        const event = googleEvent(GOOGLE_EVENT, 'primary', { expanded: false });
        assert.equal(event.type, 'series');
        assert.deepEqual(event.start, { dateTime: '2027-01-12T07:00:00.000Z', timeZone: 'Europe/Tallinn' });
        assert.deepEqual(event.attendees, [
            { address: 'ann@example.com', role: 'chair', status: 'accepted' },
            { address: 'bob@example.com', role: 'optional', status: 'needs-action' }
        ]);
        assert.deepEqual(event.self, { organizer: false, status: 'needs-action' });
        assert.equal(event.busy, false);
        assert.deepEqual(event.conference, { provider: 'meet', url: 'https://meet.google.com/abc' });
        assert.deepEqual(event.metadata, { crm: '1' });
        assert.equal(
            googleEvent(Object.assign({}, GOOGLE_EVENT, { recurrence: undefined, recurringEventId: 'g0' }), 'p', { expanded: true }).type,
            'occurrence'
        );
        assert.equal(
            googleEvent(Object.assign({}, GOOGLE_EVENT, { recurrence: undefined, recurringEventId: 'g0' }), 'p', { expanded: false }).type,
            'exception'
        );
    });

    await t.test('creates an event with an id derived from the idempotency key, and finds it on a retry', async () => {
        const id = eventIdFor('key-1');
        assert.match(id, /^[0-9a-v]{5,1024}$/);
        assert.equal(eventIdFor('key-1'), id);

        const { calls, request } = recorder([
            [/calendarList\/primary$/, { id: 'primary', timeZone: 'Europe/Tallinn' }],
            [
                /^POST .*\/events/,
                () => {
                    const err = new Error('duplicate');
                    err.oauthRequest = { status: 409 };
                    throw err;
                }
            ],
            [/^GET .*\/events\//, Object.assign({}, GOOGLE_EVENT, { id })]
        ]);
        const event = await new GoogleBackend({ request }).createEvent(
            'primary',
            { title: 'x', start: { date: '2027-01-12' } },
            { idempotencyKey: 'key-1', notify: 'none' }
        );
        assert.equal(event.id, id);
        const post = calls.find(call => call.method === 'post');
        assert.match(post.url, /sendUpdates=none/);
        assert.equal(post.payload.id, id);
    });

    await t.test('answers an invitation by patching the own attendee entry', async () => {
        const { calls, request } = recorder([
            [/^GET .*\/events\/g1$/, JSON.parse(JSON.stringify(GOOGLE_EVENT))],
            [/^PATCH/, (url, payload) => Object.assign({}, GOOGLE_EVENT, payload)]
        ]);
        const event = await new GoogleBackend({ request }).respondToEvent('primary', 'g1', { status: 'declined' });
        const patch = calls.find(call => call.method === 'patch');
        assert.equal(patch.payload.attendees.find(entry => entry.self).responseStatus, 'declined');
        assert.equal(event.self.status, 'declined');
    });

    await t.test('refuses attachment writes', async () => {
        const backend = new GoogleBackend({ request: recorder([]).request });
        await assert.rejects(backend.addEventAttachment(), err => err.code === 'UnsupportedOperation');
    });

    await t.test('lists contact groups as address books, with every contact under myContacts', async () => {
        const { request } = recorder([
            [
                /contactGroups$/,
                {
                    contactGroups: [
                        { resourceName: 'contactGroups/myContacts', groupType: 'SYSTEM_CONTACT_GROUP' },
                        { resourceName: 'contactGroups/starred', groupType: 'SYSTEM_CONTACT_GROUP' },
                        { resourceName: 'contactGroups/abc', groupType: 'USER_CONTACT_GROUP', name: 'Friends' }
                    ]
                }
            ]
        ]);
        const books = await new GoogleBackend({ request }).listAddressBooks();
        assert.deepEqual(
            books.map(book => [book.id, book.name, book.primary]),
            [
                ['myContacts', 'My contacts', true],
                ['abc', 'Friends', false]
            ]
        );
    });

    await t.test('maps a person and writes only the fields given, with a field mask', () => {
        const contact = googleContact({
            resourceName: 'people/c123',
            etag: 'et',
            names: [{ givenName: 'Ann', familyName: 'Example', displayName: 'Ann Example', metadata: { primary: true } }],
            emailAddresses: [{ value: 'ann@example.com', type: 'work', metadata: { primary: true } }],
            birthdays: [{ date: { month: 4, day: 1 } }],
            memberships: [{ contactGroupMembership: { contactGroupId: 'myContacts' } }, { contactGroupMembership: { contactGroupId: 'abc' } }],
            clientData: [{ key: 'emailengine', value: '{"crm":"2"}' }]
        });
        assert.equal(contact.id, 'c123');
        assert.equal(contact.birthday, '--04-01');
        assert.deepEqual(contact.groups, ['abc']);
        assert.deepEqual(contact.metadata, { crm: '2' });

        const { body, fields } = toGooglePerson({ notes: 'hi', birthday: '1990-04-01' });
        assert.deepEqual(fields.sort(), ['biographies', 'birthdays']);
        assert.deepEqual(body.birthdays, [{ date: { year: 1990, month: 4, day: 1 } }]);
    });

    await t.test('an expired contacts sync token resets the collection', async () => {
        const backend = new GoogleBackend({
            request: async () => {
                const err = new Error('expired');
                err.oauthRequest = { status: 400, response: { error: { status: 'FAILED_PRECONDITION' } } };
                throw err;
            }
        });
        assert.deepEqual(await backend.contactChanges('myContacts', { cursor: 'old' }), { changes: [], removed: [], cursor: null, reset: true });
    });
});
