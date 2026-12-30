'use strict';

// The pure parts of CalDAV and CardDAV support: the WebDAV multistatus parsing and href handling,
// discovery candidates, the VTIMEZONE built from Intl, the event resource reads and patch-style
// writes, and the invitation emails sent for servers that do not schedule themselves.

process.env.TZ = 'Pacific/Kiritimati';

const test = require('node:test');
const assert = require('node:assert').strict;
const ical = require('ical.js');

const { parseMultistatus, decodeHref, encodeHref, hrefsOf } = require('@postalsys/dav-client');
const { discoverCandidates, domainsFor } = require('@postalsys/dav-client');
const { buildVTimezone, transitions } = require('@postalsys/dav-client');
const Ev = require('../lib/pim/dav/events');
const { itipMessage, organizerMessage } = require('../lib/pim/dav/imip');

test('WebDAV multistatus and hrefs', async t => {
    await t.test('reads the successful properties and the status of each response', () => {
        const body = `<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:" xmlns:cs="http://calendarserver.org/ns/">
  <d:sync-token>tok-2</d:sync-token>
  <d:response><d:href>/ann%40example.com/cal/</d:href>
    <d:propstat><d:prop><d:displayname>Work</d:displayname><cs:getctag>9</cs:getctag></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>
    <d:propstat><d:prop><d:owner/></d:prop><d:status>HTTP/1.1 404 Not Found</d:status></d:propstat>
  </d:response>
  <d:response><d:href>/ann%40example.com/cal/gone.ics</d:href><d:status>HTTP/1.1 404 Not Found</d:status></d:response>
</d:multistatus>`;
        const entries = parseMultistatus(body);
        assert.equal(entries.syncToken, 'tok-2');
        assert.equal(entries[0].href, '/ann@example.com/cal/');
        assert.deepEqual(entries[0].props, { displayname: 'Work', getctag: '9' });
        assert.equal(entries[1].status, 404);
    });

    await t.test('decodes every segment and encodes it again for a request', () => {
        assert.equal(decodeHref('/ann%40example.com/My%20Cal/'), '/ann@example.com/My Cal/');
        assert.equal(encodeHref('/ann@example.com/My Cal/'), '/ann@example.com/My%20Cal/');
        assert.equal(encodeHref(decodeHref('/a%2Fb/x.ics')), '/a%2Fb/x.ics', 'an encoded slash stays inside its segment');
        assert.deepEqual(hrefsOf({ href: ['/p%40x/'] }), ['/p@x/']);
    });
});

test('DAV discovery', async t => {
    await t.test('asks the email domain and the IMAP host domain', () => {
        assert.deepEqual(domainsFor('ann@example.com', 'imap.mailhost.net'), ['example.com', 'mailhost.net']);
        assert.deepEqual(domainsFor('ann@example.com', '10.0.0.1'), ['example.com']);
    });

    await t.test('lists a known provider first, then SRV with its TXT path, then .well-known', async () => {
        const resolver = {
            async resolveSrv(name) {
                if (name === '_caldavs._tcp.example.com') {
                    return [{ name: 'dav.example.com', port: 8443, priority: 10, weight: 0 }];
                }
                throw new Error('ENOTFOUND');
            },
            async resolveTxt(name) {
                if (name === '_caldavs._tcp.example.com') {
                    return [['path=/dav/']];
                }
                throw new Error('ENODATA');
            }
        };
        assert.deepEqual(await discoverCandidates({ email: 'ann@example.com', service: 'caldav', resolver }), [
            'https://dav.example.com:8443/dav/',
            'https://example.com/.well-known/caldav'
        ]);
        const icloud = await discoverCandidates({ email: 'ann@icloud.com', service: 'carddav', resolver });
        assert.equal(icloud[0], 'https://contacts.icloud.com/');
    });
});

test('VTIMEZONE from Intl', async t => {
    await t.test('finds the DST changes of a zone to the minute', () => {
        const changes = transitions('Europe/Tallinn', Date.UTC(2027, 0, 1), Date.UTC(2028, 0, 1));
        assert.deepEqual(
            changes.map(change => [new Date(change.at).toISOString(), change.from, change.to]),
            [
                ['2027-03-28T01:00:00.000Z', 120, 180],
                ['2027-10-31T01:00:00.000Z', 180, 120]
            ]
        );
        assert.deepEqual(transitions('Asia/Tokyo', Date.UTC(2027, 0, 1), Date.UTC(2028, 0, 1)), []);
    });

    await t.test('a series written in the zone keeps its wall time across DST', () => {
        const text = [
            'BEGIN:VCALENDAR',
            'VERSION:2.0',
            buildVTimezone('America/New_York', 2026, 2028),
            'BEGIN:VEVENT',
            'UID:x',
            'DTSTART;TZID=America/New_York:20270115T090000',
            'RRULE:FREQ=MONTHLY;COUNT=4',
            'END:VEVENT',
            'END:VCALENDAR'
        ].join('\r\n');
        const ctx = { resourceId: 'R', calendar: 'C', ownAddresses: [] };
        const starts = Ev.expandResource(text, ctx, '2027-01-01T00:00:00Z', '2027-06-01T00:00:00Z').map(event => event.start.dateTime);
        assert.deepEqual(starts, ['2027-01-15T14:00:00.000Z', '2027-02-15T14:00:00.000Z', '2027-03-15T13:00:00.000Z', '2027-04-15T13:00:00.000Z']);
    });
});

test('CalDAV event resources', async t => {
    const ctx = { resourceId: 'R', calendar: 'C', ownAddresses: ['ann@example.com'] };
    const input = {
        title: 'Weekly',
        start: { dateTime: '2027-01-12T07:00:00.000Z', timeZone: 'Europe/Tallinn' },
        end: { dateTime: '2027-01-12T08:00:00.000Z', timeZone: 'Europe/Tallinn' },
        recurrence: ['RRULE:FREQ=WEEKLY;COUNT=4'],
        attendees: [{ address: 'bob@example.com', role: 'optional' }],
        metadata: { crm: '9' }
    };
    const created = Ev.createResource(input, { uid: 'u1', organizer: { address: 'ann@example.com', name: 'Ann' } });
    const window = ['2027-01-01T00:00:00Z', '2027-03-01T00:00:00Z'];

    await t.test('writes the series with its zone, organizer and metadata', () => {
        assert.match(created, /DTSTART;TZID=Europe\/Tallinn:20270112T090000/);
        assert.match(created, /BEGIN:VTIMEZONE/);
        assert.match(created, /ORGANIZER;CN=Ann:mailto:ann@example\.com/);
        const { series } = Ev.readResource(created, ctx);
        assert.equal(series.type, 'series');
        assert.deepEqual(series.metadata, { crm: '9' });
        assert.deepEqual(series.self, { organizer: true, status: 'accepted' });
        assert.equal(Ev.resourceUid(created), 'u1');
    });

    await t.test('expands occurrences, puts a changed one in its place and drops a removed one', () => {
        const ids = Ev.expandResource(created, ctx, ...window).map(event => event.id);
        assert.deepEqual(ids, ['R~20270112T070000Z', 'R~20270119T070000Z', 'R~20270126T070000Z', 'R~20270202T070000Z']);

        const moved = Ev.updateResource(created, { recurrence: '20270119T070000Z', input: { title: 'Moved' } });
        assert.equal(moved.scheduling, true);
        const after = Ev.expandResource(moved.text, ctx, ...window);
        assert.deepEqual(
            after.map(event => [event.type, event.title]),
            [
                ['occurrence', 'Weekly'],
                ['exception', 'Moved'],
                ['occurrence', 'Weekly'],
                ['occurrence', 'Weekly']
            ]
        );

        const removed = Ev.removeOccurrence(moved.text, '20270119T070000Z');
        assert.deepEqual(
            Ev.expandResource(removed, ctx, ...window).map(event => event.id),
            ['R~20270112T070000Z', 'R~20270126T070000Z', 'R~20270202T070000Z']
        );
    });

    await t.test('a description change is not something attendees have to hear of', () => {
        assert.equal(Ev.updateResource(created, { input: { description: 'notes' } }).scheduling, false);
    });

    await t.test('a patch keeps what EmailEngine does not model', () => {
        const withCategory = created.replace('SUMMARY:Weekly', 'SUMMARY:Weekly\r\nCATEGORIES:Project X\r\nX-CUSTOM:kept');
        const { text } = Ev.updateResource(withCategory, { input: { title: 'Renamed' } });
        assert.match(text, /CATEGORIES:Project X/);
        assert.match(text, /X-CUSTOM:kept/);
        assert.match(text, /SUMMARY:Renamed/);
        assert.match(text, /SEQUENCE:1/, 'a scheduling change moves the sequence on');
    });

    await t.test('answers for the account on every VEVENT, and refuses when it is not invited', () => {
        const invited = Ev.createResource(Object.assign({}, input, { attendees: [{ address: 'ann@example.com' }] }), {
            uid: 'u2',
            organizer: { address: 'boss@example.com' }
        });
        const { text, organizer } = Ev.setPartstat(invited, ['ann@example.com'], 'tentative');
        assert.equal(organizer, 'boss@example.com');
        assert.match(text, /PARTSTAT=TENTATIVE/);
        assert.throws(
            () => Ev.setPartstat(invited, ['nobody@example.com'], 'accepted'),
            err => err.code === 'NotAnAttendee'
        );
    });

    await t.test('refuses an import that is not one event', () => {
        const two = created.replace('END:VCALENDAR', 'BEGIN:VEVENT\r\nUID:other\r\nDTSTART:20270101T000000Z\r\nEND:VEVENT\r\nEND:VCALENDAR');
        assert.throws(
            () => Ev.resourceUid(two),
            err => err.code === 'InvalidICalendar'
        );
    });
});

test('CalDAV resources with many changed occurrences or time zones of their own', async t => {
    const ctx = { resourceId: 'x', calendar: 'c', ownAddresses: [] };
    const input = (start, end, timeZone) => ({ title: 'T', start: { dateTime: start, timeZone }, end: { dateTime: end, timeZone } });

    await t.test('reads thousands of exceptions in linear time, each with its own etag', () => {
        const stamp = i => new Date(Date.UTC(2027, 0, 1, i)).toISOString().replace(/[-:]|\.000/g, '');
        const exceptions = Array.from({ length: 4000 }, (_, i) => [
            'BEGIN:VEVENT',
            'UID:m',
            `RECURRENCE-ID:${stamp(i)}`,
            `DTSTART:${stamp(i)}`,
            `SUMMARY:E${i}`,
            'END:VEVENT'
        ]).flat();
        const twice = ['BEGIN:VEVENT', 'UID:m', `RECURRENCE-ID:${stamp(5)}`, `DTSTART:${stamp(5)}`, 'SUMMARY:second', 'END:VEVENT'];
        const master = ['BEGIN:VEVENT', 'UID:m', `DTSTART:${stamp(0)}`, 'RRULE:FREQ=HOURLY;COUNT=4000', 'SUMMARY:S', 'END:VEVENT'];
        const text = ['BEGIN:VCALENDAR', ...master, ...exceptions, 'END:VCALENDAR', ''].join('\r\n');
        const start = Date.now();
        const { exceptions: read } = Ev.readResource(text, ctx);
        assert.ok(Date.now() - start < 1500, `${Date.now() - start} ms`);
        assert.equal(new Set(read.map(event => event.etag)).size, 4000);
        assert.equal(Ev.expandResource(text, ctx, '2027-01-01T00:00:00Z', '2028-01-01T00:00:00Z').length, 4000);

        const [first] = Ev.readResource(['BEGIN:VCALENDAR', ...exceptions.slice(30, 36), ...twice, 'END:VCALENDAR', ''].join('\r\n'), ctx).exceptions;
        const [alone] = Ev.readResource(['BEGIN:VCALENDAR', ...exceptions.slice(30, 36), 'END:VCALENDAR', ''].join('\r\n'), ctx).exceptions;
        assert.equal(first.etag, alone.etag, 'the first of two with the same start wins');
    });

    await t.test('a zone definition in one resource does not change the times of another', () => {
        const wrong = ['BEGIN:VTIMEZONE', 'TZID:Asia/Tokyo', 'BEGIN:STANDARD', 'DTSTART:19700101T000000', 'TZOFFSETFROM:-0900', 'TZOFFSETTO:-0900'];
        const theirs = [...wrong, 'END:STANDARD', 'END:VTIMEZONE', 'BEGIN:VEVENT', 'UID:a', 'DTSTART;TZID=Asia/Tokyo:20270101T090000', 'END:VEVENT'];
        Ev.readResource(['BEGIN:VCALENDAR', ...theirs, 'END:VCALENDAR', ''].join('\r\n'), ctx);
        const text = Ev.createResource(input('2027-01-12T08:00:00.000Z', '2027-01-12T09:00:00.000Z', 'Asia/Tokyo'), { uid: 'b' });
        assert.match(text, /DTSTART;TZID=Asia\/Tokyo:20270112T170000/);
        const series = text.replace('SUMMARY:T', 'SUMMARY:T\r\nRRULE:FREQ=DAILY;COUNT=3');
        assert.match(Ev.removeOccurrence(series, '20270113T080000Z'), /EXDATE;TZID=Asia\/Tokyo:20270113T170000/);
    });

    await t.test('an event of an earlier year does not fix the zone for later ones', () => {
        Ev.createResource(input('2020-07-01T08:00:00.000Z', '2020-07-01T09:00:00.000Z', 'Europe/Helsinki'), { uid: 'c' });
        const text = Ev.createResource(input('2027-07-12T08:00:00.000Z', '2027-07-12T09:00:00.000Z', 'Europe/Helsinki'), { uid: 'd' });
        assert.match(text, /DTSTART;TZID=Europe\/Helsinki:20270712T110000/);
    });

    await t.test('a zone that is named but not defined is read by its name', () => {
        const bare = ['BEGIN:VCALENDAR', 'BEGIN:VEVENT', 'UID:z', 'DTSTART;TZID=Asia/Tokyo:20270112T170000', 'END:VEVENT', 'END:VCALENDAR', ''].join('\r\n');
        assert.equal(Ev.readResource(bare, ctx).series.start.dateTime, '2027-01-12T08:00:00.000Z');
    });
});

test('invitation emails for servers that do not send them', async t => {
    const text = Ev.createResource(
        {
            title: 'Planning',
            start: { dateTime: '2027-01-12T07:00:00.000Z', timeZone: 'Etc/UTC' },
            end: { dateTime: '2027-01-12T08:00:00.000Z', timeZone: 'Etc/UTC' },
            attendees: [{ address: 'bob@example.com', name: 'Bob' }],
            metadata: { private: 'yes' },
            reminders: [{ minutesBefore: 5 }]
        },
        { uid: 'u3', organizer: { address: 'ann@example.com' } }
    );

    await t.test('a REQUEST carries the method and leaves out private properties and alarms', () => {
        const message = itipMessage(text, 'REQUEST');
        assert.match(message.text, /METHOD:REQUEST/);
        assert.doesNotMatch(message.text, /X-EMAILENGINE-METADATA/);
        assert.doesNotMatch(message.text, /VALARM/);
        assert.deepEqual(message.attendees, [{ address: 'bob@example.com', name: 'Bob' }]);

        const data = organizerMessage(Object.assign({ method: 'REQUEST', ownAddresses: ['ann@example.com'] }, message));
        assert.deepEqual(data.to, [{ address: 'bob@example.com', name: 'Bob' }]);
        assert.equal(data.subject, 'Invitation: Planning');
        assert.equal(data.icalEvent.method, 'REQUEST');
    });

    await t.test('a CANCEL marks the event cancelled and moves the sequence on', () => {
        const message = itipMessage(text, 'CANCEL');
        const vevent = new ical.Component(ical.parse(message.text)).getFirstSubcomponent('vevent');
        assert.equal(vevent.getFirstPropertyValue('status'), 'CANCELLED');
        assert.equal(vevent.getFirstPropertyValue('sequence'), 1);
        assert.equal(organizerMessage(Object.assign({ method: 'CANCEL', ownAddresses: [], update: true }, message)).subject, 'Cancelled: Planning');
    });

    await t.test('nobody but the account invited means no email', () => {
        assert.equal(
            organizerMessage({ method: 'REQUEST', text, title: 'x', attendees: [{ address: 'ann@example.com' }], ownAddresses: ['ann@example.com'] }),
            null
        );
    });
});

test('meeting messages applied to a stored event', async t => {
    const organizerCopy = Ev.createResource(
        {
            title: 'Review',
            start: { dateTime: '2027-01-12T07:00:00.000Z', timeZone: 'Etc/UTC' },
            end: { dateTime: '2027-01-12T08:00:00.000Z', timeZone: 'Etc/UTC' },
            recurrence: ['RRULE:FREQ=DAILY;COUNT=3'],
            attendees: [{ address: 'bob@example.com' }]
        },
        { uid: 'm1', organizer: { address: 'ann@example.com' } }
    );
    const own = ['ann@example.com'];
    const reply = (from, partstat, sequence = 0) =>
        new ical.Component(
            ical.parse(
                [
                    'BEGIN:VCALENDAR',
                    'VERSION:2.0',
                    'METHOD:REPLY',
                    'BEGIN:VEVENT',
                    'UID:m1',
                    `SEQUENCE:${sequence}`,
                    'DTSTAMP:20270101T000000Z',
                    'ORGANIZER:mailto:ann@example.com',
                    `ATTENDEE;PARTSTAT=${partstat}:mailto:${from}`,
                    'END:VEVENT',
                    'END:VCALENDAR'
                ].join('\r\n')
            )
        );

    await t.test("an attendee's reply updates the organizer's copy, once", () => {
        const result = Ev.applyItip(organizerCopy, reply('bob@example.com', 'ACCEPTED'), { method: 'REPLY', sender: 'bob@example.com', ownAddresses: own });
        assert.match(result.text, /PARTSTAT=ACCEPTED/);
        assert.deepEqual(Ev.applyItip(result.text, reply('bob@example.com', 'ACCEPTED'), { method: 'REPLY', sender: 'bob@example.com', ownAddresses: own }), {
            reason: 'unchanged'
        });
    });

    await t.test('a reply from someone else, a stale one, or to a copy the account does not organize changes nothing', () => {
        assert.deepEqual(
            Ev.applyItip(organizerCopy, reply('bob@example.com', 'DECLINED'), { method: 'REPLY', sender: 'mallory@example.com', ownAddresses: own }),
            {
                reason: 'sender-mismatch'
            }
        );
        const moved = Ev.updateResource(organizerCopy, { input: { title: 'Moved' } }).text;
        assert.deepEqual(Ev.applyItip(moved, reply('bob@example.com', 'DECLINED', 0), { method: 'REPLY', sender: 'bob@example.com', ownAddresses: own }), {
            reason: 'stale'
        });
        assert.deepEqual(
            Ev.applyItip(organizerCopy, reply('bob@example.com', 'DECLINED'), {
                method: 'REPLY',
                sender: 'bob@example.com',
                ownAddresses: ['bob@example.com']
            }),
            {
                reason: 'not-organizer'
            }
        );
    });

    const attendeeCopy = Ev.setPartstat(organizerCopy, ['bob@example.com'], 'accepted').text;
    const fromOrganizer = (method, sequence, extra = []) =>
        new ical.Component(
            ical.parse(
                [
                    'BEGIN:VCALENDAR',
                    'VERSION:2.0',
                    `METHOD:${method}`,
                    'BEGIN:VEVENT',
                    'UID:m1',
                    `SEQUENCE:${sequence}`,
                    'DTSTAMP:20270102T000000Z',
                    'DTSTART:20270112T090000Z',
                    'DTEND:20270112T100000Z',
                    'SUMMARY:Review (new time)',
                    'ORGANIZER:mailto:ann@example.com',
                    'ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:bob@example.com',
                    ...extra,
                    'END:VEVENT',
                    'END:VCALENDAR'
                ].join('\r\n')
            )
        );

    await t.test("the organizer's update replaces the copy and keeps the account's answer", () => {
        const result = Ev.applyItip(attendeeCopy, fromOrganizer('REQUEST', 1), {
            method: 'REQUEST',
            sender: 'ann@example.com',
            ownAddresses: ['bob@example.com']
        });
        assert.match(result.text, /SUMMARY:Review \(new time\)/);
        assert.match(result.text, /PARTSTAT=ACCEPTED/);
        assert.doesNotMatch(result.text, /METHOD:/);
        assert.deepEqual(
            Ev.applyItip(attendeeCopy, fromOrganizer('REQUEST', 0), { method: 'REQUEST', sender: 'ann@example.com', ownAddresses: ['bob@example.com'] }),
            { reason: 'stale' }
        );
        assert.deepEqual(
            Ev.applyItip(attendeeCopy, fromOrganizer('REQUEST', 5), { method: 'REQUEST', sender: 'mallory@example.com', ownAddresses: ['bob@example.com'] }),
            {
                reason: 'sender-mismatch'
            }
        );
    });

    await t.test("the organizer's change of one occurrence leaves the rest of the series alone", () => {
        const at = (day, hour) => `202701${day}T${hour}0000Z`;
        const vevent = (...props) => [
            'BEGIN:VEVENT',
            'UID:series',
            'ORGANIZER:mailto:ann@example.com',
            ...props,
            'ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:bob@example.com',
            'END:VEVENT'
        ];
        const wrap = (...entries) => ['BEGIN:VCALENDAR', ...entries.flat(), 'END:VCALENDAR', ''].join('\r\n');
        const answered = text => text.replaceAll('NEEDS-ACTION', 'ACCEPTED');
        const stored = answered(
            wrap(
                vevent(`DTSTART:${at(11, '08')}`, `DTEND:${at(11, '09')}`, 'RRULE:FREQ=DAILY;COUNT=5', 'SEQUENCE:3', 'SUMMARY:Series'),
                vevent(`RECURRENCE-ID:${at(12, '08')}`, `DTSTART:${at(12, 10)}`, `DTEND:${at(12, 11)}`, 'SEQUENCE:3', 'SUMMARY:Moved')
            )
        );
        const request = (day, sequence, title) =>
            new ical.Component(
                ical.parse(
                    wrap(
                        ['METHOD:REQUEST'],
                        vevent(`RECURRENCE-ID:${at(day, '08')}`, `DTSTART:${at(day, 14)}`, `DTEND:${at(day, 15)}`, `SEQUENCE:${sequence}`, `SUMMARY:${title}`)
                    )
                )
            );
        const opts = { method: 'REQUEST', sender: 'ann@example.com', ownAddresses: ['bob@example.com'] };
        const titles = text =>
            Ev.expandResource(text, { resourceId: 'r', calendar: 'c', ownAddresses: ['bob@example.com'] }, '2027-01-01T00:00:00Z', '2027-02-01T00:00:00Z')
                .sort((a, b) => (a.start.dateTime < b.start.dateTime ? -1 : 1))
                .map(entry => `${entry.title} ${entry.start.dateTime.slice(8, 13)} ${entry.self.status}`);

        const { text } = Ev.applyItip(stored, request(13, 4, 'Later'), opts);
        assert.deepEqual(titles(text), [
            'Series 11T08 accepted',
            'Moved 12T10 accepted',
            'Later 13T14 accepted',
            'Series 14T08 accepted',
            'Series 15T08 accepted'
        ]);
        assert.deepEqual(Ev.applyItip(text, request(13, 4, 'Later'), opts), { reason: 'stale' }, 'the same message again');
        assert.deepEqual(Ev.applyItip(stored, request(13, 2, 'Old'), opts), { reason: 'stale' }, 'older than the series');
        assert.deepEqual(Ev.applyItip(stored, request(12, 3, 'Old'), opts), { reason: 'stale' }, 'not newer than the changed occurrence');
        assert.match(titles(Ev.applyItip(stored, request(12, 4, 'Again'), opts).text).join(), /Again 12T14/);
    });

    await t.test('a cancellation removes the event, or the one occurrence it names', () => {
        assert.deepEqual(
            Ev.applyItip(attendeeCopy, fromOrganizer('CANCEL', 1), { method: 'CANCEL', sender: 'ann@example.com', ownAddresses: ['bob@example.com'] }),
            {
                deleted: true,
                text: ''
            }
        );
        const one = Ev.applyItip(attendeeCopy, fromOrganizer('CANCEL', 1, ['RECURRENCE-ID:20270113T070000Z']), {
            method: 'CANCEL',
            sender: 'ann@example.com',
            ownAddresses: ['bob@example.com']
        });
        const ctx = { resourceId: 'R', calendar: 'C', ownAddresses: ['bob@example.com'] };
        assert.deepEqual(
            Ev.expandResource(one.text, ctx, '2027-01-01T00:00:00Z', '2027-02-01T00:00:00Z').map(event => event.id),
            ['R~20270112T070000Z', 'R~20270114T070000Z']
        );
    });
});

test('DAV requests stay on the account server', async t => {
    const { DavClient } = require('@postalsys/dav-client');
    const { decodeId } = require('../lib/pim/backends/dav');
    const client = new DavClient({ baseUrl: 'https://dav.example.com/', fetch: async () => assert.fail('no request expected') });

    await t.test('a path or URL naming another host is refused before anything is sent', () => {
        for (const href of ['//attacker.example/x/', 'https://attacker.example/x/', '/a\\b', '/x\u0000y']) {
            assert.throws(
                () => client.resolve(href),
                err => err.code === 'DavInvalidPath',
                href
            );
        }
        assert.equal(client.resolve('/ann@example.com/cal/'), 'https://dav.example.com/ann@example.com/cal/');
        assert.equal(client.resolve('https://dav.example.com/x'), 'https://dav.example.com/x');
    });

    await t.test('an ID that decodes to another host is not found', () => {
        const id = Buffer.from('//attacker.example/x/').toString('base64url');
        assert.throws(
            () => decodeId(id, 'Calendar'),
            err => err.statusCode === 404
        );
        assert.equal(decodeId(Buffer.from('/cal/x/').toString('base64url'), 'Calendar'), '/cal/x/');
    });
});
