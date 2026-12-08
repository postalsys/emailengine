'use strict';

// The CalDAV and CardDAV backend against a real server: Radicale, which does not schedule on the
// server, so the invitation emails EmailEngine sends for it are exercised too. Runs when
// EE_DAV_TEST_URL names the server (CI starts one from test/fixtures/radicale; locally:
// docker run -p 127.0.0.1:5232:5232 -v $PWD/test/fixtures/radicale:/config:ro tomsquest/docker-radicale),
// and is skipped otherwise.

const test = require('node:test');
const assert = require('node:assert').strict;

const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const exitWhenStandalone = require('./helpers/exit-standalone');
const { DavBackend } = require('../lib/pim/backends/dav');
const { syncFeature } = require('../lib/pim/sync');
const { PimIndex } = require('../lib/pim/index-store');

registerRedisTeardown(redis);
exitWhenStandalone();

const SERVER = process.env.EE_DAV_TEST_URL;
const skip = SERVER ? false : 'EE_DAV_TEST_URL is not set';

const WINDOW = { start: '2027-01-01T00:00:00Z', end: '2027-03-01T00:00:00Z' };

test('CalDAV and CardDAV against Radicale', { skip }, async t => {
    const account = `pim-dav-live-${process.pid}-${Date.now()}`;
    const sent = [];
    const backend = new DavBackend({
        accountData: {
            email: 'ann@example.com',
            name: 'Ann',
            dav: { caldavUrl: SERVER, carddavUrl: SERVER, auth: { user: 'ann@example.com', pass: 'secret' } }
        },
        redis,
        account,
        logger: { warn() {}, debug() {}, info() {}, error() {} },
        mailer: async data => sent.push(data)
    });

    t.after(async () => {
        const keys = await redis.keys(`*${account}*`);
        if (keys.length) {
            await redis.del(...keys);
        }
    });

    let calendar;
    let series;

    await t.test('finds the account home and creates a calendar', async () => {
        calendar = await backend.createCalendar({ name: `Test ${Date.now()}` });
        assert.ok(calendar.components.includes('event'));
        assert.ok((await backend.listCalendars()).some(entry => entry.id === calendar.id));
        const status = await backend.service('caldav');
        assert.equal(status.serverSchedules, false, 'Radicale leaves the invitations to the client');
    });

    await t.test('creates a meeting series and emails the invitation itself', async () => {
        series = await backend.createEvent(calendar.id, {
            title: 'Weekly',
            start: { dateTime: '2027-01-12T07:00:00.000Z', timeZone: 'Europe/Tallinn' },
            end: { dateTime: '2027-01-12T08:00:00.000Z', timeZone: 'Europe/Tallinn' },
            recurrence: ['RRULE:FREQ=WEEKLY;COUNT=4'],
            attendees: [{ address: 'bob@example.com' }]
        });
        assert.equal(series.type, 'series');
        assert.equal(sent.length, 1);
        assert.equal(sent[0].subject, 'Invitation: Weekly');
        assert.equal(sent[0].icalEvent.method, 'REQUEST');
    });

    await t.test('an idempotency key returns the event the first request created', async () => {
        const first = await backend.createEvent(
            calendar.id,
            { title: 'Once', start: { date: '2027-02-01' }, end: { date: '2027-02-02' } },
            { idempotencyKey: 'k1' }
        );
        const again = await backend.createEvent(
            calendar.id,
            { title: 'Once', start: { date: '2027-02-01' }, end: { date: '2027-02-02' } },
            { idempotencyKey: 'k1' }
        );
        assert.equal(again.id, first.id);
    });

    await t.test('changes one occurrence and removes another', async () => {
        const occurrences = (await backend.listEvents(calendar.id, Object.assign({ expand: true }, WINDOW))).filter(event => event.seriesId === series.id);
        assert.equal(occurrences.length, 4);

        const moved = await backend.updateEvent(calendar.id, occurrences[1].id, { title: 'Moved' }, { scope: 'instance' });
        assert.equal(moved.type, 'exception');
        assert.equal(sent[sent.length - 1].subject, 'Updated invitation: Weekly');

        await backend.deleteEvent(calendar.id, occurrences[2].id, {});
        assert.equal(sent[sent.length - 1].icalEvent.method, 'CANCEL');

        const after = (await backend.listEvents(calendar.id, Object.assign({ expand: true }, WINDOW))).filter(event => event.seriesId === series.id);
        assert.deepEqual(
            after.map(event => [event.type, event.title]),
            [
                ['occurrence', 'Weekly'],
                ['exception', 'Moved'],
                ['occurrence', 'Weekly']
            ]
        );
    });

    await t.test('changes an occurrence and every one after it', async () => {
        const { editFollowing } = require('../lib/pim/recurrence-split');
        const daily = await backend.createEvent(calendar.id, {
            title: 'Standup',
            start: { dateTime: '2027-02-01T08:00:00.000Z', timeZone: 'Europe/Tallinn' },
            end: { dateTime: '2027-02-01T08:15:00.000Z', timeZone: 'Europe/Tallinn' },
            recurrence: ['RRULE:FREQ=DAILY;COUNT=5']
        });
        const of = async seriesId =>
            (await backend.listEvents(calendar.id, Object.assign({ expand: true }, WINDOW))).filter(event => event.seriesId === seriesId);
        const occurrences = await of(daily.id);
        assert.equal(occurrences.length, 5);

        const moved = await editFollowing(backend, {
            calendar: calendar.id,
            event: occurrences[2].id,
            input: { title: 'Standup v2' },
            options: { notify: 'none' }
        });
        assert.equal(moved.title, 'Standup v2');
        assert.deepEqual(moved.recurrence, ['RRULE:FREQ=DAILY;COUNT=3']);
        assert.equal((await of(daily.id)).length, 2, 'the old series ends before the split');
        assert.deepEqual(
            (await of(moved.id)).map(event => event.start.dateTime),
            ['2027-02-03T08:00:00.000Z', '2027-02-04T08:00:00.000Z', '2027-02-05T08:00:00.000Z']
        );

        const removed = await editFollowing(backend, { calendar: calendar.id, event: (await of(moved.id))[1].id, options: {} }, true);
        assert.equal(removed.deleted, true);
        assert.equal((await of(moved.id)).length, 1);
        await backend.deleteEvent(calendar.id, daily.id, { scope: 'series' });
        await backend.deleteEvent(calendar.id, moved.id, { scope: 'series' });
    });

    await t.test('keeps tasks in a task list of their own', async () => {
        const list = await backend.createTaskList({ name: 'Chores' });
        assert.ok((await backend.listTaskLists()).some(entry => entry.id === list.id));
        assert.ok(!(await backend.listCalendars()).find(entry => entry.id === list.id).components.includes('event'), 'a task list holds no events');

        const first = await backend.taskChanges(list.id, {});
        const task = await backend.createTask(list.id, { title: 'Water plants', due: { date: '2027-01-15' }, priority: 'high' });
        assert.deepEqual([task.title, task.status, task.due, task.priority], ['Water plants', 'needsAction', { date: '2027-01-15' }, 'high']);

        const done = await backend.updateTask(list.id, task.id, { status: 'completed' });
        assert.equal(done.status, 'completed');
        assert.ok(done.completed);
        assert.deepEqual(
            (await backend.listTasks(list.id)).map(entry => entry.title),
            ['Water plants']
        );

        const changed = await backend.taskChanges(list.id, { cursor: first.cursor });
        assert.deepEqual(
            changed.changes.map(entry => entry.id),
            [task.id]
        );
        await backend.deleteTask(list.id, task.id);
        assert.deepEqual((await backend.taskChanges(list.id, { cursor: changed.cursor })).removed, [task.id]);
        await backend.deleteTaskList(list.id);
    });

    await t.test('stores and reads back an attachment inline', async () => {
        const { id } = await backend.addEventAttachment(calendar.id, series.id, {
            filename: 'notes.txt',
            contentType: 'text/plain',
            content: Buffer.from('hello')
        });
        const file = await backend.getEventAttachment(calendar.id, series.id, id);
        assert.equal(file.content.toString(), 'hello');
    });

    await t.test('a sync round reports what changed through sync-collection', async () => {
        const index = new PimIndex(redis, account);
        const emitted = [];
        const run = () => syncFeature({ backend, index, feature: 'calendar', emit: (name, data) => emitted.push({ name, data }) });
        await run();
        assert.deepEqual(emitted, []);

        await backend.updateEvent(calendar.id, series.id, { location: 'Room 2' }, { scope: 'series' });
        await run();
        assert.deepEqual(
            emitted.filter(entry => entry.data.calendar === calendar.id).map(entry => [entry.name, entry.data.id]),
            [['calendarEventUpdated', series.id]]
        );
    });

    await t.test('contacts round-trip and keep what the model does not carry', async () => {
        const book = await backend.createAddressBook({ name: `People ${Date.now()}` });
        const imported = await backend.importContact(
            book.id,
            'BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Bob B\r\nN:B;Bob;;;\r\nEMAIL:bob@example.com\r\nX-CUSTOM:kept\r\nEND:VCARD\r\n'
        );
        const updated = await backend.updateContact(book.id, imported.id, { phones: [{ type: 'cell', number: '+1 222' }] });
        assert.deepEqual(updated.phones, [{ type: 'cell', number: '+1 222' }]);
        assert.match(await backend.getContactVCard(book.id, imported.id), /X-CUSTOM:kept/);

        await backend.setContactPhoto(book.id, imported.id, { contentType: 'image/png', content: Buffer.from('PNG') });
        assert.equal((await backend.getContactPhoto(book.id, imported.id)).content.toString(), 'PNG');

        assert.equal((await backend.searchContacts('bob')).length >= 1, true);
        await backend.deleteContact(book.id, imported.id);
        await backend.deleteAddressBook(book.id);
    });

    await t.test('a wrong password reads as an app password problem', async () => {
        const wrong = new DavBackend({
            accountData: { email: 'ann@example.com', dav: { caldavUrl: SERVER, auth: { user: 'ann@example.com', pass: 'nope' } } },
            redis,
            account: `${account}-wrong`,
            logger: { warn() {}, debug() {} }
        });
        await assert.rejects(wrong.listCalendars(), err => err.code === 'DavAuthenticationFailed' && err.statusCode === 403);
    });

    await t.test("an attendee's emailed reply updates the stored meeting, a forged one does not", async () => {
        const uid = (await backend.getEvent(calendar.id, series.id)).uid;
        const reply = from =>
            [
                'BEGIN:VCALENDAR',
                'VERSION:2.0',
                'METHOD:REPLY',
                'BEGIN:VEVENT',
                `UID:${uid}`,
                'SEQUENCE:5',
                'DTSTAMP:20270101T000000Z',
                'ORGANIZER:mailto:ann@example.com',
                `ATTENDEE;PARTSTAT=ACCEPTED:mailto:${from}`,
                'END:VEVENT',
                'END:VCALENDAR'
            ].join('\r\n');
        assert.deepEqual(await backend.applyItip(reply('bob@example.com'), { sender: 'mallory@example.com' }), { applied: false, reason: 'sender-mismatch' });
        const result = await backend.applyItip(reply('bob@example.com'), { sender: 'bob@example.com' });
        assert.equal(result.applied, true);
        const event = await backend.getEvent(calendar.id, series.id);
        assert.equal(event.attendees.find(attendee => attendee.address === 'bob@example.com').status, 'accepted');
    });

    await t.test('an invitation answered by email is stored with the answer', async () => {
        const invitation = [
            'BEGIN:VCALENDAR',
            'VERSION:2.0',
            'METHOD:REQUEST',
            'BEGIN:VEVENT',
            `UID:invite-${Date.now()}@example.com`,
            'DTSTAMP:20270101T000000Z',
            'DTSTART:20270210T090000Z',
            'DTEND:20270210T100000Z',
            'SUMMARY:External meeting',
            'ORGANIZER:mailto:boss@example.com',
            'ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:ann@example.com',
            'END:VEVENT',
            'END:VCALENDAR'
        ].join('\r\n');
        const stored = await backend.storeInvitation(invitation, 'tentative');
        const event = await backend.getEvent(stored.calendar, stored.id);
        assert.equal(event.title, 'External meeting');
        assert.deepEqual(event.self, { organizer: false, status: 'tentative' });
        await backend.deleteEvent(stored.calendar, stored.id, { notify: 'none' });
    });

    await t.test('cleans up', async () => {
        await backend.deleteCalendar(calendar.id);
    });
});
