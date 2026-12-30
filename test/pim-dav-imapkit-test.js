'use strict';

// The CalDAV backend against ImapKit's CalDAV and CardDAV emulator, which schedules on the server
// (RFC 6638), keeps managed attachments (RFC 8607) and writes events it was not given as text with
// a VTIMEZONE of their own zone: the paths a Radicale server (test/pim-dav-live-test.js) never
// takes. Hermetic: ImapKit runs in this process on a loopback port.

const test = require('node:test');
const assert = require('node:assert').strict;

const imapkit = require('imapkit');
const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const exitWhenStandalone = require('./helpers/exit-standalone');
const { DavBackend } = require('../lib/pim/backends/dav');
const { PimService } = require('../lib/pim/service');

registerRedisTeardown(redis);
exitWhenStandalone();

const WINDOW = { start: '2027-03-01T00:00:00Z', end: '2027-05-01T00:00:00Z' };
const quiet = { warn() {}, debug() {}, info() {}, error() {} };

test('CalDAV against an ImapKit server that schedules and keeps attachments', async t => {
    const server = imapkit({
        dav: {},
        users: { 'ann@example.com': { password: 'secret' }, 'bob@example.com': { password: 'secret' } }
    });
    await server.start(0, '127.0.0.1');
    const prefix = `pim-dav-imapkit-${process.pid}-${Date.now()}`;
    const sent = [];
    const backendFor = user =>
        new DavBackend({
            accountData: {
                email: user,
                name: user.split('@')[0],
                dav: { caldavUrl: server.davUrl + '/dav/', carddavUrl: server.davUrl + '/dav/', auth: { user, pass: 'secret' } }
            },
            redis,
            account: `${prefix}-${user}`,
            logger: quiet,
            mailer: async data => sent.push(data)
        });
    const ann = backendFor('ann@example.com');
    const bob = backendFor('bob@example.com');

    t.after(async () => {
        await server.stop();
        const keys = await redis.keys(`*${prefix}*`);
        if (keys.length) {
            await redis.del(...keys);
        }
    });

    const primary = async backend => (await backend.listCalendars()).find(entry => entry.components.includes('event'));
    let annCalendar;
    let bobCalendar;
    let meeting;

    await t.test('discovers a server that schedules and keeps attachments itself', async () => {
        const status = await ann.service('caldav');
        assert.equal(status.serverSchedules, true);
        assert.equal(status.managedAttachments, true);
        annCalendar = await primary(ann);
        bobCalendar = await primary(bob);
        assert.ok(annCalendar && bobCalendar);
    });

    await t.test('an invitation reaches the attendee through the server, and no email is sent', async () => {
        meeting = await ann.createEvent(annCalendar.id, {
            title: 'Planning',
            start: { dateTime: '2027-03-10T08:00:00.000Z', timeZone: 'Europe/Tallinn' },
            end: { dateTime: '2027-03-10T09:00:00.000Z', timeZone: 'Europe/Tallinn' },
            attendees: [{ address: 'bob@example.com' }]
        });
        assert.equal(sent.length, 0, 'the server schedules, so EmailEngine does not email the invitation');
        const invited = (await bob.listEvents(bobCalendar.id, WINDOW)).find(event => event.title === 'Planning');
        assert.ok(invited, 'the invitation is in the attendee calendar');
        assert.equal(invited.self.organizer, false);
        assert.equal(invited.self.status, 'needs-action');
    });

    await t.test('a UID is looked up whole, not as a part of another', async () => {
        const text = uid =>
            [
                'BEGIN:VCALENDAR',
                'VERSION:2.0',
                'PRODID:x',
                'BEGIN:VEVENT',
                `UID:${uid}`,
                'DTSTAMP:20270101T000000Z',
                'DTSTART:20270601T080000Z',
                'END:VEVENT',
                'END:VCALENDAR',
                ''
            ].join('\r\n');
        const stored = {};
        for (const uid of ['abc-10@corp.example', 'abc-1']) {
            stored[uid] = (await ann.importEvent(annCalendar.id, Buffer.from(text(uid)).toString('base64'))).id;
        }
        assert.equal((await ann.findEventByUid('abc-1')).id, stored['abc-1']);
        assert.equal((await ann.findEventByUid('abc-10@corp.example')).id, stored['abc-10@corp.example']);
        assert.equal(await ann.findEventByUid('-'), null);
        assert.equal(await ann.findEventByUid('abc'), null);
    });

    // The login of the account covers everything on the server, a token only one kind of it
    await t.test('an id only names an item of its own kind', async () => {
        const [book] = await ann.listAddressBooks();
        const contact = await ann.createContact(book.id, { name: { given: 'Ada', family: 'Lovelace' } });
        const event = (await ann.listEvents(annCalendar.id, WINDOW))[0];
        const path = id => Buffer.from(id, 'base64url').toString();
        const id = value => Buffer.from(value).toString('base64url');
        const notFound = err => err.statusCode === 404;
        const dotted = id(path(event.id).replace(/[^/]+$/, `../${path(contact.id).split('/').slice(-2).join('/')}`));

        for (const other of [contact.id, dotted, id('/dav/secret.txt'), id(`${path(event.id)}?x=1`)]) {
            await assert.rejects(ann.getEvent(annCalendar.id, other), notFound, path(other));
            await assert.rejects(ann.deleteEvent(annCalendar.id, other), notFound, path(other));
            await assert.rejects(ann.getEventICalendar(annCalendar.id, other), notFound, path(other));
        }
        for (const other of [event.id, id('/dav/secret.txt')]) {
            await assert.rejects(ann.getContact(book.id, other), notFound, path(other));
            await assert.rejects(ann.deleteContact(book.id, other), notFound, path(other));
            await assert.rejects(ann.getTask(annCalendar.id, other), notFound, path(other));
        }
        await assert.rejects(ann.deleteCalendar(book.id), notFound);
        await assert.rejects(ann.updateCalendar(book.id, { name: 'x' }), notFound);
        await assert.rejects(ann.listEvents(book.id, WINDOW), notFound);
        await assert.rejects(ann.createContact(annCalendar.id, { name: { given: 'x' } }), notFound);

        assert.equal((await ann.getContact(book.id, contact.id)).name.given, 'Ada');
        assert.equal((await ann.getEvent(annCalendar.id, event.id)).id, event.id);
        await ann.deleteContact(book.id, contact.id);

        // an address in the event is not fetched with the login of the account
        const withLink = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:x', 'BEGIN:VEVENT', 'UID:linked', 'DTSTAMP:20270101T000000Z', 'DTSTART:20270602T080000Z'];
        const ics = [...withLink, `ATTACH:${server.davUrl}${path(event.id)}`, 'END:VEVENT', 'END:VCALENDAR', ''].join('\r\n');
        const linked = await ann.importEvent(annCalendar.id, Buffer.from(ics).toString('base64'));
        const [attachment] = await ann.listEventAttachments(annCalendar.id, linked.id);
        const read = await ann.getEventAttachment(annCalendar.id, linked.id, attachment.id);
        assert.ok(read.url && !read.content, 'the link is returned, not what is behind it');
    });

    // It is one of the listed calendars, and a listing of the events of all calendars reads each of them
    await t.test('a calendar that only holds tasks has no events, and is not an error', async () => {
        const calendars = await ann.listCalendars();
        const tasksOnly = calendars.find(entry => !entry.components.includes('event'));
        assert.ok(tasksOnly, 'the server has a task list next to the calendar');
        assert.deepEqual(await ann.listEvents(tasksOnly.id, WINDOW), []);

        const everywhere = await PimService.prototype.listEventsPage.call({}, ann, { query: WINDOW, filter: { page: 0, pageSize: 100 } });
        assert.ok(everywhere.events.some(event => event.title === 'Planning'));

        // reading only: a change through the calendar routes stays with the calendars that hold events
        await assert.rejects(ann.updateCalendar(tasksOnly.id, { name: 'x' }), { statusCode: 404 });
        await assert.rejects(ann.deleteCalendar(tasksOnly.id), { statusCode: 404 });
    });

    await t.test("the attendee's answer reaches the organizer through the server", async () => {
        const invited = (await bob.listEvents(bobCalendar.id, WINDOW)).find(event => event.title === 'Planning');
        await bob.respondToEvent(bobCalendar.id, invited.id, { status: 'accepted' });
        assert.equal(sent.length, 0, 'no emailed reply either');
        const organized = await ann.getEvent(annCalendar.id, meeting.id);
        assert.equal(organized.attendees.find(attendee => attendee.address === 'bob@example.com').status, 'accepted');
        // an emailed iTIP message is left to the server
        assert.deepEqual(await ann.applyItip('BEGIN:VCALENDAR\r\nMETHOD:REPLY\r\nEND:VCALENDAR\r\n', { sender: 'bob@example.com' }), {
            applied: false,
            reason: 'server-schedules'
        });
    });

    await t.test('a managed attachment is added, read back by the id it was given and removed', async () => {
        const added = await ann.addEventAttachment(annCalendar.id, meeting.id, {
            filename: 'agenda.txt',
            contentType: 'text/plain',
            content: Buffer.from('1. Budget')
        });
        const listed = await ann.listEventAttachments(annCalendar.id, meeting.id);
        assert.deepEqual(
            listed.map(entry => [entry.id, entry.filename, entry.contentType, entry.size]),
            [[added.id, 'agenda.txt', 'text/plain', 9]]
        );
        const file = await ann.getEventAttachment(annCalendar.id, meeting.id, added.id);
        assert.equal(file.content.toString(), '1. Budget');
        await ann.deleteEventAttachment(annCalendar.id, meeting.id, added.id);
        assert.deepEqual(await ann.listEventAttachments(annCalendar.id, meeting.id), []);
    });

    await t.test('a series the server writes in its zone keeps its wall clock across a daylight saving change', async () => {
        // made on the server's side (another device of the user), so its text comes from the server
        const control = server.control.account('ann@example.com');
        const collection = control.pimCollections('calendar')[0];
        control.pimCreateItem(collection.id, {
            title: 'Standup',
            start: '2027-03-21T07:00:00.000Z',
            end: '2027-03-21T07:15:00.000Z',
            timeZone: 'Europe/Tallinn',
            allDay: false,
            recurrence: ['RRULE:FREQ=WEEKLY;COUNT=3']
        });
        const occurrences = (await ann.listEvents(annCalendar.id, Object.assign({ expand: true }, WINDOW))).filter(event => event.title === 'Standup');
        // 09:00 in Tallinn: 07:00Z before the change on 2027-03-28, 06:00Z after it
        assert.deepEqual(
            occurrences.map(event => event.start.dateTime),
            ['2027-03-21T07:00:00.000Z', '2027-03-28T06:00:00.000Z', '2027-04-04T06:00:00.000Z']
        );
        assert.ok(occurrences.every(event => event.start.timeZone === 'Europe/Tallinn'));
    });

    await t.test("the organizer's deletion cancels the attendee's copy", async () => {
        await ann.deleteEvent(annCalendar.id, meeting.id, {});
        assert.equal(sent.length, 0);
        const copy = (await bob.listEvents(bobCalendar.id, WINDOW)).find(event => event.title === 'Planning');
        assert.equal(copy.status, 'cancelled');
    });
});
