'use strict';

// The calendar and contacts service (lib/pim/service.js) that runs an API operation for an account
// inside its worker: only the operations of its table can be reached, an authorization without the
// scope is refused with a consent error and read-only scopes refuse writes, "primary" names the
// default calendar, and a change made through the API fires the same webhook a sync round would and
// updates the index so the round does not report it again.

const test = require('node:test');
const assert = require('node:assert').strict;

const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const exitWhenStandalone = require('./helpers/exit-standalone');
const { PimService, OPS } = require('../lib/pim/service');

registerRedisTeardown(redis);
exitWhenStandalone();

// A Graph client: it names its backend through pimBackendKind(), as the real one does
class OutlookClient {
    constructor(opts) {
        Object.assign(this, opts);
        this.oauth2UserPath = 'me';
        this.notified = [];
        this.requests = [];
    }

    pimBackendKind() {
        return 'graph';
    }

    async notify(mailbox, event, data) {
        this.notified.push({ event, data });
    }

    async request(path, method, payload) {
        this.requests.push({ path, method, payload });
        if (/\/calendars$/.test(path) && method === 'get') {
            return { value: [{ id: 'other' }, { id: 'default-cal', name: 'Calendar', isDefaultCalendar: true }] };
        }
        if (/\/events$/.test(path) && method === 'post') {
            return { id: 'e1' };
        }
        if (path === '/me/events' && method === 'get') {
            return { value: /'known-uid'/.test(payload.$filter) ? [{ id: 'e1', calendar: { id: 'cal1' } }] : [] };
        }
        if (/\/events\/e1\/accept$/.test(path)) {
            return '';
        }
        if (/\/events\/e1$/.test(path)) {
            return {
                id: 'e1',
                type: 'singleInstance',
                subject: 'Created',
                start: { dateTime: '2027-01-12T07:00:00' },
                end: { dateTime: '2027-01-12T08:00:00' },
                changeKey: 'v1',
                organizer: { emailAddress: { address: 'Boss@Example.com', name: 'Boss' } }
            };
        }
        return {};
    }
}

let counter = 0;

function makeService({ scope = ['Calendars.ReadWrite', 'Contacts.Read'], calendarSync = true } = {}) {
    const account = `pim-service-test-${process.pid}-${++counter}`;
    const accountData = { account, calendarSync, oauth2: { provider: 'app1', scope } };
    const client = new OutlookClient({
        account,
        redis,
        logger: { warn() {}, error() {}, info() {}, debug() {} },
        accountObject: { loadAccountData: async () => accountData }
    });
    const service = new PimService(client);
    service.oauthApp = async () => ({ id: 'app1', provider: 'outlook' });
    return { service, client, account };
}

test('calendar and contacts service', async t => {
    t.after(async () => {
        const keys = await redis.keys('*pim-service-test-*');
        if (keys.length) {
            await redis.del(...keys);
        }
    });

    await t.test('reaches only the operations of its table', async () => {
        const { service } = makeService();
        for (const op of ['constructor', '__proto__', 'request', 'backend', 'nope']) {
            await assert.rejects(service.call(op, {}), err => err.code === 'UnknownOperation' && err.statusCode === 400, op);
        }
        assert.ok(OPS.listCalendars && !OPS.listCalendars.write);
        assert.ok(OPS.createEvent.write && OPS.deleteContact.write);
    });

    await t.test('refuses a feature the authorization lacks, and writes with read-only access', async () => {
        const { service } = makeService({ scope: ['Mail.ReadWrite', 'Contacts.Read'] });
        await assert.rejects(
            service.call('listCalendars', {}),
            err => err.code === 'CalendarAccessMissing' && err.statusCode === 403 && err.needsConsent === true
        );
        await assert.rejects(service.call('createContact', { addressBook: 'x', input: {} }), err => err.code === 'ReadOnlyAccess');
    });

    await t.test('"primary" names the default calendar', async () => {
        const { service, client } = makeService();
        await service.call('getCalendar', { calendar: 'primary' }).catch(() => null);
        assert.ok(client.requests.some(entry => entry.path === '/me/calendars/default-cal'));
    });

    await t.test('a change made through the API fires its webhook and updates the index', async () => {
        const { service, client } = makeService();
        const created = await service.call('createEvent', { calendar: 'cal1', input: { title: 'Created', start: { date: '2027-01-12' } } });
        assert.equal(created.id, 'e1');
        assert.deepEqual(
            client.notified.map(entry => entry.event),
            ['calendarEventNew']
        );
        assert.equal(client.notified[0].data.calendar, 'cal1');
        assert.ok(await service.index.getItem('calendar', 'cal1', 'e1'), 'the index holds the event, so the next round does not report it again');

        await service.call('updateEvent', { calendar: 'cal1', event: 'e1', input: { title: 'Changed' } });
        assert.equal(client.notified[1].event, 'calendarEventUpdated');

        await service.call('deleteEvent', { calendar: 'cal1', event: 'e1', options: {} });
        assert.equal(client.notified[2].event, 'calendarEventDeleted');
        assert.equal(client.notified[2].data.title, 'Created', 'the deletion carries what the index knew');
        assert.equal(await service.index.getItem('calendar', 'cal1', 'e1'), null);
    });

    await t.test('without sync, a change made through the API fires nothing', async () => {
        const { service, client } = makeService({ calendarSync: false });
        await service.call('createEvent', { calendar: 'cal1', input: { title: 'Created', start: { date: '2027-01-12' } } });
        assert.deepEqual(client.notified, []);
    });

    await t.test('reports the access and sync state of both features', async () => {
        const { service } = makeService();
        const status = await service.call('status', {});
        assert.equal(status.calendar.access, 'write');
        assert.equal(status.calendar.sync, true);
        assert.equal(status.contacts.access, 'read');
        assert.equal(status.contacts.sync, false);
        assert.equal(status.calendar.kind, 'graph');
    });

    await t.test('an invitation is answered in the calendar when the calendar holds it', async () => {
        const { service, client } = makeService();
        const found = await service.call('respondToInvitation', { uid: 'known-uid', organizer: 'boss@example.com', status: 'accepted', comment: 'ok' });
        assert.equal(found.calendarUpdated, true);
        assert.equal(found.emailed, true, 'Microsoft 365 tells the organizer itself');
        assert.ok(client.requests.some(entry => entry.path === '/me/events/e1/accept'));

        // the UID is the sender's choice, so another organizer's invitation does not answer this meeting
        client.requests.length = 0;
        for (const organizer of ['mallory@example.com', null, undefined]) {
            const other = await service.call('respondToInvitation', { uid: 'known-uid', organizer, status: 'declined' });
            assert.deepEqual(other, { calendarUpdated: false, emailed: false });
        }
        assert.ok(!client.requests.some(entry => /accept|decline/.test(entry.path)));

        const missing = await service.call('respondToInvitation', { uid: 'other-uid', status: 'accepted' });
        assert.deepEqual(missing, { calendarUpdated: false, emailed: false }, 'the email reply is what is left');
    });

    await t.test('a sync round without the scope reports the missing consent once', async () => {
        const { service, client } = makeService({ scope: ['Mail.ReadWrite'] });
        await service.runRound('calendar');
        await service.runRound('calendar');
        service.close();
        assert.deepEqual(
            client.notified.map(entry => [entry.event, entry.data.feature]),
            [['accountScopesMissing', 'calendar']]
        );
        assert.equal((await service.index.getStatus('calendar')).state, 'needsConsent');
    });
});

// The sender of a meeting message is only what its From header says
test('meeting messages from spam or with a forged sender leave the calendar alone', async () => {
    const applied = [];
    const service = new PimService({
        account: `pim-incoming-${process.pid}`,
        redis,
        logger: { warn() {}, error() {}, info() {}, debug() {} },
        accountObject: { loadAccountData: async () => ({ calendarSync: true }) }
    });
    service.kindCache = 'dav';
    service.backend = async () => ({
        applyItip: async (text, { sender }) => {
            applied.push(sender);
            return { applied: false, reason: 'unknown-event' };
        }
    });
    const content = Buffer.from(
        ['BEGIN:VCALENDAR', 'METHOD:CANCEL', 'BEGIN:VEVENT', 'UID:a', 'DTSTART:20270101T080000Z', 'END:VEVENT', 'END:VCALENDAR', ''].join('\r\n')
    ).toString('base64');
    const incoming = async (messageSpecialUse, results) => {
        applied.length = 0;
        const headers = results && { 'authentication-results': results };
        await service.handleIncomingMessage(
            { from: { address: 'boss@example.com' }, messageSpecialUse, headers, attachments: [{ id: 'x', contentType: 'text/calendar', encodedSize: 100 }] },
            async attachment => {
                attachment.content = content;
            }
        );
        return applied.length;
    };
    for (const folder of ['\\Junk', '\\Trash', '\\Sent', '\\Drafts']) {
        assert.equal(await incoming(folder), 0, folder);
    }
    assert.equal(await incoming('\\Inbox', ['mx.example.net; spf=pass; dmarc=fail (p=none) header.from=example.com']), 0);
    assert.equal(await incoming('\\Inbox', ['mx.example.net; spf=pass', 'mx.example.net; dmarc=fail header.from=example.com']), 0);
    assert.equal(await incoming('\\Inbox', ['mx.example.net; dmarc=pass header.from=example.com']), 1);
    assert.equal(await incoming('\\Inbox'), 1, 'a server that records nothing');
    assert.equal(await incoming(undefined), 1, 'a folder with no special use');
});

test('a listing of events is read, filtered and paged by the worker of the account', async t => {
    const { MAX_LISTED_EVENTS } = require('../lib/pim/listing-limit');
    const { DavBackend } = require('../lib/pim/backends/dav');
    const entry = i => ({ id: `e${i}`, title: `Event ${i}`, start: { dateTime: new Date(Date.UTC(2027, 0, 1, 0, i)).toISOString() } });
    const setup = perCalendar => {
        const listed = [];
        const { service } = makeService();
        service.kindCache = 'dav';
        const backend = {
            listCalendars: async () => ['c1', 'c2'].map((id, i) => ({ id, primary: !i })),
            listEvents: async (id, query, limit) => {
                listed.push(id);
                limit(perCalendar);
                return Array.from({ length: perCalendar }, (_, i) => entry(i));
            }
        };
        return { listed, page: args => service.listEventsPage(backend, { query: {}, filter: { page: 0, pageSize: 5 }, ...args }) };
    };

    await t.test('each calendar once, however often it is named, and only the page comes back', async () => {
        const { listed, page } = setup(20);
        const one = await page({ calendars: [...Array(48).fill('c1'), 'primary', 'primary'] });
        assert.deepEqual(listed, ['c1']);
        assert.deepEqual([one.total, one.pages, one.events.length], [20, 4, 5]);
        assert.equal((await page({ filter: { q: 'event 19', page: 0, pageSize: 5 } })).total, 2, 'all calendars when none is named');
    });

    await t.test('a listing that is too large is refused', async () => {
        await assert.rejects(setup(MAX_LISTED_EVENTS / 2 + 1).page({}), { statusCode: 400, code: 'ListingTooLarge' });
    });

    await t.test('the providers count while they read, and other listings are not limited', async () => {
        const { GraphBackend } = require('../lib/pim/backends/graph');
        const { GoogleBackend } = require('../lib/pim/backends/google');
        const { listingLimit } = require('../lib/pim/listing-limit');
        let requests = 0;
        const items = Array.from({ length: 1000 }, (_, i) => ({
            id: `i${i}`,
            start: { dateTime: '2027-01-12T07:00:00' },
            end: { dateTime: '2027-01-12T08:00:00' }
        }));
        const graph = new GraphBackend({ request: async () => ({ value: items, '@odata.nextLink': ++requests % 12 ? '/next' : null }) });
        await assert.rejects(graph.listEvents('c', { start: '', end: '' }, listingLimit()), { code: 'ListingTooLarge' });
        assert.equal(requests, 11, 'stopped at the page that went over');
        requests = 0;
        assert.equal((await graph.listAll('/contacts', {})).length, 12000);

        requests = 0;
        const google = new GoogleBackend({ request: async url => (/events/.test(url) ? { items, nextPageToken: ++requests % 12 ? 'n' : undefined } : {}) });
        google.zoneOf = async () => 'Etc/UTC';
        await assert.rejects(google.listEvents('c', { start: '', end: '' }, listingLimit()), { code: 'ListingTooLarge' });

        const hourly = ['BEGIN:VCALENDAR', 'BEGIN:VEVENT', 'UID:h', 'DTSTART:20270101T000000Z', 'RRULE:FREQ=HOURLY', 'END:VEVENT', 'END:VCALENDAR', ''].join(
            '\r\n'
        );
        const dav = new DavBackend({ accountData: {}, logger: { warn() {} } });
        Object.assign(dav, {
            service: async () => ({}),
            ownAddresses: () => [],
            collectionPath: async () => '/c/',
            fetchResources: async () => ['a', 'b', 'c'].map(name => ({ href: `/c/${name}.ics`, props: { 'calendar-data': hourly, getetag: name } }))
        });
        const year = { start: '2027-01-01T00:00:00Z', end: '2027-12-31T00:00:00Z' };
        await assert.rejects(dav.listEvents('c', year, listingLimit()), { code: 'ListingTooLarge' });
    });
});
