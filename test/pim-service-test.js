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
