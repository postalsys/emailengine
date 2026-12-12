'use strict';

// Gmail accounts whose authorization grants different things, each signed in through its own
// OAuth2 client of the test project:
//   - full access (GMAIL_API_*): mail plus read-write calendar, contacts and tasks
//   - Gmail API without calendar, contacts or tasks (GMAIL_MODIFY_*): gmail.modify only
//   - read-only calendar, contacts and tasks (GMAIL_PIMREAD_*): mail plus the readonly scopes
// The send-only scenario (GMAIL_SENDONLY_*) has its own file, sendonly-test.js.
// Every scenario talks to live Google APIs and is skipped as a whole without its credentials.

require('../../lib/load-env').loadEnvFile();

const config = require('@zone-eu/wild-config');
const testConfig = require('./test-config');
const supertest = require('supertest');
const test = require('node:test');
const assert = require('node:assert').strict;
const { skipUnlessEnv, waitForAccountConnected } = require('./helpers');

const accessToken = '2aa97ad0456d6624a55d30780aa2ff61bfb7edc6fa00935b40814b271e718660';
const server = supertest.agent(`http://127.0.0.1:${config.api.port}`).auth(accessToken, { type: 'bearer' });

const PUBSUB_ENV = ['GMAIL_API_PROJECT_ID', 'GMAIL_API_SERVICE_CLIENT', 'GMAIL_API_SERVICE_EMAIL', 'GMAIL_API_SERVICE_KEY'];

const fullSkip = skipUnlessEnv(...PUBSUB_ENV, 'GMAIL_API_CLIENT_ID', 'GMAIL_API_CLIENT_SECRET', 'GMAIL_API_ACCOUNT_EMAIL_1', 'GMAIL_API_ACCOUNT_REFRESH_1');
const modifySkip = skipUnlessEnv(
    ...PUBSUB_ENV,
    'GMAIL_MODIFY_CLIENT_ID',
    'GMAIL_MODIFY_CLIENT_SECRET',
    'GMAIL_MODIFY_ACCOUNT_EMAIL',
    'GMAIL_MODIFY_ACCOUNT_REFRESH'
);
const pimReadSkip = skipUnlessEnv(
    ...PUBSUB_ENV,
    'GMAIL_PIMREAD_CLIENT_ID',
    'GMAIL_PIMREAD_CLIENT_SECRET',
    'GMAIL_PIMREAD_ACCOUNT_EMAIL',
    'GMAIL_PIMREAD_ACCOUNT_REFRESH'
);

// Unique per run, so leftovers of an interrupted run never match this one's assertions
const RUN = `ee-scenario-${Date.now()}`;

// One Pub/Sub app is shared by every Gmail API client app of this file
let pubSubAppId;
async function ensurePubSubApp() {
    if (!pubSubAppId) {
        const response = await server
            .post('/v1/oauth2')
            .send({
                name: 'Gmail scenarios Pub/Sub',
                provider: 'gmailService',
                baseScopes: 'pubsub',
                googleProjectId: process.env.GMAIL_API_PROJECT_ID,
                serviceClient: process.env.GMAIL_API_SERVICE_CLIENT,
                serviceClientEmail: process.env.GMAIL_API_SERVICE_EMAIL,
                serviceKey: process.env.GMAIL_API_SERVICE_KEY
            })
            .expect(200);
        pubSubAppId = response.body.id;
    }
    return pubSubAppId;
}

async function createClientApp(prefix, name, extra = {}) {
    const response = await server
        .post('/v1/oauth2')
        .send(
            Object.assign(
                {
                    name,
                    provider: 'gmail',
                    baseScopes: 'api',
                    googleProjectId: process.env.GMAIL_API_PROJECT_ID,
                    clientId: process.env[`${prefix}_CLIENT_ID`],
                    clientSecret: process.env[`${prefix}_CLIENT_SECRET`],
                    pubSubApp: await ensurePubSubApp(),
                    redirectUrl: 'http://127.0.0.1:3000/oauth'
                },
                extra
            )
        )
        .expect(200);
    return response.body.id;
}

async function registerAccount(account, appId, email, refreshToken) {
    const response = await server
        .post('/v1/account')
        .send({ account, name: account, email, oauth2: { provider: appId, auth: { user: email }, refreshToken } })
        .expect(200);
    assert.strictEqual(response.body.state, 'new');
    await waitForAccountConnected(server, account, testConfig.GMAIL_TIMEOUT);
}

async function pimStatus(account) {
    const response = await server.get(`/v1/account/${account}/calendar-contacts`).expect(200);
    return response.body;
}

// The access the status route reports for one feature, whatever shape the entry has
function accessIn(status, feature) {
    const entry = status[feature];
    return entry && typeof entry === 'object' ? entry.access : entry;
}

// Removes test entries left behind by a run that died before its own cleanup
async function dropLeftovers(list, matches, remove) {
    for (const entry of list.filter(matches)) {
        await remove(entry).catch(() => false);
    }
}

test('Gmail account with full calendar, contacts and tasks access', { skip: fullSkip }, async t => {
    const account = 'gmail-scenario-full';
    let appId;

    t.after(async () => {
        await server.delete(`/v1/account/${account}`).catch(() => false);
        if (appId) {
            await server.delete(`/v1/oauth2/${appId}`).catch(() => false);
        }
    });

    await t.test('register the account', { timeout: 180000 }, async () => {
        appId = await createClientApp('GMAIL_API', 'Gmail scenarios full access', {
            calendarAccess: 'write',
            contactsAccess: 'write',
            tasksAccess: 'write'
        });
        await registerAccount(account, appId, process.env.GMAIL_API_ACCOUNT_EMAIL_1, process.env.GMAIL_API_ACCOUNT_REFRESH_1);

        const response = await server.get(`/v1/account/${account}`).expect(200);
        assert.notStrictEqual(response.body.sendOnly, true);
    });

    await t.test('status reports write access for every feature', { timeout: 30000 }, async () => {
        const status = await pimStatus(account);
        for (const feature of ['calendar', 'contacts', 'tasks']) {
            assert.strictEqual(accessIn(status, feature), 'write', `${feature} access: ${JSON.stringify(status[feature])}`);
        }
    });

    await t.test('list mail folders', { timeout: 30000 }, async () => {
        const response = await server.get(`/v1/account/${account}/mailboxes`).expect(200);
        assert.ok(response.body.mailboxes.some(mailbox => mailbox.specialUse === '\\Inbox'));
    });

    await t.test('calendar event lifecycle on the primary calendar', { timeout: 90000 }, async () => {
        const calendars = await server.get(`/v1/account/${account}/calendars`).expect(200);
        assert.ok(
            calendars.body.calendars.some(calendar => calendar.primary),
            'a primary calendar is listed'
        );

        const start = new Date(Date.now() + 7 * 24 * 3600 * 1000);
        start.setUTCMinutes(0, 0, 0);
        const end = new Date(start.getTime() + 3600 * 1000);

        const created = await server
            .post(`/v1/account/${account}/calendar/primary/event`)
            .send({ title: `${RUN} event`, start: { dateTime: start.toISOString() }, end: { dateTime: end.toISOString() } })
            .expect(200);
        const eventId = created.body.id;
        assert.ok(eventId);
        assert.strictEqual(created.body.title, `${RUN} event`);

        const read = await server.get(`/v1/account/${account}/calendar/primary/event/${encodeURIComponent(eventId)}`).expect(200);
        assert.strictEqual(new Date(read.body.start.dateTime).getTime(), start.getTime());

        const updated = await server
            .put(`/v1/account/${account}/calendar/primary/event/${encodeURIComponent(eventId)}`)
            .send({ title: `${RUN} event renamed` })
            .expect(200);
        assert.strictEqual(updated.body.title, `${RUN} event renamed`);

        await server.delete(`/v1/account/${account}/calendar/primary/event/${encodeURIComponent(eventId)}`).expect(200);
    });

    await t.test('contact lifecycle in the primary address book', { timeout: 90000 }, async () => {
        const books = await server.get(`/v1/account/${account}/addressbooks`).expect(200);
        assert.ok(books.body.addressBooks.length > 0, 'an address book is listed');

        const listed = await server.get(`/v1/account/${account}/addressbook/primary/contacts`).expect(200);
        await dropLeftovers(
            listed.body.contacts,
            contact => /^ee-scenario-/.test((contact.name && contact.name.family) || ''),
            contact => server.delete(`/v1/account/${account}/addressbook/primary/contact/${encodeURIComponent(contact.id)}`)
        );

        const created = await server
            .post(`/v1/account/${account}/addressbook/primary/contact`)
            .send({ name: { given: 'Scenario', family: RUN }, emails: [{ address: `${RUN}@example.com` }] })
            .expect(200);
        const contactId = created.body.id;
        assert.ok(contactId);

        const read = await server.get(`/v1/account/${account}/addressbook/primary/contact/${encodeURIComponent(contactId)}`).expect(200);
        assert.ok(read.body.emails.some(email => email.address === `${RUN}@example.com`));

        await server.delete(`/v1/account/${account}/addressbook/primary/contact/${encodeURIComponent(contactId)}`).expect(200);
    });

    await t.test('task lifecycle in the default task list', { timeout: 90000 }, async () => {
        const lists = await server.get(`/v1/account/${account}/tasklists`).expect(200);
        assert.ok(lists.body.taskLists.length > 0, 'a task list is listed');

        const created = await server
            .post(`/v1/account/${account}/tasklist/primary/task`)
            .send({ title: `${RUN} task` })
            .expect(200);
        const taskId = created.body.id;
        assert.ok(taskId);

        const completed = await server
            .put(`/v1/account/${account}/tasklist/primary/task/${encodeURIComponent(taskId)}`)
            .send({ status: 'completed' })
            .expect(200);
        assert.strictEqual(completed.body.status, 'completed');

        await server.delete(`/v1/account/${account}/tasklist/primary/task/${encodeURIComponent(taskId)}`).expect(200);
    });
});

test('Gmail API account without calendar, contacts or tasks scopes', { skip: modifySkip }, async t => {
    const account = 'gmail-scenario-modify';
    let appId;

    t.after(async () => {
        await server.delete(`/v1/account/${account}`).catch(() => false);
        if (appId) {
            await server.delete(`/v1/oauth2/${appId}`).catch(() => false);
        }
    });

    await t.test('register the account', { timeout: 180000 }, async () => {
        appId = await createClientApp('GMAIL_MODIFY', 'Gmail scenarios modify only');
        await registerAccount(account, appId, process.env.GMAIL_MODIFY_ACCOUNT_EMAIL, process.env.GMAIL_MODIFY_ACCOUNT_REFRESH);

        const response = await server.get(`/v1/account/${account}`).expect(200);
        assert.notStrictEqual(response.body.sendOnly, true, 'gmail.modify is not a send-only grant');
    });

    await t.test('mail is readable', { timeout: 60000 }, async () => {
        const mailboxes = await server.get(`/v1/account/${account}/mailboxes`).expect(200);
        assert.ok(mailboxes.body.mailboxes.some(mailbox => mailbox.specialUse === '\\Inbox'));

        const messages = await server.get(`/v1/account/${account}/messages?path=INBOX&pageSize=5`).expect(200);
        assert.ok(Array.isArray(messages.body.messages));
    });

    await t.test('status reports no access for any feature', { timeout: 30000 }, async () => {
        const status = await pimStatus(account);
        for (const feature of ['calendar', 'contacts', 'tasks']) {
            assert.strictEqual(accessIn(status, feature), 'none', `${feature} access: ${JSON.stringify(status[feature])}`);
        }
    });

    await t.test('calendar, contacts and tasks requests are refused for missing access', { timeout: 30000 }, async () => {
        for (const [path, code] of [
            ['calendars', 'CalendarAccessMissing'],
            ['addressbooks', 'ContactsAccessMissing'],
            ['tasklists', 'TasksAccessMissing']
        ]) {
            const response = await server.get(`/v1/account/${account}/${path}`).expect(403);
            assert.strictEqual(response.body.code, code, `${path}: ${JSON.stringify(response.body)}`);
        }
    });
});

test('Gmail account with read-only calendar, contacts and tasks access', { skip: pimReadSkip }, async t => {
    const account = 'gmail-scenario-pimread';
    let appId;

    t.after(async () => {
        await server.delete(`/v1/account/${account}`).catch(() => false);
        if (appId) {
            await server.delete(`/v1/oauth2/${appId}`).catch(() => false);
        }
    });

    await t.test('register the account', { timeout: 180000 }, async () => {
        appId = await createClientApp('GMAIL_PIMREAD', 'Gmail scenarios read-only PIM', {
            calendarAccess: 'read',
            contactsAccess: 'read',
            tasksAccess: 'read'
        });
        await registerAccount(account, appId, process.env.GMAIL_PIMREAD_ACCOUNT_EMAIL, process.env.GMAIL_PIMREAD_ACCOUNT_REFRESH);
    });

    await t.test('status reports read access for every feature', { timeout: 30000 }, async () => {
        const status = await pimStatus(account);
        for (const feature of ['calendar', 'contacts', 'tasks']) {
            assert.strictEqual(accessIn(status, feature), 'read', `${feature} access: ${JSON.stringify(status[feature])}`);
        }
    });

    await t.test('collections are readable', { timeout: 60000 }, async () => {
        const calendars = await server.get(`/v1/account/${account}/calendars`).expect(200);
        assert.ok(calendars.body.calendars.length > 0);
        await server.get(`/v1/account/${account}/addressbook/primary/contacts`).expect(200);
        await server.get(`/v1/account/${account}/tasklist/primary/tasks`).expect(200);
    });

    await t.test('writes are refused as read-only', { timeout: 30000 }, async () => {
        const start = new Date(Date.now() + 7 * 24 * 3600 * 1000);
        const end = new Date(start.getTime() + 3600 * 1000);
        for (const [path, payload] of [
            ['calendar/primary/event', { title: `${RUN} refused`, start: { dateTime: start.toISOString() }, end: { dateTime: end.toISOString() } }],
            ['addressbook/primary/contact', { name: { given: 'Refused', family: RUN } }],
            ['tasklist/primary/task', { title: `${RUN} refused` }]
        ]) {
            const response = await server.post(`/v1/account/${account}/${path}`).send(payload).expect(403);
            assert.strictEqual(response.body.code, 'ReadOnlyAccess', `${path}: ${JSON.stringify(response.body)}`);
        }
    });
});
