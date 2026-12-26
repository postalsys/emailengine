'use strict';

// Steps shared by the provider scenario files (gmail-scenarios-test.js, outlook-scenarios-test.js):
// each takes the supertest agent of the calling file and checks one thing an account's authorization
// should or should not allow. Not a test file itself (the runner only picks up *-test.js).

const assert = require('node:assert').strict;
const { waitForAccountConnected } = require('../integration/helpers');

const FEATURES = ['calendar', 'contacts', 'tasks'];

// Unique per run, so leftovers of an interrupted run never match this one's assertions
const RUN = `ee-scenario-${Date.now()}`;

function eventTimes() {
    const start = new Date(Date.now() + 7 * 24 * 3600 * 1000);
    start.setUTCMinutes(0, 0, 0);
    return { start, end: new Date(start.getTime() + 3600 * 1000) };
}

function steps(server) {
    const path = (account, rest) => `/v1/account/${account}/${rest}`;

    return {
        async createApp(payload) {
            const response = await server.post('/v1/oauth2').send(payload).expect(200);
            return response.body.id;
        },

        // Registers an account with the given oauth2 block and waits until it connects
        async registerOAuth2(account, email, oauth2, timeout) {
            const response = await server.post('/v1/account').send({ account, name: account, email, oauth2 }).expect(200);
            assert.strictEqual(response.body.state, 'new');
            await waitForAccountConnected(server, account, timeout);
            return (await server.get(`/v1/account/${account}`).expect(200)).body;
        },

        async registerAccount(account, appId, email, refreshToken, timeout) {
            const oauth2 = { provider: appId, auth: { user: email } };
            if (refreshToken) {
                oauth2.refreshToken = refreshToken;
            }
            return this.registerOAuth2(account, email, oauth2, timeout);
        },

        async cleanup(account, ...appIds) {
            await server.delete(`/v1/account/${account}`).catch(() => false);
            for (const appId of appIds.filter(Boolean)) {
                await server.delete(`/v1/oauth2/${appId}`).catch(() => false);
            }
        },

        // The access the status route reports for every feature
        async expectAccess(account, level) {
            const status = (await server.get(path(account, 'calendar-contacts')).expect(200)).body;
            for (const feature of FEATURES) {
                const entry = status[feature];
                const access = entry && typeof entry === 'object' ? entry.access : entry;
                assert.strictEqual(access, level, `${feature} access: ${JSON.stringify(entry)}`);
            }
        },

        async expectMailReadable(account) {
            const mailboxes = await server.get(path(account, 'mailboxes')).expect(200);
            assert.ok(mailboxes.body.mailboxes.some(mailbox => mailbox.specialUse === '\\Inbox'));
            const messages = await server.get(path(account, 'messages?path=INBOX&pageSize=5')).expect(200);
            assert.ok(Array.isArray(messages.body.messages));
        },

        async eventLifecycle(account) {
            const calendars = await server.get(path(account, 'calendars')).expect(200);
            assert.ok(
                calendars.body.calendars.some(calendar => calendar.primary),
                'a primary calendar is listed'
            );

            const { start, end } = eventTimes();
            const created = await server
                .post(path(account, 'calendar/primary/event'))
                .send({ title: `${RUN} event`, start: { dateTime: start.toISOString() }, end: { dateTime: end.toISOString() } })
                .expect(200);
            const eventPath = path(account, `calendar/primary/event/${encodeURIComponent(created.body.id)}`);
            assert.strictEqual(created.body.title, `${RUN} event`);

            const read = await server.get(eventPath).expect(200);
            assert.strictEqual(new Date(read.body.start.dateTime).getTime(), start.getTime());

            const updated = await server
                .put(eventPath)
                .send({ title: `${RUN} event renamed` })
                .expect(200);
            assert.strictEqual(updated.body.title, `${RUN} event renamed`);

            await server.delete(eventPath).expect(200);
        },

        async contactLifecycle(account) {
            const books = await server.get(path(account, 'addressbooks')).expect(200);
            assert.ok(books.body.addressBooks.length > 0, 'an address book is listed');

            // Removes contacts left behind by a run that died before its own cleanup
            const listed = await server.get(path(account, 'addressbook/primary/contacts')).expect(200);
            for (const contact of listed.body.contacts.filter(entry => /^ee-scenario-/.test((entry.name && entry.name.family) || ''))) {
                await server.delete(path(account, `addressbook/primary/contact/${encodeURIComponent(contact.id)}`)).catch(() => false);
            }

            const created = await server
                .post(path(account, 'addressbook/primary/contact'))
                .send({ name: { given: 'Scenario', family: RUN }, emails: [{ address: `${RUN}@example.com` }] })
                .expect(200);
            const contactPath = path(account, `addressbook/primary/contact/${encodeURIComponent(created.body.id)}`);

            const read = await server.get(contactPath).expect(200);
            assert.ok(read.body.emails.some(email => email.address === `${RUN}@example.com`));

            await server.delete(contactPath).expect(200);
        },

        async taskLifecycle(account) {
            const lists = await server.get(path(account, 'tasklists')).expect(200);
            assert.ok(lists.body.taskLists.length > 0, 'a task list is listed');

            const created = await server
                .post(path(account, 'tasklist/primary/task'))
                .send({ title: `${RUN} task` })
                .expect(200);
            const taskPath = path(account, `tasklist/primary/task/${encodeURIComponent(created.body.id)}`);

            const completed = await server.put(taskPath).send({ status: 'completed' }).expect(200);
            assert.strictEqual(completed.body.status, 'completed');

            await server.delete(taskPath).expect(200);
        },

        async expectMissingAccessRefused(account) {
            for (const [rest, code] of [
                ['calendars', 'CalendarAccessMissing'],
                ['addressbooks', 'ContactsAccessMissing'],
                ['tasklists', 'TasksAccessMissing']
            ]) {
                const response = await server.get(path(account, rest)).expect(403);
                assert.strictEqual(response.body.code, code, `${rest}: ${JSON.stringify(response.body)}`);
            }
        },

        async expectCollectionsReadable(account) {
            const calendars = await server.get(path(account, 'calendars')).expect(200);
            assert.ok(calendars.body.calendars.length > 0);
            await server.get(path(account, 'addressbook/primary/contacts')).expect(200);
            await server.get(path(account, 'tasklist/primary/tasks')).expect(200);
        },

        async expectWritesRefused(account) {
            const { start, end } = eventTimes();
            for (const [rest, payload] of [
                ['calendar/primary/event', { title: `${RUN} refused`, start: { dateTime: start.toISOString() }, end: { dateTime: end.toISOString() } }],
                ['addressbook/primary/contact', { name: { given: 'Refused', family: RUN } }],
                ['tasklist/primary/task', { title: `${RUN} refused` }]
            ]) {
                const response = await server.post(path(account, rest)).send(payload).expect(403);
                assert.strictEqual(response.body.code, 'ReadOnlyAccess', `${rest}: ${JSON.stringify(response.body)}`);
            }
        }
    };
}

module.exports = { steps, RUN };
