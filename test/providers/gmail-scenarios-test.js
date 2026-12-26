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
const testConfig = require('../integration/test-config');
const supertest = require('supertest');
const test = require('node:test');
const assert = require('node:assert').strict;
const { skipUnlessEnv } = require('../integration/helpers');
const { steps } = require('./pim-scenarios');

const accessToken = '2aa97ad0456d6624a55d30780aa2ff61bfb7edc6fa00935b40814b271e718660';
const server = supertest.agent(`http://127.0.0.1:${config.api.port}`).auth(accessToken, { type: 'bearer' });
const step = steps(server);

const PUBSUB_ENV = ['GMAIL_API_PROJECT_ID', 'GMAIL_API_SERVICE_CLIENT', 'GMAIL_API_SERVICE_EMAIL', 'GMAIL_API_SERVICE_KEY'];
const skipFor = (prefix, email, refresh) => skipUnlessEnv(...PUBSUB_ENV, `${prefix}_CLIENT_ID`, `${prefix}_CLIENT_SECRET`, email, refresh);

const fullSkip = skipFor('GMAIL_API', 'GMAIL_API_ACCOUNT_EMAIL_1', 'GMAIL_API_ACCOUNT_REFRESH_1');
const modifySkip = skipFor('GMAIL_MODIFY', 'GMAIL_MODIFY_ACCOUNT_EMAIL', 'GMAIL_MODIFY_ACCOUNT_REFRESH');
const pimReadSkip = skipFor('GMAIL_PIMREAD', 'GMAIL_PIMREAD_ACCOUNT_EMAIL', 'GMAIL_PIMREAD_ACCOUNT_REFRESH');

// One Pub/Sub app is shared by every Gmail API client app of this file
let pubSubAppId;
async function createClientApp(prefix, name, extra = {}) {
    if (!pubSubAppId) {
        pubSubAppId = await step.createApp({
            name: 'Gmail scenarios Pub/Sub',
            provider: 'gmailService',
            baseScopes: 'pubsub',
            googleProjectId: process.env.GMAIL_API_PROJECT_ID,
            serviceClient: process.env.GMAIL_API_SERVICE_CLIENT,
            serviceClientEmail: process.env.GMAIL_API_SERVICE_EMAIL,
            serviceKey: process.env.GMAIL_API_SERVICE_KEY
        });
    }
    return step.createApp(
        Object.assign(
            {
                name,
                provider: 'gmail',
                baseScopes: 'api',
                googleProjectId: process.env.GMAIL_API_PROJECT_ID,
                clientId: process.env[`${prefix}_CLIENT_ID`],
                clientSecret: process.env[`${prefix}_CLIENT_SECRET`],
                pubSubApp: pubSubAppId,
                redirectUrl: 'http://127.0.0.1:3000/oauth'
            },
            extra
        )
    );
}

const register = (account, appId, prefix) =>
    step.registerAccount(
        account,
        appId,
        process.env[`${prefix}_ACCOUNT_EMAIL`] || process.env[`${prefix}_ACCOUNT_EMAIL_1`],
        process.env[`${prefix}_ACCOUNT_REFRESH`] || process.env[`${prefix}_ACCOUNT_REFRESH_1`],
        testConfig.GMAIL_TIMEOUT
    );

test('Gmail account with full calendar, contacts and tasks access', { skip: fullSkip }, async t => {
    const account = 'gmail-scenario-full';
    let appId;
    t.after(() => step.cleanup(account, appId));

    await t.test('register the account', { timeout: 180000 }, async () => {
        appId = await createClientApp('GMAIL_API', 'Gmail scenarios full access', { calendarAccess: 'write', contactsAccess: 'write', tasksAccess: 'write' });
        const accountData = await register(account, appId, 'GMAIL_API');
        assert.notStrictEqual(accountData.sendOnly, true);
    });

    await t.test('status reports write access for every feature', { timeout: 30000 }, () => step.expectAccess(account, 'write'));
    await t.test('mail is readable', { timeout: 60000 }, () => step.expectMailReadable(account));
    await t.test('calendar event lifecycle on the primary calendar', { timeout: 90000 }, () => step.eventLifecycle(account));
    await t.test('contact lifecycle in the primary address book', { timeout: 90000 }, () => step.contactLifecycle(account));
    await t.test('task lifecycle in the default task list', { timeout: 90000 }, () => step.taskLifecycle(account));
});

test('Gmail API account without calendar, contacts or tasks scopes', { skip: modifySkip }, async t => {
    const account = 'gmail-scenario-modify';
    let appId;
    t.after(() => step.cleanup(account, appId));

    await t.test('register the account', { timeout: 180000 }, async () => {
        appId = await createClientApp('GMAIL_MODIFY', 'Gmail scenarios modify only');
        const accountData = await register(account, appId, 'GMAIL_MODIFY');
        assert.notStrictEqual(accountData.sendOnly, true, 'gmail.modify is not a send-only grant');
    });

    await t.test('mail is readable', { timeout: 60000 }, () => step.expectMailReadable(account));
    await t.test('status reports no access for any feature', { timeout: 30000 }, () => step.expectAccess(account, 'none'));
    await t.test('calendar, contacts and tasks requests are refused for missing access', { timeout: 30000 }, () => step.expectMissingAccessRefused(account));
});

test('Gmail account with read-only calendar, contacts and tasks access', { skip: pimReadSkip }, async t => {
    const account = 'gmail-scenario-pimread';
    let appId;
    t.after(() => step.cleanup(account, appId));

    await t.test('register the account', { timeout: 180000 }, async () => {
        appId = await createClientApp('GMAIL_PIMREAD', 'Gmail scenarios read-only PIM', {
            calendarAccess: 'read',
            contactsAccess: 'read',
            tasksAccess: 'read'
        });
        await register(account, appId, 'GMAIL_PIMREAD');
    });

    await t.test('status reports read access for every feature', { timeout: 30000 }, () => step.expectAccess(account, 'read'));
    await t.test('collections are readable', { timeout: 60000 }, () => step.expectCollectionsReadable(account));
    await t.test('writes are refused as read-only', { timeout: 30000 }, () => step.expectWritesRefused(account));
});
