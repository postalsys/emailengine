'use strict';

// Microsoft 365 accounts signed in with delegated permissions, each through its own app
// registration of the test tenant (the application-permission setup is covered by outlook-account-test.js):
//   - full access (OUTLOOK_FULL_*): mail plus read-write calendars, contacts and tasks over MS Graph;
//     the same registration also signs in over IMAP and SMTP (OUTLOOK_IMAP_ACCOUNT_REFRESH, a token
//     issued for the outlook.office.com scopes, since a refresh renews the resource it was issued for)
//   - send only (OUTLOOK_SENDONLY_*): Mail.Send alone
//   - Graph mail without calendars, contacts or tasks (OUTLOOK_MAILONLY_*)
//   - read-only calendars, contacts and tasks (OUTLOOK_PIMREAD_*)
//   - the shared mailbox OUTLOOK_SHARED_EMAIL through the full-access account, over MS Graph and over
//     IMAP and SMTP (the mailbox user has Full Access and Send As on it)
// plus the application-permission app (OUTLOOK_SERVICE_*, client credentials) with calendars,
// contacts and To Do, and the shared mailbox through it.
// The delegated scenarios use the same mailbox (OUTLOOK_ACCOUNT_EMAIL in tenant OUTLOOK_TENANT_ID).
// Every scenario talks to live Microsoft services and is skipped as a whole without its credentials.

require('../../lib/load-env').loadEnvFile();

const config = require('@zone-eu/wild-config');
const testConfig = require('../integration/test-config');
const supertest = require('supertest');
const test = require('node:test');
const assert = require('node:assert').strict;
const webhooksServer = require('../integration/webhooks-server');
const { skipUnlessEnv, waitForMessageSent } = require('../integration/helpers');
const { steps, RUN } = require('./pim-scenarios');

const accessToken = '2aa97ad0456d6624a55d30780aa2ff61bfb7edc6fa00935b40814b271e718660';
const server = supertest.agent(`http://127.0.0.1:${config.api.port}`).auth(accessToken, { type: 'bearer' });
const step = steps(server);

const skipFor = prefix =>
    skipUnlessEnv('OUTLOOK_TENANT_ID', 'OUTLOOK_ACCOUNT_EMAIL', `${prefix}_CLIENT_ID`, `${prefix}_CLIENT_SECRET`, `${prefix}_ACCOUNT_REFRESH`);

const createApp = (prefix, name, extra = {}) =>
    step.createApp(
        Object.assign(
            {
                name,
                provider: 'outlook',
                baseScopes: 'api',
                authority: process.env.OUTLOOK_TENANT_ID,
                clientId: process.env[`${prefix}_CLIENT_ID`],
                clientSecret: process.env[`${prefix}_CLIENT_SECRET`],
                redirectUrl: 'http://127.0.0.1:3000/oauth'
            },
            extra
        )
    );

// A Microsoft refresh token lasts about 90 days and the stored ones are never renewed (EmailEngine
// keeps the renewed tokens it receives in Redis), so an expired one has to be named as such rather
// than left to surface as an account that never connects. The IMAP token is issued to the full
// access app for the outlook.office.com resource.
async function assertRefreshTokenValid(prefix) {
    const clientPrefix = prefix === 'OUTLOOK_IMAP' ? 'OUTLOOK_FULL' : prefix;
    const resource = prefix === 'OUTLOOK_IMAP' ? 'https://outlook.office.com' : 'https://graph.microsoft.com';
    const response = await fetch(`https://login.microsoftonline.com/${process.env.OUTLOOK_TENANT_ID}/oauth2/v2.0/token`, {
        method: 'POST',
        body: new URLSearchParams({
            client_id: process.env[`${clientPrefix}_CLIENT_ID`],
            client_secret: process.env[`${clientPrefix}_CLIENT_SECRET`],
            refresh_token: process.env[`${prefix}_ACCOUNT_REFRESH`],
            grant_type: 'refresh_token',
            scope: `${resource}/.default offline_access`
        })
    });
    if (response.ok) {
        return;
    }
    const body = await response.json().catch(() => ({}));
    if (body.error === 'invalid_grant') {
        assert.fail(`${prefix}_ACCOUNT_REFRESH was refused by Microsoft (invalid_grant), most likely expired: mint a new token for it`);
    }
    // anything else (an outage, throttling) is left for the registration itself to report
}

async function register(account, appId, prefix) {
    await assertRefreshTokenValid(prefix);
    return step.registerAccount(account, appId, process.env.OUTLOOK_ACCOUNT_EMAIL, process.env[`${prefix}_ACCOUNT_REFRESH`], testConfig.OUTLOOK_TIMEOUT);
}

// Sends a message to the account's own address and waits for the messageSent webhook
async function sendToSelf(account, label) {
    const response = await server
        .post(`/v1/account/${account}/submit`)
        .send({
            to: [{ address: process.env.OUTLOOK_ACCOUNT_EMAIL }],
            subject: `${RUN} ${label}`,
            text: `Sent by the ${label} scenario of outlook-scenarios-test.js`
        })
        .expect(200);
    assert.ok(response.body.queueId);
    await waitForMessageSent(account, response.body.queueId, testConfig.OUTLOOK_TIMEOUT, `${label}: messageSent webhook timeout`);
}

// The main account a shared mailbox account borrows its token from
async function registerShared(account, appId, mainAccount) {
    const shared = process.env.OUTLOOK_SHARED_EMAIL;
    const accountData = await step.registerOAuth2(
        account,
        shared,
        { provider: appId, auth: { delegatedUser: shared, delegatedAccount: mainAccount } },
        testConfig.OUTLOOK_TIMEOUT
    );
    assert.notStrictEqual(accountData.sendOnly, true);
    return accountData;
}

const serviceSkip = skipUnlessEnv('OUTLOOK_SERVICE_CLIENT_ID', 'OUTLOOK_SERVICE_CLIENT_SECRET', 'OUTLOOK_SERVICE_TENANT_ID', 'OUTLOOK_SERVICE_ACCOUNT_EMAIL');

const createServiceApp = (name, extra = {}) =>
    step.createApp(
        Object.assign(
            {
                name,
                provider: 'outlookService',
                baseScopes: 'api',
                authority: process.env.OUTLOOK_SERVICE_TENANT_ID,
                clientId: process.env.OUTLOOK_SERVICE_CLIENT_ID,
                clientSecret: process.env.OUTLOOK_SERVICE_CLIENT_SECRET
            },
            extra
        )
    );

const PIM_WRITE = { calendarAccess: 'write', contactsAccess: 'write', tasksAccess: 'write' };

test('Outlook delegated scenarios', async t => {
    t.before(() => webhooksServer.init());
    t.after(() => webhooksServer.quit());

    await t.test('MS Graph account with full calendar, contacts and tasks access', { skip: skipFor('OUTLOOK_FULL') }, async t => {
        const account = 'outlook-scenario-full';
        let appId;
        t.after(() => step.cleanup(account, appId));

        await t.test('register the account', { timeout: 180000 }, async () => {
            appId = await createApp('OUTLOOK_FULL', 'Outlook scenarios full access', PIM_WRITE);
            const accountData = await register(account, appId, 'OUTLOOK_FULL');
            assert.notStrictEqual(accountData.sendOnly, true);
        });

        await t.test('status reports write access for every feature', { timeout: 30000 }, () => step.expectAccess(account, 'write'));
        await t.test('mail is readable', { timeout: 60000 }, () => step.expectMailReadable(account));
        await t.test('calendar event lifecycle on the primary calendar', { timeout: 90000 }, () => step.eventLifecycle(account));
        await t.test('contact lifecycle in the primary address book', { timeout: 90000 }, () => step.contactLifecycle(account));
        await t.test('task lifecycle in the default task list', { timeout: 90000 }, () => step.taskLifecycle(account));
    });

    const imapSkip = skipFor('OUTLOOK_FULL') || skipUnlessEnv('OUTLOOK_IMAP_ACCOUNT_REFRESH');
    await t.test('IMAP and SMTP account through the same app registration', { skip: imapSkip }, async t => {
        const account = 'outlook-scenario-imap';
        let appId;
        t.after(() => step.cleanup(account, appId));

        await t.test('register the account', { timeout: 180000 }, async () => {
            appId = await createApp('OUTLOOK_FULL', 'Outlook scenarios IMAP and SMTP', { baseScopes: 'imap' });
            await register(account, appId, 'OUTLOOK_IMAP');
        });

        await t.test('mail is readable over IMAP', { timeout: 120000 }, () => step.expectMailReadable(account));
        await t.test('a message is sent over SMTP', { timeout: 180000 }, () => sendToSelf(account, 'imap'));
    });

    await t.test('send-only account', { skip: skipFor('OUTLOOK_SENDONLY') }, async t => {
        const account = 'outlook-scenario-sendonly';
        let appId;
        t.after(() => step.cleanup(account, appId));

        await t.test('register the account', { timeout: 180000 }, async () => {
            appId = await createApp('OUTLOOK_SENDONLY', 'Outlook scenarios send only');
            const accountData = await register(account, appId, 'OUTLOOK_SENDONLY');
            assert.strictEqual(accountData.sendOnly, true, 'Mail.Send alone is a send-only grant');
        });

        await t.test('mail folders are refused', { timeout: 30000 }, async () => {
            const response = await server.get(`/v1/account/${account}/mailboxes`);
            assert.ok(response.status >= 400, `status ${response.status}`);
        });

        await t.test('a message is sent', { timeout: 180000 }, () => sendToSelf(account, 'send-only'));
    });

    await t.test('MS Graph account without calendar, contacts or tasks permissions', { skip: skipFor('OUTLOOK_MAILONLY') }, async t => {
        const account = 'outlook-scenario-mailonly';
        let appId;
        t.after(() => step.cleanup(account, appId));

        await t.test('register the account', { timeout: 180000 }, async () => {
            appId = await createApp('OUTLOOK_MAILONLY', 'Outlook scenarios mail only');
            await register(account, appId, 'OUTLOOK_MAILONLY');
        });

        await t.test('mail is readable', { timeout: 60000 }, () => step.expectMailReadable(account));
        await t.test('status reports no access for any feature', { timeout: 30000 }, () => step.expectAccess(account, 'none'));
        await t.test('calendar, contacts and tasks requests are refused for missing access', { timeout: 30000 }, () =>
            step.expectMissingAccessRefused(account)
        );
    });

    await t.test('MS Graph account with read-only calendar, contacts and tasks access', { skip: skipFor('OUTLOOK_PIMREAD') }, async t => {
        const account = 'outlook-scenario-pimread';
        let appId;
        t.after(() => step.cleanup(account, appId));

        await t.test('register the account', { timeout: 180000 }, async () => {
            appId = await createApp('OUTLOOK_PIMREAD', 'Outlook scenarios read-only PIM', {
                calendarAccess: 'read',
                contactsAccess: 'read',
                tasksAccess: 'read'
            });
            await register(account, appId, 'OUTLOOK_PIMREAD');
        });

        await t.test('status reports read access for every feature', { timeout: 30000 }, () => step.expectAccess(account, 'read'));
        await t.test('collections are readable', { timeout: 60000 }, () => step.expectCollectionsReadable(account));
        await t.test('writes are refused as read-only', { timeout: 30000 }, () => step.expectWritesRefused(account));
    });

    const sharedSkip = skipFor('OUTLOOK_FULL') || skipUnlessEnv('OUTLOOK_SHARED_EMAIL');
    await t.test('shared mailbox through a delegated MS Graph account', { skip: sharedSkip }, async t => {
        const main = 'outlook-scenario-shared-main';
        const account = 'outlook-scenario-shared';
        let appId;
        t.after(async () => {
            await step.cleanup(account);
            await step.cleanup(main, appId);
        });

        await t.test('register the main account and the shared mailbox', { timeout: 300000 }, async () => {
            appId = await createApp('OUTLOOK_FULL', 'Outlook scenarios shared mailbox');
            await register(main, appId, 'OUTLOOK_FULL');
            await registerShared(account, appId, main);
        });

        await t.test('the shared mailbox is readable', { timeout: 60000 }, () => step.expectMailReadable(account));
        await t.test('a message is sent from the shared mailbox', { timeout: 180000 }, () => sendToSelf(account, 'shared-graph'));
    });

    const sharedImapSkip = imapSkip || skipUnlessEnv('OUTLOOK_SHARED_EMAIL');
    await t.test('shared mailbox over IMAP and SMTP through a delegated account', { skip: sharedImapSkip }, async t => {
        const main = 'outlook-scenario-shared-imap-main';
        const account = 'outlook-scenario-shared-imap';
        let appId;
        t.after(async () => {
            await step.cleanup(account);
            await step.cleanup(main, appId);
        });

        await t.test('register the main account and the shared mailbox', { timeout: 300000 }, async () => {
            appId = await createApp('OUTLOOK_FULL', 'Outlook scenarios shared mailbox over IMAP', { baseScopes: 'imap' });
            await register(main, appId, 'OUTLOOK_IMAP');
            await registerShared(account, appId, main);
        });

        await t.test('the shared mailbox is readable over IMAP', { timeout: 120000 }, () => step.expectMailReadable(account));
        await t.test('a message is sent from the shared mailbox over SMTP', { timeout: 180000 }, () => sendToSelf(account, 'shared-imap'));
    });

    await t.test('application access with calendar, contacts and tasks permissions', { skip: serviceSkip }, async t => {
        const account = 'outlook-scenario-service';
        let appId;
        t.after(() => step.cleanup(account, appId));

        await t.test('register the account', { timeout: 180000 }, async () => {
            appId = await createServiceApp('Outlook scenarios application access', PIM_WRITE);
            await step.registerAccount(account, appId, process.env.OUTLOOK_SERVICE_ACCOUNT_EMAIL, null, testConfig.OUTLOOK_TIMEOUT);
        });

        await t.test('status reports write access for every feature', { timeout: 30000 }, () => step.expectAccess(account, 'write'));
        await t.test('calendar event lifecycle on the primary calendar', { timeout: 90000 }, () => step.eventLifecycle(account));
        await t.test('contact lifecycle in the primary address book', { timeout: 90000 }, () => step.contactLifecycle(account));
        await t.test('task lifecycle in the default task list', { timeout: 90000 }, () => step.taskLifecycle(account));
    });

    await t.test('shared mailbox through application access', { skip: serviceSkip || skipUnlessEnv('OUTLOOK_SHARED_EMAIL') }, async t => {
        const account = 'outlook-scenario-service-shared';
        let appId;
        t.after(() => step.cleanup(account, appId));

        await t.test('register the account', { timeout: 180000 }, async () => {
            appId = await createServiceApp('Outlook scenarios application access to a shared mailbox');
            await step.registerAccount(account, appId, process.env.OUTLOOK_SHARED_EMAIL, null, testConfig.OUTLOOK_TIMEOUT);
        });

        await t.test('the shared mailbox is readable', { timeout: 60000 }, () => step.expectMailReadable(account));
        await t.test('a message is sent from the shared mailbox', { timeout: 180000 }, () => sendToSelf(account, 'shared-service'));
    });
});
