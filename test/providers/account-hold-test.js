'use strict';

// Pausing and starting an account (lib/account-hold.js) with live Gmail API and MS Graph accounts,
// through the command line as an operator does it. A paused account must announce nothing, refuse
// requests, stay registered with its provider credentials intact, and catch up once it is started.

require('../../lib/load-env').loadEnvFile();

const config = require('@zone-eu/wild-config');
const path = require('node:path');
const { promisify } = require('node:util');
const execFile = promisify(require('node:child_process').execFile);
const supertest = require('supertest');
const test = require('node:test');
const assert = require('node:assert').strict;
const testConfig = require('../integration/test-config');
const webhooksServer = require('../integration/webhooks-server');
const { skipUnlessEnv, ACCESS_TOKEN, waitForCondition, waitForAccountConnected } = require('../integration/helpers');

const ROOT = path.join(__dirname, '..', '..');
const server = supertest.agent(`http://127.0.0.1:${config.api.port}`).auth(ACCESS_TOKEN, { type: 'bearer' });

// More than two rounds of the shortened fallback polls (15 s, set in test/run-tests.js)
const QUIET_TIME = 40000;

const gmailSkip = skipUnlessEnv(
    'GMAIL_API_PROJECT_ID',
    'GMAIL_API_CLIENT_ID',
    'GMAIL_API_CLIENT_SECRET',
    'GMAIL_API_SERVICE_CLIENT',
    'GMAIL_API_SERVICE_EMAIL',
    'GMAIL_API_SERVICE_KEY',
    'GMAIL_API_ACCOUNT_EMAIL_1',
    'GMAIL_API_ACCOUNT_REFRESH_1',
    'GMAIL_API_ACCOUNT_EMAIL_2',
    'GMAIL_API_ACCOUNT_REFRESH_2'
);
const outlookSkip = skipUnlessEnv('OUTLOOK_SERVICE_CLIENT_ID', 'OUTLOOK_SERVICE_CLIENT_SECRET', 'OUTLOOK_SERVICE_TENANT_ID', 'OUTLOOK_SERVICE_ACCOUNT_EMAIL');

const accountsCommand = async (...args) =>
    (await execFile(process.execPath, [path.join(ROOT, 'bin', 'emailengine.js'), 'accounts', ...args], { cwd: ROOT, env: process.env })).stdout;

const createApp = async payload => (await server.post('/v1/oauth2').send(payload).expect(200)).body.id;

const register = (account, provider, email, oauth2) =>
    server
        .post('/v1/account')
        .send({ account, name: account, email, oauth2: { provider, auth: { user: email }, ...oauth2 } })
        .expect(200);

const accountState = async account => (await server.get(`/v1/account/${account}`).expect(200)).body.state;

/**
 * Pauses `paused`, delivers a message to it from `sender` and starts it again
 * @param {Object} t
 * @param {Object} opts
 * @param {string} opts.paused
 * @param {string} opts.sender
 * @param {string} opts.address - The address of `paused`
 * @param {number} opts.timeout
 */
async function pauseAndStart(t, { paused, sender, address, timeout }) {
    const subject = `Account hold ${paused} ${Date.now()}`;
    const announced = () => (webhooksServer.webhooks.get(paused) || []).filter(wh => wh.event === 'messageNew' && wh.data?.subject === subject);

    await t.test('the running server pauses it', { timeout: 60000 }, async () => {
        assert.match(await accountsCommand('pause', '--account', paused), /1 account paused\. The running server disconnects/);
        await waitForCondition(async () => (await accountState(paused)) === 'paused', { timeout: 30000, message: 'not paused' });
        assert.match(await accountsCommand('paused'), new RegExp(`^${paused}\\t`, 'm'));
    });

    await t.test('requests are refused while it is paused', { timeout: 30000 }, async () => {
        const res = await server.get(`/v1/account/${paused}/messages?path=INBOX`).expect(503);
        assert.equal(res.body.code, 'AccountPaused');
    });

    await t.test('mail that arrives while it is paused is not announced', { timeout: timeout + QUIET_TIME }, async () => {
        await server
            .post(`/v1/account/${sender}/submit`)
            .send({ to: [{ address }], subject, text: 'Sent to a paused account' })
            .expect(200);
        await waitForCondition(
            async () => {
                const res = await server.get(`/v1/account/${sender}/messages?path=${encodeURIComponent('\\Sent')}`).expect(200);
                return res.body.messages.some(message => message.subject === subject);
            },
            { interval: 3000, timeout, message: 'the message was not sent' }
        );
        await new Promise(resolve => setTimeout(resolve, QUIET_TIME));
        assert.equal(announced().length, 0);
        assert.equal(await accountState(paused), 'paused');
    });

    await t.test('it connects when started and announces what it missed', { timeout: timeout * 2 }, async () => {
        assert.match(await accountsCommand('start', '--account', paused), /1 account released\. The running server connects/);
        await waitForAccountConnected(server, paused, timeout);
        await waitForCondition(async () => announced().length > 0, { interval: 2000, timeout, message: 'the missed message was not announced' });
        await server.get(`/v1/account/${paused}/messages?path=INBOX`).expect(200);
        assert.equal((await accountsCommand('paused')).includes(paused), false);
    });
}

async function cleanUp(accounts, apps) {
    for (const account of accounts) {
        await server.delete(`/v1/account/${account}`).catch(() => {});
    }
    for (const app of apps) {
        await server.delete(`/v1/oauth2/${app}`).catch(() => {});
    }
    await webhooksServer.quit();
}

test('A Gmail API account with Pub/Sub can be paused and started', { skip: gmailSkip, timeout: 600000 }, async t => {
    const apps = [];
    t.before(() => webhooksServer.init());
    t.after(() => cleanUp(['gmail-hold-1', 'gmail-hold-2'], apps));

    await t.test('register two accounts', { timeout: testConfig.GMAIL_TIMEOUT * 2 }, async () => {
        const pubSubApp = await createApp({
            name: 'Account hold Pub/Sub',
            provider: 'gmailService',
            baseScopes: 'pubsub',
            googleProjectId: process.env.GMAIL_API_PROJECT_ID,
            serviceClient: process.env.GMAIL_API_SERVICE_CLIENT,
            serviceClientEmail: process.env.GMAIL_API_SERVICE_EMAIL,
            serviceKey: process.env.GMAIL_API_SERVICE_KEY
        });
        const client = await createApp({
            name: 'Account hold Gmail',
            provider: 'gmail',
            baseScopes: 'api',
            googleProjectId: process.env.GMAIL_API_PROJECT_ID,
            clientId: process.env.GMAIL_API_CLIENT_ID,
            clientSecret: process.env.GMAIL_API_CLIENT_SECRET,
            pubSubApp,
            redirectUrl: 'http://127.0.0.1:7077/oauth'
        });
        // deleted in this order: the client refers to the other one
        apps.push(client, pubSubApp);
        await register('gmail-hold-1', client, process.env.GMAIL_API_ACCOUNT_EMAIL_1, { refreshToken: process.env.GMAIL_API_ACCOUNT_REFRESH_1 });
        await register('gmail-hold-2', client, process.env.GMAIL_API_ACCOUNT_EMAIL_2, { refreshToken: process.env.GMAIL_API_ACCOUNT_REFRESH_2 });
        await waitForAccountConnected(server, 'gmail-hold-1', testConfig.GMAIL_TIMEOUT);
        await waitForAccountConnected(server, 'gmail-hold-2', testConfig.GMAIL_TIMEOUT);
    });

    await pauseAndStart(t, {
        paused: 'gmail-hold-1',
        sender: 'gmail-hold-2',
        address: process.env.GMAIL_API_ACCOUNT_EMAIL_1,
        timeout: testConfig.GMAIL_TIMEOUT
    });
});

test('A Microsoft 365 account can be paused and started', { skip: outlookSkip, timeout: 600000 }, async t => {
    const apps = [];
    let serviceUrl = '';

    t.before(async () => {
        await webhooksServer.init();
        // As in outlook-polling-test.js: Graph can not reach the test server, so no subscription
        serviceUrl = (await server.get('/v1/settings?serviceUrl=true').expect(200)).body.serviceUrl || '';
        await server.post('/v1/settings').send({ serviceUrl: '' }).expect(200);
    });
    t.after(async () => {
        await server
            .post('/v1/settings')
            .send({ serviceUrl })
            .catch(() => {});
        await cleanUp(['outlook-hold-1', 'outlook-hold-2'], apps);
    });

    // There is one mailbox, so it is registered twice: one of the two is paused, the other one sends.
    // One app takes a mailbox only once, hence an app for each
    await t.test('register the mailbox twice', { timeout: testConfig.OUTLOOK_TIMEOUT * 2 }, async () => {
        for (const account of ['outlook-hold-1', 'outlook-hold-2']) {
            const app = await createApp({
                name: `Account hold ${account}`,
                provider: 'outlookService',
                baseScopes: 'api',
                clientId: process.env.OUTLOOK_SERVICE_CLIENT_ID,
                clientSecret: process.env.OUTLOOK_SERVICE_CLIENT_SECRET,
                authority: process.env.OUTLOOK_SERVICE_TENANT_ID
            });
            apps.push(app);
            await register(account, app, process.env.OUTLOOK_SERVICE_ACCOUNT_EMAIL);
            await waitForAccountConnected(server, account, testConfig.OUTLOOK_TIMEOUT);
        }
    });

    await pauseAndStart(t, {
        paused: 'outlook-hold-1',
        sender: 'outlook-hold-2',
        address: process.env.OUTLOOK_SERVICE_ACCOUNT_EMAIL,
        timeout: testConfig.OUTLOOK_TIMEOUT
    });
});
