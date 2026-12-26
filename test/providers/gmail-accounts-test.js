'use strict';

// Gmail accounts against live Google APIs: two accounts of one OAuth2 app exchanging mail, with
// Pub/Sub, a send-only account, and a Workspace mailbox over IMAP through a service account, with
// a key and keyless (Workload Identity Federation). Subtests depend on each other, so each test is
// gated as a whole.

require('../../lib/load-env').loadEnvFile();

const config = require('@zone-eu/wild-config');
const testConfig = require('../integration/test-config');
const supertest = require('supertest');
const test = require('node:test');
const assert = require('node:assert').strict;
const webhooksServer = require('../integration/webhooks-server');
const { ACCESS_TOKEN: accessToken, skipUnlessEnv, waitForCondition, waitForAccountWebhooks } = require('../integration/helpers');

const { fetch: fetchCmd } = require('undici');

const server = supertest.agent(`http://127.0.0.1:${config.api.port}`).auth(accessToken, { type: 'bearer' });

const gmailSkip = skipUnlessEnv(
    'GMAIL_API_PROJECT_ID',
    'GMAIL_API_CLIENT_ID',
    'GMAIL_API_CLIENT_SECRET',
    'GMAIL_API_ACCOUNT_EMAIL_1',
    'GMAIL_API_ACCOUNT_REFRESH_1',
    'GMAIL_API_ACCOUNT_EMAIL_2',
    'GMAIL_API_ACCOUNT_REFRESH_2',
    'GMAIL_API_SERVICE_CLIENT',
    'GMAIL_API_SERVICE_EMAIL',
    'GMAIL_API_SERVICE_KEY'
);
const gmailSendOnlySkip = skipUnlessEnv(
    'GMAIL_SENDONLY_PROJECT_ID',
    'GMAIL_SENDONLY_CLIENT_ID',
    'GMAIL_SENDONLY_CLIENT_SECRET',
    'GMAIL_SENDONLY_ACCOUNT_EMAIL',
    'GMAIL_SENDONLY_ACCOUNT_REFRESH'
);
const gmailServiceSkip = skipUnlessEnv(
    'GMAIL_SERVICE_POSTALSYS_CLIENT',
    'GMAIL_SERVICE_POSTALSYS_SERVICE_EMAIL',
    'GMAIL_SERVICE_POSTALSYS_KEY',
    'GMAIL_SERVICE_POSTALSYS_ACCOUNT_EMAIL'
);
const wifSkip = skipUnlessEnv('GMAIL_WIF_SA_KEY', 'GMAIL_WIF_AUDIENCE', 'GMAIL_WIF_ACCOUNT_EMAIL');

const gmailAccountId1 = 'gmail-account1';
const gmailAccountId2 = 'gmail-account2';
const gmailSendOnlyAccountId = 'gmail-sendonly-account';
const gmailServiceAccountId = 'gmail-service-account';

test('Gmail API accounts', { skip: gmailSkip, timeout: 600000 }, async t => {
    let oauth2PubsubId;
    let oauth2AppId;
    let oauth2SendOnlyAppId;

    let gmailReceivedEmailId;
    let gmailReceivedMessageId;

    t.before(async () => {
        await webhooksServer.init();
    });

    t.after(async () => {
        await webhooksServer.quit();
    });

    await t.test('Create Gmail API OAuth2 service project', { timeout: 30000 }, async () => {
        let gmailServiceData = {
            name: 'Gmail API Pub/Sub',
            provider: 'gmailService',
            baseScopes: 'pubsub',
            googleProjectId: process.env.GMAIL_API_PROJECT_ID,
            serviceClient: process.env.GMAIL_API_SERVICE_CLIENT,
            serviceClientEmail: process.env.GMAIL_API_SERVICE_EMAIL,
            serviceKey: process.env.GMAIL_API_SERVICE_KEY
        };

        const response = await server.post(`/v1/oauth2`).send(gmailServiceData).expect(200);

        oauth2PubsubId = response.body.id;
        assert.ok(oauth2PubsubId);
    });

    await t.test('Create Gmail API OAuth2 client project', { timeout: 30000 }, async () => {
        let gmailClientData = {
            name: 'Gmail API Client',
            provider: 'gmail',
            baseScopes: 'api',
            googleProjectId: process.env.GMAIL_API_PROJECT_ID,
            clientId: process.env.GMAIL_API_CLIENT_ID,
            clientSecret: process.env.GMAIL_API_CLIENT_SECRET,
            pubSubApp: oauth2PubsubId,
            redirectUrl: 'http://127.0.0.1:7003/oauth'
        };

        const response = await server.post(`/v1/oauth2`).send(gmailClientData).expect(200);

        oauth2AppId = response.body.id;
        assert.ok(oauth2AppId);
    });

    await t.test('Register Gmail account 1', { timeout: 30000 }, async () => {
        const response = await server
            .post(`/v1/account`)
            .send({
                account: gmailAccountId1,
                name: 'Gmail User 1 🫥',
                email: process.env.GMAIL_API_ACCOUNT_EMAIL_1,
                oauth2: {
                    provider: oauth2AppId,
                    auth: {
                        user: process.env.GMAIL_API_ACCOUNT_EMAIL_1
                    },
                    refreshToken: process.env.GMAIL_API_ACCOUNT_REFRESH_1
                }
            })
            .expect(200);

        assert.strictEqual(response.body.state, 'new');
    });

    await t.test('Register Gmail account 2', { timeout: 30000 }, async () => {
        const response = await server
            .post(`/v1/account`)
            .send({
                account: gmailAccountId2,
                name: 'Gmail User 2 🫥',
                email: process.env.GMAIL_API_ACCOUNT_EMAIL_2,
                oauth2: {
                    provider: oauth2AppId,
                    auth: {
                        user: process.env.GMAIL_API_ACCOUNT_EMAIL_2
                    },
                    refreshToken: process.env.GMAIL_API_ACCOUNT_REFRESH_2
                }
            })
            .expect(200);

        assert.strictEqual(response.body.state, 'new');
    });

    await t.test('wait until Gmail accounts are available', { timeout: 120000 }, async () => {
        for (let account of [gmailAccountId1, gmailAccountId2]) {
            // wait until connected with longer timeout for Gmail
            await waitForCondition(
                async () => {
                    const response = await server.get(`/v1/account/${account}`).expect(200);
                    switch (response.body.state) {
                        case 'authenticationError':
                        case 'connectError':
                            throw new Error('Invalid account state ' + response.body.state);
                        case 'connected':
                            return true;
                    }
                    return false;
                },
                { timeout: testConfig.GMAIL_TIMEOUT, message: `Gmail account ${account} connection timeout` }
            );

            // Wait for the expected account-lifecycle webhooks (delivered asynchronously).
            await waitForAccountWebhooks(account);
        }
    });

    await t.test('list mailboxes for Gmail account 1', { timeout: 30000 }, async () => {
        const response = await server.get(`/v1/account/${gmailAccountId1}/mailboxes`).expect(200);

        assert.ok(response.body.mailboxes.some(mb => mb.specialUse === '\\Inbox'));
    });

    await t.test('list inbox messages for Gmail account 1 (greeting emails)', { timeout: 30000 }, async () => {
        const response = await server.get(`/v1/account/${gmailAccountId1}/messages?path=INBOX`).expect(200);

        assert.ok(response.body.total > 0);
    });

    await t.test('submit by API', { timeout: 120000 }, async () => {
        let messageId = `<test-${Date.now()}@example.com>`;

        const response = await server
            .post(`/v1/account/${gmailAccountId2}/submit`)
            .send({
                to: [
                    {
                        name: 'Test Account 1',
                        address: process.env.GMAIL_API_ACCOUNT_EMAIL_1
                    }
                ],
                subject: 'Hallo hallo 🤣',
                text: 'Hallo hallo! 🙃',
                html: '<b>Hallo hallo! 🙃</b>',
                messageId
            })
            .expect(200);

        assert.ok(response.body.messageId);
        assert.ok(response.body.queueId);

        const messageSentWebhook = await waitForCondition(
            async () => {
                let webhooks = webhooksServer.webhooks.get(gmailAccountId2);
                return webhooks.find(wh => wh.event === 'messageSent' && wh.data.originalMessageId === messageId);
            },
            { timeout: testConfig.GMAIL_TIMEOUT, message: 'Gmail message sent webhook timeout' }
        );

        gmailReceivedMessageId = messageSentWebhook.data.messageId;

        const messageNewWebhook = await waitForCondition(
            async () => {
                let webhooks = webhooksServer.webhooks.get(gmailAccountId1);
                return webhooks.find(wh => wh.event === 'messageNew' && wh.data.messageId === gmailReceivedMessageId);
            },
            { timeout: testConfig.GMAIL_TIMEOUT, message: 'Gmail message receive webhook timeout' }
        );

        // * is added by gmail
        assert.strictEqual(messageNewWebhook.data.text.plain.trim(), '*Hallo hallo! 🙃*');
        assert.strictEqual(messageNewWebhook.data.messageId, gmailReceivedMessageId);
        assert.strictEqual(messageNewWebhook.data.subject.trim(), 'Hallo hallo 🤣');

        gmailReceivedEmailId = messageNewWebhook.data.id;
        assert.ok(gmailReceivedEmailId);
    });

    await t.test('get the received Gmail message as Markdown', { timeout: 30000 }, async () => {
        assert.ok(gmailReceivedEmailId, 'Need received email ID from previous test');

        const response = await server.get(`/v1/account/${gmailAccountId1}/message/${gmailReceivedEmailId}?textType=markdown&newContentOnly=true`).expect(200);

        assert.strictEqual(typeof response.body.text.markdown, 'string');
        assert.ok(response.body.text.markdown.length > 0);
        assert.ok(response.body.text.removed);
        assert.strictEqual(response.body.text.html, undefined);
    });

    await t.test('reply by reference by API', { timeout: 120000 }, async () => {
        let messageId = `<test-${Date.now()}@example.com>`;

        const response = await server
            .post(`/v1/account/${gmailAccountId1}/submit`)
            .send({
                reference: {
                    message: gmailReceivedEmailId,
                    action: 'reply',
                    inline: true
                },
                text: 'Keedu kartul! 🍟',
                html: '<b>Keedu kartul! 🍟</b>',
                messageId
            })
            .expect(200);

        assert.ok(response.body.messageId);
        assert.ok(response.body.queueId);

        let finalMessageId;

        const messageSentWebhook = await waitForCondition(
            async () => {
                let webhooks = webhooksServer.webhooks.get(gmailAccountId1);
                return webhooks.find(wh => wh.event === 'messageSent' && wh.data.originalMessageId === messageId);
            },
            { timeout: testConfig.GMAIL_TIMEOUT, message: 'Gmail reply sent webhook timeout' }
        );

        finalMessageId = messageSentWebhook.data.messageId;

        const messageNewWebhook = await waitForCondition(
            async () => {
                let webhooks = webhooksServer.webhooks.get(gmailAccountId2);
                return webhooks.find(wh => wh.event === 'messageNew' && wh.data.messageId === finalMessageId);
            },
            { timeout: testConfig.GMAIL_TIMEOUT, message: 'Gmail reply receive webhook timeout' }
        );

        assert.strictEqual(messageNewWebhook.data.subject.trim(), 'Re: Hallo hallo 🤣');
        assert.strictEqual(messageNewWebhook.data.inReplyTo, gmailReceivedMessageId);

        assert.ok(messageNewWebhook);
    });

    await t.test('Create Gmail send-only OAuth2 client project', { skip: gmailSendOnlySkip, timeout: 30000 }, async () => {
        let gmailSendOnlyClientData = {
            name: 'Gmail API Send-Only Client',
            provider: 'gmail',
            baseScopes: 'api',
            googleProjectId: process.env.GMAIL_SENDONLY_PROJECT_ID,
            clientId: process.env.GMAIL_SENDONLY_CLIENT_ID,
            clientSecret: process.env.GMAIL_SENDONLY_CLIENT_SECRET,
            extraScopes: ['gmail.send'],
            skipScopes: ['gmail.modify'],
            redirectUrl: 'http://127.0.0.1:3000/oauth'
        };

        const response = await server.post(`/v1/oauth2`).send(gmailSendOnlyClientData).expect(200);

        oauth2SendOnlyAppId = response.body.id;
        assert.ok(oauth2SendOnlyAppId);
    });

    await t.test('Register Gmail send-only account', { skip: gmailSendOnlySkip, timeout: 30000 }, async () => {
        const response = await server
            .post(`/v1/account`)
            .send({
                account: gmailSendOnlyAccountId,
                name: 'Gmail Send-Only User',
                email: process.env.GMAIL_SENDONLY_ACCOUNT_EMAIL,
                oauth2: {
                    provider: oauth2SendOnlyAppId,
                    auth: {
                        user: process.env.GMAIL_SENDONLY_ACCOUNT_EMAIL
                    },
                    refreshToken: process.env.GMAIL_SENDONLY_ACCOUNT_REFRESH
                }
            })
            .expect(200);

        assert.strictEqual(response.body.state, 'new');
    });

    await t.test('wait until Gmail send-only account is available', { skip: gmailSendOnlySkip, timeout: 180000 }, async () => {
        // wait until connected with longer timeout for Gmail
        await waitForCondition(
            async () => {
                const response = await server.get(`/v1/account/${gmailSendOnlyAccountId}`).expect(200);
                switch (response.body.state) {
                    case 'authenticationError':
                    case 'connectError':
                        throw new Error('Invalid account state ' + response.body.state);
                    case 'connected':
                        return true;
                }
                return false;
            },
            { timeout: testConfig.GMAIL_TIMEOUT, message: `Gmail send-only account connection timeout` }
        );

        // check account type
        const response = await server.get(`/v1/account/${gmailSendOnlyAccountId}`).expect(200);
        assert.strictEqual(response.body.sendOnly, true, 'Account should be detected as send-only');

        // Wait for the expected account-lifecycle webhooks (delivered asynchronously).
        await waitForAccountWebhooks(gmailSendOnlyAccountId);
    });

    await t.test('send-only account - list mailboxes should fail', { skip: gmailSendOnlySkip, timeout: 30000 }, async () => {
        const response = await server.get(`/v1/account/${gmailSendOnlyAccountId}/mailboxes`).expect(403);

        // Gmail API will reject the request due to insufficient scopes
        assert.ok(response.body.error);
    });

    await t.test('send-only account - list messages should fail', { skip: gmailSendOnlySkip, timeout: 30000 }, async () => {
        const response = await server.get(`/v1/account/${gmailSendOnlyAccountId}/messages?path=INBOX`).expect(403);

        // Gmail API will reject the request due to insufficient scopes
        assert.ok(response.body.error);
    });

    await t.test('send-only account - get message should fail', { skip: gmailSendOnlySkip, timeout: 30000 }, async () => {
        // Use a message ID from gmailAccountId2 to try to access it
        if (!gmailReceivedEmailId) {
            throw new Error('No message ID available for testing');
        }

        const response = await server.get(`/v1/account/${gmailSendOnlyAccountId}/message/${gmailReceivedEmailId}`).expect(403);

        // Gmail API will reject the request due to insufficient scopes
        assert.ok(response.body.error);
    });

    await t.test('send-only account - submit email successfully', { skip: gmailSendOnlySkip, timeout: 180000 }, async () => {
        let messageId = `<sendonly-test-${Date.now()}@example.com>`;

        const response = await server
            .post(`/v1/account/${gmailSendOnlyAccountId}/submit`)
            .send({
                to: [
                    {
                        name: 'Test Account 2',
                        address: process.env.GMAIL_API_ACCOUNT_EMAIL_2
                    }
                ],
                subject: 'Send-only test message',
                text: 'This message was sent from a send-only account',
                html: '<p>This message was sent from a <strong>send-only</strong> account</p>',
                messageId
            })
            .expect(200);

        assert.ok(response.body.messageId);
        assert.ok(response.body.queueId);

        // Wait for messageSent webhook on send-only account
        const messageSentWebhook = await waitForCondition(
            async () => {
                let webhooks = webhooksServer.webhooks.get(gmailSendOnlyAccountId);
                return webhooks.find(wh => wh.event === 'messageSent' && wh.data.originalMessageId === messageId);
            },
            { timeout: testConfig.GMAIL_TIMEOUT, message: 'Gmail send-only message sent webhook timeout' }
        );
        assert.ok(messageSentWebhook);

        // Cannot verify the final Gmail-assigned message ID because send-only accounts
        // lack read permissions for the Sent Mail folder. Gmail assigns a new message ID
        // that differs from the original messageId sent in the request.
    });
});

test('Gmail service account over IMAP XOAUTH2', { skip: gmailServiceSkip, timeout: 600000 }, async t => {
    let gmailServiceAppId;

    await t.test('Create gmailService OAuth2 app', { timeout: 30000 }, async () => {
        const response = await server
            .post(`/v1/oauth2`)
            .send({
                name: 'Gmail Service Account (IMAP XOAUTH2)',
                provider: 'gmailService',
                serviceClient: process.env.GMAIL_SERVICE_POSTALSYS_CLIENT,
                serviceClientEmail: process.env.GMAIL_SERVICE_POSTALSYS_SERVICE_EMAIL,
                serviceKey: process.env.GMAIL_SERVICE_POSTALSYS_KEY
            })
            .expect(200);

        gmailServiceAppId = response.body.id;
        assert.ok(gmailServiceAppId);
    });

    await t.test('Register gmailService account', { timeout: 30000 }, async () => {
        const response = await server
            .post(`/v1/account`)
            .send({
                account: gmailServiceAccountId,
                name: 'Gmail Service User',
                email: process.env.GMAIL_SERVICE_POSTALSYS_ACCOUNT_EMAIL,
                oauth2: {
                    provider: gmailServiceAppId,
                    auth: {
                        user: process.env.GMAIL_SERVICE_POSTALSYS_ACCOUNT_EMAIL
                    }
                }
            })
            .expect(200);

        assert.strictEqual(response.body.state, 'new');
    });

    await t.test('wait until gmailService account connects via IMAP XOAUTH2', { timeout: 170000 }, async () => {
        let lastResponse;
        await waitForCondition(
            async () => {
                lastResponse = await server.get(`/v1/account/${gmailServiceAccountId}`).expect(200);
                switch (lastResponse.body.state) {
                    case 'authenticationError':
                    case 'connectError':
                        throw new Error('Invalid account state ' + lastResponse.body.state);
                    case 'connected':
                        return true;
                }
                return false;
            },
            {
                timeout: testConfig.GMAIL_IMAP_CONNECT_TIMEOUT,
                // the state tells a slow provider (still connecting) from an account that never started
                message: () => `Gmail Service account connection timeout, state ${lastResponse?.body?.state}`
            }
        );

        assert.notStrictEqual(lastResponse.body.isApi, true, 'gmailService should use IMAP XOAUTH2, not the API path');
    });

    await t.test('list mailboxes for gmailService account', { timeout: 60000 }, async () => {
        const response = await server.get(`/v1/account/${gmailServiceAccountId}/mailboxes`).expect(200);

        assert.ok(response.body.mailboxes.some(mb => mb.specialUse === '\\Inbox'));
    });

    await t.test('delete gmailService account', { timeout: 30000 }, async () => {
        const response = await server.delete(`/v1/account/${gmailServiceAccountId}`).expect(200);

        assert.ok(response.body.deleted);
    });

    await t.test('delete gmailService OAuth2 app', { timeout: 30000 }, async () => {
        const response = await server.delete(`/v1/oauth2/${gmailServiceAppId}`).expect(200);

        assert.ok(response.body.deleted);
    });
});

test('Gmail service account through Workload Identity Federation', { skip: wifSkip, timeout: 600000 }, async t => {
    const wifSaKeyB64 = process.env.GMAIL_WIF_SA_KEY;
    const wifAudience = process.env.GMAIL_WIF_AUDIENCE;
    const wifAccountEmail = process.env.GMAIL_WIF_ACCOUNT_EMAIL;
    const wifKey = JSON.parse(Buffer.from(wifSaKeyB64, 'base64').toString('utf8'));
    const wifAccountId = 'gmail-wif-account';
    let wifAppId;
    let wifTokenFile;

    await t.test('WIF: mint OIDC subject token for the service account', { timeout: 30000 }, async () => {
        const crypto = require('node:crypto');
        const fs = require('node:fs');
        const os = require('node:os');
        const path = require('node:path');

        // Simulate a workload's projected OIDC token: a Google-issued ID token for the
        // service account whose audience is the Workload Identity Pool provider. The
        // service-account key is used only here, to bootstrap the subject token - it is
        // never given to EmailEngine, which exercises the real keyless WIF chain.
        const targetAudience = wifAudience.replace(/^\/\//, 'https://');
        const b64url = b => Buffer.from(b).toString('base64url');
        const now = Math.floor(Date.now() / 1000);
        const header = { alg: 'RS256', typ: 'JWT', kid: wifKey.private_key_id };
        const payload = {
            iss: wifKey.client_email,
            sub: wifKey.client_email,
            aud: 'https://oauth2.googleapis.com/token',
            iat: now,
            exp: now + 3600,
            target_audience: targetAudience
        };
        const signingInput = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(payload))}`;
        const signature = crypto.createSign('RSA-SHA256').update(signingInput).sign(wifKey.private_key);
        const assertion = `${signingInput}.${b64url(signature)}`;

        const res = await fetchCmd('https://oauth2.googleapis.com/token', {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion }).toString()
        });
        const data = await res.json();
        assert.ok(data.id_token, 'expected a Google-issued ID token');

        wifTokenFile = path.join(os.tmpdir(), `ee-wif-subject-token-${process.pid}`);
        fs.writeFileSync(wifTokenFile, data.id_token, 'utf8');
    });

    await t.test('WIF: create gmailService OAuth2 app (externalAccount)', { timeout: 30000 }, async () => {
        const externalAccount = JSON.stringify({
            type: 'external_account',
            audience: wifAudience,
            subject_token_type: 'urn:ietf:params:oauth:token-type:jwt',
            token_url: 'https://sts.googleapis.com/v1/token',
            service_account_impersonation_url: `https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/${wifKey.client_email}:generateAccessToken`,
            credential_source: { file: wifTokenFile, format: { type: 'text' } }
        });

        const response = await server
            .post(`/v1/oauth2`)
            .send({
                name: 'Gmail Service Account (Workload Identity Federation)',
                provider: 'gmailService',
                authMethod: 'externalAccount',
                baseScopes: 'imap',
                googleProjectId: wifKey.project_id,
                serviceClient: wifKey.client_id,
                serviceClientEmail: wifKey.client_email,
                externalAccount
            })
            .expect(200);

        wifAppId = response.body.id;
        assert.ok(wifAppId);
    });

    await t.test('WIF: register gmailService account', { timeout: 30000 }, async () => {
        const response = await server
            .post(`/v1/account`)
            .send({
                account: wifAccountId,
                name: 'Gmail WIF User',
                email: wifAccountEmail,
                oauth2: {
                    provider: wifAppId,
                    auth: { user: wifAccountEmail }
                }
            })
            .expect(200);

        assert.strictEqual(response.body.state, 'new');
    });

    await t.test('WIF: wait until account connects via IMAP XOAUTH2', { timeout: 170000 }, async () => {
        let lastResponse;
        await waitForCondition(
            async () => {
                lastResponse = await server.get(`/v1/account/${wifAccountId}`).expect(200);
                switch (lastResponse.body.state) {
                    case 'authenticationError':
                    case 'connectError':
                        throw new Error('Invalid account state ' + lastResponse.body.state);
                    case 'connected':
                        return true;
                }
                return false;
            },
            {
                timeout: testConfig.GMAIL_IMAP_CONNECT_TIMEOUT,
                message: () => `Gmail WIF account connection timeout, state ${lastResponse?.body?.state}`
            }
        );

        assert.notStrictEqual(lastResponse.body.isApi, true, 'gmailService (WIF) should use IMAP XOAUTH2, not the API path');
    });

    await t.test('WIF: list mailboxes for the account', { timeout: 60000 }, async () => {
        const response = await server.get(`/v1/account/${wifAccountId}/mailboxes`).expect(200);

        assert.ok(response.body.mailboxes.some(mb => mb.specialUse === '\\Inbox'));
    });

    await t.test('WIF: verify setup endpoint reports all checks pass', { timeout: 60000 }, async () => {
        const response = await server.post(`/v1/oauth2/${wifAppId}/verify`).send({ account: wifAccountEmail }).expect(200);

        assert.strictEqual(response.body.ok, true, JSON.stringify(response.body.steps));
        assert.ok(response.body.steps.some(s => s.id === 'signJwt' && s.status === 'ok'));
        assert.ok(response.body.steps.some(s => s.id === 'mailbox' && s.status === 'ok'));
    });

    await t.test('WIF: delete account', { timeout: 30000 }, async () => {
        const response = await server.delete(`/v1/account/${wifAccountId}`).expect(200);

        assert.ok(response.body.deleted);
    });

    await t.test('WIF: delete OAuth2 app', { timeout: 30000 }, async () => {
        const response = await server.delete(`/v1/oauth2/${wifAppId}`).expect(200);

        assert.ok(response.body.deleted);

        if (wifTokenFile) {
            try {
                require('node:fs').unlinkSync(wifTokenFile);
            } catch (err) {
                // ignore cleanup failure
            }
        }
    });
});
