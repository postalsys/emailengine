'use strict';

// An Outlook mailbox through application permissions (client_credentials) against live MS Graph.
// The delegated scenarios are in outlook-scenarios-test.js. Subtests depend on each other, so the
// test is gated as a whole.

require('../../lib/load-env').loadEnvFile();

const config = require('@zone-eu/wild-config');
const testConfig = require('../integration/test-config');
const supertest = require('supertest');
const test = require('node:test');
const assert = require('node:assert').strict;
const webhooksServer = require('../integration/webhooks-server');
const { ACCESS_TOKEN: accessToken, skipUnlessEnv, waitForCondition } = require('../integration/helpers');

const { fetch: fetchCmd } = require('undici');

const server = supertest.agent(`http://127.0.0.1:${config.api.port}`).auth(accessToken, { type: 'bearer' });

const outlookSkip = skipUnlessEnv('OUTLOOK_SERVICE_CLIENT_ID', 'OUTLOOK_SERVICE_CLIENT_SECRET', 'OUTLOOK_SERVICE_TENANT_ID', 'OUTLOOK_SERVICE_ACCOUNT_EMAIL');

const outlookServiceAccountId = 'outlook-service-account';

// Helper: acquire MS Graph token using client_credentials flow
async function getGraphToken() {
    let tokenRes = await fetchCmd(`https://login.microsoftonline.com/${process.env.OUTLOOK_SERVICE_TENANT_ID}/oauth2/v2.0/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
            client_id: process.env.OUTLOOK_SERVICE_CLIENT_ID,
            client_secret: process.env.OUTLOOK_SERVICE_CLIENT_SECRET,
            scope: 'https://graph.microsoft.com/.default',
            grant_type: 'client_credentials'
        })
    });
    let tokenData = await tokenRes.json();
    return tokenData.access_token;
}

test('Outlook service account', { skip: outlookSkip, timeout: 600000 }, async t => {
    let outlookServiceAppId;
    let outlookReceivedEmailId;

    t.before(async () => {
        await webhooksServer.init();
    });

    t.after(async () => {
        await webhooksServer.quit();
    });

    await t.test('Create Outlook Service OAuth2 app', { timeout: 30000 }, async () => {
        const response = await server
            .post(`/v1/oauth2`)
            .send({
                name: 'Outlook Service Test App',
                provider: 'outlookService',
                baseScopes: 'api',
                clientId: process.env.OUTLOOK_SERVICE_CLIENT_ID,
                clientSecret: process.env.OUTLOOK_SERVICE_CLIENT_SECRET,
                authority: process.env.OUTLOOK_SERVICE_TENANT_ID
            })
            .expect(200);

        outlookServiceAppId = response.body.id;
        assert.ok(outlookServiceAppId);
    });

    await t.test('Register Outlook Service account', { timeout: 30000 }, async () => {
        const response = await server
            .post(`/v1/account`)
            .send({
                account: outlookServiceAccountId,
                name: 'Outlook Service Test',
                email: process.env.OUTLOOK_SERVICE_ACCOUNT_EMAIL,
                oauth2: {
                    provider: outlookServiceAppId,
                    auth: {
                        user: process.env.OUTLOOK_SERVICE_ACCOUNT_EMAIL
                    }
                }
            })
            .expect(200);

        assert.strictEqual(response.body.state, 'new');
    });

    await t.test('wait until Outlook Service account is connected', { timeout: 120000 }, async () => {
        await waitForCondition(
            async () => {
                const response = await server.get(`/v1/account/${outlookServiceAccountId}`).expect(200);
                switch (response.body.state) {
                    case 'authenticationError':
                    case 'connectError':
                        throw new Error('Invalid account state ' + response.body.state);
                    case 'connected':
                        return true;
                }
                return false;
            },
            { timeout: testConfig.OUTLOOK_TIMEOUT, message: 'Outlook Service account connection timeout' }
        );
    });

    await t.test('list mailboxes for Outlook Service account', { timeout: 30000 }, async () => {
        const response = await server.get(`/v1/account/${outlookServiceAccountId}/mailboxes`).expect(200);

        assert.ok(response.body.mailboxes.some(mb => mb.specialUse === '\\Inbox'));
    });

    await t.test('list inbox messages for Outlook Service account', { timeout: 30000 }, async () => {
        const response = await server.get(`/v1/account/${outlookServiceAccountId}/messages?path=INBOX`).expect(200);

        assert.ok(typeof response.body.total === 'number');
    });

    await t.test('send email via Outlook Service account', { timeout: 120000 }, async () => {
        let messageId = `<outlook-test-${Date.now()}@example.com>`;

        const response = await server
            .post(`/v1/account/${outlookServiceAccountId}/submit`)
            .send({
                to: [
                    {
                        name: 'Outlook Service Test',
                        address: process.env.OUTLOOK_SERVICE_ACCOUNT_EMAIL
                    }
                ],
                subject: 'Outlook Service test message',
                text: 'This is a test from Outlook Service account',
                html: '<p>This is a test from <strong>Outlook Service</strong> account</p>',
                messageId
            })
            .expect(200);

        assert.ok(response.body.messageId);
        assert.ok(response.body.queueId);

        // Wait for messageSent webhook (internal EmailEngine webhook, always works)
        const messageSentWebhook = await waitForCondition(
            async () => {
                let webhooks = webhooksServer.webhooks.get(outlookServiceAccountId);
                return webhooks.find(wh => wh.event === 'messageSent' && wh.data.originalMessageId === messageId);
            },
            { timeout: testConfig.OUTLOOK_TIMEOUT, message: 'Outlook Service message sent webhook timeout' }
        );

        assert.ok(messageSentWebhook);

        // MS Graph push notifications require HTTPS and a publicly reachable URL,
        // so messageNew webhooks won't arrive in the test environment.
        // Instead, poll the inbox API directly until the sent message appears.
        const receivedMessage = await waitForCondition(
            async () => {
                const messagesRes = await server.get(`/v1/account/${outlookServiceAccountId}/messages?path=INBOX`).expect(200);
                return messagesRes.body.messages.find(msg => msg.subject === 'Outlook Service test message');
            },
            { timeout: testConfig.OUTLOOK_TIMEOUT, message: 'Outlook Service message receive timeout' }
        );

        assert.ok(receivedMessage);
        outlookReceivedEmailId = receivedMessage.id;
        assert.ok(outlookReceivedEmailId);
    });

    await t.test('get Outlook Service message details', { timeout: 30000 }, async () => {
        assert.ok(outlookReceivedEmailId, 'Need received email ID from previous test');

        const response = await server.get(`/v1/account/${outlookServiceAccountId}/message/${outlookReceivedEmailId}`).expect(200);

        assert.strictEqual(response.body.subject, 'Outlook Service test message');
        assert.ok(response.body.from);
    });

    await t.test('get Outlook Service message as Markdown', { timeout: 30000 }, async () => {
        assert.ok(outlookReceivedEmailId, 'Need received email ID from previous test');

        const response = await server
            .get(`/v1/account/${outlookServiceAccountId}/message/${outlookReceivedEmailId}?textType=markdown&newContentOnly=true`)
            .expect(200);

        assert.strictEqual(typeof response.body.text.markdown, 'string');
        assert.ok(response.body.text.markdown.length > 0);
        assert.ok(response.body.text.removed);
        assert.strictEqual(response.body.text.html, undefined);
    });

    await t.test('get Outlook Service message text', { timeout: 30000 }, async () => {
        assert.ok(outlookReceivedEmailId, 'Need received email ID from previous test');

        const response = await server.get(`/v1/account/${outlookServiceAccountId}/text/${outlookReceivedEmailId}`).expect(200);

        assert.ok(response.body.plain || response.body.html);
    });

    await t.test('download Outlook Service raw message', { timeout: 30000 }, async () => {
        assert.ok(outlookReceivedEmailId, 'Need received email ID from previous test');

        const response = await server.get(`/v1/account/${outlookServiceAccountId}/message/${outlookReceivedEmailId}/source`).expect(200);

        assert.ok(response.text.length > 0);
    });

    await t.test('search messages in Outlook Service account', { timeout: 30000 }, async () => {
        const response = await server
            .post(`/v1/account/${outlookServiceAccountId}/search?path=INBOX`)
            .send({
                search: {
                    unseen: true
                }
            })
            .expect(200);

        assert.ok(Array.isArray(response.body.messages));
    });

    await t.test('update message flags in Outlook Service account', { timeout: 60000 }, async () => {
        assert.ok(outlookReceivedEmailId, 'Need received email ID from previous test');

        const response = await server
            .put(`/v1/account/${outlookServiceAccountId}/message/${outlookReceivedEmailId}`)
            .send({
                flags: {
                    add: ['\\Seen']
                }
            })
            .expect(200);

        assert.ok(response.body.flags);
    });

    await t.test('delete message in Outlook Service account', { timeout: 30000 }, async () => {
        assert.ok(outlookReceivedEmailId, 'Need received email ID from previous test');

        const response = await server.delete(`/v1/account/${outlookServiceAccountId}/message/${outlookReceivedEmailId}`).expect(200);

        assert.ok(response.body.deleted);
    });

    // --- Outlook Graph API behavior tests (verify the Graph behavior syncMissedMessages relies on) ---

    await t.test('Graph API message query returns messages from all folders with parentFolderId', { timeout: testConfig.OUTLOOK_TIMEOUT }, async () => {
        let graphToken = await getGraphToken();
        assert.ok(graphToken, 'Should receive access token');
        let email = process.env.OUTLOOK_SERVICE_ACCOUNT_EMAIL;

        // Query recent messages with parentFolderId, the listing syncMissedMessages pages through
        let sinceTime = new Date(Date.now() - 30 * 60 * 1000).toISOString();
        let queryParams = new URLSearchParams({
            $filter: `receivedDateTime gt ${sinceTime}`,
            $select: 'id,parentFolderId',
            $top: '10',
            $orderby: 'receivedDateTime desc'
        });

        let messagesRes = await fetchCmd(`https://graph.microsoft.com/v1.0/users/${encodeURIComponent(email)}/messages?${queryParams}`, {
            headers: {
                Authorization: `Bearer ${graphToken}`,
                Prefer: 'IdType="ImmutableId"'
            }
        });
        assert.equal(messagesRes.status, 200, 'Should return 200');

        let messagesData = await messagesRes.json();
        assert.ok(Array.isArray(messagesData.value), 'Should return value array');
        assert.ok(messagesData.value.length > 0, 'Should have at least one recent message');

        // Every message should have both id and parentFolderId
        for (let msg of messagesData.value) {
            assert.ok(msg.id, 'Message should have id');
            assert.ok(msg.parentFolderId, 'Message should have parentFolderId');
        }

        // Recent messages typically span multiple folders (Inbox + Sent Items) once the
        // test has both received and sent. The actual API contract being tested is that
        // each message carries parentFolderId - covered by the per-message asserts above.
        // The folder spread is data-dependent (quiet test mailboxes can have single-folder
        // activity in the time window), so log instead of failing when only one folder
        // shows up.
        let distinctFolders = new Set(messagesData.value.map(m => m.parentFolderId));
        if (distinctFolders.size < 2) {
            console.warn(`Graph query returned messages from only ${distinctFolders.size} folder(s); cross-folder spread not asserted`);
        }
    });

    await t.test('Graph API pagination returns @odata.nextLink', { timeout: testConfig.OUTLOOK_TIMEOUT }, async t => {
        let graphToken = await getGraphToken();
        let email = process.env.OUTLOOK_SERVICE_ACCOUNT_EMAIL;
        let messagesUrl = `https://graph.microsoft.com/v1.0/users/${encodeURIComponent(email)}/messages`;
        let headers = {
            Authorization: `Bearer ${graphToken}`,
            Prefer: 'IdType="ImmutableId"'
        };

        // The same filtered, ordered listing syncMissedMessages pages through, over a window wide
        // enough to always hold several messages. It used to be the last 30 minutes, which in a run
        // with no other run shortly before held a single message: the run sends one message to this
        // mailbox and the delete test above removes the Inbox copy, leaving only the Sent Items
        // copy. Graph still attaches a nextLink to a full page whether or not anything follows, so
        // the second page came back empty and the test failed, and passed again on a re-run made
        // within the half hour, which found the previous run's copy as well.
        //
        // The window also ends where the test starts. Graph pages newest first by offset, so a
        // message arriving between the two requests (another CI run on the same mailbox) shifted
        // every entry down by one and the second page began with the first page's message
        let untilTime = new Date().toISOString();
        let sinceTime = new Date(Date.now() - 90 * 24 * 3600 * 1000).toISOString();
        let listing = top =>
            new URLSearchParams({
                $filter: `receivedDateTime gt ${sinceTime} and receivedDateTime le ${untilTime}`,
                $select: 'id',
                $top: String(top),
                $orderby: 'receivedDateTime desc'
            });

        // Pagination can only be shown with at least two messages; say so rather than fail on an
        // emptied mailbox
        let precheck = await (await fetchCmd(`${messagesUrl}?${listing(2)}`, { headers })).json();
        if (!Array.isArray(precheck.value) || precheck.value.length < 2) {
            t.skip(`the test mailbox holds ${precheck.value ? precheck.value.length : 0} message(s) from the last 90 days, pagination needs two`);
            return;
        }

        // Query with $top=1 to force pagination
        let page1Res = await fetchCmd(`${messagesUrl}?${listing(1)}`, { headers });
        assert.equal(page1Res.status, 200);

        let page1Data = await page1Res.json();
        assert.ok(Array.isArray(page1Data.value), 'First page should have value array');
        assert.equal(page1Data.value.length, 1, 'First page should have exactly 1 message');
        assert.ok(page1Data['@odata.nextLink'], 'Should have @odata.nextLink for more results');

        // Follow the nextLink
        let page2Res = await fetchCmd(page1Data['@odata.nextLink'], { headers });
        assert.equal(page2Res.status, 200);

        let page2Data = await page2Res.json();
        assert.ok(Array.isArray(page2Data.value), 'Second page should have value array');
        assert.ok(page2Data.value.length > 0, 'Second page should have at least one message');

        // First page and second page should have different message IDs
        assert.notEqual(page1Data.value[0].id, page2Data.value[0].id, 'Pages should return different messages');
    });
});
