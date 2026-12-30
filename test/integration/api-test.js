'use strict';

require('../../lib/load-env').loadEnvFile();

const config = require('@zone-eu/wild-config');
const testConfig = require('./test-config');
const supertest = require('supertest');
const test = require('node:test');
const assert = require('node:assert').strict;
const nodemailer = require('nodemailer');
const Redis = require('ioredis');
const redis = new Redis(config.dbs.redis);
const webhooksServer = require('./webhooks-server');
const { waitForAccountWebhooks } = require('./helpers');

const accessToken = '2aa97ad0456d6624a55d30780aa2ff61bfb7edc6fa00935b40814b271e718660';

const server = supertest.agent(`http://127.0.0.1:${config.api.port}`).auth(accessToken, { type: 'bearer' });

let testAccount;
const defaultAccountId = 'main-account';

// Provision an Ethereal test account whose SMTP AUTH actually works. Ethereal
// occasionally hands out an account that authenticates over IMAP but is rejected
// over SMTP with "535 Authentication failed"; such an account breaks the message
// submission tests with an opaque webhook timeout. Verify SMTP up front and pick
// another account if the first one is not usable.
async function createUsableTestAccount(attempts = 5) {
    let lastErr;
    for (let i = 0; i < attempts; i++) {
        const acct = await nodemailer.createTestAccount();
        const transport = nodemailer.createTransport({
            host: acct.smtp.host,
            port: acct.smtp.port,
            secure: acct.smtp.secure,
            auth: { user: acct.user, pass: acct.pass }
        });
        try {
            await transport.verify();
            return acct;
        } catch (err) {
            lastErr = err;
        } finally {
            transport.close();
        }
    }
    throw new Error(`Could not provision a usable Ethereal test account: ${lastErr && lastErr.message}`);
}

// Helper function for polling with timeout
async function waitForCondition(checkFn, options = {}) {
    const { interval = testConfig.POLL_INTERVAL, timeout = testConfig.DEFAULT_TIMEOUT, message = 'Condition not met within timeout' } = options;

    const startTime = Date.now();

    while (Date.now() - startTime < timeout) {
        const result = await checkFn();
        if (result) {
            return result;
        }
        await new Promise(r => setTimeout(r, interval));
    }

    throw new Error(`Timeout: ${typeof message === 'function' ? message() : message}`);
}

test('API tests', async t => {
    let message2;

    t.before(async () => {
        testAccount = await createUsableTestAccount();
        await webhooksServer.init();
    });

    t.after(async () => {
        redis.quit();
        await webhooksServer.quit();
    });

    await t.test('list existing users (empty list)', async () => {
        const response = await server.get(`/v1/accounts`).expect(200);

        assert.strictEqual(response.body.accounts.length, 0);
    });

    await t.test('Verify IMAP account', async () => {
        const response = await server
            .post(`/v1/verifyAccount`)
            .send({
                mailboxes: true,
                imap: {
                    host: testAccount.imap.host,
                    port: testAccount.imap.port,
                    secure: testAccount.imap.secure,
                    auth: {
                        user: testAccount.user,
                        pass: testAccount.pass
                    }
                },
                smtp: {
                    host: testAccount.smtp.host,
                    port: testAccount.smtp.port,
                    secure: testAccount.smtp.secure,
                    auth: {
                        user: testAccount.user,
                        pass: testAccount.pass
                    }
                }
            })
            .expect(200);

        assert.strictEqual(response.body.imap.success, true);
        assert.strictEqual(response.body.smtp.success, true);
        // Check if Inbox folder exists
        assert.ok(response.body.mailboxes.some(mb => mb.specialUse === '\\Inbox'));
    });

    await t.test('Register new IMAP account', async () => {
        const response = await server
            .post(`/v1/account`)
            .send({
                account: defaultAccountId,
                name: 'Test User 🫥',
                email: testAccount.user,
                imap: {
                    host: testAccount.imap.host,
                    port: testAccount.imap.port,
                    secure: testAccount.imap.secure,
                    auth: {
                        user: testAccount.user,
                        pass: testAccount.pass
                    },
                    resyncDelay: 60 * 1000
                },
                smtp: {
                    host: testAccount.smtp.host,
                    port: testAccount.smtp.port,
                    secure: testAccount.smtp.secure,
                    auth: {
                        user: testAccount.user,
                        pass: testAccount.pass
                    }
                }
            })
            .expect(200);

        assert.strictEqual(response.body.state, 'new');
    });

    await t.test('wait until added account is available', { timeout: 60000 }, async () => {
        // wait until connected with timeout

        await waitForCondition(
            async () => {
                const response = await server.get(`/v1/account/${defaultAccountId}`).expect(200);
                switch (response.body.state) {
                    case 'authenticationError':
                    case 'connectError':
                        throw new Error('Invalid account state ' + response.body.state);
                    case 'connected':
                        return true;
                }
                return false;
            },
            { timeout: testConfig.CONNECTION_TIMEOUT, message: 'Account connection timeout' }
        );

        // Wait for the expected account-lifecycle webhooks (delivered asynchronously - see
        // waitForAccountWebhooks) rather than reading the receiver synchronously right after connect.
        await waitForAccountWebhooks(defaultAccountId);
    });

    await t.test('list existing users (1 account)', async () => {
        const response = await server.get(`/v1/accounts`).expect(200);

        assert.strictEqual(response.body.accounts.length, 1);
    });

    await t.test('check if account credentials are encrypted', async () => {
        let accountData = await redis.hgetall(`iad:${defaultAccountId}`);
        let imapData = JSON.parse(accountData.imap);
        let smtpData = JSON.parse(accountData.smtp);

        assert.ok(imapData.auth.pass.indexOf('$wd02$') === 0);
        assert.ok(smtpData.auth.pass.indexOf('$wd02$') === 0);
    });

    await t.test('list mailboxes for an account', async () => {
        const response = await server.get(`/v1/account/${defaultAccountId}/mailboxes`).expect(200);

        assert.ok(response.body.mailboxes.some(mb => mb.specialUse === '\\Inbox'));
    });

    await t.test('list inbox messages (empty)', async () => {
        const response = await server.get(`/v1/account/${defaultAccountId}/messages?path=INBOX`).expect(200);

        assert.strictEqual(response.body.total, 0);
    });

    await t.test('upload email to Inbox and wait for a messageNew webhook', { timeout: 60000 }, async () => {
        const response1 = await server
            .post(`/v1/account/${defaultAccountId}/message`)
            .send({
                path: 'Inbox',
                flags: ['\\Seen'],
                from: {
                    name: 'Test Sender',
                    address: 'test.sender@example.com'
                },
                to: [
                    {
                        name: 'Test Received',
                        address: 'test.received@example.com'
                    }
                ],
                subject: 'Test message 🤣',
                text: 'Hello world! 🙃',
                html: '<b>Hello world! 🙃</b>',
                messageId: '<test1@example.com>'
            })
            .expect(200);
        assert.ok(response1.body.id);

        const response2 = await server
            .post(`/v1/account/${defaultAccountId}/message`)
            .send({
                path: 'Inbox',
                flags: [],
                from: {
                    name: 'Test Sender',
                    address: 'test.sender@example.com'
                },
                to: [
                    {
                        name: 'Test Received',
                        address: 'test.received@example.com'
                    }
                ],
                subject: 'Test message 🤣',
                text: 'Hello world! 🙃',
                html: '<b>Hello world! 🙃</b>',
                messageId: '<test2@example.com>',
                attachments: [
                    {
                        filename: 'transparent.gif',
                        content: 'R0lGODlhAQABAIAAAP///wAAACwAAAAAAQABAAACAkQBADs=',
                        contentType: 'image/gif',
                        contentDisposition: 'inline',
                        encoding: 'base64'
                    }
                ]
            })
            .expect(200);

        assert.ok(response2.body.id);

        const { messageNewWebhook1, messageNewWebhook2 } = await waitForCondition(
            async () => {
                let webhooks = webhooksServer.webhooks.get(defaultAccountId);
                const webhook1 = webhooks.find(wh => wh.path === 'INBOX' && wh.event === 'messageNew' && wh.data.messageId === '<test1@example.com>');
                const webhook2 = webhooks.find(wh => wh.path === 'INBOX' && wh.event === 'messageNew' && wh.data.messageId === '<test2@example.com>');
                if (webhook1 && webhook2) {
                    return { messageNewWebhook1: webhook1, messageNewWebhook2: webhook2 };
                }
                return false;
            },
            { timeout: testConfig.WEBHOOK_TIMEOUT, message: 'Webhook notification timeout' }
        );

        message2 = messageNewWebhook2.data;

        assert.equal(messageNewWebhook1.data.subject, 'Test message 🤣');
    });

    await t.test('list inbox messages (2 messages)', async () => {
        const response = await server.get(`/v1/account/${defaultAccountId}/messages?path=INBOX`).expect(200);

        assert.strictEqual(response.body.total, 2);
        assert.equal(response.body.messages[0].messageId, '<test2@example.com>');
    });

    await t.test('list mailboxes with counters', async () => {
        const response = await server.get(`/v1/account/${defaultAccountId}/mailboxes?counters=true`).expect(200);
        assert.ok(response.body.mailboxes.some(mb => mb.specialUse === '\\Inbox' && mb.status.messages === 2 && mb.status.unseen === 1));
    });

    await t.test('retrieve message text', async () => {
        const response = await server.get(`/v1/account/${defaultAccountId}/text/${message2.text.id}?textType=*`).expect(200);
        assert.deepEqual(response.body, { plain: 'Hello world! 🙃', html: '<b>Hello world! 🙃</b>', hasMore: false });
    });

    await t.test('download attachment', async () => {
        const response = await server.get(`/v1/account/${defaultAccountId}/attachment/${message2.attachments[0].id}`).expect(200);

        assert.strictEqual(response.headers['content-type'], `image/gif`);
        assert.strictEqual(response.headers['content-disposition'], `attachment; filename="transparent.gif"; filename*=utf-8''transparent.gif`);

        let attachment = response._body.toString('base64');

        assert.strictEqual(attachment, 'R0lGODlhAQABAIAAAP///wAAACwAAAAAAQABAAACAkQBADs=');
    });

    await t.test('get message information', async () => {
        const response = await server.get(`/v1/account/${defaultAccountId}/message/${message2.id}?textType=*`).expect(200);

        let message = response.body;

        assert.strictEqual(message.id, message2.id);
        assert.strictEqual(message.subject, 'Test message 🤣');
        assert.strictEqual(message.messageSpecialUse, '\\Inbox');
        assert.strictEqual(message.text.plain, 'Hello world! 🙃');
        assert.strictEqual(message.text.html, '<b>Hello world! 🙃</b>');
        assert.ok(!message.text.webSafe);
    });

    await t.test('get message information, websafe', async () => {
        const response = await server.get(`/v1/account/${defaultAccountId}/message/${message2.id}?webSafeHtml=true`).expect(200);

        let message = response.body;

        assert.strictEqual(message.id, message2.id);
        assert.strictEqual(message.subject, 'Test message 🤣');
        assert.strictEqual(message.messageSpecialUse, '\\Inbox');
        assert.strictEqual(message.text.plain, 'Hello world! 🙃');
        // the wrapper of @postalsys/email-text-tools: the inner element is a section, which nothing in the message closes
        assert.strictEqual(message.text.html, '<div style="overflow: auto; contain: paint;"><section><b>Hello world! 🙃</b></section></div>');
        assert.strictEqual(message.text.webSafe, true);
    });

    await t.test('get message information, Markdown', async () => {
        const response = await server.get(`/v1/account/${defaultAccountId}/message/${message2.id}?textType=markdown&newContentOnly=true`).expect(200);

        let message = response.body;

        assert.strictEqual(message.text.markdown, '**Hello world! 🙃**');
        assert.deepStrictEqual(message.text.removed, { quotes: false, signature: false });
        assert.strictEqual(message.text.html, undefined);
        assert.strictEqual(message.text.plain, undefined);

        // the text endpoint gives the same rendering
        const text = await server.get(`/v1/account/${defaultAccountId}/text/${message.text.id}?textType=markdown`).expect(200);
        assert.strictEqual(text.body.markdown, '**Hello world! 🙃**');
    });

    await t.test('newContentOnly is refused for the raw text parts', async () => {
        const response = await server.get(`/v1/account/${defaultAccountId}/message/${message2.id}?textType=*&newContentOnly=true`).expect(400);
        assert.match(JSON.stringify(response.body), /webSafeHtml=true or textType=markdown/);
    });

    await t.test('download raw message', async () => {
        const response = await server.get(`/v1/account/${defaultAccountId}/message/${message2.id}/source`).expect(200);

        assert.strictEqual(response.headers['content-type'], `message/rfc822`);
        assert.strictEqual(response.headers['content-disposition'], `attachment; filename=message.eml`);

        let eml = response.text;

        assert.ok(/^Message-ID:/im.test(eml));
    });

    await t.test('search unseen messages', async () => {
        const response = await server
            .post(`/v1/account/${defaultAccountId}/search?path=INBOX`)
            .send({
                search: {
                    unseen: true
                }
            })
            .expect(200);

        assert.strictEqual(response.body.total, 1);
        assert.strictEqual(response.body.messages[0].messageId, '<test2@example.com>');
    });

    await t.test('mark message as seen', { timeout: 60000 }, async () => {
        const response = await server
            .put(`/v1/account/${defaultAccountId}/message/${message2.id}`)
            .send({
                flags: {
                    add: ['\\Seen']
                }
            })
            .expect(200);

        assert.ok(response.body.flags.add);

        const messageUpdatedWebhook = await waitForCondition(
            async () => {
                let webhooks = webhooksServer.webhooks.get(defaultAccountId);
                return webhooks.find(wh => wh.path === 'INBOX' && wh.event === 'messageUpdated' && wh.data.id === message2.id);
            },
            { timeout: testConfig.WEBHOOK_TIMEOUT, message: 'Message update webhook timeout' }
        );

        assert.deepEqual(messageUpdatedWebhook.data.changes.flags.added, ['\\Seen']);
    });

    await t.test('upload by reference', { timeout: 60000 }, async () => {
        await server
            .post(`/v1/account/${defaultAccountId}/message`)
            .send({
                path: 'Inbox',
                reference: {
                    message: message2.id,
                    action: 'forward',
                    inline: true,
                    forwardAttachments: true,
                    messageId: '<invalid@value>'
                },
                to: [
                    {
                        name: 'Test Received',
                        address: 'test.received@example.com'
                    }
                ],
                text: 'Hallo hallo! 🙃',
                html: '<b>Hallo hallo! 🙃</b>',
                messageId: '<test3@example.com>'
            })
            // fails message-id test
            .expect(404);

        const response = await server
            .post(`/v1/account/${defaultAccountId}/message`)
            .send({
                path: 'Inbox',
                reference: {
                    message: message2.id,
                    action: 'forward',
                    inline: true,
                    forwardAttachments: true,
                    messageId: '<test2@example.com>'
                },
                to: [
                    {
                        name: 'Test Received',
                        address: 'test.received@example.com'
                    }
                ],
                text: 'Hallo hallo! 🙃',
                html: '<b>Hallo hallo! 🙃</b>',
                messageId: '<test3@example.com>'
            })
            .expect(200);

        assert.ok(response.body.id);

        const messageNewWebhook = await waitForCondition(
            async () => {
                let webhooks = webhooksServer.webhooks.get(defaultAccountId);
                return webhooks.find(wh => wh.path === 'INBOX' && wh.event === 'messageNew' && wh.data.messageId === '<test3@example.com>');
            },
            { timeout: testConfig.WEBHOOK_TIMEOUT, message: 'Message upload webhook timeout' }
        );

        assert.ok(/Begin forwarded message/.test(messageNewWebhook.data.text.plain));
        assert.strictEqual(messageNewWebhook.data.attachments[0].filename, 'transparent.gif');
        assert.strictEqual(messageNewWebhook.data.subject, 'Fwd: Test message 🤣');
    });

    await t.test('submit by reference', { timeout: 60000 }, async () => {
        const response = await server
            .post(`/v1/account/${defaultAccountId}/submit`)
            .send({
                reference: {
                    message: message2.id,
                    action: 'forward',
                    inline: true,
                    forwardAttachments: true,
                    messageId: '<test2@example.com>'
                },
                to: [
                    {
                        name: 'Test Received',
                        address: 'test.received@example.com'
                    }
                ],
                text: 'Hallo hallo! 🙃',
                html: '<b>Hallo hallo! 🙃</b>',
                messageId: '<test4@example.com>'
            })
            .expect(200);

        assert.ok(response.body.messageId);
        assert.ok(response.body.queueId);

        const messageNewWebhook = await waitForCondition(
            async () => {
                let webhooks = webhooksServer.webhooks.get(defaultAccountId);
                return webhooks.find(wh => wh.path === 'INBOX' && wh.event === 'messageNew' && wh.data.messageId === '<test4@example.com>');
            },
            { timeout: testConfig.WEBHOOK_TIMEOUT, message: 'Submit webhook timeout' }
        );

        assert.ok(/Begin forwarded message/.test(messageNewWebhook.data.text.plain));
        assert.strictEqual(messageNewWebhook.data.attachments[0].filename, 'transparent.gif');
        assert.strictEqual(messageNewWebhook.data.subject, 'Fwd: Test message 🤣');
    });

    await t.test('create a mailbox', { timeout: 60000 }, async () => {
        const response = await server
            .post(`/v1/account/${defaultAccountId}/mailbox`)
            .send({
                path: ['My Target Folder 😇']
            })
            .expect(200);

        assert.strictEqual(response.body.path, 'My Target Folder 😇');
        assert.ok(response.body.created);

        const mailboxNewWebhook = await waitForCondition(
            async () => {
                let webhooks = webhooksServer.webhooks.get(defaultAccountId);
                return webhooks.find(wh => wh.path === 'My Target Folder 😇' && wh.event === 'mailboxNew');
            },
            { timeout: testConfig.WEBHOOK_TIMEOUT, message: 'Mailbox creation webhook timeout' }
        );

        assert.ok(mailboxNewWebhook);
    });

    await t.test('modify mailbox - rename only', { timeout: 60000 }, async () => {
        const response = await server
            .put(`/v1/account/${defaultAccountId}/mailbox`)
            .send({
                path: 'My Target Folder 😇',
                newPath: 'My Renamed Folder'
            })
            .expect(200);

        assert.strictEqual(response.body.path, 'My Target Folder 😇');
        assert.strictEqual(response.body.newPath, 'My Renamed Folder');
        assert.strictEqual(response.body.renamed, true);

        const mailboxListResponse = await server.get(`/v1/account/${defaultAccountId}/mailboxes`).expect(200);
        const renamedMailbox = mailboxListResponse.body.mailboxes.find(mb => mb.path === 'My Renamed Folder');
        assert.ok(renamedMailbox, 'Renamed mailbox should exist');
    });

    await t.test('modify mailbox - subscription only', { timeout: 60000 }, async () => {
        const response = await server
            .put(`/v1/account/${defaultAccountId}/mailbox`)
            .send({
                path: 'My Renamed Folder',
                subscribed: false
            })
            .expect(200);

        assert.strictEqual(response.body.path, 'My Renamed Folder');
        assert.strictEqual(response.body.subscribed, false);
    });

    await t.test('modify mailbox - both rename and subscription', { timeout: 60000 }, async () => {
        const response = await server
            .put(`/v1/account/${defaultAccountId}/mailbox`)
            .send({
                path: 'My Renamed Folder',
                newPath: 'My Final Folder',
                subscribed: true
            })
            .expect(200);

        assert.strictEqual(response.body.path, 'My Renamed Folder');
        assert.strictEqual(response.body.newPath, 'My Final Folder');
        assert.strictEqual(response.body.renamed, true);
        assert.strictEqual(response.body.subscribed, true);

        const mailboxListResponse = await server.get(`/v1/account/${defaultAccountId}/mailboxes`).expect(200);
        const finalMailbox = mailboxListResponse.body.mailboxes.find(mb => mb.path === 'My Final Folder');
        assert.ok(finalMailbox, 'Final mailbox should exist');
    });

    await t.test('move message to another folder', { timeout: 60000 }, async () => {
        const response = await server
            .put(`/v1/account/${defaultAccountId}/message/${message2.id}/move`)
            .send({
                path: 'My Final Folder'
            })
            .expect(200);

        assert.strictEqual(response.body.path, 'My Final Folder');

        assert.strictEqual(response.body.uid, 1);

        // The move and the search may run on different IMAP connections (the move falls back to
        // the secondary connection whenever the primary is still seeding the just-renamed
        // folder), and a search on a connection that already had the target folder selected can
        // miss a message moved through the other connection until the server syncs the session
        // state. Poll briefly instead of assuming immediate cross-connection visibility.
        let responseSearchTarget;
        for (let attempt = 0; attempt < 20; attempt++) {
            responseSearchTarget = await server
                .post(`/v1/account/${defaultAccountId}/search?path=${encodeURIComponent('My Final Folder')}`)
                .send({
                    search: {
                        uid: '1'
                    }
                })
                .expect(200);

            if (responseSearchTarget.body.total === 1) {
                break;
            }
            await new Promise(resolve => setTimeout(resolve, 500));
        }

        assert.strictEqual(responseSearchTarget.body.total, 1);
        assert.strictEqual(responseSearchTarget.body.messages[0].messageId, '<test2@example.com>');
    });
});
