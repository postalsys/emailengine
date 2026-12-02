'use strict';

// The agent mailbox recipe of lib/mcp/docs/agent-mailboxes.md, end to end against two live
// Ethereal mailboxes: a code-free webhook route bound to one account, taking messageNew of the
// Inbox and projected to a few fields, delivers exactly one signed notice per new message of that
// account and nothing of the other account's mail.
//
// The receiver here is plain http on loopback, which a restricted credential may never target (its
// targets must be https hosts on webhookRouteTargetHosts), so the delivered route is created with
// the unrestricted test token. The same route created by an account-bound MCP credential is
// covered below as far as the stored route (disabled, so nothing is posted to the example host),
// and the allowlist rules themselves by webhook-routes-test.js.

require('../../lib/load-env').loadEnvFile();

const http = require('node:http');
const crypto = require('node:crypto');
const config = require('@zone-eu/wild-config');
const supertest = require('supertest');
const test = require('node:test');
const assert = require('node:assert').strict;

const testConfig = require('./test-config');
const tokens = require('../../lib/tokens');
const { redis } = require('../../lib/db');
const { mcpGrantsFor } = require('../../lib/token-permission-view');
const registerRedisTeardown = require('../helpers/redis-teardown');
const { createUsableTestAccount, waitForAccountConnected, waitForCondition, waitForListing, etherealAccountPayload, ACCESS_TOKEN } = require('./helpers');

registerRedisTeardown(redis);

// The serviceSecret of config/test.toml, which signs every webhook body
const SERVICE_SECRET = 'a cat';

const baseUrl = `http://127.0.0.1:${config.api.port}`;
const server = supertest.agent(baseUrl).auth(ACCESS_TOKEN, { type: 'bearer' });

const ACCOUNT_A = 'agent-mailbox-a';
const ACCOUNT_B = 'agent-mailbox-b';
const FIELDS = ['account', 'data.id', 'data.threadId', 'data.subject', 'data.from', 'data.date'];

// How long to keep listening after the expected notice, for a duplicate or a stray delivery
const QUIET_PERIOD = 8000;

let rpcId = 0;
const mcpCall = (token, method, params) =>
    supertest(baseUrl)
        .post('/mcp')
        .auth(token, { type: 'bearer' })
        .set('MCP-Protocol-Version', '2025-06-18')
        .send({ jsonrpc: '2.0', id: ++rpcId, method, params: params || {} });

// The agent runner: records every delivery with its raw body, so the signature is checked over the
// exact bytes received
function startReceiver() {
    const deliveries = [];
    const receiver = http.createServer((req, res) => {
        const chunks = [];
        req.on('data', chunk => chunks.push(chunk));
        req.on('end', () => {
            const raw = Buffer.concat(chunks);
            let body = null;
            try {
                body = JSON.parse(raw.toString());
            } catch (err) {
                // recorded as unparsed; the assertions below fail on it
            }
            deliveries.push({ path: req.url, headers: req.headers, raw, body });
            res.writeHead(200, { 'Content-Type': 'text/plain' });
            res.end('OK');
        });
    });
    return new Promise(resolve => receiver.listen(0, '127.0.0.1', () => resolve({ receiver, deliveries, port: receiver.address().port })));
}

function verifySignature(raw, header) {
    const expected = Buffer.from(crypto.createHmac('sha256', SERVICE_SECRET).update(raw).digest('base64url'));
    const actual = Buffer.from(String(header || ''));
    return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
}

test('agent mailbox: a bound, projected messageNew route wakes the agent', async t => {
    const marker = crypto.randomBytes(4).toString('hex');
    const subjectA = `Agent mailbox A ${marker}`;
    const subjectB = `Agent mailbox B ${marker}`;
    const provisioned = [];
    const routes = [];
    let receiver;
    let deliveries;
    let targetUrl;
    let previous;

    t.before(async () => {
        let port;
        ({ receiver, deliveries, port } = await startReceiver());
        targetUrl = `http://127.0.0.1:${port}/agent/${marker}`;

        const stored = await server.get('/v1/settings?webhookRouteTargetHosts=true&mcpEnabled=true');
        previous = stored.body;
        const res = await server.post('/v1/settings').send({ webhookRouteTargetHosts: ['hooks.example.com'], mcpEnabled: true });
        assert.equal(res.status, 200, JSON.stringify(res.body));
    });

    t.after(async () => {
        for (const id of routes) {
            await server.delete(`/v1/webhookRoutes/webhookRoute/${id}`);
        }
        for (const token of provisioned) {
            await tokens.delete(token).catch(() => false);
        }
        for (const account of [ACCOUNT_A, ACCOUNT_B]) {
            await server.delete(`/v1/account/${account}`);
        }
        await server.post('/v1/settings').send({
            webhookRouteTargetHosts: (previous && previous.webhookRouteTargetHosts) || [],
            mcpEnabled: !!(previous && previous.mcpEnabled)
        });
        if (receiver) {
            await new Promise(resolve => receiver.close(resolve));
        }
    });

    await t.test('register two agent mailboxes', { timeout: 150000 }, async () => {
        const [first, second] = await Promise.all([createUsableTestAccount(), createUsableTestAccount()]);
        for (const [account, ethereal] of [
            [ACCOUNT_A, first],
            [ACCOUNT_B, second]
        ]) {
            const res = await server.post('/v1/account').send(Object.assign({ account, name: `Agent ${account}` }, etherealAccountPayload(ethereal)));
            assert.equal(res.status, 200, JSON.stringify(res.body));
        }
        await Promise.all([
            waitForAccountConnected(server, ACCOUNT_A, testConfig.CONNECTION_TIMEOUT),
            waitForAccountConnected(server, ACCOUNT_B, testConfig.CONNECTION_TIMEOUT)
        ]);
    });

    await t.test('an account-bound Administer credential creates the route for its own account', { timeout: 30000 }, async () => {
        const token = await tokens.provision({
            ...mcpGrantsFor({ manage: 'administer', mail: 'drafts' }),
            account: ACCOUNT_A,
            description: 'agent mailbox setup',
            nolog: true
        });
        provisioned.push(token);

        // the prompt that walks an agent through it is offered to this credential, without an account argument
        const prompts = await mcpCall(token, 'prompts/list');
        assert.equal(prompts.status, 200);
        const wake = prompts.body.result.prompts.find(prompt => prompt.name === 'wake-on-new-mail');
        assert.ok(wake, 'wake-on-new-mail is offered');
        assert.deepEqual(
            wake.arguments.map(arg => arg.name),
            ['url', 'folder']
        );

        const call = await mcpCall(token, 'tools/call', {
            name: 'create_webhook_route',
            arguments: {
                name: `Agent mailbox (bound) ${marker}`,
                enabled: false,
                targetUrl: 'https://hooks.example.com/agent',
                filter: { events: ['messageNew'], paths: ['\\Inbox'], fields: FIELDS }
            }
        });
        assert.equal(call.status, 200);
        assert.ok(!call.body.result.isError, JSON.stringify(call.body.result).slice(0, 512));
        const id = call.body.result.structuredContent.id;
        routes.push(id);

        const stored = await server.get(`/v1/webhookRoutes/webhookRoute/${id}`);
        assert.equal(stored.status, 200);
        assert.equal(stored.body.account, ACCOUNT_A, 'bound to the credential account');
        assert.deepEqual(stored.body.filter, { events: ['messageNew'], paths: ['\\Inbox'], fields: FIELDS });
    });

    await t.test('create the delivering route, bound to the first mailbox', { timeout: 30000 }, async () => {
        const res = await server.post('/v1/webhookRoutes').send({
            name: `Agent mailbox ${marker}`,
            targetUrl,
            account: ACCOUNT_A,
            filter: { events: ['messageNew'], paths: ['\\Inbox'], fields: FIELDS }
        });
        assert.equal(res.status, 200, JSON.stringify(res.body));
        assert.equal(res.body.created, true);
        routes.push(res.body.id);
    });

    await t.test('mail to each mailbox wakes only the route of the first one, once', { timeout: 180000 }, async () => {
        // Ethereal routes everything an account sends back into its own inbox
        for (const [account, subject] of [
            [ACCOUNT_A, subjectA],
            [ACCOUNT_B, subjectB]
        ]) {
            const info = await server.get(`/v1/account/${account}`).expect(200);
            const res = await server.post(`/v1/account/${account}/submit`).send({ to: [{ address: info.body.email }], subject, text: `Hello agent ${marker}` });
            assert.equal(res.status, 200, JSON.stringify(res.body));
        }

        const notice = await waitForCondition(() => deliveries.find(entry => entry.body && entry.body.data && entry.body.data.subject === subjectA), {
            timeout: 120000,
            message: 'the route did not deliver messageNew for the first mailbox'
        });

        // the second mailbox received its message too, so its events were produced and had their chance
        await waitForListing(
            server,
            ACCOUNT_B,
            'INBOX',
            messages => messages.some(msg => msg.subject === subjectB),
            60000,
            'the second mailbox did not receive its message'
        );
        await new Promise(resolve => setTimeout(resolve, QUIET_PERIOD));

        const ours = deliveries.filter(entry => entry.path === `/agent/${marker}`);
        assert.equal(ours.length, 1, `exactly one delivery, got ${JSON.stringify(ours.map(entry => entry.body))}`);
        assert.ok(!deliveries.some(entry => JSON.stringify(entry.body || {}).includes(subjectB)), "the second mailbox's mail is not delivered");

        const { body, headers, raw } = notice;
        assert.ok(verifySignature(raw, headers['x-ee-wh-signature']), 'the signature covers the projected body');

        assert.equal(body.event, 'messageNew');
        assert.equal(body.account, ACCOUNT_A);
        assert.deepEqual(Object.keys(body).sort(), ['account', 'data', 'event']);
        const allowed = new Set(['id', 'threadId', 'subject', 'from', 'date']);
        for (const key of Object.keys(body.data)) {
            assert.ok(allowed.has(key), `data.${key} is not a projected field`);
        }
        assert.ok(body.data.id, 'data.id');
        assert.ok(body.data.date, 'data.date');
        assert.equal(body.data.subject, subjectA);
        assert.ok(body.data.from && body.data.from.address, 'data.from');

        // the agent then reads the message by that id
        const message = await server.get(`/v1/account/${ACCOUNT_A}/message/${body.data.id}`);
        assert.equal(message.status, 200, JSON.stringify(message.body));
        assert.equal(message.body.subject, subjectA);
    });
});
