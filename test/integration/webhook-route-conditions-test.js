'use strict';

// The code-free webhook route filter end to end: real mail through a live Ethereal mailbox, real
// messageNew events, real deliveries to a local receiver. One route per condition (and per
// mutation of it that must select nothing or something else), each delivering to its own path, so
// the set of messages every route received can be compared with the set it should have. Two
// routes run the equivalent filter scripts beside their code-free twins, and one delivers a
// template body, which is checked as received. The rules themselves are unit tested in
// test/webhook-filter-test.js and their parity with scripts in test/webhook-filter-parity-test.js.

require('../../lib/load-env').loadEnvFile();

const http = require('node:http');
const crypto = require('node:crypto');
const config = require('@zone-eu/wild-config');
const supertest = require('supertest');
const test = require('node:test');
const assert = require('node:assert').strict;

const testConfig = require('./test-config');
const { redis } = require('../../lib/db');
const registerRedisTeardown = require('../helpers/redis-teardown');
const { createUsableTestAccount, waitForAccountConnected, waitForCondition, etherealAccountPayload, ACCESS_TOKEN } = require('./helpers');

registerRedisTeardown(redis);

const baseUrl = `http://127.0.0.1:${config.api.port}`;
const server = supertest.agent(baseUrl).auth(ACCESS_TOKEN, { type: 'bearer' });

const ACCOUNT = 'route-conditions';

// How long to keep listening after the expected deliveries, for a late or stray one
const QUIET_PERIOD = 10000;

function startReceiver() {
    const deliveries = [];
    const receiver = http.createServer((req, res) => {
        const chunks = [];
        req.on('data', chunk => chunks.push(chunk));
        req.on('end', () => {
            let body = null;
            try {
                body = JSON.parse(Buffer.concat(chunks).toString());
            } catch (err) {
                // recorded as unparsed; the assertions fail on it
            }
            deliveries.push({ path: req.url, body });
            res.writeHead(200, { 'Content-Type': 'text/plain' });
            res.end('OK');
        });
    });
    return new Promise(resolve => receiver.listen(0, '127.0.0.1', () => resolve({ receiver, deliveries, port: receiver.address().port })));
}

test('webhook route conditions over live mail', async t => {
    const marker = crypto.randomBytes(4).toString('hex');

    // The three messages, told apart by a word in the subject. Each differs from the others in
    // the fields the conditions test
    const MESSAGES = {
        urgent: {
            subject: `URGENT ${marker} server down`,
            extraTo: ['ops@example.com'],
            attachments: [
                { filename: 'report.pdf', content: Buffer.from('%PDF-1.4 test').toString('base64'), contentType: 'application/pdf', encoding: 'base64' }
            ]
        },
        digest: {
            subject: `Weekly digest ${marker}`,
            cc: [{ address: 'audit@example.org' }]
        },
        critical: {
            subject: `critical ${marker} disk full`,
            headers: { 'X-Route-Test': 'alpha' }
        }
    };
    const ALL = Object.keys(MESSAGES);

    // Every route also requires the run's marker in the subject, so mail from earlier runs or
    // other tests never counts. `expect` lists the messages the route must deliver, no more
    const scoped = conditions => [{ field: 'data.subject', op: 'contains', values: [marker] }].concat(conditions);
    const ROUTES = [
        {
            name: 'any-keyword',
            filter: { events: ['messageNew'], conditions: scoped([{ field: 'data.subject', op: 'contains', values: ['urgent', 'critical'] }]) },
            expect: ['urgent', 'critical']
        },
        {
            name: 'keyword-case-must-match',
            filter: {
                events: ['messageNew'],
                conditions: scoped([{ field: 'data.subject', op: 'contains', values: ['urgent', 'critical'], caseSensitive: true }])
            },
            expect: ['critical']
        },
        {
            name: 'not-digest',
            filter: { events: ['messageNew'], conditions: scoped([{ field: 'data.subject', op: 'notContains', values: ['digest'] }]) },
            expect: ['urgent', 'critical']
        },
        {
            name: 'starts-with',
            filter: { events: ['messageNew'], conditions: scoped([{ field: 'data.subject', op: 'startsWith', values: ['weekly'] }]) },
            expect: ['digest']
        },
        {
            name: 'starts-with-mutated',
            filter: { events: ['messageNew'], conditions: scoped([{ field: 'data.subject', op: 'startsWith', values: ['eekly'] }]) },
            expect: []
        },
        {
            name: 'recipient',
            filter: { events: ['messageNew'], conditions: scoped([{ field: 'data.to.address', op: 'equals', values: ['ops@example.com'] }]) },
            expect: ['urgent']
        },
        {
            name: 'recipient-any-case',
            filter: { events: ['messageNew'], conditions: scoped([{ field: 'data.to.address', op: 'equals', values: ['OPS@EXAMPLE.COM'] }]) },
            expect: ['urgent']
        },
        {
            name: 'recipient-case-must-match',
            filter: {
                events: ['messageNew'],
                conditions: scoped([{ field: 'data.to.address', op: 'equals', values: ['OPS@EXAMPLE.COM'], caseSensitive: true }])
            },
            expect: []
        },
        {
            name: 'recipient-mutated',
            filter: { events: ['messageNew'], conditions: scoped([{ field: 'data.to.address', op: 'equals', values: ['ops@example.co'] }]) },
            expect: []
        },
        {
            name: 'not-to-ops',
            filter: { events: ['messageNew'], conditions: scoped([{ field: 'data.to.address', op: 'notEquals', values: ['ops@example.com'] }]) },
            expect: ['digest', 'critical']
        },
        { name: 'cc-set', filter: { events: ['messageNew'], conditions: scoped([{ field: 'data.cc', op: 'exists' }]) }, expect: ['digest'] },
        { name: 'cc-not-set', filter: { events: ['messageNew'], conditions: scoped([{ field: 'data.cc', op: 'notExists' }]) }, expect: ['urgent', 'critical'] },
        {
            name: 'cc-domain',
            filter: { events: ['messageNew'], conditions: scoped([{ field: 'data.cc.address', op: 'endsWith', values: ['@example.org'] }]) },
            expect: ['digest']
        },
        { name: 'has-attachment', filter: { events: ['messageNew'], conditions: scoped([{ field: 'data.attachments', op: 'exists' }]) }, expect: ['urgent'] },
        {
            name: 'pdf-attachment',
            filter: { events: ['messageNew'], conditions: scoped([{ field: 'data.attachments.contentType', op: 'startsWith', values: ['application/pdf'] }]) },
            expect: ['urgent']
        },
        {
            name: 'image-attachment',
            filter: { events: ['messageNew'], conditions: scoped([{ field: 'data.attachments.contentType', op: 'startsWith', values: ['image/'] }]) },
            expect: []
        },
        {
            name: 'header',
            filter: { events: ['messageNew'], conditions: scoped([{ field: 'data.headers.x-route-test', op: 'equals', values: ['alpha'] }]) },
            expect: ['critical']
        },
        {
            name: 'header-mutated',
            filter: { events: ['messageNew'], conditions: scoped([{ field: 'data.headers.x-route-test', op: 'equals', values: ['alph'] }]) },
            expect: []
        },
        {
            name: 'sender-domain',
            filter: { events: ['messageNew'], conditions: scoped([{ field: 'data.from.address', op: 'endsWith', values: ['@ethereal.email'] }]) },
            expect: ALL
        },
        {
            name: 'sender-domain-mutated',
            filter: { events: ['messageNew'], conditions: scoped([{ field: 'data.from.address', op: 'endsWith', values: ['@ethereal.emai'] }]) },
            expect: []
        },
        {
            name: 'all-of',
            filter: {
                events: ['messageNew'],
                conditions: scoped([
                    { field: 'data.subject', op: 'contains', values: ['urgent', 'critical'] },
                    { field: 'data.attachments', op: 'notExists' }
                ])
            },
            expect: ['critical']
        },
        { name: 'inbox', filter: { events: ['messageNew'], paths: ['\\Inbox'], conditions: scoped([]) }, expect: ALL },
        { name: 'other-folder', filter: { events: ['messageNew'], paths: ['Archive'], conditions: scoped([]) }, expect: [] },
        { name: 'other-event', filter: { events: ['messageDeleted'], conditions: scoped([]) }, expect: [] },
        { name: 'this-account', filter: { events: ['messageNew'], accounts: [ACCOUNT], conditions: scoped([]) }, expect: ALL },
        { name: 'other-account', filter: { events: ['messageNew'], accounts: ['someone-else'], conditions: scoped([]) }, expect: [] },
        {
            name: 'template',
            filter: {
                events: ['messageNew'],
                conditions: scoped([{ field: 'data.to.address', op: 'equals', values: ['ops@example.com'] }]),
                template: {
                    text: 'Mail from {{data.from.address}}: {{data.subject}}',
                    to: '{{data.to.address}}',
                    attachment: '{{data.attachments.filename}}',
                    missing: '{{data.nothing|"none"}}'
                }
            },
            expect: ['urgent']
        }
    ];

    // Script twins: the same decisions written the way the documentation used to show them
    const SCRIPT_ROUTES = [
        {
            name: 'script-any-keyword',
            fn: `return payload.event === 'messageNew' && (payload.data?.subject || '').includes(${JSON.stringify(marker)}) && /urgent|critical/i.test(payload.data?.subject || '');`,
            twin: 'any-keyword'
        },
        {
            name: 'script-recipient',
            fn: `return payload.event === 'messageNew' && (payload.data?.subject || '').includes(${JSON.stringify(marker)}) && (payload.data?.to || []).some(a => (a.address || '').toLowerCase() === 'ops@example.com');`,
            twin: 'recipient'
        }
    ];

    const created = [];
    let receiver;
    let deliveries;
    let port;
    let previousHeaders;
    let ownAddress;

    t.before(async () => {
        ({ receiver, deliveries, port } = await startReceiver());
        const stored = await server.get('/v1/settings?notifyHeaders=true');
        previousHeaders = stored.body.notifyHeaders;
        const res = await server.post('/v1/settings').send({ notifyHeaders: ['x-route-test'] });
        assert.equal(res.status, 200, JSON.stringify(res.body));
    });

    t.after(async () => {
        for (const id of created) {
            await server.delete(`/v1/webhookRoutes/webhookRoute/${id}`);
        }
        await server.delete(`/v1/account/${ACCOUNT}`);
        await server.post('/v1/settings').send({ notifyHeaders: previousHeaders || [] });
        if (receiver) {
            await new Promise(resolve => receiver.close(resolve));
        }
    });

    await t.test('register the mailbox', { timeout: 150000 }, async () => {
        const ethereal = await createUsableTestAccount();
        const res = await server.post('/v1/account').send(Object.assign({ account: ACCOUNT, name: 'Route conditions' }, etherealAccountPayload(ethereal)));
        assert.equal(res.status, 200, JSON.stringify(res.body));
        await waitForAccountConnected(server, ACCOUNT, testConfig.CONNECTION_TIMEOUT);
        ownAddress = (await server.get(`/v1/account/${ACCOUNT}`).expect(200)).body.email;
    });

    await t.test('create one route per condition and mutation, and the script twins', { timeout: 60000 }, async () => {
        for (const route of ROUTES) {
            const res = await server
                .post('/v1/webhookRoutes')
                .send({ name: `${route.name} ${marker}`, targetUrl: `http://127.0.0.1:${port}/r/${route.name}`, filter: route.filter });
            assert.equal(res.status, 200, `${route.name}: ${JSON.stringify(res.body)}`);
            created.push(res.body.id);
            const stored = await server.get(`/v1/webhookRoutes/webhookRoute/${res.body.id}`).expect(200);
            assert.deepEqual(stored.body.filter.conditions, route.filter.conditions, `${route.name} is stored as sent`);
        }
        for (const route of SCRIPT_ROUTES) {
            const res = await server
                .post('/v1/webhookRoutes')
                .send({ name: `${route.name} ${marker}`, targetUrl: `http://127.0.0.1:${port}/r/${route.name}`, content: { fn: route.fn } });
            assert.equal(res.status, 200, `${route.name}: ${JSON.stringify(res.body)}`);
            created.push(res.body.id);
        }
    });

    await t.test('every route delivers exactly the messages its filter selects', { timeout: 240000 }, async () => {
        for (const message of Object.values(MESSAGES)) {
            const res = await server.post(`/v1/account/${ACCOUNT}/submit`).send({
                to: [{ address: ownAddress }].concat((message.extraTo || []).map(address => ({ address }))),
                cc: message.cc,
                subject: message.subject,
                text: `Route condition test ${marker}`,
                headers: message.headers,
                attachments: message.attachments
            });
            assert.equal(res.status, 200, JSON.stringify(res.body));
        }

        const keyOf = subject => ALL.find(key => MESSAGES[key].subject === subject);
        const received = name =>
            new Set(
                deliveries
                    .filter(entry => entry.path === `/r/${name}`)
                    .map(entry =>
                        keyOf(entry.body && (entry.body.data ? entry.body.data.subject : String(entry.body.text || '').replace(/^Mail from [^:]*: /, '')))
                    )
                    .filter(Boolean)
            );

        // the "inbox" route selects every message, so once it has all three, every event was produced
        await waitForCondition(() => received('inbox').size === ALL.length, { timeout: 180000, message: 'not every message produced a messageNew delivery' });
        await new Promise(resolve => setTimeout(resolve, QUIET_PERIOD));

        const wrong = [];
        for (const route of ROUTES) {
            const got = [...received(route.name)].sort();
            const want = [...route.expect].sort();
            if (JSON.stringify(got) !== JSON.stringify(want)) {
                wrong.push(`${route.name}: got [${got}] want [${want}]`);
            }
        }
        assert.deepEqual(wrong, [], 'routes whose deliveries differ from their filter');

        for (const route of SCRIPT_ROUTES) {
            assert.deepEqual(
                [...received(route.name)].sort(),
                [...received(route.twin)].sort(),
                `${route.name} and its code-free twin deliver the same messages`
            );
        }
    });

    await t.test('the template route delivers the rendered body, nothing of the payload besides', async () => {
        const entry = deliveries.find(item => item.path === '/r/template');
        assert.ok(entry, 'the template route delivered');
        const { body } = entry;
        assert.deepEqual(Object.keys(body).sort(), ['attachment', 'missing', 'text', 'to']);
        assert.equal(body.text, `Mail from ${ownAddress}: ${MESSAGES.urgent.subject}`);
        assert.ok(Array.isArray(body.to) && body.to.includes('ops@example.com') && body.to.includes(ownAddress), JSON.stringify(body.to));
        assert.deepEqual(body.attachment, ['report.pdf']);
        assert.equal(body.missing, 'none');
    });
});
