'use strict';

// Access tokens end to end: every token here is minted through POST /v1/tokens on the live server,
// the way a customer mints one, and then used. Each axis a token can be narrowed on gets a request
// the token must be allowed to make and the smallest change to the token (or the request) that
// must be refused: one action or one section further, another account, a neighbouring address, a
// look-alike referrer, one request or one message past the limit, a second past the expiry. The
// rules themselves are unit tested (test/token-permissions-test.js, test/mint-bounds-test.js,
// test/send-guard-test.js); this proves the strategy, the route classification and the send guard
// add up to them on a running instance.
//
// Probes are chosen so an allowed request changes nothing: a malformed payload (validation runs
// after authentication, so a 400 means the token got through), an id that does not exist, or a
// read. The only mail sent goes to the test mailbox's own address on Ethereal, which delivers
// nothing outside it.

require('../../lib/load-env').loadEnvFile();

const crypto = require('node:crypto');
const config = require('@zone-eu/wild-config');
const supertest = require('supertest');
const test = require('node:test');
const assert = require('node:assert').strict;

const testConfig = require('./test-config');
const tokens = require('../../lib/tokens');
const { redis } = require('../../lib/db');
const registerRedisTeardown = require('../helpers/redis-teardown');
const { createUsableTestAccount, waitForAccountConnected, waitForListing, etherealAccountPayload, ACCESS_TOKEN } = require('./helpers');

registerRedisTeardown(redis);

const baseUrl = `http://127.0.0.1:${config.api.port}`;
const root = supertest.agent(baseUrl).auth(ACCESS_TOKEN, { type: 'bearer' });

const ACCOUNT = 'token-matrix';
const OTHER = 'token-matrix-other';
const MISSING = 'token-matrix-missing';
const NO_SUCH_ID = 'token-matrix-no-such-id';

const ACTIONS = ['read', 'write', 'send', 'destructive'];

// One request per (action, group) cell that has a side-effect-free form. `request` gets an
// authenticated supertest call builder; the cell each probe sits in is checked against the live
// /swagger.json before anything is minted, so the table cannot drift from the route map
const PROBES = [
    { method: 'GET', path: '/v1/accounts', run: r => r.get('/v1/accounts') },
    { method: 'GET', path: '/v1/account/{account}', run: r => r.get(`/v1/account/${ACCOUNT}`) },
    { method: 'DELETE', path: '/v1/account/{account}', run: r => r.delete(`/v1/account/${MISSING}`) },
    { method: 'PUT', path: '/v1/account/{account}', run: r => r.put(`/v1/account/${ACCOUNT}`).send({ imap: 'not an object' }) },
    { method: 'GET', path: '/v1/account/{account}/mailboxes', run: r => r.get(`/v1/account/${ACCOUNT}/mailboxes`) },
    { method: 'POST', path: '/v1/account/{account}/mailbox', run: r => r.post(`/v1/account/${ACCOUNT}/mailbox`).send({}) },
    { method: 'DELETE', path: '/v1/account/{account}/mailbox', run: r => r.delete(`/v1/account/${ACCOUNT}/mailbox`) },
    { method: 'GET', path: '/v1/account/{account}/messages', run: r => r.get(`/v1/account/${ACCOUNT}/messages?path=INBOX&pageSize=1`) },
    { method: 'PUT', path: '/v1/account/{account}/message/{message}', run: r => r.put(`/v1/account/${ACCOUNT}/message/AAAAAQAAAAE`).send({ flags: 'x' }) },
    { method: 'PUT', path: '/v1/account/{account}/messages/delete', run: r => r.put(`/v1/account/${ACCOUNT}/messages/delete`).send({}) },
    { method: 'POST', path: '/v1/account/{account}/submit', run: r => r.post(`/v1/account/${ACCOUNT}/submit`).send({ to: 'not a list' }) },
    { method: 'GET', path: '/v1/templates', run: r => r.get('/v1/templates') },
    { method: 'POST', path: '/v1/templates/template', run: r => r.post('/v1/templates/template').send({}) },
    { method: 'DELETE', path: '/v1/templates/template/{template}', run: r => r.delete(`/v1/templates/template/${NO_SUCH_ID}`) },
    { method: 'GET', path: '/v1/settings', run: r => r.get('/v1/settings') },
    { method: 'POST', path: '/v1/settings', run: r => r.post('/v1/settings').send({ webhooksEnabled: 'maybe' }) },
    { method: 'GET', path: '/v1/stats', run: r => r.get('/v1/stats') },
    { method: 'GET', path: '/v1/outbox', run: r => r.get('/v1/outbox') },
    { method: 'DELETE', path: '/v1/outbox/{queueId}', run: r => r.delete(`/v1/outbox/${NO_SUCH_ID}`) },
    { method: 'GET', path: '/v1/tokens', run: r => r.get('/v1/tokens') },
    { method: 'GET', path: '/v1/gateways', run: r => r.get('/v1/gateways') },
    { method: 'DELETE', path: '/v1/gateway/{gateway}', run: r => r.delete(`/v1/gateway/${NO_SUCH_ID}`) },
    { method: 'POST', path: '/v1/account', run: r => r.post('/v1/account').send({}) },
    { method: 'GET', path: '/v1/blocklists', run: r => r.get('/v1/blocklists') },
    { method: 'GET', path: '/v1/oauth2', run: r => r.get('/v1/oauth2') },
    { method: 'POST', path: '/v1/oauth2', run: r => r.post('/v1/oauth2').send({}) },
    { method: 'GET', path: '/v1/account/{account}/exports', run: r => r.get(`/v1/account/${ACCOUNT}/exports`) },
    { method: 'DELETE', path: '/v1/account/{account}/export/{exportId}', run: r => r.delete(`/v1/account/${ACCOUNT}/export/${NO_SUCH_ID}`) },
    { method: 'GET', path: '/v1/logs/{account}', run: r => r.get(`/v1/logs/${ACCOUNT}`) },
    { method: 'GET', path: '/v1/webhookRoutes', run: r => r.get('/v1/webhookRoutes') },
    { method: 'POST', path: '/v1/webhookRoutes', run: r => r.post('/v1/webhookRoutes').send({}) },
    {
        method: 'DELETE',
        path: '/v1/webhookRoutes/webhookRoute/{webhookRoute}',
        run: r => r.delete(`/v1/webhookRoutes/webhookRoute/${NO_SUCH_ID}`)
    },
    { method: 'GET', path: '/v1/webhooks/failed', run: r => r.get('/v1/webhooks/failed') },
    { method: 'GET', path: '/v1/license', run: r => r.get('/v1/license') }
];

// A call builder that presents `token` (and optional headers) on every request
function as(token, headers) {
    const agent = supertest(baseUrl);
    const wrap =
        method =>
        (...args) => {
            const req = agent[method](...args).auth(token, { type: 'bearer' });
            for (const [key, value] of Object.entries(headers || {})) {
                req.set(key, value);
            }
            return req;
        };
    return { get: wrap('get'), post: wrap('post'), put: wrap('put'), delete: wrap('delete') };
}

const describe = res => `${res.status} ${JSON.stringify(res.body)}`;

// Authentication let the request through: whatever the handler made of it, it was not a refusal
function assertAllowed(res, label) {
    assert.ok(![401, 403, 429].includes(res.status), `${label}: expected the token to be let through, got ${describe(res)}`);
}

// A submission that must have been accepted and queued, not merely let past authentication
function assertQueued(res, label) {
    assert.equal(res.status, 200, `${label}: ${describe(res)}`);
    assert.ok(res.body.queueId, `${label} was queued: ${describe(res)}`);
}

function assertRefused(res, label, status, message) {
    assert.equal(res.status, status, `${label}: expected ${status}, got ${describe(res)}`);
    if (message) {
        assert.equal(res.body.message, message, `${label}: ${describe(res)}`);
    }
}

test('access tokens minted over the API, every axis and its mutation', async t => {
    const marker = crypto.randomBytes(4).toString('hex');
    const minted = [];
    const provisioned = [];
    let ownAddress;
    let storedMessage;
    let grantable;

    // Mint through the API with the root token; returns the token value
    async function mint(payload, creator) {
        const res = await (creator ? as(creator) : root)
            .post('/v1/tokens')
            .send(Object.assign({ description: `token matrix ${marker}`, scopes: ['api'] }, payload));
        assert.equal(res.status, 200, `mint ${JSON.stringify(payload)}: ${describe(res)}`);
        minted.push(res.body.token);
        return res.body.token;
    }

    // A mint that must be refused; returns the response
    async function mintRefused(payload, status, creator) {
        const res = await (creator ? as(creator) : root)
            .post('/v1/tokens')
            .send(Object.assign({ description: `token matrix ${marker}`, scopes: ['api'] }, payload));
        assert.equal(res.status, status, `mint ${JSON.stringify(payload)} should be refused with ${status}: ${describe(res)}`);
        return res;
    }

    t.after(async () => {
        for (const token of minted.concat(provisioned)) {
            await root.delete(`/v1/tokens/${token}`);
        }
        await root.delete(`/v1/account/${ACCOUNT}`);
    });

    await t.test('register the mailbox and store a message to reply to', { timeout: 240000 }, async () => {
        const ethereal = await createUsableTestAccount();
        const res = await root.post('/v1/account').send(Object.assign({ account: ACCOUNT, name: 'Token matrix' }, etherealAccountPayload(ethereal)));
        assert.equal(res.status, 200, describe(res));
        await waitForAccountConnected(root, ACCOUNT, testConfig.CONNECTION_TIMEOUT);
        ownAddress = (await root.get(`/v1/account/${ACCOUNT}`).expect(200)).body.email;

        const subject = `Token matrix ${marker}`;
        const sent = await root.post(`/v1/account/${ACCOUNT}/submit`).send({ to: [{ address: ownAddress }], subject, text: 'reply to me' });
        assert.equal(sent.status, 200, describe(sent));
        const listing = await waitForListing(
            root,
            ACCOUNT,
            'INBOX',
            messages => messages.find(message => message.subject === subject),
            testConfig.MESSAGE_TIMEOUT || 120000,
            'the seed message never arrived'
        );
        storedMessage = listing.id;
        assert.ok(storedMessage);
    });

    await t.test('every probe sits in the cell the published route map gives it', async () => {
        const spec = (await supertest(baseUrl).get('/swagger.json').expect(200)).body;
        for (const probe of PROBES) {
            const operation = spec.paths[probe.path] && spec.paths[probe.path][probe.method.toLowerCase()];
            assert.ok(operation, `${probe.method} ${probe.path} is in the document`);
            probe.action = operation['x-ee-action'];
            probe.group = operation['x-ee-group'];
            assert.ok(ACTIONS.includes(probe.action), `${probe.method} ${probe.path} has an action`);
            assert.ok(probe.group, `${probe.method} ${probe.path} has a group`);
        }
        grantable = [...new Set(PROBES.map(probe => probe.group))];
        // the probes reach every grantable section, so a section mutation always has somewhere to go
        assert.ok(grantable.length >= 15, `${grantable.length} sections probed`);
    });

    await t.test('grants: the exact pair is allowed, one action or one section away is refused', { timeout: 120000 }, async () => {
        for (const probe of PROBES) {
            const label = `${probe.method} ${probe.path}`;
            const exact = await mint({ permissions: { grants: [{ action: probe.action, group: probe.group }] } });
            assertAllowed(await probe.run(as(exact)), `${label} with its own grant`);

            for (const action of ACTIONS.filter(entry => entry !== probe.action)) {
                const token = await mint({ permissions: { grants: [{ action, group: probe.group }] } });
                const res = await probe.run(as(token));
                assertRefused(res, `${label} with ${action} on ${probe.group}`, 403, 'Unauthorized permission');
                assert.deepEqual(res.body.requiredPermission, { action: probe.action, group: probe.group }, `${label} names what it needed`);
            }

            const otherGroup = grantable.find(group => group !== probe.group);
            const token = await mint({ permissions: { grants: [{ action: probe.action, group: otherGroup }] } });
            assertRefused(await probe.run(as(token)), `${label} with ${probe.action} on ${otherGroup}`, 403, 'Unauthorized permission');
        }
    });

    await t.test('axes: both have to match, and every other action or section is not enough', { timeout: 120000 }, async () => {
        for (const probe of PROBES) {
            const label = `${probe.method} ${probe.path}`;
            const both = await mint({ permissions: { actions: [probe.action], groups: [probe.group] } });
            assertAllowed(await probe.run(as(both)), `${label} with its action and section`);

            const otherActions = await mint({ permissions: { actions: ACTIONS.filter(a => a !== probe.action), groups: [probe.group] } });
            assertRefused(await probe.run(as(otherActions)), `${label} with every other action`, 403, 'Unauthorized permission');

            const otherGroups = await mint({ permissions: { actions: [probe.action], groups: grantable.filter(g => g !== probe.group) } });
            assertRefused(await probe.run(as(otherGroups)), `${label} with every other section`, 403, 'Unauthorized permission');
        }
    });

    await t.test('an axis left out reaches the mail sections, never the instance ones', async () => {
        const readAnything = await mint({ permissions: { actions: ['read'] } });
        assertAllowed(await as(readAnything).get(`/v1/account/${ACCOUNT}`), 'account read');
        assertAllowed(await as(readAnything).get(`/v1/account/${ACCOUNT}/messages?path=INBOX&pageSize=1`), 'message read');
        for (const path of ['/v1/settings', '/v1/oauth2', '/v1/license', '/v1/tokens']) {
            assertRefused(await as(readAnything).get(path), `${path} needs its section named`, 403, 'Unauthorized permission');
        }
        assertRefused(await as(readAnything).post('/v1/templates/template').send({}), 'a write with read only', 403, 'Unauthorized permission');
    });

    await t.test('a narrowed token can never mint or read a live provider token, whatever it lists', async () => {
        const everything = await mint({ permissions: { actions: ACTIONS, groups: grantable } });
        assertRefused(await as(everything).post('/v1/tokens').send({ description: 'x', account: ACCOUNT }), 'mint', 403, 'Unauthorized permission');
        assertRefused(await as(everything).get(`/v1/account/${ACCOUNT}/oauth-token`), 'oauth token', 403, 'Unauthorized permission');
    });

    await t.test('scopes: api reaches the REST API, every other scope alone does not', async () => {
        const api = await mint({ account: ACCOUNT, scopes: ['api'] });
        assertAllowed(await as(api).get(`/v1/account/${ACCOUNT}`), 'api scope');
        for (const scope of ['smtp', 'imap-proxy', 'mcp', 'mcp-manage']) {
            const token = await mint({ account: ACCOUNT, scopes: [scope] });
            const res = await as(token).get(`/v1/account/${ACCOUNT}`);
            assertRefused(res, `${scope} scope on REST`, 403, 'Unauthorized scope');
            assert.equal(res.body.requestedScope, 'api');
        }
    });

    await t.test('account binding: its own account only, and nothing instance-wide', async () => {
        const bound = await mint({ account: ACCOUNT });
        const r = as(bound);
        assertAllowed(await r.get(`/v1/account/${ACCOUNT}`), 'own account');
        assertAllowed(await r.get(`/v1/account/${ACCOUNT}/messages?path=INBOX&pageSize=1`), 'own messages');
        assertAllowed(await r.get(`/v1/tokens?account=${ACCOUNT}`), 'own tokens');
        assertRefused(await r.get(`/v1/account/${OTHER}`), 'another account', 403, 'Unauthorized account');
        assertRefused(await r.get(`/v1/account/${ACCOUNT.toUpperCase()}`), 'the same name in another case', 403, 'Unauthorized account');
        assertRefused(await r.get('/v1/tokens'), 'every token', 403, 'Unauthorized account');
        assertRefused(await r.get(`/v1/tokens?account=${OTHER}`), "another account's tokens", 403, 'Unauthorized account');
        assertRefused(await r.get('/v1/settings'), 'settings', 403, 'Unauthorized account');
        assertRefused(await r.get('/v1/accounts'), 'the account list', 403, 'Unauthorized account');

        // binding and narrowing apply together
        const boundReader = await mint({ account: ACCOUNT, permissions: { actions: ['read'], groups: ['message'] } });
        assertAllowed(await as(boundReader).get(`/v1/account/${ACCOUNT}/messages?path=INBOX&pageSize=1`), 'bound reader');
        assertRefused(await as(boundReader).get(`/v1/account/${OTHER}/messages?path=INBOX`), 'bound reader, other account', 403, 'Unauthorized account');
        assertRefused(await as(boundReader).get(`/v1/account/${ACCOUNT}/mailboxes`), 'bound reader, other section', 403, 'Unauthorized permission');
    });

    await t.test('address allowlist: the address or a range holding it, nothing next to it', async () => {
        const allowed = [['127.0.0.1'], ['127.0.0.0/8'], ['10.0.0.1', '127.0.0.1'], ['127.0.0.1/32']];
        const refused = [['127.0.0.2'], ['127.0.0.0/32'], ['128.0.0.0/8'], ['10.0.0.0/8'], ['::2']];
        for (const addresses of allowed) {
            const token = await mint({ account: ACCOUNT, restrictions: { addresses } });
            assertAllowed(await as(token).get(`/v1/account/${ACCOUNT}`), `addresses ${addresses}`);
        }
        for (const addresses of refused) {
            const token = await mint({ account: ACCOUNT, restrictions: { addresses } });
            const res = await as(token).get(`/v1/account/${ACCOUNT}`);
            assertRefused(res, `addresses ${addresses}`, 403, 'Unauthorized address');
            assert.ok(res.body.remoteAddress, 'the refusal names the address');
        }
    });

    await t.test('referrer allowlist: the pattern, not a look-alike', async () => {
        const token = await mint({ account: ACCOUNT, restrictions: { referrers: ['https://app.example.com/*'] } });
        const probe = referer => as(token, referer === undefined ? {} : { Referer: referer }).get(`/v1/account/${ACCOUNT}`);
        assertAllowed(await probe('https://app.example.com/inbox'), 'matching referrer');
        assertAllowed(await probe('https://app.example.com/'), 'the root of it');
        for (const referer of [
            undefined,
            'http://app.example.com/inbox',
            'https://app.example.com.evil.test/inbox',
            'https://evil.test/https://app.example.com/',
            'https://other.example.com/inbox'
        ]) {
            assertRefused(await probe(referer), `referrer ${referer}`, 403, 'Unauthorized referrer');
        }
    });

    await t.test('rate limit: the limit and not one more, and a refused request spends nothing', async () => {
        const token = await mint({
            account: ACCOUNT,
            permissions: { actions: ['read'], groups: ['account'] },
            restrictions: { rateLimit: { maxRequests: 3, timeWindow: 600 } }
        });
        const r = as(token);
        // refused by the permissions first: these must not count
        for (let i = 0; i < 4; i++) {
            assertRefused(await r.get(`/v1/account/${ACCOUNT}/mailboxes`), 'refused by section', 403, 'Unauthorized permission');
        }
        for (let i = 1; i <= 3; i++) {
            const res = await r.get(`/v1/account/${ACCOUNT}`);
            assertAllowed(res, `request ${i} of 3`);
            assert.equal(Number(res.headers['x-ratelimit-remaining']), 3 - i);
        }
        const over = await r.get(`/v1/account/${ACCOUNT}`);
        assertRefused(over, 'request 4 of 3', 429, 'Rate limit exceeded');
        assert.ok(Number(over.headers['retry-after']) > 0, 'says when to try again');

        // the limit is per token: a sibling with the same limit is untouched
        const sibling = await mint({ account: ACCOUNT, restrictions: { rateLimit: { maxRequests: 3, timeWindow: 600 } } });
        assertAllowed(await as(sibling).get(`/v1/account/${ACCOUNT}`), 'a sibling token');
    });

    await t.test('expiry: works until the moment, refused after it', { timeout: 30000 }, async () => {
        const expires = new Date(Date.now() + 3000).toISOString();
        const token = await mint({ account: ACCOUNT, expires });
        assertAllowed(await as(token).get(`/v1/account/${ACCOUNT}`), 'before expiry');
        await new Promise(resolve => setTimeout(resolve, Math.max(0, new Date(expires).getTime() - Date.now()) + 1500));
        assertRefused(await as(token).get(`/v1/account/${ACCOUNT}`), 'after expiry', 401);
    });

    await t.test('revocation: a deleted token is refused at once, by value or by id', async () => {
        const byValue = await mint({ account: ACCOUNT });
        assertAllowed(await as(byValue).get(`/v1/account/${ACCOUNT}`), 'before revocation');
        assert.equal((await root.delete(`/v1/tokens/${byValue}`)).status, 200);
        assertRefused(await as(byValue).get(`/v1/account/${ACCOUNT}`), 'after revocation', 401);

        const res = await root.post('/v1/tokens').send({ description: `token matrix ${marker}`, scopes: ['api'], account: ACCOUNT });
        minted.push(res.body.token);
        assert.equal((await root.delete(`/v1/tokens/${res.body.id}`)).status, 200);
        assertRefused(await as(res.body.token).get(`/v1/account/${ACCOUNT}`), 'after revocation by id', 401);
    });

    await t.test('send limit: counted per message, a refused submission spends nothing', { timeout: 60000 }, async () => {
        const token = await mint({ account: ACCOUNT, restrictions: { sendRateLimit: { maxMessages: 2, timeWindow: 3600 } } });
        const r = as(token);
        const message = n => ({ to: [{ address: ownAddress }], subject: `Token matrix send ${n} ${marker}`, text: 'send limit' });

        // validation refuses these before the guard counts anything
        for (let i = 0; i < 3; i++) {
            assert.equal((await r.post(`/v1/account/${ACCOUNT}/submit`).send({ to: 'not a list' })).status, 400);
        }
        // a mail merge of three would send three: refused whole, nothing spent
        const merge = await r.post(`/v1/account/${ACCOUNT}/submit`).send({
            subject: `Token matrix merge ${marker}`,
            text: 'merge',
            mailMerge: [1, 2, 3].map(n => ({ to: { address: ownAddress }, params: { n } }))
        });
        assertRefused(merge, 'a merge over the limit', 429);
        assert.equal(merge.body.code, 'SendRateLimited');

        assertQueued(await r.post(`/v1/account/${ACCOUNT}/submit`).send(message(1)), 'message 1 of 2');
        assertQueued(await r.post(`/v1/account/${ACCOUNT}/submit`).send(message(2)), 'message 2 of 2');
        const over = await r.post(`/v1/account/${ACCOUNT}/submit`).send(message(3));
        assertRefused(over, 'message 3 of 2', 429);
        assert.equal(over.body.code, 'SendRateLimited');
        assert.ok(Number(over.headers['retry-after']) > 0);

        // reading is not sending
        assertAllowed(await r.get(`/v1/account/${ACCOUNT}`), 'a read past the send limit');
    });

    await t.test('reply-only: a reply to a stored message, and nothing it could be stretched into', { timeout: 60000 }, async () => {
        const token = await mint({ account: ACCOUNT, restrictions: { replyOnly: true } });
        const r = as(token);
        const reply = extra => Object.assign({ reference: { message: storedMessage, action: 'reply' }, text: `reply ${marker}` }, extra);
        const submit = payload => r.post(`/v1/account/${ACCOUNT}/submit`).send(payload);

        assertQueued(await submit(reply()), 'a reply');
        assertQueued(await submit(reply({ reference: { message: storedMessage, action: 'reply-all' } })), 'a reply to all');

        const mutations = {
            'a forward': reply({ reference: { message: storedMessage, action: 'forward' } }),
            'a new message': { to: [{ address: ownAddress }], subject: 'new', text: 'new' },
            'a reply with its own recipient': reply({ to: [{ address: 'someone@example.com' }] }),
            'a reply with a copy': reply({ bcc: [{ address: 'someone@example.com' }] }),
            'a reply with a header': reply({ headers: { 'X-Test': '1' } }),
            'a reply with an attachment': reply({ attachments: [{ filename: 'a.txt', content: 'YQ==', encoding: 'base64' }] }),
            'a reply with its own envelope': reply({ envelope: { from: ownAddress, to: ['someone@example.com'] } })
        };
        for (const [label, payload] of Object.entries(mutations)) {
            const res = await submit(payload);
            assertRefused(res, label, 403);
            assert.equal(res.body.code, 'ReplyOnly', `${label}: ${describe(res)}`);
        }
    });

    await t.test('mint refusals: what can not be issued at all', async () => {
        await mintRefused({ scopes: ['api'] }, 400); // instance-wide and not narrowed
        await mintRefused({ permissions: null }, 400);
        await mintRefused({ permissions: {} }, 400);
        await mintRefused({ permissions: { actions: [] } }, 400);
        await mintRefused({ permissions: { groups: ['admin'] } }, 400);
        await mintRefused({ permissions: { grants: [{ action: 'read', group: 'admin' }] } }, 400);
        await mintRefused({ permissions: { grants: [{ action: 'read', group: 'message' }], actions: ['read'] } }, 400);
        await mintRefused({ permissions: { actions: ['delete'] } }, 400);
        await mintRefused({ account: ACCOUNT, expires: new Date(Date.now() - 60000).toISOString() }, 400);
        await mintRefused({ account: ACCOUNT, scopes: ['api', 'smtp'], restrictions: { replyOnly: true } }, 400);
        await mintRefused({ account: ACCOUNT, restrictions: { addresses: ['not an address'] } }, 400);
        await mintRefused({ account: MISSING }, 404);

        // only a full root token mints: a bound one and a narrowed one are both refused
        const bound = await mint({ account: ACCOUNT });
        await mintRefused({ account: ACCOUNT }, 403, bound);
    });

    await t.test('a limited root token can not mint a successor without its limits', async () => {
        // Root tokens straight into the store: the API only mints narrowed or bound ones, and a
        // full root token with a limit is what an operator provisions by hand
        const provision = async opts => {
            const token = await tokens.provision(Object.assign({ description: `token matrix root ${marker}`, nolog: true }, opts));
            provisioned.push(token);
            return token;
        };
        const widens = async (creator, payload, label) => {
            const res = await mintRefused(payload, 403, creator);
            assert.equal(res.body.code, 'MintWidensRestrictions', `${label}: ${describe(res)}`);
        };

        const byAddress = await provision({ scopes: ['*'], restrictions: { addresses: ['127.0.0.0/8'] } });
        await mint({ account: ACCOUNT, restrictions: { addresses: ['127.0.0.1'] } }, byAddress);
        await mint({ account: ACCOUNT, restrictions: { addresses: ['127.0.0.0/8'] } }, byAddress);
        await widens(byAddress, { account: ACCOUNT }, 'no addresses');
        await widens(byAddress, { account: ACCOUNT, restrictions: { addresses: ['127.0.0.0/7'] } }, 'a wider range');
        await widens(byAddress, { account: ACCOUNT, restrictions: { addresses: ['127.0.0.1', '10.0.0.1'] } }, 'one address outside');

        const byReferrer = await provision({ scopes: ['*'], restrictions: { addresses: ['127.0.0.1'], referrers: ['https://app.example.com/*'] } });
        const fromApp = { Referer: 'https://app.example.com/admin' };
        const viaApp = (payload, status) =>
            as(byReferrer, fromApp)
                .post('/v1/tokens')
                .send(Object.assign({ description: `token matrix ${marker}`, scopes: ['api'], account: ACCOUNT }, payload))
                .then(res => {
                    assert.equal(res.status, status, describe(res));
                    if (res.body.token) {
                        minted.push(res.body.token);
                    }
                    return res;
                });
        await viaApp({ restrictions: { addresses: ['127.0.0.1'], referrers: ['https://app.example.com/*'] } }, 200);
        assert.equal(
            (await viaApp({ restrictions: { addresses: ['127.0.0.1'], referrers: ['https://*.example.com/*'] } }, 403)).body.code,
            'MintWidensRestrictions'
        );

        const byRate = await provision({ scopes: ['*'], restrictions: { rateLimit: { maxRequests: 100, timeWindow: 60 } } });
        await mint({ account: ACCOUNT, restrictions: { rateLimit: { maxRequests: 100, timeWindow: 60 } } }, byRate);
        await mint({ account: ACCOUNT, restrictions: { rateLimit: { maxRequests: 10, timeWindow: 60 } } }, byRate);
        await widens(byRate, { account: ACCOUNT }, 'no rate limit');
        await widens(byRate, { account: ACCOUNT, restrictions: { rateLimit: { maxRequests: 101, timeWindow: 60 } } }, 'a larger burst');
        await widens(byRate, { account: ACCOUNT, restrictions: { rateLimit: { maxRequests: 100, timeWindow: 30 } } }, 'a faster rate');

        const bySend = await provision({ scopes: ['*'], restrictions: { sendRateLimit: { maxMessages: 5, timeWindow: 3600 } } });
        await mint({ account: ACCOUNT, restrictions: { sendRateLimit: { maxMessages: 5, timeWindow: 3600 } } }, bySend);
        await widens(bySend, { account: ACCOUNT }, 'no send limit');
        await widens(bySend, { account: ACCOUNT, restrictions: { sendRateLimit: { maxMessages: 6, timeWindow: 3600 } } }, 'more messages');
        await widens(bySend, { account: ACCOUNT, restrictions: { sendRateLimit: { maxMessages: 1, timeWindow: 60 } } }, 'a faster sustained rate');

        const byReply = await provision({ scopes: ['api'], restrictions: { replyOnly: true } });
        await mint({ account: ACCOUNT, scopes: ['api'], restrictions: { replyOnly: true } }, byReply);
        await widens(byReply, { account: ACCOUNT, scopes: ['api'] }, 'not reply-only');

        const byScope = await provision({ scopes: ['api'] });
        await mint({ account: ACCOUNT, scopes: ['api'] }, byScope);
        await widens(byScope, { account: ACCOUNT, scopes: ['api', 'smtp'] }, 'another scope');

        const expiry = Date.now() + 3600 * 1000;
        const byExpiry = await provision({ scopes: ['*'], expires: new Date(expiry) });
        await mint({ account: ACCOUNT, expires: new Date(expiry - 60000).toISOString() }, byExpiry);
        await widens(byExpiry, { account: ACCOUNT }, 'no expiry');
        await widens(byExpiry, { account: ACCOUNT, expires: new Date(expiry + 60000).toISOString() }, 'a later expiry');
    });
});
