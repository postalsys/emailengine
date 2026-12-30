'use strict';

// A bound or restricted credential must not move an account onto, off, or within an
// application-credentials app, however the change is split over PUT /v1/account/{account} requests.
const test = require('node:test');
const assert = require('node:assert').strict;
const { redis } = require('../lib/db');
const { Account } = require('../lib/account');
const { oauth2Apps } = require('../lib/oauth2-apps');
const { REDIS_PREFIX } = require('../lib/consts');
const registerAccountRoutes = require('../lib/api-routes/account-routes');
const { createRouteTestServer } = require('./helpers/route-test-server');
const registerRedisTeardown = require('./helpers/redis-teardown');
const { oauth2Schema, imapSchema, smtpSchema, oauth2ProviderSchema, accountTypeSchema } = require('../lib/schemas');
const ID = 'split-own';
const KEY = `${REDIS_PREFIX}iad:${ID}`;
const BOUND = { account: ID, scopes: ['api'] };
const NARROWED = { permissions: { actions: ['write'], groups: ['provisioning'] } };
let server, artifacts;
registerRedisTeardown(redis, async () => redis.del(KEY));
test.before(async () => {
    server = await createRouteTestServer(
        async s => {
            const args = {
                server: s,
                call: async () => ({}),
                notify: async () => {},
                metrics: () => {},
                CORS_CONFIG: false,
                oauth2Schema,
                imapSchema,
                smtpSchema,
                AccountTypeSchema: accountTypeSchema,
                OAuth2ProviderSchema: oauth2ProviderSchema
            };
            await (registerAccountRoutes.init || registerAccountRoutes)(args);
        },
        { authenticate: (request, h) => h.authenticated({ credentials: { token: 'x' }, artifacts }) }
    );
});
const put = async oauth2 => (await server.inject({ method: 'PUT', url: `/v1/account/${ID}`, payload: { oauth2 } })).statusCode;
const stored = async () => JSON.parse((await redis.hget(KEY, 'oauth2')) || 'null');
for (const provider of ['gmailService', 'outlookService']) {
    for (const [name, credential] of [
        ['bound', BOUND],
        ['narrowed', NARROWED]
    ]) {
        test(`${provider}, ${name} token`, async () => {
            const base = { enabled: true, name: 'x', baseScopes: 'api' };
            const svc = (
                await oauth2Apps.create({ ...base, provider, clientId: 'c', clientSecret: 's', authority: 'tenant', serviceClient: '1', serviceKey: 'k' })
            ).id;
            const user = (await oauth2Apps.create({ ...base, provider: 'gmail', clientId: 'c', clientSecret: 's' })).id;
            const reset = async oauth2 => {
                await redis.del(KEY);
                await redis.hset(KEY, { account: ID, oauth2: JSON.stringify(oauth2) });
            };
            const own = { provider: svc, auth: { user: 'own@example.com' } };
            const sequences = [
                [own, [false, { auth: { user: 'victim@example.com' } }, { partial: true, provider: svc, auth: {} }]],
                [
                    own,
                    [
                        { provider: user, auth: { user: 'victim@example.com' } },
                        { partial: true, provider: svc, auth: {} }
                    ]
                ],
                [
                    { provider: user, auth: { user: 'own@example.com' } },
                    [
                        { partial: true, auth: { user: 'victim@example.com' } },
                        { partial: true, provider: svc, auth: {} }
                    ]
                ]
            ];
            artifacts = credential;
            for (const [start, steps] of sequences) {
                await reset(start);
                const codes = [];
                for (const step of steps) codes.push(await put(step));
                const end = await stored();
                assert.ok(codes.includes(403), `no step refused: ${codes}`);
                assert.ok(!(end && end.provider === svc && end.auth.user === 'victim@example.com'), 'account ended on the chosen mailbox');
            }
            // an unrestricted, unbound token keeps the change
            artifacts = {};
            await reset(own);
            assert.equal(await put({ partial: true, auth: { user: 'victim@example.com' } }), 200);
            await oauth2Apps.del(svc);
            await oauth2Apps.del(user);
        });
    }
}

test('the private key of a TLS client certificate is encrypted, and read back masked', async () => {
    const account = new Account({ redis, account: ID, secret: 'tls key secret', logger: { info() {}, error() {}, warn() {} }, call: async () => ({}) });
    const tls = { cert: 'CERT', key: 'PRIVATE', passphrase: 'PHRASE' };
    const imap = { host: '127.0.0.1', port: 9, secure: false, auth: { user: 'u', pass: 'p' }, tls };
    artifacts = {};
    try {
        await redis.del(KEY);
        await redis.hset(KEY, account.serializeAccountData({ account: ID, name: 'x', email: 'a@example.com', imap }));
        const raw = await redis.hget(KEY, 'imap');
        assert.doesNotMatch(raw, /PRIVATE|PHRASE/);
        assert.deepEqual((await account.loadAccountData()).imap.tls, tls);

        // the route reads with the secret of the test configuration, so the record is stored readable
        await redis.hset(KEY, 'imap', JSON.stringify(imap));
        const res = await server.inject({ method: 'GET', url: `/v1/account/${ID}` });
        assert.equal(res.statusCode, 200, res.payload);
        assert.doesNotMatch(res.payload, /PRIVATE|PHRASE/);
        assert.deepEqual(res.result.imap.tls, { cert: 'CERT', key: '******', passphrase: '******' });

        const echoed = await server.inject({ method: 'PUT', url: `/v1/account/${ID}`, payload: { imap: { partial: true, tls: { key: '******' } } } });
        assert.equal(echoed.statusCode, 400, 'the mask is not taken for a key');
    } finally {
        await redis.del(KEY);
    }
});

// Exchange Online takes any mailbox the holder of a token has access to as the login name, so naming
// another user while the stored grant stays is the same as delegating to a shared mailbox
for (const [name, credential] of [
    ['bound', BOUND],
    ['narrowed', NARROWED]
]) {
    test(`outlook over IMAP, ${name} token: another user needs a grant of its own`, async t => {
        const app = (
            await oauth2Apps.create({
                enabled: true,
                name: 'x',
                provider: 'outlook',
                baseScopes: 'imap',
                clientId: 'c',
                clientSecret: 's',
                authority: 'common'
            })
        ).id;
        t.after(() => oauth2Apps.del(app));
        const own = { provider: app, auth: { user: 'own@example.com' }, refreshToken: 'stored', accessToken: 'stored-access' };
        const change = async (oauth2, artifactsOfToken) => {
            await redis.del(KEY);
            await redis.hset(KEY, { account: ID, oauth2: JSON.stringify(own) });
            artifacts = artifactsOfToken;
            const status = await put(oauth2);
            return [status, (await stored()).auth.user];
        };
        const shared = { user: 'shared@example.com' };
        assert.deepEqual(await change({ partial: true, auth: shared }, credential), [403, 'own@example.com']);
        assert.deepEqual(await change({ partial: true, provider: app, auth: shared, accessToken: 'other' }, credential), [403, 'own@example.com']);
        assert.deepEqual(await change({ partial: true, auth: { user: 'OWN@example.com' } }, credential), [200, 'OWN@example.com']);
        assert.deepEqual(await change({ partial: true, auth: shared }, {}), [200, 'shared@example.com'], 'an unrestricted token may');
    });
}
