'use strict';

// What a hosted setup link carries into the account it creates, and what POST /v1/authentication/form
// refuses to put into one. Driven through the real handlers with the OAuth2 application registry
// stood in.

const test = require('node:test');
const assert = require('node:assert').strict;
const crypto = require('node:crypto');

const tools = require('../lib/tools');
const settings = require('../lib/settings');
const { oauth2Apps } = require('../lib/oauth2-apps');
const { redis } = require('../lib/db');
const { REDIS_PREFIX, NONCE_BYTES } = require('../lib/consts');
const { buildMockArgs } = require('./helpers/capture-api-routes');
const { createMockHapiServer } = require('./helpers/mock-hapi-server');
const { createMockLogger } = require('./helpers/mock-logger');
const registerRedisTeardown = require('./helpers/redis-teardown');

const SECRET = 'hosted-form-link-test-service-secret';
const nonce = crypto.randomBytes(NONCE_BYTES).toString('base64url');
const storedKey = `${REDIS_PREFIX}account:add:${nonce}`;

registerRedisTeardown(redis, () => redis.del(storedKey));

tools.getServiceSecret = async () => SECRET;
settings.get = async key => (key === 'serviceUrl' ? 'https://ee.example.com' : null);

const APPS = {
    AAABenabled: { id: 'AAABenabled', provider: 'outlook', enabled: true, includeInListing: true },
    AAABdisabled: { id: 'AAABdisabled', provider: 'outlook', enabled: false }
};
oauth2Apps.get = async id => APPS[id] || false;
oauth2Apps.list = async () => ({ apps: Object.values(APPS) });
oauth2Apps.getClient = async () => ({ provider: 'outlook', generateAuthUrl: ({ state }) => `https://login.example.com/?state=${state}` });

const logger = createMockLogger();

test('POST /v1/authentication/form', async t => {
    const routes = [];
    await require('../lib/api-routes/account-routes')(buildMockArgs({ route: cfg => routes.push(cfg) }));
    const { handler } = routes.find(route => route.method === 'POST' && route.path === '/v1/authentication/form');
    const post = payload => handler({ payload: { redirectUrl: 'https://app.example.com/', ...payload }, logger });

    await t.test('a type that names no enabled application is refused, naming the field', async () => {
        for (const type of ['AAABnope', 'AAABdisabled']) {
            await assert.rejects(post({ type }), err => {
                assert.equal(err.output.statusCode, 400);
                assert.deepEqual(
                    err.output.payload.fields.map(field => field.key),
                    ['type']
                );
                return true;
            });
        }
    });

    await t.test('an enabled application, imap and no type still give a link', async () => {
        const typeOf = async type => new URL((await post({ type })).url).searchParams.get('type');
        assert.equal(await typeOf('AAABenabled'), 'AAABenabled');
        assert.equal(await typeOf('imap'), 'imap');
        assert.equal(await typeOf(false), null);
    });
});

test('signing in with OAuth2 keeps what the link was made with', async () => {
    const { server, configs } = createMockHapiServer();
    require('../lib/ui-routes/account-routes')({ server, call: async () => ({}) });
    const route = configs.find(cfg => cfg.path === '/accounts/new' && [].concat(cfg.method).includes('POST'));

    const { data, signature } = tools.getSignedFormDataSync(
        SECRET,
        { account: 'acc1', path: ['*'], subconnections: ['\\Sent', 'Orders'], redirectUrl: 'https://app.example.com/', n: nonce, t: Date.now() },
        true
    );
    const gt = { gettext: text => text };
    await route.handler({ payload: { data, sig: signature, type: 'AAABenabled' }, app: { gt }, logger }, { redirect: url => url });

    const stored = JSON.parse(await redis.get(storedKey));
    assert.deepEqual(stored.subconnections, ['\\Sent', 'Orders']);
    assert.deepEqual(stored.path, ['*']);
    assert.equal(stored.account, 'acc1');
});
