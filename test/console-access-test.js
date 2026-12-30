'use strict';

// What gives access to the instance or sends data out of it, as the console lists it, and taking
// single ones away.

const { isolate, flush, dump, changedKeys, seed } = require('./helpers/console-instance');
isolate('access');

const test = require('node:test');
const assert = require('node:assert').strict;

const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const { listAccess, revokeAccess } = require('../lib/console/access');
const { REDIS_PREFIX } = require('../lib/consts');
const { encryptField } = require('../lib/encrypt');
const { registerClient, touchClient } = require('../lib/mcp/oauth');
const msgpack = require('../lib/msgpack');
const passkeys = require('../lib/passkeys');
const settings = require('../lib/settings');
const tokens = require('../lib/tokens');
const { webhooks } = require('../lib/webhooks');

registerRedisTeardown(redis, () => flush(redis));

const secret = process.env.EENGINE_SECRET;
const key = name => `${REDIS_PREFIX}${name}`;
const DAY = 24 * 3600 * 1000;
const KINDS = ['admin', 'tokens', 'proxies', 'webhooks', 'oauth2', 'scripts', 'mcp'];

const list = async (opts = {}) => Object.fromEntries((await listAccess({ redis, secret, ...opts })).map(({ id, items }) => [id, items]));
const byName = (items, name) => items.find(entry => entry.name === name);
const names = items => items.map(({ name }) => name);

/** Changes the stored record of a token, for what its creation can not set */
async function patchToken(token, changes) {
    const id = tokens.tokenId(token);
    await redis.hset(key('tokens'), id, msgpack.encode({ ...msgpack.decode(await redis.hgetBuffer(key('tokens'), id)), ...changes }));
    return id;
}

const savePasskey = (id, name, user = 'admin') => passkeys.saveCredential({ id, publicKey: 'a public key', counter: 1, transports: [], name, user });

let instance;
test.beforeEach(async () => {
    await flush(redis);
    instance = await seed();
});

test('every kind is listed in order, with items of one shape', async () => {
    await savePasskey('cred1', 'Laptop');
    const kinds = await listAccess({ redis, secret });
    assert.deepEqual(
        kinds.map(({ id }) => id),
        KINDS
    );
    for (const { label, items } of kinds) {
        assert.ok(label);
        for (const entry of items) {
            assert.deepEqual(
                Object.keys(entry).filter(name => name !== 'mcp'),
                ['id', 'name', 'detail', 'created', 'lastUsed', 'ip', 'warning', 'revocable', 'where']
            );
            assert.ok(entry.id && entry.name && entry.where.startsWith('/admin/'), JSON.stringify(entry));
            assert.ok(entry.created === null || entry.created instanceof Date);
        }
        assert.equal(new Set(items.map(({ id }) => id)).size, items.length, 'ids are unique in a kind');
    }

    const { admin, webhooks: targets, oauth2, scripts, mcp } = await list();
    assert.deepEqual(names(admin), ['Password', 'Two-factor sign-in', 'Passkey "Laptop"']);
    assert.equal(admin[0].detail, 'for the user "admin"');
    assert.equal(admin[0].warning, null);
    assert.equal(admin[1].detail, 'on');
    assert.match(admin[2].warning, /Added in the last 7 days/);
    assert.deepEqual(
        admin.map(({ revocable }) => revocable),
        [false, false, true]
    );
    assert.deepEqual(
        targets.map(({ id }) => id).sort(),
        ['account:imap1', 'global', `route:${instance.routes.bound}`, `route:${instance.routes.route}`].sort()
    );
    assert.equal(targets[0].id, 'global');
    assert.deepEqual(names(oauth2).sort(), ['Gmail', 'Mail.ru']);
    assert.equal(byName(oauth2, 'Gmail').detail, 'Gmail, on');
    assert.deepEqual(names(scripts), ['Webhook route "Route"']);
    assert.equal(scripts[0].detail, 'filter and mapping');
    assert.deepEqual(mcp, []);
});

test('nothing secret is in the list', async () => {
    await webhooks.create({ name: 'Key', enabled: true, targetUrl: 'https://u:route-pass@q.example.com/hook?key=query-secret#frag' }, {});
    const used = await tokens.provision({ description: 'used', scopes: ['api'], nolog: true });
    const kinds = JSON.stringify(await listAccess({ redis, secret }));
    for (const value of [
        ...['u:p@', 'w:w@', 'a:b@', 'route-pass', 'query-secret', 'Bearer abc', 'return true', 'return payload', 'X-Key'],
        ...['imap-pass', 'smtp-pass', 'g-access', 'g-refresh', 'gmail-secret', 'other-secret', 'gw-pass', 'smtp-secret', 'service-secret'],
        ...['JBSWY3DPEHPK3PXP', 'pbkdf2', 'a cookie password', 'pu:pp', '$wd', secret, instance.tokens.root, instance.tokens.bound, used]
    ]) {
        assert.ok(!kinds.includes(value), value);
    }
    assert.ok(kinds.includes('https://q.example.com/hook?...'));
});

test('tokens: scopes in words, restrictions, last use, newest first, and what deserves a look', async () => {
    const old = await tokens.provision({ description: 'old', scopes: ['*'], nolog: true });
    await patchToken(old, { created: Date.now() - 30 * DAY });
    await tokens.get(old, false, { log: true, remoteAddress: '203.0.113.24' });
    const narrow = await tokens.provision({
        description: 'narrow',
        scopes: ['api', 'smtp'],
        permissions: { actions: ['read'], groups: ['message'] },
        restrictions: { replyOnly: true, addresses: ['10.0.0.0/8'], sendRateLimit: { maxMessages: 5, timeWindow: 3600 } },
        nolog: true
    });
    const legacy = await tokens.provision({ nolog: true });
    const expired = await tokens.provision({ description: 'expired', scopes: ['*'], expires: Date.now() + 1000, nolog: true });
    const gone = await patchToken(expired, { expires: Date.now() - 1000 });

    const found = (await list()).tokens;
    assert.equal(byName(found, 'expired'), undefined);
    assert.equal(await redis.hexists(key('tokens'), gone), 1, 'listing removes nothing');
    assert.equal(found[found.length - 1].name, 'old');

    const used = byName(found, 'old');
    assert.equal(used.id, tokens.tokenId(old));
    assert.equal(used.detail, 'All scopes; all accounts');
    assert.equal(used.ip, '203.0.113.24');
    assert.ok(Date.now() - used.lastUsed < 60000);
    assert.equal(used.warning, null);
    assert.equal(used.where, `/admin/tokens/token/${used.id}`);

    assert.equal(byName(found, 'root').warning, 'Full access, made in the last 7 days. Never used');
    const bound = byName(found, 'bound');
    assert.equal(bound.warning, 'Never used', 'one account is not everything');
    assert.match(bound.detail, /^API; account imap1; until \d{4}-\d\d-\d\d$/);
    assert.equal(
        byName(found, 'narrow').detail,
        'API, SMTP; all accounts; Can read in Messages; replies only; sends at most 5 messages per hour; only from 10.0.0.0/8'
    );
    assert.equal(byName(found, 'narrow').warning, 'Never used');
    assert.equal(byName(found, 'Without a description').id, tokens.tokenId(legacy));
    assert.match(byName(found, 'Without a description').detail, /^All scopes/);
    assert.ok(narrow);
});

test('an open door is said first', async () => {
    await settings.setMulti({ disableTokens: true });
    await redis.hdel(key('settings'), 'authData');
    const { admin, tokens: found } = await list();
    assert.equal(found[0].id, 'openApi');
    assert.equal(found[0].warning, 'API authentication is switched off');
    assert.equal(admin[0].detail, 'not set');
    assert.match(admin[0].warning, /open to everybody/);
});

test('targets: plain http, who made a route, switched off, and accounts that share one', async () => {
    const byToken = tokens.tokenId(instance.tokens.bound);
    await webhooks.create({ name: 'Plain', enabled: false, account: 'imap1', targetUrl: 'http://plain.example.com/', createdByToken: byToken }, {});
    await webhooks.create({ name: 'Local', enabled: true, targetUrl: 'http://127.0.0.1:8080/x', createdByToken: 'f'.repeat(64) }, {});
    for (const account of ['gmail1', 'other1']) {
        await redis.hset(key(`iad:${account}`), 'webhooks', encryptField('https://shared.example.com/in', secret));
    }
    const { webhooks: targets } = await list();
    const plain = byName(targets, 'http://plain.example.com/');
    assert.equal(plain.warning, 'Sent over plain http');
    assert.equal(plain.detail, 'route "Plain", account imap1, switched off, made by the token "bound"');
    const local = byName(targets, 'http://127.0.0.1:8080/x');
    assert.equal(local.warning, null);
    assert.equal(local.detail, 'route "Local", all accounts, made by a revoked token');
    assert.equal(byName(targets, 'https://shared.example.com/in').detail, '2 accounts');
    const single = byName(targets, 'https://hooks.example.com/x');
    assert.deepEqual([single.detail, single.where], ['account imap1', '/admin/accounts/imap1']);
    assert.equal(byName(targets, 'https://global.example.com/').detail, 'all accounts');
    const routes = targets.filter(({ id }) => id.startsWith('route:')).map(({ created }) => created.getTime());
    assert.deepEqual(
        routes,
        [...routes].sort((a, b) => b - a)
    );
});

test('without the secret targets are named as unreadable, not left out', async () => {
    for (const other of [undefined, 'a wrong secret']) {
        const { webhooks: targets } = await list({ secret: other });
        assert.ok(targets.length >= 4);
        assert.ok(targets.every(({ name }) => name === '(can not be decrypted)'));
        assert.ok(!JSON.stringify(targets).includes('$wd'));
    }
});

test('scripts: the AI pre-processing script is one', async () => {
    await settings.setMulti({ openAiPreProcessingFn: 'return payload.secretWord;' });
    const { scripts } = await list();
    assert.equal(scripts[scripts.length - 1].id, 'ai');
    assert.ok(!JSON.stringify(scripts).includes('secretWord'));
});

test('MCP: tokens are marked, and registered clients say what they have', async () => {
    const redirectUris = ['https://client.example.com/cb'];
    const waiting = await registerClient({ redirectUris, clientName: 'Waiting' });
    const connected = await registerClient({ redirectUris, clientName: 'Connected' });
    await touchClient(connected.client_id);
    const metadata = JSON.stringify({ issuer: 'mcp-oauth', client: connected.client_id });
    await tokens.provision({ description: 'agent', scopes: ['mcp'], metadata, nolog: true });

    const { mcp, tokens: found } = await list();
    assert.equal(byName(found, 'agent').mcp, true);
    assert.equal(byName(found, 'root').mcp, undefined);
    assert.equal(byName(mcp, 'Connected').detail, '1 access token');
    assert.equal(byName(mcp, 'Waiting').detail, 'waits for consent, has no access');
    assert.equal(byName(mcp, 'Waiting').id, waiting.client_id);
});

test('revoking a token removes exactly that token', async () => {
    const [root, bound] = [instance.tokens.root, instance.tokens.bound].map(tokens.tokenId);
    const before = await dump(redis);
    assert.equal(await revokeAccess({ redis, kind: 'tokens', id: bound }), true);
    const after = await dump(redis);
    assert.deepEqual(changedKeys(before, after), [key('iat:imap1'), key('tokens'), key('tokens:access')].sort());
    assert.equal(after[key('tokens')][bound], undefined);
    assert.equal(after[key('tokens')][root], before[key('tokens')][root]);
    assert.equal(await revokeAccess({ redis, kind: 'tokens', id: bound }), false, 'gone already');
    // the store would take it, but the console never has a token value
    assert.equal(await revokeAccess({ redis, kind: 'tokens', id: instance.tokens.root }), false);
    assert.equal(await redis.hexists(key('tokens'), root), 1);
});

test('revoking a passkey removes exactly that passkey, for its own user', async () => {
    await savePasskey('cred1', 'Laptop');
    await savePasskey('cred2', 'Phone', 'somebody');
    const before = await dump(redis);
    const id = byName((await list()).admin, 'Passkey "Phone"').id;
    assert.equal(await revokeAccess({ redis, kind: 'admin', id }), true);
    const after = await dump(redis);
    assert.deepEqual(changedKeys(before, after), [key('webauthn:all'), key('webauthn:cred:cred2'), key('webauthn:creds:somebody')].sort());
    assert.deepEqual(after[key('webauthn:all')], ['cred1']);
    assert.equal(await revokeAccess({ redis, kind: 'admin', id }), false);
});

test('everything else is refused, and nothing changes', async () => {
    const before = await dump(redis);
    for (const [kind, id] of [
        ['admin', 'password'],
        ['admin', 'twoFactor'],
        ['tokens', 'openApi'],
        ['tokens', undefined],
        ['webhooks', 'global'],
        ['webhooks', `route:${instance.routes.route}`],
        ['oauth2', instance.apps.gmail],
        ['mcp', 'x'],
        ['constructor', 'x']
    ]) {
        await assert.rejects(revokeAccess({ redis, kind, id }), { code: 'NotRevocable' }, `${kind} ${id}`);
    }
    assert.deepEqual(changedKeys(before, await dump(redis)), []);
});

test('listing writes nothing, reports progress over the accounts and can be stopped', async () => {
    const before = await dump(redis);
    const reports = [];
    await list({ onProgress: report => reports.push(report) });
    assert.deepEqual(changedKeys(before, await dump(redis)), []);
    assert.deepEqual(reports[reports.length - 1], { done: 5, total: 5, step: 'accounts' });

    await assert.rejects(list({ signal: AbortSignal.abort() }), { code: 'Aborted' });
    const controller = new AbortController();
    const many = Array.from({ length: 3000 }, (_, i) => `bulk${i}`);
    await redis.sadd(key('ia:accounts'), ...many);
    await assert.rejects(list({ signal: controller.signal, onProgress: () => controller.abort() }), { code: 'Aborted' });
});

test('an empty database has an open admin interface and nothing else', async () => {
    await flush(redis);
    const { admin, ...others } = await list();
    assert.deepEqual(names(admin), ['Password', 'Two-factor sign-in']);
    assert.ok(admin[0].warning);
    assert.ok(Object.values(others).every(items => !items.length));
});

test('access: the shared passwords of the SMTP server and the IMAP proxy, and services that get data', async () => {
    const list = async () => {
        const kinds = await listAccess({ redis, secret: process.env.EENGINE_SECRET });
        const items = id => kinds.find(kind => kind.id === id).items;
        return { proxies: items('proxies'), targets: items('webhooks'), text: JSON.stringify(kinds) };
    };
    await settings.setMulti({
        smtpServerEnabled: true,
        smtpServerPassword: 'shared-smtp-password',
        smtpServerAuthEnabled: true,
        imapProxyServerEnabled: false,
        imapProxyServerPassword: null,
        authServer: 'https://u:auth-password@auth.example.com/check?key=auth-key',
        openAiAPIUrl: 'https://ai.example.com/v1'
    });
    const { proxies, targets, text } = await list();
    assert.deepEqual(
        proxies.map(({ id, warning }) => [id, warning]),
        [
            ['smtp', 'The shared password opens every account'],
            ['imap-proxy', null]
        ]
    );
    assert.ok(targets.some(({ id, name }) => id === 'authServer' && name.startsWith('https://auth.example.com/check')));
    assert.ok(targets.some(({ id }) => id === 'openAiAPIUrl'));
    assert.doesNotMatch(text, /shared-smtp-password|auth-password|auth-key/);
    await settings.set('smtpServerAuthEnabled', false);
    assert.equal((await list()).proxies[0].warning, 'Open without a password');
});
