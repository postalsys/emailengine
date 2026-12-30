'use strict';

// The rest of lib/console: the encryption tools, the read-only browser, the overview, and the admin,
// token and license helpers.

const { isolate, flush, dump, changedKeys, seed, encryptWd01 } = require('./helpers/console-instance');
isolate('tools');

const test = require('node:test');
const assert = require('node:assert').strict;
const crypto = require('node:crypto');

const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const tools = require('../lib/console');
const { READ_COMMANDS, readOnlyClient } = require('../lib/console/browse');
const { writeInstanceRecord, readInstanceRecord } = require('../lib/instance-record');
const { holdChannel } = require('../lib/account-hold');
const { writeIf } = require('../lib/console/guarded-write');
const { reencryptRecord } = require('../lib/console/encryption');
const { readSecretRecord } = require('../lib/console/secrets');
const { verifyAdminPassword, upgradePasswordHash } = require('../lib/admin-password');
const pbkdf2 = require('../lib/pbkdf2-phc');
const { decrypt } = require('../lib/encrypt');
const settings = require('../lib/settings');
const { isEndedSession } = require('../lib/tools');
const { sessionVersionOf } = require('../lib/admin-password');
const tokenStore = require('../lib/tokens');
const { Account } = require('../lib/account');
const { REDIS_PREFIX } = require('../lib/consts');
const msgpack = require('../lib/msgpack');

registerRedisTeardown(redis, () => flush(redis));

const secret = process.env.EENGINE_SECRET;
const key = name => `${REDIS_PREFIX}${name}`;

let instance;
test.beforeEach(async () => {
    await flush(redis);
    instance = await seed();
});

test('a guarded write happens when every condition holds, and not at all otherwise', async () => {
    const binary = Buffer.from([0, 255, 10, 13]);
    await redis.hset(key('g'), 'binary', binary, 'number', '5');
    const holds = [
        { command: ['HGET', key('g'), 'binary'], equals: binary },
        { command: ['HGET', key('g'), 'missing'], equals: null },
        { command: ['HLEN', key('g')], equals: 2 },
        { command: ['HGET', key('g'), 'number'], equals: '5' }
    ];
    const commands = [
        ['HSET', key('g'), 'written', binary],
        ['SADD', key('s'), 'a', 'b']
    ];
    for (let i = 0; i < holds.length; i++) {
        const broken = holds.map((condition, pos) => (pos === i ? { ...condition, equals: 'something else' } : condition));
        assert.equal(await writeIf(redis, broken, commands), false);
    }
    assert.equal(await redis.exists(key('s')), 0);
    // a stored "nil" is a value, not a missing one
    assert.equal(await writeIf(redis, [{ command: ['HGET', key('g'), 'missing'], equals: 'nil' }], commands), false);
    assert.equal(await writeIf(redis, holds, commands), true);
    assert.deepEqual(await redis.hgetBuffer(key('g'), 'written'), binary);
    assert.equal(await redis.scard(key('s')), 2);
});

test('encryption: what a change of the secret rewrites is counted', async () => {
    const { kinds, records, formats } = await tools.countSecrets({ redis });
    assert.deepEqual(Object.fromEntries(Object.entries(kinds).map(([kind, entry]) => [kind, [entry.total, entry.records]])), {
        settings: [5, 5],
        accounts: [5, 4],
        gateways: [1, 1],
        oauth2: [2, 2],
        webhooks: [2, 2],
        certificates: [2, 2],
        tls: [1, 1]
    });
    assert.equal(records, 17);
    assert.deepEqual([formats.cleartext, formats.wd01], [0, 0]);
});

test('encryption: a secret is checked against everything stored', async () => {
    const right = await tools.verifySecret({ redis, secret });
    assert.deepEqual([right.ok, right.failureCount], [true, 0]);
    assert.equal(right.encrypted, right.checked);
    const wrong = await tools.verifySecret({ redis, secret: 'wrong' });
    assert.equal(wrong.ok, false);
    assert.equal(wrong.failureCount, wrong.encrypted);
    assert.doesNotMatch(JSON.stringify(wrong.failures), /\$wd0/, 'values are not repeated in the failures');
});

test('encryption: everything moves to another secret, and what can not be read stays as it is', async () => {
    const broken = encryptWd01('x', 'a secret nobody knows');
    await redis.hset(key('gateway:gw1'), 'pass', broken);
    const events = [];
    const result = await tools.reencryptAll({
        redis,
        decryptSecrets: [secret],
        encryptSecret: 'new secret',
        onEvent: ({ type, kind, id }) => type !== 'kind' && events.push(`${type} ${kind}:${id}`)
    });
    assert.equal(result.updated, 16);
    assert.equal(events.length, 17);
    assert.ok(events.includes('failed gateways:gw1'));
    assert.deepEqual(
        result.failures.map(({ kind, id, field }) => [kind, id, field]),
        [['gateways', 'gw1', 'pass']]
    );
    assert.equal(await redis.hget(key('gateway:gw1'), 'pass'), broken);
    assert.equal((await tools.verifySecret({ redis, secret: 'new secret' })).failureCount, 1);

    const before = await dump(redis);
    assert.equal((await tools.reencryptAll({ redis, decryptSecrets: [secret], encryptSecret: 'new secret' })).updated, 0);
    assert.deepEqual(changedKeys(before, await dump(redis)), [], 'repeating it changes nothing');
});

test('encryption: a token renewed in the middle of it is not lost', async () => {
    const record = await readSecretRecord(redis, 'accounts', 'gmail1');
    const oauth2 = JSON.parse(await redis.hget(key('iad:gmail1'), 'oauth2'));
    oauth2.accessToken = 'renewed';
    await redis.hset(key('iad:gmail1'), 'oauth2', JSON.stringify(oauth2));
    const { updated } = await reencryptRecord({ redis, decryptSecrets: [secret], encryptSecret: 'new secret' }, record);
    assert.equal(updated, true);
    const stored = JSON.parse(await redis.hget(key('iad:gmail1'), 'oauth2'));
    assert.equal(decrypt(stored.accessToken, 'new secret'), 'renewed');
    assert.equal(decrypt(stored.refreshToken, 'new secret'), 'g-refresh');
});

test('browsing: there is no way to write through it', async () => {
    const client = readOnlyClient(redis);
    assert.deepEqual(Object.keys(client).sort(), [...READ_COMMANDS, 'pipeline'].sort());
    assert.throws(() => {
        client.set = () => {};
    }, TypeError);
    for (const command of READ_COMMANDS.map(name => name.replace(/Buffer$/, ''))) {
        const [info] = await redis.command('INFO', command);
        assert.ok((info[2] || info.flags).map(String).includes('readonly') || command === 'memory', `${command} only reads`);
    }
    const before = await dump(redis);
    await tools.countKeyGroups({ redis });
    for (const { key: name } of (await tools.listKeys({ redis, limit: 1000 })).keys) {
        await tools.readKey({ redis, secret, key: name });
    }
    assert.deepEqual(changedKeys(before, await dump(redis)), []);
});

test('browsing: keys are counted by what they hold and listed in pages', async () => {
    const { groups, total } = await tools.countKeyGroups({ redis });
    const counts = Object.fromEntries(groups.map(({ id, count }) => [id, count]));
    assert.equal(counts.other, 0);
    assert.equal(counts.gateways, 2);
    assert.equal(
        total,
        groups.reduce((sum, { count }) => sum + count, 0)
    );

    const gateways = await tools.listKeys({ redis, group: 'gateways', limit: 1000 });
    assert.deepEqual(gateways.keys.map(entry => [entry.key, entry.type]).sort(), [
        [key('gateway:gw1'), 'hash'],
        [key('gateways'), 'set']
    ]);
    const filtered = await tools.listKeys({ redis, filter: 'tenant:x', limit: 1000 });
    assert.deepEqual(filtered.keys.map(entry => entry.key).sort(), [key('iad:tenant:x'), key('iam:tenant:x:g')]);
    assert.deepEqual((await tools.listKeys({ redis, filter: '*' })).keys, [], 'a glob character is text');
    await assert.rejects(tools.listKeys({ redis, group: 'nope' }), { code: 'UnknownGroup' });

    const seen = new Set();
    let cursor;
    do {
        const page = await tools.listKeys({ redis, limit: 1, cursor });
        page.keys.forEach(entry => seen.add(entry.key));
        cursor = page.cursor;
    } while (cursor);
    assert.ok(seen.size >= total);
});

const readField = async (name, field) => {
    const { entries } = await tools.readKey({ redis, secret, key: key(name) });
    return entries.find(entry => entry.field === field).value;
};

test('browsing: values are decoded, and secrets decrypted and marked', async () => {
    const imap = await readField('iad:imap1', 'imap');
    assert.deepEqual([imap.format, imap.value.auth.pass, imap.secret, imap.secretPaths], ['json', 'imap-pass', true, ['auth.pass']]);
    assert.deepEqual(await readField('settings', 'smtpServerPassword'), {
        format: 'text',
        value: 'smtp-secret',
        secret: true,
        secretPaths: [''],
        unreadable: false,
        truncated: false
    });
    assert.deepEqual((await readField('settings', 'authData')).secretPaths, ['password', '']);
    const port = await readField('gateway:gw1', 'port');
    assert.deepEqual([port.format, port.value, port.secret], ['msgpack', 587, false]);
    assert.equal((await readField('oapp:c', `${instance.apps.gmail}:data`)).value.clientSecret, 'gmail-secret');

    // without encryption the same fields are still secrets
    await redis.hset(key('iad:imap1'), 'imap', JSON.stringify({ auth: { user: 'u', pass: 'readable' } }), 'webhooks', 'https://u:p@example.com');
    assert.deepEqual((await readField('iad:imap1', 'imap')).secretPaths, ['auth.pass']);
    assert.equal((await readField('iad:imap1', 'webhooks')).secret, true);

    await redis.hset(key('gateway:gw1'), 'pass', encryptWd01('x', 'another'));
    const unreadable = await readField('gateway:gw1', 'pass');
    assert.deepEqual([unreadable.unreadable, unreadable.secret], [true, true]);
});

test('browsing: every type of key', async () => {
    assert.equal(await tools.readKey({ redis, key: key('nothing') }), null);
    await redis.rpush(key('list'), ...Array.from({ length: 5 }, (_, i) => `entry ${i}`));
    // The long value makes Redis store the hash as a table, which has no order
    await redis.hset(key('hash'), { c: 'x'.repeat(200), a: '1', d: '2', b: '3' });
    const hash = await tools.readKey({ redis, key: key('hash') });
    assert.deepEqual(
        hash.entries.map(entry => entry.field),
        ['a', 'b', 'c', 'd']
    );

    const first = await tools.readKey({ redis, key: key('list'), limit: 3 });
    assert.deepEqual(
        [first.size, first.cursor, first.entries.map(({ index, value }) => [index, value.value])],
        [5, '3', [0, 1, 2].map(i => [i, `entry ${i}`])]
    );
    const second = await tools.readKey({ redis, key: key('list'), limit: 3, cursor: first.cursor });
    assert.deepEqual([second.cursor, second.entries.map(({ index }) => index)], [null, [3, 4]]);

    await redis.zadd(key('zset'), 1.5, 'a', 2, 'b');
    const zset = await tools.readKey({ redis, key: key('zset') });
    assert.deepEqual(
        zset.entries.map(({ value, score }) => [value.value, score]),
        [
            ['a', 1.5],
            ['b', 2]
        ]
    );

    await redis.xadd(key('stream'), '1-1', 'field', 'value');
    await redis.xadd(key('stream'), '2-1', 'field', '{"a":1}');
    const stream = await tools.readKey({ redis, key: key('stream'), limit: 1 });
    assert.deepEqual([stream.size, stream.cursor, stream.entries[0].fields.field.value], [2, '1-1', 'value']);
    assert.deepEqual((await tools.readKey({ redis, key: key('stream'), cursor: '1-1' })).entries[0].fields.field.value, { a: 1 });

    await redis.set(key('string'), Buffer.from([0xc1, 0, 1]), 'EX', 100);
    const string = await tools.readKey({ redis, key: key('string') });
    assert.deepEqual([string.entries[0].value.format, string.size], ['binary', 3]);
    assert.ok(string.ttl > 0);

    await redis.set(key('long'), 'x'.repeat(300 * 1024));
    const [long] = (await tools.readKey({ redis, key: key('long') })).entries;
    assert.deepEqual([long.value.truncated, long.value.secret], [true, true], 'a value that is cut can not be searched for secrets');
});

test('status: what the console shows about the instance', async () => {
    await tools.holdAccounts(redis, ['imap1']);
    const { queues } = await tools.getContext();
    const { memory, ...status } = await tools.getStatus({ redis, queues });
    assert.ok(memory.used > 0 && memory.version);
    assert.deepEqual([memory.evicts, memory.nearlyFull], [false, false]);
    assert.deepEqual(status, {
        found: true,
        neverStarted: true,
        running: false,
        admin: { passwordSet: true, user: 'admin', twoFactor: true, passkeys: 0 },
        accounts: 5,
        paused: 1,
        tokens: 2,
        version: null,
        run: null,
        started: null,
        license: { status: 'none', details: null, subscription: null, error: null }
    });
    await redis.hset(key('settings'), 'run', 1);
    assert.equal((await tools.getStatus({ redis, queues })).neverStarted, false);
    const [account] = (await tools.listAccounts({ redis })).filter(({ paused }) => paused);
    assert.deepEqual([account.account, account.email, account.paused.reason], ['imap1', 'one@example.com', null]);
    const server = redis.duplicate();
    await server.subscribe(holdChannel(redis));
    assert.equal((await tools.getStatus({ redis, queues })).running, true);
    server.disconnect();
    await flush(redis);
    assert.equal((await tools.getStatus({ redis, queues })).found, false);
    await redis.sadd(key('ia:accounts'), 'imported');
    assert.equal((await tools.getStatus({ redis, queues })).found, true, 'accounts alone, from an import');
    await flush(redis);
});

test('status: a connection is described without its credentials, and another machine is told apart', () => {
    assert.deepEqual(tools.describeConnection({ host: 'h.example', port: 6380, db: 2, username: 'u', password: 'p' }), {
        address: 'h.example:6380/2',
        remote: true,
        prefix: REDIS_PREFIX
    });
    for (const local of [{}, { host: 'localhost' }, { host: '127.0.0.5' }, { host: '::1' }, { path: '/run/redis.sock' }]) {
        assert.equal(tools.describeConnection(local).remote, false, JSON.stringify(local));
    }
    assert.equal(tools.describeConnection({ host: '::1' }).address, '[::1]:6379/0');
});

test('status: whether the secret fits', async () => {
    assert.equal(await tools.checkSecret({ redis, secret }), 'opens');
    assert.equal(await tools.checkSecret({ redis, secret: 'another' }), 'wrong');
    assert.equal(await tools.checkSecret({ redis }), 'missing');
    await flush(redis);
    assert.equal(await tools.checkSecret({ redis, secret }), 'unused');
});

test('status: with nothing encrypted yet, the secret is judged by what the server has said', async () => {
    await flush(redis);
    const start = async (run, opts) => {
        await redis.hset(key('settings'), 'run', run);
        await writeInstanceRecord(redis, { version: '1.2.3', run, ...opts });
    };
    await start(1, { secret });
    const stored = await redis.hget(key('settings'), 'instance');
    assert.ok(!stored.includes(secret));
    assert.deepEqual(
        [await tools.checkSecret({ redis, secret }), await tools.checkSecret({ redis, secret: 'x' }), await tools.checkSecret({ redis })],
        ['opens', 'wrong', 'missing']
    );
    await start(2, {});
    assert.deepEqual([await tools.checkSecret({ redis, secret }), await tools.checkSecret({ redis })], ['extra', 'none']);

    const { version, encrypted } = await readInstanceRecord(redis);
    assert.deepEqual([version, encrypted], ['1.2.3', false]);
    // a version that does not write the record has started since
    await redis.hset(key('settings'), 'run', 3);
    assert.equal(await readInstanceRecord(redis), null);
    assert.equal(await tools.checkSecret({ redis, secret }), 'unused');
    await redis.hset(key('settings'), 'instance', 'not json');
    assert.equal(await readInstanceRecord(redis), null);
});

test('status: what the server says goes before a credential left under another secret', async () => {
    const start = async (run, opts) => {
        await redis.hset(key('settings'), 'run', run);
        await writeInstanceRecord(redis, { version: '1.2.3', run, ...opts });
    };
    // the stored accounts are under `secret`
    await start(1, { secret: 'the next one' });
    assert.deepEqual([await tools.checkSecret({ redis, secret: 'the next one' }), await tools.checkSecret({ redis, secret })], ['opens', 'wrong']);
    await start(2, {});
    assert.deepEqual([await tools.checkSecret({ redis, secret }), await tools.checkSecret({ redis })], ['extra', 'missing']);
});

test('status: the record of the server does not outlive a change of the secret', async () => {
    await redis.hset(key('settings'), 'run', 1);
    await writeInstanceRecord(redis, { version: '1.2.3', run: 1, secret });
    await tools.reencryptAll({ redis, decryptSecrets: [secret], encryptSecret: 'next' });
    assert.equal(await readInstanceRecord(redis), null);
    assert.equal(await tools.checkSecret({ redis, secret: 'next' }), 'opens');
});

test('admin: a hash that is upgraded while the sessions end does not bring them back', async () => {
    const old = crypto.pbkdf2Sync('admin password', 'salt', 1000, 32, 'sha512').toString('base64');
    const authData = {
        user: 'admin',
        password: `$pbkdf2-sha512$i=1000$${Buffer.from('salt').toString('base64').replaceAll('=', '')}$${old.replaceAll('=', '')}`,
        passwordVersion: 1
    };
    assert.ok(pbkdf2.needsRehash(authData.password));
    await settings.set('authData', authData);
    const logger = { info() {} };
    const during = change => ({
        async get(name) {
            await change();
            return await settings.get(name);
        },
        set: (name, value) => settings.set(name, value)
    });

    assert.equal(await upgradePasswordHash({ ...authData }, 'admin password', { logger, settings: during(() => tools.endAdminSessions()) }), true);
    const upgraded = await settings.get('authData');
    assert.ok(upgraded.passwordVersion > 1 && !pbkdf2.needsRehash(upgraded.password));

    await settings.set('authData', authData);
    const reset = during(() => settings.set('authData', { ...authData, password: 'another hash' }));
    assert.equal(await upgradePasswordHash({ ...authData }, 'admin password', { logger, settings: reset }), false);
    assert.equal((await settings.get('authData')).password, 'another hash');
});

test('admin: ending the sessions ends every kind, and nothing else changes', async () => {
    const { passwordVersion } = await settings.get('authData');
    const session = { passwordVersion, issuedAt: Date.now() };
    const single = { ...session, provider: 'oidc' };
    const isOver = async entry => isEndedSession(sessionVersionOf(await settings.getMulti('authData', 'adminSessionVersion')), entry);
    assert.deepEqual([await isOver(session), await isOver(single)], [false, false]);
    await tools.endAdminSessions();
    assert.deepEqual([await isOver(session), await isOver(single)], [true, true]);
    assert.deepEqual(await tools.getAdminStatus(), { passwordSet: true, user: 'admin', twoFactor: true, passkeys: 0 });

    // single sign-on as the only way in
    await settings.clear('authData');
    const sso = { provider: 'oidc', passwordVersion: 0, issuedAt: Date.now() };
    assert.equal(await isOver(sso), false);
    await tools.endAdminSessions();
    assert.equal(await isOver(sso), true);
    assert.equal(await settings.get('authData'), null, 'none is made up, which would lock an open instance');
    await settings.clear('adminSessionVersion');
});

test('admin: two-factor authentication is disabled and nothing else', async () => {
    const before = await settings.get('authData');
    await redis.sadd(key('webauthn:creds:admin'), 'key1');
    assert.deepEqual(await tools.disableTwoFactor(), { wasEnabled: true });
    assert.deepEqual(await tools.getAdminStatus(), { passwordSet: true, user: 'admin', twoFactor: false, passkeys: 1 });
    assert.deepEqual(await settings.get('authData'), before);
    assert.equal(await settings.get('totpSeed'), false);
    assert.deepEqual(await tools.disableTwoFactor(), { wasEnabled: false });
});

test('admin: a new password replaces the old one, two-factor authentication and the passkeys', async () => {
    await redis.sadd(key('webauthn:creds:admin'), 'key1');
    const { password, passwordHash, clearedPasskeys } = await tools.resetAdminPassword({ password: 'a new password' });
    assert.deepEqual([password, clearedPasskeys], ['a new password', 1]);
    assert.equal(await verifyAdminPassword(passwordHash, password, { error() {} }), true);
    assert.equal((await settings.get('authData')).password, passwordHash);
    assert.equal((await tools.getAdminStatus()).twoFactor, false);
    assert.equal((await tools.resetAdminPassword()).password.length, 32);
    await assert.rejects(tools.resetAdminPassword({ password: 'short' }), { code: 'InvalidPassword' });
});

test('access tokens are issued, listed and revoked', async () => {
    const { token, id } = await tools.issueToken({ redis, description: 'from the console', scopes: ['api'], account: 'imap1' });
    assert.equal((await tokenStore.get(token)).id, id);
    const { tokens } = await tools.listTokens({ query: 'from the console' });
    assert.deepEqual(
        tokens.map(entry => [entry.id, entry.account]),
        [[id, 'imap1']]
    );
    assert.equal(await tools.revokeToken({ id }), true);
    await assert.rejects(tokenStore.get(token), { code: 'UnknownToken' });
    await assert.rejects(tools.issueToken({ redis, scopes: ['api'], account: 'nobody' }), { code: 'AccountNotFound' });
});

test('license: no key, and one that is not valid', async () => {
    assert.equal((await tools.getLicense({ redis })).status, 'none');
    assert.equal(await tools.exportLicense(), null);
    await redis.hset(key('settings'), 'license', 'nonsense');
    const license = await tools.getLicense({ redis });
    assert.deepEqual([license.status, license.details], ['invalid', null]);
    await assert.rejects(tools.importLicense({ license: 'nonsense' }));
    await tools.removeLicense();
    assert.equal((await tools.getLicense({ redis })).status, 'none');
});

test('a gateway field that reads as text is still decoded', async () => {
    await redis.hset(key('gateway:gw1'), 'port', msgpack.encode(65));
    assert.equal((await readField('gateway:gw1', 'port')).value, 65);
});

// A user name or a setting may hold any text, and that of one account made the import ask for a secret
test('text that looks like a credential does not decide whether there is a secret', async () => {
    await flush(redis);
    const text = '$wd02$x';
    const add = (account, user, secret) =>
        new Account({
            redis,
            account,
            secret,
            logger: { info() {}, error() {}, warn() {} },
            call: async message => (message.cmd === 'runIndex' ? 1 : {})
        }).create({
            account,
            name: account,
            email: 'a@example.com',
            imap: { host: '127.0.0.1', port: 9, secure: false, auth: { user, pass: 'p' } }
        });
    await redis.hset(key('settings'), 'pageBrandName', JSON.stringify(text));
    await add('text', text, 'right');
    await add('other', 'g', 'right');
    assert.equal(await tools.checkSecret({ redis, secret: 'right' }), 'opens');
    assert.equal(await tools.checkSecret({ redis, secret: 'another' }), 'wrong');

    await flush(redis);
    await redis.hset(key('settings'), { pageBrandName: JSON.stringify(text), run: 1 });
    await writeInstanceRecord(redis, { version: '1.2.3', run: 1 });
    // a password of that shape is a password, too
    await redis.sadd(key('ia:accounts'), 'text');
    await redis.hset(key('iad:text'), { account: 'text', imap: JSON.stringify({ auth: { user: text, pass: '$wd02$a$b$c$d$e' } }) });
    assert.equal(await tools.checkSecret({ redis }), 'none');
});
