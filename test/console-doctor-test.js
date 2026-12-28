'use strict';

// lib/console/doctor: a healthy instance reports nothing, every planted problem is found, a preview
// writes nothing and lists what the repair then changes, and a repair touches nothing else - not even
// a planted problem that went away between the two.

const { isolate, flush, dump, changedKeys, seed, encryptWd01 } = require('./helpers/console-instance');
isolate('doctor');

const test = require('node:test');
const assert = require('node:assert').strict;
const { createHash } = require('node:crypto');

const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const { listChecks, runDoctor, previewRepair, applyRepair, listLeftovers } = require('../lib/console');
const { REPAIRS } = require('../lib/console/doctor/repairs');
const { keyAccounts } = require('../lib/console/doctor/keyspace');
const { decrypt, encrypt, isCurrentScheme } = require('../lib/encrypt');
const { REDIS_PREFIX } = require('../lib/consts');
const msgpack = require('../lib/msgpack');

registerRedisTeardown(redis, () => flush(redis));

const secret = process.env.EENGINE_SECRET;
const key = name => `${REDIS_PREFIX}${name}`;
const hash = value => createHash('sha256').update(value).digest('hex');

let instance;
test.beforeEach(async () => {
    await flush(redis);
    instance = await seed();
});

const check = async id => (await runDoctor({ redis, secret, checks: [id] })).results[0];

/**
 * Checks, previews and repairs one planted problem
 * @param {string} id - Check id
 * @param {number} found
 * @param {string[]} changed - The keys the repair may change, and has to
 */
async function repairs(id, found, changed) {
    const result = await check(id);
    assert.deepEqual([result.status, result.found, result.repairable], ['fix', found, found], JSON.stringify(result.details));
    const before = await dump(redis);
    const preview = await previewRepair({ redis, secret, id });
    assert.equal(preview.total, found);
    assert.equal(preview.truncated, false);
    assert.deepEqual(changedKeys(before, await dump(redis)), [], 'a preview writes nothing');
    const repaired = await applyRepair({ redis, secret, preview });
    assert.deepEqual([repaired.applied, repaired.skipped, repaired.failures], [found, 0, []]);
    assert.deepEqual(changedKeys(before, await dump(redis)), changed.map(key).sort());
    assert.deepEqual([(await check(id)).status, (await previewRepair({ redis, secret, id })).total], ['ok', 0]);
}

async function reports(id, status, found, text) {
    const result = await check(id);
    assert.deepEqual([result.status, result.found, result.repairable], [status, found, 0], JSON.stringify(result.details));
    assert.match(result.details[0].text, text);
    assert.ok(result.advice);
}

test('a healthy instance has nothing to report, and is only read', async () => {
    const before = await dump(redis);
    const { results } = await runDoctor({ redis, secret });
    assert.deepEqual(changedKeys(before, await dump(redis)), []);
    assert.deepEqual(
        results.filter(({ id }) => id !== 'redis').map(({ id, status, found }) => [id, status, found]),
        listChecks()
            .filter(({ id }) => id !== 'redis')
            .map(({ id }) => [id, 'ok', 0])
    );
});

test('an unknown check is refused, and so is a repair of one without a repair', async () => {
    await assert.rejects(runDoctor({ redis, checks: ['nope'] }), { code: 'UnknownCheck' });
    await assert.rejects(previewRepair({ redis, id: 'credentials' }), { code: 'NoRepair' });
    await assert.rejects(applyRepair({ redis, preview: null }), { code: 'InvalidPreview' });
});

test('listed accounts without a record', async () => {
    await redis.sadd(key('ia:accounts'), 'ghost');
    await redis.zadd(key('ia:created'), 5, 'ghost');
    await repairs('account-records', 1, ['ia:accounts', 'ia:created']);
    await redis.sadd(key('ia:accounts'), 'partial');
    await redis.hset(key('iad:partial'), 'name', 'x');
    await reports('account-records', 'error', 1, /"partial" is incomplete/);
});

test('account records missing from the list', async () => {
    await redis.srem(key('ia:accounts'), 'tenant:x');
    await repairs('account-index', 1, ['ia:accounts']);
});

test('keys of deleted accounts', async t => {
    const plant = async () => {
        await redis.hset(key('ial:dead'), 'INBOX', 'x');
        await redis.hset(key('iam:dead:h:abc'), 'a', 'b');
        await redis.hset(key('iam:dead:pim:c:calendar'), 'a', 'b');
        await redis.hset(key('iad:dead'), 'stats:count:events:messageNew', '1');
        await redis.zadd(key('iap:dead:r'), 1, 'a');
        await redis.hset(key('tpl:dead:c'), 'x', 'y');
        // the id of an existing account and a colon: another account's key all the same
        await redis.zadd(key('iam:imap1:gone:l:zz'), 1, 'a');
        await redis.zadd(key('ia:created'), 5, 'dead');
    };
    const planted = ['ial:dead', 'iam:dead:h:abc', 'iam:dead:pim:c:calendar', 'iad:dead', 'iap:dead:r', 'tpl:dead:c', 'iam:imap1:gone:l:zz', 'ia:created'];

    await t.test('are deleted, and no others', async () => {
        await plant();
        await repairs('account-leftovers', 8, planted);
    });

    await t.test('are listed by account, and one account in full', async () => {
        await plant();
        const { accounts, keys, total } = await listLeftovers({ redis });
        assert.deepEqual(
            accounts.sort((a, b) => a.keys - b.keys),
            [
                { account: 'imap1:gone', keys: 1 },
                { account: 'dead', keys: 7 }
            ]
        );
        assert.deepEqual([keys, total], [[], 8]);
        const one = await listLeftovers({ redis, account: 'imap1:gone' });
        assert.deepEqual(one.keys, [key('iam:imap1:gone:l:zz')]);
        assert.equal((await listLeftovers({ redis, limit: 1 })).truncated, true);
    });

    await t.test('are kept when the account came back meanwhile', async () => {
        await plant();
        const preview = await previewRepair({ redis, secret, id: 'account-leftovers' });
        await redis.multi().hset(key('iad:dead'), 'account', 'dead').sadd(key('ia:accounts'), 'dead').exec();
        const before = await dump(redis);
        const result = await applyRepair({ redis, secret, preview });
        assert.deepEqual([result.applied, result.skipped], [1, 7]);
        assert.deepEqual(changedKeys(before, await dump(redis)), [key('iam:imap1:gone:l:zz')]);
    });

    await t.test('are previewed up to a limit, and what is past it is left for the next', async () => {
        await plant();
        const preview = await previewRepair({ redis, secret, id: 'account-leftovers', limit: 3 });
        assert.deepEqual([preview.items.length, preview.total, preview.truncated], [3, 8, true]);
    });

    await t.test('an item naming a key that is not an account key deletes nothing', async () => {
        assert.equal(await REPAIRS.deleteKey({ redis }, { key: key('settings') }), false);
        assert.equal(await REPAIRS.removeMember({ redis }, { key: key('settings'), member: 'serviceUrl' }), false);
        assert.equal(await redis.hexists(key('settings'), 'serviceUrl'), 1);
    });
});

test('a key that can be read as the key of two accounts names both', () => {
    assert.deepEqual(keyAccounts(key('iam:a:g')), ['a']);
    assert.deepEqual(keyAccounts(key('iam:a:h:g')), ['a', 'a:h']);
    assert.deepEqual(keyAccounts(key('iap:a:r')), ['a', 'a:r']);
    assert.deepEqual(keyAccounts(key('iam:a:unknown')), []);
    assert.deepEqual(keyAccounts(key('tpl::c')), [], 'the shared templates belong to no account');
    assert.deepEqual(keyAccounts(key('settings')), []);
});

test('credentials that can not be read', async () => {
    await redis.hset(key('gateway:gw1'), 'pass', encrypt('x', 'another secret'));
    await reports('credentials', 'error', 1, /gw1: "pass": the secret does not decrypt it/);
    await redis.hset(key('iad:imap1'), 'imap', '{broken');
    assert.equal((await check('credentials')).found, 2);
    const { results } = await runDoctor({ redis, secret: undefined, checks: ['credentials'] });
    assert.ok(results[0].found > 10, 'without the secret nothing can be read');
    assert.match(results[0].details[0].text, /no secret is set/);
});

test('values in the old encryption format', async () => {
    const smtp = JSON.parse(await redis.hget(key('iad:imap1'), 'smtp'));
    smtp.auth.pass = encryptWd01('smtp-pass', secret);
    await redis.hset(key('iad:imap1'), 'smtp', JSON.stringify(smtp));
    await redis.hset(key('settings'), 'smtpServerPassword', encryptWd01('"smtp-secret"', secret));
    await redis.hset(key('settings'), 'proxyUrl', '"socks5://a:b@example.com"');
    await repairs('old-encryption', 2, ['iad:imap1', 'settings']);
    const { pass } = JSON.parse(await redis.hget(key('iad:imap1'), 'smtp')).auth;
    assert.ok(isCurrentScheme(pass));
    assert.equal(decrypt(pass, secret), 'smtp-pass');
    // reported on its own, and not changed by a repair that says nothing about it
    assert.equal(await redis.hget(key('settings'), 'proxyUrl'), '"socks5://a:b@example.com"');
    await reports('cleartext-credentials', 'warn', 1, /proxyUrl/);
});

test('accounts whose OAuth2 app or delegate is gone', async () => {
    await redis.srem(key('oapp:i'), instance.apps.other);
    await reports('account-apps', 'error', 1, /"other1" uses the OAuth2 app/);
    await redis.sadd(key('oapp:i'), instance.apps.other);
    await redis.hset(key('iad:shared1'), 'oauth2', JSON.stringify({ auth: { delegatedUser: 'x', delegatedAccount: 'nobody' } }));
    await reports('account-apps', 'error', 1, /"shared1" signs in through the account "nobody"/);
});

test('the account lists of the OAuth2 apps', async () => {
    const { gmail } = instance.apps;
    await redis.srem(key(`oapp:a:${gmail}`), 'gmail1');
    await redis.sadd(key(`oapp:a:${gmail}`), 'imap1', 'nobody');
    await redis.hset(key(`oapp:h:${gmail}`), 'g1@example.com', 'imap1', 'old@example.com', 'gmail1');
    await repairs('oauth2-index', 6, [`oapp:a:${gmail}`, `oapp:h:${gmail}`]);
    assert.deepEqual(await redis.smembers(key(`oapp:a:${gmail}`)), ['gmail1']);
    assert.deepEqual(await redis.hgetall(key(`oapp:h:${gmail}`)), { 'g1@example.com': 'gmail1' });
});

test('an account that changed its app after the preview is not listed under the old one', async () => {
    const { gmail } = instance.apps;
    await redis.srem(key(`oapp:a:${gmail}`), 'gmail1');
    const preview = await previewRepair({ redis, secret, id: 'oauth2-index' });
    assert.equal(preview.total, 1);
    await redis.hset(key('iad:gmail1'), 'oauth2', JSON.stringify({ provider: 'another', auth: {} }));
    assert.equal((await applyRepair({ redis, secret, preview })).skipped, 1);
    assert.equal(await redis.sismember(key(`oapp:a:${gmail}`), 'gmail1'), 0);
});

test('two accounts with one login leave the entry with its holder', async () => {
    const { gmail } = instance.apps;
    await redis.hset(key('iad:imap1'), 'oauth2', JSON.stringify({ provider: gmail, auth: { user: 'g1@example.com' } }));
    await redis.sadd(key(`oapp:a:${gmail}`), 'imap1');
    assert.equal((await check('oauth2-index')).status, 'ok');
});

test('webhook routes', async () => {
    const { route, bound } = instance.routes;
    await redis.srem(key('wh:a:imap1'), bound);
    await redis.sadd(key('wh:a:dead'), bound);
    await redis.sadd(key('wh:i'), 'norecord');
    await repairs('webhook-index', 3, ['wh:a:imap1', 'wh:a:dead', 'wh:i']);

    await redis.hset(key('wh:c'), `${route}:meta`, Buffer.from([0xc1]));
    await reports('webhook-routes', 'error', 1, new RegExp(`${route} can not be read`));
    await redis.srem(key('wh:i'), route);
    await redis.hset(key('wh:c'), `${bound}:meta`, msgpack.encode({ id: bound, account: 'dead' }));
    await reports('webhook-routes', 'warn', 1, /belongs to the account "dead"/);
});

test('access tokens', async () => {
    await redis.hset(key('tokens'), hash('listed nowhere'), msgpack.encode({ scopes: ['*'] }));
    await redis.sadd(key('iat:imap1'), hash('listed nowhere'));
    await redis.sadd(key('iat'), hash('gone'));
    await redis.hset(key('tokens:access'), hash('also gone'), msgpack.encode({}));
    await repairs('token-index', 4, ['iat', 'iat:imap1', 'tokens:access']);

    await redis.hset(key('tokens'), hash('of nobody'), msgpack.encode({ account: 'dead' }));
    await redis.sadd(key('iat:dead'), hash('of nobody'));
    await reports('access-tokens', 'warn', 1, /belongs to the account "dead"/);
    assert.equal((await check('token-index')).status, 'ok');
    await redis.hset(key('tokens'), hash('of nobody'), Buffer.from([0xc1]));
    await reports('access-tokens', 'error', 1, /can not be read/);
    assert.equal((await check('token-index')).status, 'ok', 'nothing can be said about the list of an unreadable token');
});

test('the Redis configuration', async () => {
    const answering = text => new Proxy(redis, { get: (target, name) => (name === 'info' ? async () => text : Reflect.get(target, name, target)) });
    const status = async text => (await runDoctor({ redis: answering(text), secret, checks: ['redis'] })).results[0].status;
    assert.equal(await status('maxmemory_policy:noeviction\r\n'), 'ok');
    assert.equal(await status('maxmemory_policy:allkeys-lru\r\nmaxmemory:0\r\n'), 'warn');
    assert.equal(await status('maxmemory_policy:allkeys-lru\r\nmaxmemory:100\r\n'), 'error');
});

test('paused accounts are mentioned, and are no problem', async () => {
    await redis.hset(key('ia:hold'), 'imap1', JSON.stringify({ since: 1, reason: 'import' }));
    const result = await check('paused-accounts');
    assert.deepEqual([result.status, result.found], ['ok', 1]);
    assert.match(result.details[0].text, /"imap1" is paused \(since 1970-01-01T00:00:00.001Z, reason: import\)/);
});

test('the doctor reports its progress and can be stopped', async () => {
    const steps = new Set();
    await runDoctor({ redis, secret, onProgress: ({ step }) => steps.add(step) });
    assert.deepEqual([...steps], ['accounts', 'keys', 'tokens', 'credentials']);
    const controller = new AbortController();
    controller.abort();
    await assert.rejects(runDoctor({ redis, secret, signal: controller.signal }), { code: 'Aborted' });
});
