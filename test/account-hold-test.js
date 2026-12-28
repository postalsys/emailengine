'use strict';

// The stored hold of accounts: lib/account-hold.js, the main thread's side of it in
// lib/account-hold-follower.js, and the paths that reach a mailbox without the main thread.

const { isolate, flush, seed, call } = require('./helpers/console-instance');
isolate('hold');

const test = require('node:test');
const assert = require('node:assert').strict;

const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const { Account } = require('../lib/account');
const hold = require('../lib/account-hold');
const { AccountHoldFollower } = require('../lib/account-hold-follower');
const { REVOCATION_CHANNEL } = require('../lib/revocation-events');
const { REDIS_PREFIX } = require('../lib/consts');

let follower;
registerRedisTeardown(redis, async () => {
    if (follower && follower.subscriber) {
        follower.subscriber.disconnect();
    }
    await flush(redis);
});

const stateOf = account => redis.hget(`${REDIS_PREFIX}iad:${account}`, 'state');
const silent = { info() {}, warn() {}, error() {} };

function createFollower(overrides = {}) {
    const events = [];
    const instance = new AccountHoldFollower({
        redis,
        logger: silent,
        getRunIndex: () => 7,
        disconnect: async account => events.push(['disconnect', account]) > 0,
        connect: async accounts => events.push(['connect', ...accounts]),
        stateChanged: (account, state) => events.push(['state', account, state]),
        ...overrides
    });
    return { instance, events };
}

test.beforeEach(async () => {
    await flush(redis);
    await seed();
});

test('accounts are held and released, whatever their type', async () => {
    const accounts = ['imap1', 'gmail1', 'other1'];
    const held = await hold.holdAccounts(redis, [...accounts, 'nobody'], { reason: 'test' });
    assert.deepEqual(held, { held: accounts, missing: ['nobody'], applied: false });
    for (const account of accounts) {
        assert.equal(await stateOf(account), 'paused');
        assert.equal(await hold.isAccountHeld(redis, account), true);
    }
    const list = await hold.listHeldAccounts(redis);
    assert.deepEqual(list.map(entry => entry.account).sort(), accounts.slice().sort());
    assert.ok(list.every(entry => entry.reason === 'test' && entry.since > Date.now() - 60000));

    assert.deepEqual(await hold.releaseAccounts(redis, ['imap1', 'shared1']), { released: ['imap1'], notHeld: ['shared1'], applied: false });
    assert.equal(await stateOf('imap1'), 'init');
    assert.deepEqual((await hold.releaseAllAccounts(redis)).released.sort(), ['gmail1', 'other1']);
    assert.equal(await hold.countHeldAccounts(redis), 0);
});

test('an unreadable hold still holds', async () => {
    await redis.hset(hold.HOLD_KEY, 'imap1', 'not json');
    assert.deepEqual(await hold.listHeldAccounts(redis), [{ account: 'imap1', since: null, reason: null }]);
    assert.equal((await hold.pausedRefusal(redis, 'imap1')).code, 'AccountPaused');
});

test('deleting an account clears its hold', async () => {
    await hold.holdAccounts(redis, ['imap1']);
    await new Account({ redis, account: 'imap1', secret: process.env.EENGINE_SECRET, call }).delete();
    assert.equal(await hold.isAccountHeld(redis, 'imap1'), false);
});

test('a paused account gets no live credential', async () => {
    const account = new Account({ redis, account: 'gmail1', call });
    await account.assertNotHeld();
    await hold.holdAccounts(redis, ['gmail1']);
    await assert.rejects(account.assertNotHeld(), err => err.output.statusCode === 503 && err.output.payload.code === 'AccountPaused');
});

test('a request to a paused account is told that it is paused', async () => {
    const load = () => new Account({ redis, account: 'imap1', secret: process.env.EENGINE_SECRET, call }).loadAccountData('imap1', true);
    const refusal = code => err => err.output.statusCode === 503 && err.output.payload.code === code;
    await hold.holdAccounts(redis, ['imap1']);
    await assert.rejects(load(), refusal('AccountPaused'));
    await hold.releaseAccounts(redis, ['imap1']);
    await assert.rejects(load(), refusal('NotYetConnected'));

    // The pause button of the admin UI stores the state only, and the command line can not start such an account
    await redis.hset(`${REDIS_PREFIX}iad:imap1`, 'state', 'paused');
    await assert.rejects(load(), refusal('NoAvailable'));
});

test('the main thread disconnects what is held and connects what is released', async () => {
    const { instance, events } = createFollower();
    await hold.holdAccounts(redis, ['imap1']);
    await instance.sync();
    assert.equal(instance.has('imap1'), true);
    assert.equal(instance.refusal('imap1').code, 'AccountPaused');
    assert.equal(instance.refusal('gmail1'), null);
    assert.deepEqual(events.splice(0), [
        ['disconnect', 'imap1'],
        ['state', 'imap1', 'paused']
    ]);
    assert.equal(await redis.hget(`${REDIS_PREFIX}iad:imap1`, 'runIndex'), '7', 'so listings do not take the state for one of an earlier run');

    await instance.sync();
    assert.deepEqual(events, [], 'nothing changed, nothing done');

    await hold.releaseAllAccounts(redis);
    await instance.sync();
    assert.deepEqual(events, [['connect', 'imap1']]);
    assert.equal(instance.has('imap1'), false);
});

test('open sessions are checked again when an account is paused', async () => {
    const listener = redis.duplicate();
    const announced = new Promise(resolve => listener.on('message', (channel, message) => resolve(JSON.parse(message))));
    await listener.subscribe(REVOCATION_CHANNEL);
    const { instance } = createFollower();
    await hold.holdAccounts(redis, ['imap1']);
    await instance.sync();
    assert.equal((await announced).type, 'hold');
    listener.disconnect();
});

test('the main thread tries again when a worker does not let go of an account', async () => {
    let answer = false;
    const { instance } = createFollower({ disconnect: async () => answer });
    await hold.holdAccounts(redis, ['imap1']);
    await instance.sync();
    assert.equal(instance.has('imap1'), false);
    answer = true;
    await instance.sync();
    assert.equal(instance.has('imap1'), true);
});

test('the main thread forgets a deleted account, so one added under its id connects', async () => {
    const { instance } = createFollower();
    await hold.holdAccounts(redis, ['imap1']);
    await instance.sync();
    instance.forget('imap1');
    assert.equal(instance.has('imap1'), false);
});

test('the main thread goes on after a failed read', async () => {
    const { instance } = createFollower({ redis: { hkeys: async () => Promise.reject(new Error('down')) } });
    await assert.rejects(instance.sync(), /down/);
    instance.redis = redis;
    await instance.sync();
});

test('the main thread hears of changes made by another process, which also learns that it runs', async () => {
    assert.equal(await hold.isServerListening(redis), false);
    const paused = Promise.withResolvers();
    const connected = Promise.withResolvers();
    follower = createFollower({ stateChanged: paused.resolve, connect: async accounts => connected.resolve(accounts) }).instance;
    await follower.start();
    assert.equal(await hold.isServerListening(redis), true);
    assert.equal((await hold.holdAccounts(redis, ['imap1'])).applied, true);
    await paused.promise;
    assert.equal(follower.has('imap1'), true);
    assert.equal((await hold.releaseAccounts(redis, ['imap1'])).applied, true);
    assert.deepEqual(await connected.promise, ['imap1']);
});

test('the channel names the database, which pub/sub does not separate', () => {
    assert.notEqual(hold.holdChannel({ options: { db: 1 } }), hold.holdChannel({ options: { db: 2 } }));
});
