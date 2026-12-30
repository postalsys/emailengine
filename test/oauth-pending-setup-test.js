'use strict';

// lib/oauth-pending-setup.js: a pending OAuth2 setup can be claimed once, and handing the user back to
// the provider for another try keeps the time limit of the setup it continues.

const test = require('node:test');
const assert = require('node:assert').strict;
const crypto = require('node:crypto');

const { redis } = require('../lib/db');
const { REDIS_PREFIX, MAX_FORM_TTL } = require('../lib/consts');
const { claimFormNonce, formNonceKey } = require('../lib/tools');
const { claimPendingSetup, storeRetrySetup } = require('../lib/oauth-pending-setup');
const registerRedisTeardown = require('./helpers/redis-teardown');

registerRedisTeardown(redis);

const newState = () => `account:add:${crypto.randomBytes(16).toString('base64url')}`;

test('a setup is claimed once', async () => {
    const state = newState();
    await redis.set(`${REDIS_PREFIX}${state}`, '{"account":"a"}', 'EX', 100);
    const { accountData, deadline } = await claimPendingSetup(redis, state);
    assert.equal(accountData, '{"account":"a"}');
    assert.ok(deadline > Date.now() + 95000 && deadline <= Date.now() + 100000);
    assert.equal((await claimPendingSetup(redis, state)).accountData, null);
});

test('a retry gets the time that was left, however often it is repeated', async () => {
    let state = newState();
    await redis.set(`${REDIS_PREFIX}${state}`, '{}', 'EX', 100);
    const first = await claimPendingSetup(redis, state);
    let { deadline } = first;
    for (let i = 0; i < 3; i++) {
        state = newState();
        assert.equal(await storeRetrySetup(redis, state, { try: i }, deadline), true);
        const claimed = await claimPendingSetup(redis, state);
        assert.deepEqual(JSON.parse(claimed.accountData), { try: i });
        assert.ok(claimed.deadline <= first.deadline + 50, 'never later than the first one, give or take the round trips');
        deadline = claimed.deadline;
    }
});

test('a retry after the deadline is not stored', async () => {
    const state = newState();
    assert.equal(await storeRetrySetup(redis, state, {}, Date.now()), false);
    // a setup that is gone, or one stored without a limit, has no time left either
    const { deadline } = await claimPendingSetup(redis, state);
    assert.equal(await storeRetrySetup(redis, state, {}, deadline), false);
    assert.equal(await redis.exists(`${REDIS_PREFIX}${state}`), 0);
});

test('the record of a used link outlives every setup it started', async t => {
    const nonce = crypto.randomBytes(16).toString('base64url');
    t.after(() => redis.del(formNonceKey(nonce)));
    assert.equal(await claimFormNonce(redis, nonce, Date.now()), true);
    assert.ok((await redis.pttl(formNonceKey(nonce))) > MAX_FORM_TTL * 1.9);
    assert.equal(await claimFormNonce(redis, nonce, Date.now()), false);
});
