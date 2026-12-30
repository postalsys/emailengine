'use strict';

// A sync round that is waiting for the provider while its account is deleted stores and reports
// nothing. Regression: close() only cleared the timers, so the round wrote the index again after
// the deletion, and its webhooks went to whoever had the account id by then.

const test = require('node:test');
const assert = require('node:assert').strict;
const crypto = require('crypto');

const { redis } = require('../lib/db');
const { Account } = require('../lib/account');
const { PimService } = require('../lib/pim/service');
const { REDIS_PREFIX } = require('../lib/consts');
const { createMockLogger } = require('./helpers/mock-logger');
const registerRedisTeardown = require('./helpers/redis-teardown');

registerRedisTeardown(redis);

async function setup() {
    const account = `round-cancel-${crypto.randomBytes(6).toString('hex')}`;
    const events = [];
    const waiting = {};
    let service;
    const accountObject = new Account({
        account,
        redis,
        logger: createMockLogger(),
        timeout: 1000,
        call: async message => {
            if (message.cmd === 'delete') {
                service.close();
            }
            return true;
        }
    });
    await redis.hmset(`${REDIS_PREFIX}iad:${account}`, {
        account,
        email: 'user@example.com',
        contactSync: 'true',
        imap: JSON.stringify({ host: 'imap.example.com', port: 993, secure: true, auth: { user: 'user@example.com', pass: 'x' } })
    });
    await redis.sadd(`${REDIS_PREFIX}ia:accounts`, account);

    service = new PimService({ account, redis, logger: createMockLogger(), accountObject, notify: async (mailbox, event) => events.push(event) });
    service.access = async () => 'write';
    service.schedule = () => {};
    let version = 0;
    const step = async (name, result) => {
        if (waiting.at === name) {
            waiting.reached();
            await waiting.released;
        }
        return result;
    };
    service.backendInstance = {
        listAddressBooks: () =>
            step(
                'list',
                ['one', 'two'].map(id => ({ id, name: `Book ${id}` }))
            ),
        contactChanges: id => step(`changes ${id}`, { changes: [{ id: `c-${id}`, etag: String(++version), name: { full: 'Private Person' } }], cursor: 'x' })
    };
    const holdAt = name => {
        waiting.at = name;
        waiting.released = new Promise(resolve => (waiting.release = resolve));
        return new Promise(resolve => (waiting.reached = resolve));
    };
    const pimKeys = () => redis.keys(`${REDIS_PREFIX}iam:${account}:pim*`);
    return { account, accountObject, service, events, holdAt, waiting, pimKeys };
}

test('a sync round cancelled by the account deletion', async t => {
    for (const at of ['list', 'changes one', 'changes two']) {
        await t.test(`held at "${at}"`, async () => {
            const ctx = await setup();
            // a finished round, so that the next one is not silent
            await ctx.service.runRound('contacts');
            assert.deepStrictEqual(ctx.events, []);

            const reached = ctx.holdAt(at);
            const round = ctx.service.runRound('contacts');
            await reached;
            const before = ctx.events.length;
            assert.strictEqual((await ctx.accountObject.delete()).deleted, true);
            await redis.del(...(await ctx.pimKeys()), 'unused');

            ctx.waiting.release();
            await round;
            assert.deepStrictEqual(await ctx.pimKeys(), []);
            assert.strictEqual(ctx.events.length, before);
        });
    }

    await t.test('a round that is not cancelled still stores and reports', async () => {
        const ctx = await setup();
        await ctx.service.runRound('contacts');
        await ctx.service.runRound('contacts');
        assert.deepStrictEqual(ctx.events, ['contactUpdated', 'contactUpdated']);
        assert.strictEqual((await ctx.pimKeys()).length, 5);
        await ctx.accountObject.delete();
    });
});
