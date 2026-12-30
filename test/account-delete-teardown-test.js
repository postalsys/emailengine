'use strict';

// Account deletion removes what the provider keeps for the account before the account record goes.
// Regression: the record was unlinked first and the worker told afterwards, so OutlookClient.delete()
// found no stored subscription and had no token to delete one with, and a Gmail Pub/Sub watch was
// never stopped at all. Graph went on posting notifications for up to three days, Gmail for seven.

const test = require('node:test');
const assert = require('node:assert').strict;
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const pathlib = require('path');

const { redis } = require('../lib/db');
const { Account } = require('../lib/account');
const { getDateBuckets } = require('../lib/tools');
const { REDIS_PREFIX } = require('../lib/consts');
const { BaseClient } = require('../lib/email-client/base-client');
const { GmailClient } = require('../lib/email-client/gmail-client');
const { OutlookClient } = require('../lib/email-client/outlook-client');
const { createMockLogger } = require('./helpers/mock-logger');
const registerRedisTeardown = require('./helpers/redis-teardown');

registerRedisTeardown(test);

async function storeAccount() {
    const account = `delete-teardown-${crypto.randomBytes(6).toString('hex')}`;
    await redis.hmset(`${REDIS_PREFIX}iad:${account}`, {
        account,
        name: 'Delete test',
        email: 'user@example.com',
        imap: JSON.stringify({ host: 'imap.example.com', port: 993, secure: true, auth: { user: 'user@example.com', pass: 'x' } })
    });
    await redis.sadd(`${REDIS_PREFIX}ia:accounts`, account);
    return account;
}

test('account delete', async t => {
    await t.test('tears the provider side down while the record still exists, then deletes', async () => {
        const account = await storeAccount();
        const seen = [];
        const accountObject = new Account({
            account,
            redis,
            logger: createMockLogger(),
            timeout: 1000,
            call: async message => {
                seen.push({ cmd: message.cmd, recordExists: await redis.exists(`${REDIS_PREFIX}iad:${account}`) });
                return true;
            }
        });

        const result = await accountObject.delete();
        assert.deepStrictEqual(result, { account, deleted: true });
        assert.deepStrictEqual(seen, [
            { cmd: 'teardown', recordExists: 1 },
            { cmd: 'delete', recordExists: 0 }
        ]);
    });

    await t.test('a failed teardown does not stop the deletion', async () => {
        const account = await storeAccount();
        const logger = createMockLogger();
        const accountObject = new Account({
            account,
            redis,
            logger,
            timeout: 1000,
            call: async message => {
                if (message.cmd === 'teardown') {
                    const err = new Error('Request timed out');
                    err.code = 'Timeout';
                    throw err;
                }
                return true;
            }
        });

        assert.deepStrictEqual(await accountObject.delete(), { account, deleted: true });
        assert.strictEqual(await redis.exists(`${REDIS_PREFIX}iad:${account}`), 0);
        assert.ok(logger.entries.some(entry => entry.msg === 'Failed to release provider resources before account delete'));
    });

    await t.test('an account no worker holds is deleted without a warning', async () => {
        // what the main thread answers for an account no worker holds, see the teardown command in server.js
        const account = await storeAccount();
        const logger = createMockLogger();
        const accountObject = new Account({
            account,
            redis,
            logger,
            timeout: 1000,
            call: async message => message.cmd !== 'teardown'
        });

        assert.deepStrictEqual(await accountObject.delete(), { account, deleted: true });
        assert.ok(!logger.entries.some(entry => entry.level === 'warn'), JSON.stringify(logger.entries));
    });
});

test('releaseRemoteResources()', async t => {
    await t.test('nothing to release for IMAP accounts', async () => {
        assert.strictEqual(await Object.create(BaseClient.prototype).releaseRemoteResources(), false);
    });

    await t.test('Graph: deletes the stored subscription and forgets it', async () => {
        const requests = [];
        const hdels = [];
        const client = Object.assign(Object.create(OutlookClient.prototype), {
            account: 'a',
            logger: createMockLogger(),
            getAccountKey: () => 'iad:a',
            getStoredSubscription: async () => ({ id: 'sub-1' }),
            request: async (url, method) => requests.push([url, method]),
            redis: { hdel: async (...args) => hdels.push(args) }
        });

        assert.strictEqual(await client.releaseRemoteResources(), true);
        assert.deepStrictEqual(requests, [['/subscriptions/sub-1', 'DELETE']]);
        assert.deepStrictEqual(hdels, [['iad:a', 'outlookSubscription']]);
    });

    await t.test('Graph: no subscription, no request; a failed request is logged', async () => {
        const requests = [];
        const logger = createMockLogger();
        const client = Object.assign(Object.create(OutlookClient.prototype), {
            account: 'a',
            logger,
            getStoredSubscription: async () => ({}),
            request: async () => requests.push(1)
        });
        assert.strictEqual(await client.releaseRemoteResources(), false);
        assert.strictEqual(requests.length, 0);

        client.getStoredSubscription = async () => ({ id: 'sub-2' });
        client.request = async () => {
            throw new Error('401');
        };
        assert.strictEqual(await client.releaseRemoteResources(), false);
        assert.strictEqual(logger.entries[0].msg, 'Failed to delete MS Graph subscription');
    });

    function gmailClient(accountData, storedWatch = accountData.watchResponse ? JSON.stringify(accountData.watchResponse) : null) {
        const requests = [];
        const loads = [];
        const client = Object.assign(Object.create(GmailClient.prototype), {
            account: 'a',
            logger: createMockLogger(),
            accountObject: {
                // the real method and decoding, over a fake stored value
                getStoredField: Account.prototype.getStoredField,
                unserializeAccountData: Account.prototype.unserializeAccountData,
                logUnserializeFailure() {},
                getAccountKey: () => 'iad:a',
                redis: { hget: async (key, field) => (field === 'watchResponse' ? storedWatch : null) },
                loadAccountData: async () => {
                    loads.push(1);
                    return accountData;
                }
            },
            prepare: async () => {},
            request: async (url, method) => requests.push([url, method])
        });
        return { client, requests, loads };
    }

    await t.test('Gmail: stops an armed Pub/Sub watch', async () => {
        const { client, requests } = gmailClient({ _app: { pubSubApp: 'pubsub' }, watchResponse: { historyId: '1' } });
        assert.strictEqual(await client.releaseRemoteResources(), true);
        assert.strictEqual(requests.length, 1);
        assert.match(requests[0][0], /\/gmail\/v1\/users\/me\/stop$/);
        assert.strictEqual(requests[0][1], 'post');
    });

    await t.test('Gmail: no watch, nothing to stop', async () => {
        for (const accountData of [{}, { _app: { pubSubApp: 'pubsub' } }, { watchResponse: { historyId: '1' } }]) {
            const { client, requests } = gmailClient(accountData);
            assert.strictEqual(await client.releaseRemoteResources(), false);
            assert.strictEqual(requests.length, 0);
        }
    });

    await t.test('Gmail: an account without a stored watch is not loaded at all', async () => {
        for (const storedWatch of [null, 'null']) {
            const { client, requests, loads } = gmailClient({ _app: { pubSubApp: 'pubsub' } }, storedWatch);
            assert.strictEqual(await client.releaseRemoteResources(), false);
            assert.strictEqual(loads.length, 0, String(storedWatch));
            assert.strictEqual(requests.length, 0);
        }
    });
});

test('Account.getStoredField() decodes one field the way the full load does', async () => {
    const account = await storeAccount();
    const accountObject = new Account({ account, redis, logger: createMockLogger() });
    const key = `${REDIS_PREFIX}iad:${account}`;

    assert.strictEqual(await accountObject.getStoredField('watchResponse'), undefined, 'not stored');

    await accountObject.update({ watchResponse: { historyId: '42', expiration: '1' } });
    assert.deepStrictEqual(await accountObject.getStoredField('watchResponse'), { historyId: '42', expiration: '1' });
    assert.deepStrictEqual(await accountObject.getStoredField('watchResponse'), (await accountObject.loadAccountData(account)).watchResponse);

    // what clearing the watch leaves behind
    await accountObject.update({ watchResponse: null });
    assert.notStrictEqual(await redis.hget(key, 'watchResponse'), null, 'the field is still there');
    assert.strictEqual(await accountObject.getStoredField('watchResponse'), undefined);
});

// The exports of a deleted account used to stay for their whole retention window, still
// downloadable by an instance-wide credential, and an account registered again under the same id
// inherited them. Exports are found through a per-account index, which a startup backfill fills for
// the exports created before it existed.
test('account delete removes the account exports and their files, including exports made before the index', async () => {
    const { Export, generateExportId, getExportKey, getExportIndexKey, exportFilePath, backfillExportIndex } = require('../lib/export');
    const account = await storeAccount();
    const other = await storeAccount();
    const accountObject = new Account({ account, redis, logger: createMockLogger(), timeout: 1000, call: async () => true });

    const indexedId = generateExportId();
    const legacyId = generateExportId();
    const otherId = generateExportId();
    const dir = await fs.promises.mkdtemp(pathlib.join(os.tmpdir(), 'ee-export-'));
    const filePath = exportFilePath(indexedId, { filePath: pathlib.join(dir, 'placeholder') });
    await fs.promises.writeFile(filePath, 'archive of the deleted account');
    const record = (exportId, owner, extra) => Object.assign({ exportId, account: owner, status: 'completed', created: Date.now() }, extra);

    await redis.hmset(getExportKey(account, indexedId), record(indexedId, account, { filePath }));
    await redis.sadd(getExportIndexKey(account), indexedId);
    // made before the index existed: only the backfill knows about it
    await redis.hmset(getExportKey(account, legacyId), record(legacyId, account));
    await redis.expire(getExportKey(account, legacyId), 3600);
    await redis.hmset(getExportKey(other, otherId), record(otherId, other));
    await redis.sadd(getExportIndexKey(other), otherId);

    const { REDIS_PREFIX: prefix } = require('../lib/consts');
    try {
        await redis.del(`${prefix}migration:exportIndex`);
        assert.ok((await backfillExportIndex()) >= 1);
        assert.equal(await redis.sismember(getExportIndexKey(account), legacyId), 1, 'the backfill indexes an export made before the index');
        assert.equal(await backfillExportIndex(), 0, 'and runs once');

        assert.deepStrictEqual(await accountObject.delete(), { account, deleted: true });

        for (const exportId of [indexedId, legacyId]) {
            assert.strictEqual(await redis.exists(getExportKey(account, exportId)), 0, 'the export record is gone');
        }
        assert.strictEqual(fs.existsSync(filePath), false, 'and so is its file');
        assert.strictEqual(await redis.exists(getExportIndexKey(account)), 0, 'and the index');
        assert.deepStrictEqual((await Export.list(account)).exports, [], 'an account registered again under the id inherits nothing');
        assert.strictEqual(await redis.exists(getExportKey(other, otherId)), 1, 'another account keeps its exports');
        assert.deepStrictEqual(
            (await Export.list(other)).exports.map(entry => entry.exportId),
            [otherId]
        );
    } finally {
        await fs.promises.rm(dir, { recursive: true, force: true });
        await redis.del(getExportKey(other, otherId), getExportIndexKey(other), `${REDIS_PREFIX}iad:${other}`);
        await redis.srem(`${REDIS_PREFIX}ia:accounts`, other);
    }
});

test('account delete removes the calendar, contacts and task index', async t => {
    const { PimIndex } = require('../lib/pim/index-store');
    const seed = async account => {
        const index = new PimIndex(redis, account);
        for (const feature of ['calendar', 'contacts', 'tasks']) {
            await index.setCollections(feature, [{ id: 'c1', name: 'Private' }]);
            await index.putItems(feature, 'c1', [['i1', { v: '1', name: 'Private' }]]);
            await index.setState(feature, 'c1', { cursor: 'x' });
            await index.setStatus(feature, { state: 'synced' });
        }
        await redis.hset(`${REDIS_PREFIX}iam:${account}:pim:dav`, 'caldav', '{}');
    };
    const pimKeys = async account =>
        (await redis.keys(`${REDIS_PREFIX}iam:${account}:pim:*`)).filter(key => !key.startsWith(`${REDIS_PREFIX}iam:${account}:pim:pim:`)).length;
    const object = account =>
        new Account({ account, redis, logger: createMockLogger(), timeout: 1000, call: async m => (m.cmd === 'license' ? { active: true, details: {} } : 1) });

    await t.test('and leaves an account whose id continues with a colon alone', async () => {
        const account = await storeAccount();
        await seed(account);
        await seed(`${account}:pim`);
        await object(account).delete();
        assert.strictEqual(await pimKeys(account), 0);
        assert.strictEqual(await pimKeys(`${account}:pim`), 9);
    });

    await t.test('and an id registered anew starts without one', async () => {
        const account = `anew-${crypto.randomBytes(6).toString('hex')}`;
        await seed(account);
        await object(account).create({
            account,
            name: 'n',
            email: 'user@example.com',
            imap: { host: 'imap.example.com', port: 993, secure: true, auth: { user: 'u', pass: 'x' } }
        });
        assert.strictEqual(await pimKeys(account), 0);
    });
});

test('account delete removes the remembered answers to its submissions', async () => {
    const account = await storeAccount();
    const bucket = `${REDIS_PREFIX}idempotency:bucket:${getDateBuckets(24 * 3600).bucketKeys[0]}`;
    const field = (id, key) => `${encodeURIComponent(`mq/${id}`)}/${key}`;
    const others = [field(`${account}2`, 'k1'), field(`${account}/x`, 'k1')];
    for (const name of [field(account, 'k1'), field(account, 'a/b*c'), ...others]) {
        await redis.hset(bucket, name, '{}');
    }
    try {
        const call = async message => (message.cmd === 'license' ? { active: true, details: {} } : 1);
        await new Account({ account, redis, logger: createMockLogger(), timeout: 1000, call }).delete();
        const left = (await redis.hkeys(bucket)).filter(name => name.includes(account));
        assert.deepEqual(left.sort(), [...others].sort());
    } finally {
        await redis.hdel(bucket, ...others);
    }
});
