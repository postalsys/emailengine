'use strict';

// A job of an export that was cancelled can run again: BullMQ re-runs a job whose worker died. The
// cancellation has to win, and the run must not bring the record back.

const test = require('node:test');
const assert = require('node:assert').strict;

process.env.EENGINE_REDIS_PREFIX = 'test_export_cancelled_rerun';

const { redis } = require('../lib/db');
const { Export, generateExportId, getExportKey } = require('../lib/export');
const registerRedisTeardown = require('./helpers/redis-teardown');

const ACCOUNT = `export-rerun-${process.pid}`;
const keys = [];
registerRedisTeardown(redis, () => redis.del(...keys));

async function seed(status) {
    const exportId = generateExportId();
    const key = getExportKey(ACCOUNT, exportId);
    keys.push(key);
    await redis.hset(key, { exportId, account: ACCOUNT, status });
    return { exportId, key };
}

test('a re-run does not start a cancelled export', async () => {
    const { exportId, key } = await seed('cancelled');
    await assert.rejects(Export.startProcessing(ACCOUNT, exportId), { code: 'ExportCancelled' });
    assert.equal(await redis.hget(key, 'status'), 'cancelled');
});

test('a queued and an interrupted export still start', async () => {
    for (const status of ['queued', 'processing']) {
        const { exportId, key } = await seed(status);
        await Export.startProcessing(ACCOUNT, exportId);
        assert.equal(await redis.hget(key, 'status'), 'processing');
    }
});

test('completing a cancelled export removes it', async () => {
    const { exportId, key } = await seed('cancelled');
    await Export.complete(ACCOUNT, exportId);
    assert.equal(await redis.exists(key), 0);
});
