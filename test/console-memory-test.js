'use strict';

// What fills Redis and what of it can be cleared (lib/console/memory.js), and the command on top of
// it. The clearing is checked key by key: only what belongs to the group may be gone afterwards.

const { isolate, seed, flush, dump, changedKeys } = require('./helpers/console-instance');
isolate('console-memory');

const { test, before, beforeEach } = require('node:test');
const assert = require('node:assert').strict;

require('../lib/logger').level = 'silent';

const msgpack = require('../lib/msgpack');
const { redis, notifyQueue, submitQueue, exportQueue } = require('../lib/db');
const outbox = require('../lib/outbox');
const { REDIS_PREFIX } = require('../lib/consts');
const { measureMemory, describeGroup, clearMemory, listMemoryGroups } = require('../lib/console/memory');
const { groupOf } = require('../lib/console/memory-groups');
const { memoryCommand } = require('../lib/cli/memory');
const registerRedisTeardown = require('./helpers/redis-teardown');

const key = name => `${REDIS_PREFIX}${name}`;
const QUEUES = [notifyQueue, submitQueue, exportQueue];
let instance;

registerRedisTeardown(redis, async () => {
    await Promise.all(QUEUES.map(queue => queue.obliterate({ force: true })));
    await flush(redis);
});

/** Writes a finished job the way BullMQ stores one, without a worker */
async function finish(queue, id, state, { name = 'messageNew', data = {}, error } = {}) {
    await queue.add(name, data, { jobId: id });
    const base = key(`bull:${queue.name}`);
    const fields = { finishedOn: Date.now(), ...(error ? { failedReason: error.message, progress: JSON.stringify({ status: 'error', error }) } : {}) };
    await redis.multi().lrem(`${base}:wait`, 0, id).hset(`${base}:${id}`, fields).zadd(`${base}:${state}`, Date.now(), id).exec();
}

async function fill() {
    const text = 'x'.repeat(5000);
    for (let i = 0; i < 12; i++) {
        await finish(notifyQueue, `failed-${i}`, 'failed', {
            data: { account: i < 8 ? 'gmail1' : 'imap1', text, ...(i < 3 ? { _route: { id: instance.routes.route } } : {}) },
            error: { message: 'Invalid response: 503', statusCode: 503 }
        });
    }
    await finish(notifyQueue, 'done', 'completed', { data: { account: 'imap1', text } });
    await notifyQueue.add('messageNew', { account: 'imap1', text }, { jobId: 'waiting' });

    await redis.hset(outbox.outboxKey('imap1'), { 'mail-failed': msgpack.encode({ raw: text }), 'mail-waiting': msgpack.encode({ raw: text }) });
    await finish(submitQueue, 'mail-failed', 'failed', { data: { account: 'imap1' }, error: { message: 'Mailbox is full', code: 'EENVELOPE' } });
    await submitQueue.add('queued', { account: 'imap1' }, { jobId: 'mail-waiting' });
    await outbox.retainFailedContent({ account: 'imap1', queueId: 'mail-failed' });

    await redis.rpush(key('iam:imap1:g'), ...Array.from({ length: 50 }, () => text));
    await redis.hset(key('iam:imap1:h:g'), 'path', 'INBOX');
    await redis.rpush(key('iam:gone:g'), text);
    await redis.hset(key('ial:gone'), 'INBOX', text);
    await redis.hset(key('iam:imap1:pim:s'), 'calendar', '1');
    await redis.rpush(key('tokens:log:abc'), text);
    await redis.hset(key('stats:messageNew:2026-12-30'), '1200', '4');
    await redis.hset(key('exp:imap1:e1'), 'status', 'completed');
}

const measure = async opts => {
    const report = await measureMemory({ redis, ...opts });
    return { ...report, by: Object.fromEntries(report.groups.map(group => [group.id, group])) };
};

before(async () => {
    await Promise.all(QUEUES.map(queue => queue.waitUntilReady()));
});

beforeEach(async () => {
    await Promise.all(QUEUES.map(queue => queue.obliterate({ force: true })));
    await flush(redis);
    instance = await seed();
    await fill();
});

/** A client that lacks a command, as some Redis-compatible servers do */
const without = (...names) =>
    new Proxy(redis, {
        get(target, name) {
            const value = target[name];
            if (names.includes(name)) {
                return async () => {
                    throw new Error('ERR unknown command');
                };
            }
            return typeof value === 'function' ? value.bind(target) : value;
        }
    });

test('a key belongs to the group an operator would look for it in', () => {
    const expected = {
        'iam:a:l:1x': 'message-lists',
        'iam:a:h:1x': 'message-lists',
        'iar:b:a': 'message-lists',
        'ial:a': 'folder-lists',
        'iam:a:b:g': 'account-logs',
        'iam:a:h:g': 'message-lists',
        'iam:a:pim:i:calendar:00': 'calendars',
        'iad:a': 'accounts',
        'iaq:a': 'queue-content',
        'exq:a:1': 'exports',
        'tokens:log:x': 'token-logs',
        tokens: 'other',
        settings: 'other',
        'bull:notify:failed': null,
        'bull:notify:events': 'other',
        'bull:notify:123': null
    };
    for (const [name, group] of Object.entries(expected)) {
        assert.equal(groupOf(key(name)), group, name);
    }
});

test('counts and measures what is stored', async () => {
    const { by, total, groups, accounts, used, policy, measurable, estimated } = await measure();
    assert.ok(measurable && estimated && used > 0);
    assert.equal(typeof policy, 'string');
    assert.equal(by['failed-webhooks'].keys, 12);
    assert.equal(by['failed-messages'].keys, 1);
    assert.equal(by['queue-finished'].keys, 1);
    assert.equal(by['queue-waiting'].keys, 2);
    assert.equal(by.leftovers.keys, 2);
    for (const id of ['message-lists', 'folder-lists', 'accounts', 'account-logs', 'calendars', 'queue-content', 'exports', 'token-logs', 'statistics']) {
        assert.ok(by[id].keys > 0 && by[id].bytes > 0, id);
    }
    assert.ok(by['account-logs'].bytes > 250000, 'fifty lines of 5000 bytes');
    assert.ok(by['failed-messages'].bytes > 5000 && by['queue-content'].bytes > 4000, 'the content of a failed message counts with it');
    assert.deepEqual(accounts[0].account, 'imap1');
    assert.equal(
        total,
        groups.reduce((sum, { bytes }) => sum + bytes, 0)
    );
    assert.ok(Math.abs(groups.reduce((sum, { share }) => sum + share, 0) - 1) < 1e-9);
    assert.deepEqual(
        groups.map(({ bytes }) => bytes),
        groups.map(({ bytes }) => bytes).sort((a, b) => b - a)
    );
});

test('an estimate from a part of the keys is close to the truth', async () => {
    const count = 9000;
    const pipeline = redis.pipeline();
    let real = 0;
    for (let i = 0; i < count; i++) {
        pipeline.hset(key(`stats:event${i}:day`), 'value', 'y'.repeat(100 + (i % 7) * 100));
    }
    await pipeline.exec();
    for (let i = 0; i < count; i += 100) {
        const batch = redis.pipeline();
        for (let j = i; j < i + 100; j++) {
            batch.memory('USAGE', key(`stats:event${j}:day`));
        }
        real += (await batch.exec()).reduce((sum, [, size]) => sum + size, 0);
    }
    const { by } = await measure();
    assert.equal(by.statistics.keys, count + 1);
    assert.ok(Math.abs(by.statistics.bytes - real) / real < 0.1, `${by.statistics.bytes} for ${real}`);
});

test('counts without sizes where the server does not measure', async () => {
    const report = await measureMemory({ redis: without('memory', 'info') });
    assert.deepEqual([report.measurable, report.used, report.max, report.policy, report.total], [false, null, null, null, 0]);
    assert.equal(report.groups.find(({ id }) => id === 'failed-webhooks').keys, 12);
    assert.deepEqual(report.accounts, []);
});

test('says where failed webhooks went, without the credentials in the address', async () => {
    const { failures } = await describeGroup({ redis, secret: instance.secret, id: 'failed-webhooks' });
    assert.deepEqual([failures.total, failures.sampled], [12, 12]);
    const rows = failures.targets.map(({ source, url, answer, count }) => [source, url, answer, count]);
    assert.deepEqual(rows.sort(), [
        ['account', 'https://hooks.example.com/x', 503, 4],
        ['global', 'https://global.example.com/', 503, 5],
        ['route', 'https://route.example.com/', 503, 3]
    ]);
    assert.deepEqual(failures.reasons, [{ reason: 'Invalid response: 503', count: 12 }]);

    const unreadable = await describeGroup({ redis, secret: 'another secret', id: 'failed-webhooks' });
    assert.ok(unreadable.failures.targets.every(({ url }) => url === null));

    const messages = await describeGroup({ redis, secret: instance.secret, id: 'failed-messages' });
    assert.deepEqual(messages.failures.reasons, [{ reason: 'Mailbox is full', count: 1 }]);
    assert.equal((await describeGroup({ redis, id: 'accounts' })).failures, null);
});

test('clearing takes its own group and nothing else', async t => {
    const everything = async () => {
        const names = await Promise.all(QUEUES.map(queue => redis.keys(key(`bull:${queue.name}:*`))));
        const states = await Promise.all(QUEUES.map(queue => queue.getJobCounts('waiting', 'failed', 'completed')));
        return { data: await dump(redis), jobs: names.flat().filter(name => !/:(?:events|meta|marker)$/.test(name)), states };
    };
    const cases = {
        'account-logs': [2, ['iam:imap1:g', 'iam:tenant:x:g'], 0],
        leftovers: [2, ['iam:gone:g', 'ial:gone'], 0],
        'failed-webhooks': [12, [], 13],
        'queue-finished': [1, [], 2],
        'failed-messages': [1, ['iaq:imap1', 'iaqf'], 2],
        'failed-exports': [0, [], 0]
    };
    for (const [id, [removed, changed, jobKeys]] of Object.entries(cases)) {
        await t.test(id, async () => {
            const was = await everything();
            const result = await clearMemory({ redis, id });
            assert.equal(result.removed, removed);
            assert.ok(removed ? result.freed > 4000 : result.freed === 0, `freed ${result.freed}`);
            const is = await everything();
            assert.deepEqual(changedKeys(was.data, is.data), changed.map(key).sort());
            assert.equal(was.jobs.length - is.jobs.length, jobKeys);
            assert.equal((await measure()).by[id].keys, 0);
            assert.ok(await notifyQueue.getJob('waiting'), 'waiting entries stay');
            assert.ok(await redis.hexists(outbox.outboxKey('imap1'), 'mail-waiting'), 'the content of a waiting message stays');
            assert.equal(await redis.hget(key('iam:imap1:h:g'), 'path'), 'INBOX', 'a mailbox whose key ends like a log stays');
        });
    }
});

test('refuses to clear what is in use', async () => {
    const was = await dump(redis);
    for (const { id, clearable } of listMemoryGroups()) {
        if (!clearable) {
            await assert.rejects(clearMemory({ redis, id }), { code: 'NotClearable' }, id);
        }
    }
    await assert.rejects(clearMemory({ redis, id: 'settings' }), { code: 'UnknownGroup' });
    await assert.rejects(clearMemory({ redis, id: '__proto__' }), { code: 'UnknownGroup' });
    assert.deepEqual(changedKeys(was, await dump(redis)), []);
});

test('stops when it is told to, and reports how far it is', async () => {
    const signal = AbortSignal.abort();
    const was = await dump(redis);
    await assert.rejects(measureMemory({ redis, signal }), { code: 'Aborted' });
    for (const { id } of listMemoryGroups().filter(({ clearable }) => clearable)) {
        await assert.rejects(clearMemory({ redis, id, signal }), { code: 'Aborted' }, id);
    }
    assert.deepEqual(changedKeys(was, await dump(redis)), []);
    const steps = [];
    await measureMemory({ redis, onProgress: step => steps.push(step) });
    assert.ok(steps.length && steps.at(-1).done > 0 && steps.at(-1).step === 'keys');
});

test('emailengine memory', async t => {
    const run = async (args, client = redis) => {
        const out = { stdout: '', stderr: '' };
        const mocks = ['stdout', 'stderr'].map(name =>
            t.mock.method(process[name], 'write', (text, done) => {
                out[name] += text;
                if (typeof done === 'function') {
                    done();
                }
                return true;
            })
        );
        try {
            out.code = await memoryCommand({ args, redis: client, secret: instance.secret });
        } finally {
            mocks.forEach(mock => mock.mock.restore());
        }
        return out;
    };

    await redis.sadd(key('ia:accounts'), 'evil\x1b[2J\nname');
    await redis.rpush(key('iam:evil\x1b[2J\nname:g'), 'z'.repeat(2000000));

    const report = await run({});
    assert.equal(report.code, 0);
    assert.match(report.stdout, /failed-webhooks\s+Failed webhooks\s+12\s+\d+ kB\s+\d+%\s+can be cleared/);
    assert.match(report.stdout, /evil\?\[2J\?name/);
    assert.ok(!report.stdout.includes('\x1b'));

    const json = JSON.parse((await run({ json: true })).stdout);
    assert.equal(json.groups.length, listMemoryGroups().length);

    const preview = await run({ clear: 'failed-webhooks' });
    assert.match(preview.stdout, /Failed webhooks: 12 entries, about \d+ kB/);
    assert.match(preview.stdout, /global\.example\.com\/ \(default webhook\)\s+last answer 503/);
    assert.match(preview.stderr, /Nothing was cleared yet, add --yes/);
    assert.ok(!/w:w@/.test(preview.stdout));
    assert.equal(await notifyQueue.getFailedCount(), 12);

    assert.match((await run({ clear: 'failed-webhooks', yes: true })).stdout, /^12 entries removed, about \d+ kB freed\.$/m);
    assert.equal(await notifyQueue.getFailedCount(), 0);

    const refused = await run({ clear: 'accounts' });
    assert.deepEqual([refused.code, /in use/.test(refused.stdout)], [1, true]);
    await assert.rejects(run({ clear: 'accounts', yes: true }), { code: 'NotClearable' });
    await assert.rejects(run({ clear: '' }), { code: 'GroupRequired', message: /account-logs, queue-finished/ });

    const unmeasured = await run({}, without('memory', 'info'));
    assert.match(unmeasured.stdout, /does not tell how much memory/);
    assert.match(unmeasured.stderr, /only their numbers/);
});
