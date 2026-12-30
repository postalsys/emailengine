'use strict';

// One pass over the queued arrivals of a folder (lib/email-client/imap/arrival-pass.js), against a
// real Redis queue and a server that holds back messages:
//
// - Missing messages share one set of waits, and everything that can be fetched is announced first.
// - A pass that ends early leaves what it did not finish in the queue.
// - A message whose processing keeps taking the worker down is announced without its content.

const test = require('node:test');
const assert = require('node:assert').strict;
const path = require('node:path');

const { redis } = require('../lib/db');
const { REDIS_PREFIX } = require('../lib/consts');
const registerRedisTeardown = require('./helpers/redis-teardown');
const exitWhenStandalone = require('./helpers/exit-standalone');
const { withInstantSleeps } = require('./helpers/instant-timers');
const { createMockLogger } = require('./helpers/mock-logger');
const { Mailbox } = require('../lib/email-client/imap/mailbox');
const { ArrivalPass, MAX_ARRIVAL_ATTEMPTS } = require('../lib/email-client/imap/arrival-pass');

const RUN = `arrival-pass-${process.pid}`;
registerRedisTeardown(redis, async () => {
    const keys = await redis.keys(`${REDIS_PREFIX}${RUN}*`);
    if (keys.length) {
        await redis.del(keys);
    }
});
exitWhenStandalone();

const withCode = code => Object.assign(new Error(code), { code });
const range = (from, to) => Array.from({ length: to - from + 1 }, (_, i) => from + i);

let counter = 0;

// A mailbox whose server returns the UIDs in `held`; `onProcess` runs for each message it does return
async function createMailbox({ queued, held = queued, onProcess, client = {} }) {
    const id = `${RUN}-${++counter}`;
    const queueKey = `${REDIS_PREFIX}${id}:n`;
    const mailboxKey = `${REDIS_PREFIX}${id}:h`;
    await redis.hset(mailboxKey, 'path', 'INBOX');
    const server = { held: new Set(held), commands: [] };
    const log = [];
    const logger = createMockLogger();
    const mailbox = {
        path: 'INBOX',
        logger,
        connection: { account: id, redis, notifyFrom: false },
        getNotificationsKey: () => queueKey,
        getMailboxKey: () => mailboxKey,
        createCategoryResolver: Mailbox.prototype.createCategoryResolver,
        requireImapClient: () => ({
            noop: async () => server.commands.push('NOOP'),
            async *fetch(uids) {
                server.commands.push('FETCH');
                for (const uid of uids.split(',').map(Number)) {
                    if (server.held.has(uid)) {
                        yield { uid };
                    }
                }
            },
            ...client
        }),
        async processNew(messageData, options, storedStatus, categories, passSettings, arrival) {
            server.commands.push(`GET ${messageData.uid}`);
            if (!server.held.has(messageData.uid)) {
                return false;
            }
            await onProcess?.({ uid: messageData.uid, options, categories, arrival });
            log.push(arrival.missing ? [messageData.uid, arrival.missing] : messageData.uid);
            return true;
        },
        async notifyMissing(uid, missing) {
            log.push(['missing', uid, missing]);
        }
    };
    const queue = async (uid, extra) => redis.zadd(queueKey, uid, JSON.stringify({ uid, flags: [], ...extra }));
    for (const uid of queued) {
        await queue(uid);
    }
    return {
        server,
        log,
        logger,
        mailbox,
        queue,
        marker: async () => JSON.parse(await redis.hget(mailboxKey, 'arrivalProcessing')),
        setMarker: value => redis.hset(mailboxKey, 'arrivalProcessing', JSON.stringify(value)),
        left: async () => (await redis.zrange(queueKey, 0, -1)).map(member => JSON.parse(member).uid),
        remove: uid => redis.zremrangebyscore(queueKey, uid, uid),
        run: opts =>
            withInstantSleeps(
                path.join('imap', 'arrival-pass.js'),
                () => new ArrivalPass(mailbox, { storedStatus: {}, fetchOptions: { textType: '*' }, passSettings: {} }).run(),
                opts
            )
    };
}

const LAST = { missingRetries: 3, missingDelay: 5590 };

test('a pass with nothing missing announces the queue in order and asks nothing extra', async () => {
    const box = await createMailbox({ queued: [3, 1, 2] });
    const { result, error, delays } = await box.run();
    assert.ifError(error);
    assert.equal(result, true);
    assert.deepEqual(box.log, [1, 2, 3]);
    assert.deepEqual([box.server.commands, delays], [['GET 1', 'GET 2', 'GET 3'], []]);
    assert.deepEqual([await box.left(), await box.marker()], [[], null]);
    assert.equal((await box.run()).result, false, 'an empty queue');
});

test('missing messages share one set of waits, behind everything that can be announced', async () => {
    const box = await createMailbox({ queued: range(1, 710), held: range(701, 710) });
    let announcedBeforeWaiting;
    const { error, delays } = await box.run({
        onSleep() {
            announcedBeforeWaiting = announcedBeforeWaiting || [...box.log];
        }
    });
    assert.ifError(error);
    assert.deepEqual(announcedBeforeWaiting, range(701, 710));
    assert.deepEqual(delays, [1000, 1700, 2890]);
    assert.deepEqual(
        box.log.slice(10),
        range(1, 700).map(uid => ['missing', uid, LAST])
    );
    assert.deepEqual(await box.left(), []);
    // the first miss, the ten that are there, and two chunks and a NOOP for each look at the rest
    assert.equal(box.server.commands.filter(command => command.startsWith('GET')).length, 11);
    assert.equal(box.server.commands.filter(command => !command.startsWith('GET')).length, 4 * 3);
});

test('a message found in a later round carries the counts of that round', async () => {
    const box = await createMailbox({ queued: [1, 2, 3], held: [3] });
    let waits = 0;
    const { error, delays } = await box.run({ onSleep: () => ++waits === 2 && box.server.held.add(1).add(2) });
    assert.ifError(error);
    assert.deepEqual(delays, [1000, 1700], 'no wait once nothing is missing');
    const missing = { missingRetries: 2, missingDelay: 2700 };
    assert.deepEqual(box.log, [3, [1, missing], [2, missing]]);
    assert.deepEqual(await box.left(), []);
});

test('a connection lost while waiting keeps the queue', async () => {
    let lost = false;
    const box = await createMailbox({
        queued: [1, 2, 3],
        held: [2],
        client: {
            noop: async () => {
                if (lost) {
                    throw withCode('NoConnection');
                }
            }
        }
    });
    const { error } = await box.run({
        onSleep() {
            lost = true;
        }
    });
    assert.equal(error.code, 'NoConnection');
    assert.deepEqual([box.log, await box.left(), await box.marker()], [[2], [1, 3], null]);
});

test('the look at the whole queue is only a hint', async () => {
    // it names a message that then can not be fetched, and later it is refused altogether
    let refuse = false;
    const box = await createMailbox({
        queued: [1, 2, 3],
        held: [3],
        client: {
            async *fetch(uids) {
                if (refuse) {
                    throw withCode('BAD');
                }
                for (const uid of uids.split(',')) {
                    yield { uid: Number(uid) };
                }
            }
        }
    });
    const { error } = await box.run({
        onSleep() {
            refuse = true;
        }
    });
    assert.ifError(error);
    assert.deepEqual(box.log, [3, ['missing', 1, LAST], ['missing', 2, LAST]]);
    assert.deepEqual(await box.left(), []);
});

test('two entries of one UID are both handled, and an expunge ends the wait for its message', async () => {
    const box = await createMailbox({ queued: [5, 6, 7], held: [7] });
    await box.queue(5, { seq: 9 });
    await box.queue(7, { seq: 10 });
    await box.run({ onSleep: () => box.remove(6) });
    assert.deepEqual(box.log, [7, 7, ['missing', 5, LAST], ['missing', 5, LAST]]);
    assert.deepEqual(await box.left(), []);
});

test('unreadable and too old entries leave the queue', async () => {
    const box = await createMailbox({ queued: [1, 3], held: [3] });
    await redis.zadd(box.mailbox.getNotificationsKey(), 2, 'not json');
    await box.queue(4, { internalDate: '2020-01-01T00:00:00.000Z' });
    box.mailbox.connection.notifyFrom = new Date('2021-01-01T00:00:00.000Z');
    await box.run();
    assert.deepEqual(box.log, [3, ['missing', 1, LAST]]);
    assert.deepEqual(await box.left(), []);
});

test('entries set aside do not take the place of others in the category lookup', async () => {
    const searches = [];
    const box = await createMailbox({
        queued: range(1, 620),
        held: range(601, 620),
        client: {
            search: async ({ uid }) => {
                searches.push(uid.split(',').map(Number));
                return uid.split(',').map(Number);
            }
        },
        onProcess: async ({ uid, categories }) => assert.equal(await categories.categoryOf(uid), 'primary')
    });
    let waits = 0;
    const { error } = await box.run({ onSleep: () => ++waits === 1 && box.server.held.add(7) });
    assert.ifError(error);
    assert.deepEqual(searches, [range(601, 620), [7]], 'one lookup for the pass, and one for the message that turned up later');
});

test('a message that fails on its own is dropped, one that fails with the connection is kept', async () => {
    const failures = { 1: new TypeError('broken'), 3: withCode('ECONNRESET') };
    const box = await createMailbox({
        queued: [1, 2, 3, 4],
        onProcess: ({ uid }) => {
            if (failures[uid]) {
                throw failures[uid];
            }
        }
    });
    const { error } = await box.run();
    assert.equal(error.code, 'ECONNRESET');
    assert.deepEqual([box.log, await box.left(), await box.marker()], [[2], [3, 4], null]);
});

test('a message throttled on every pass is dropped after the fifth', async () => {
    const box = await createMailbox({
        queued: [1, 2],
        onProcess: ({ uid }) => {
            if (uid === 1) {
                throw withCode('ETHROTTLE');
            }
        }
    });
    for (let i = 0; i < 5; i++) {
        assert.equal((await box.run()).error?.code, 'ETHROTTLE');
    }
    assert.ifError((await box.run()).error);
    assert.deepEqual([box.log, await box.left()], [[2], []]);
});

test('a message that keeps stopping the worker is announced without its content, then given up', async () => {
    const seen = [];
    const box = await createMailbox({
        queued: [1, 2],
        held: [1, 2, 3, 4, 5],
        onProcess: async ({ uid, options, arrival }) => {
            // the marker is in Redis before anything of the message is touched
            seen.push({ uid, plain: arrival.plain, textType: options.textType, marker: await box.marker() });
        }
    });
    // the state a worker leaves that died on the last attempt allowed
    await box.setMarker({ uid: 1, count: MAX_ARRIVAL_ATTEMPTS });
    await box.run();
    assert.deepEqual(seen, [
        { uid: 1, plain: true, textType: false, marker: { uid: 1, count: MAX_ARRIVAL_ATTEMPTS + 1 } },
        { uid: 2, plain: false, textType: '*', marker: { uid: 2, count: 1 } }
    ]);
    assert.deepEqual([box.log, await box.left(), await box.marker()], [[1, 2], [], null]);

    // even that stopped it
    await box.queue(3);
    await box.queue(4);
    await box.setMarker({ uid: 3, count: MAX_ARRIVAL_ATTEMPTS + 1 });
    await box.run();
    assert.deepEqual([box.log, await box.left(), await box.marker()], [[1, 2, 4], [], null]);

    // fewer crashes, or crashes on another message, change nothing
    await box.queue(5);
    await box.setMarker({ uid: 5, count: 1 });
    await box.run();
    assert.deepEqual(seen.at(-1), { uid: 5, plain: false, textType: '*', marker: { uid: 5, count: 2 } });
});
