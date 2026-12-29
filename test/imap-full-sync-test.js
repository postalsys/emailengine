'use strict';

// SyncOperations.runFullSync() and runFastSync() end to end against the test Redis: what a sync
// pass leaves in the message index, what it queues as new, and which messages it reports deleted or
// changed. The property tests compare a run with a reference copy of the original one-message-at-a-
// time full sync loop, over random mailbox states with gaps, flag changes and partial FETCH rows, so
// the batched Redis access can not change what a pass reports.

const test = require('node:test');
const assert = require('node:assert').strict;

const { redis } = require('../lib/db');
const { packUids, packedUidMatcher, fastSyncStatus } = require('../lib/email-client/imap/sync-operations');
const { createSyncHarness, countingRedis } = require('./helpers/sync-harness');
const { forAll, gen } = require('./helpers/property');
const registerRedisTeardown = require('./helpers/redis-teardown');

registerRedisTeardown(redis);

const uids = (...list) => list.map(uid => ({ uid }));

async function fullSync(state) {
    const harness = await createSyncHarness(state);
    try {
        await harness.sync.runFullSync();
        return {
            indexed: await harness.indexedUids(),
            queued: await harness.queuedUids(),
            deleted: harness.events.deleted.slice().sort((a, b) => a - b),
            changed: harness.events.changed.map(change => change.uid)
        };
    } finally {
        await harness.cleanup();
    }
}

test('runFullSync', async t => {
    await t.test('first sync indexes and queues every message', async () => {
        const result = await fullSync({ server: uids(1, 2, 3, 7, 9) });
        assert.deepStrictEqual(result, { indexed: [1, 2, 3, 7, 9], queued: [1, 2, 3, 7, 9], deleted: [], changed: [] });
    });

    await t.test('an unchanged folder reports nothing', async () => {
        const result = await fullSync({ server: uids(1, 2, 3), stored: uids(1, 2, 3) });
        assert.deepStrictEqual(result, { indexed: [1, 2, 3], queued: [], deleted: [], changed: [] });
    });

    await t.test('a flag change is reported for that message only', async () => {
        const result = await fullSync({
            server: [{ uid: 1 }, { uid: 2, flags: ['\\Seen'] }, { uid: 3 }],
            stored: uids(1, 2, 3)
        });
        assert.deepStrictEqual(result.changed, [2]);
        assert.deepStrictEqual(result.queued, []);
    });

    await t.test('messages gone from the middle are found by the sequence gap', async () => {
        const result = await fullSync({ server: uids(1, 4, 5), stored: uids(1, 2, 3, 4, 5) });
        assert.deepStrictEqual(result, { indexed: [1, 4, 5], queued: [], deleted: [2, 3], changed: [] });
    });

    await t.test('messages gone from the end are found after the last batch', async () => {
        const result = await fullSync({ server: uids(1, 2), stored: uids(1, 2, 3, 4) });
        assert.deepStrictEqual(result, { indexed: [1, 2], queued: [], deleted: [3, 4], changed: [] });
    });

    await t.test('new and deleted messages in the same pass', async () => {
        const result = await fullSync({ server: uids(2, 3, 8, 9), stored: uids(1, 2, 5, 8) });
        assert.deepStrictEqual(result, { indexed: [2, 3, 8, 9], queued: [3, 9], deleted: [1, 5], changed: [] });
    });

    await t.test('an empty folder expunges everything indexed', async () => {
        const result = await fullSync({ server: [], stored: uids(1, 2) });
        assert.deepStrictEqual(result, { indexed: [], queued: [], deleted: [1, 2], changed: [] });
    });

    // Regression: deletions were worked out from how far an entry's index position had moved from
    // its sequence number, so a message missing from the index among them was reported deleted
    // right after being announced, and the one actually gone stayed indexed for good
    await t.test('a message missing from the index next to a deleted one', async () => {
        const result = await fullSync({ server: uids(3, 6, 12, 14), stored: uids(3, 6, 9, 14) });
        assert.deepStrictEqual(result, { indexed: [3, 6, 12, 14], queued: [12], deleted: [9], changed: [] });
    });

    // A partial row is a message the server answered without UID or FLAGS: what it stands for is
    // unknown, so the index entries next to it are neither compared nor taken for gone
    await t.test('a partial row in the middle leaves its message indexed', async () => {
        const result = await fullSync({ server: [{ uid: 1 }, { uid: 2, partial: true }, { uid: 3 }], stored: uids(1, 2, 3) });
        assert.deepStrictEqual(result, { indexed: [1, 2, 3], queued: [], deleted: [], changed: [] });
    });

    // Regression: the trailing pass took the sequence number of a partial row at the end for a
    // deleted message, and the next pass announced it as new again
    await t.test('a partial row at the end leaves its message indexed', async () => {
        const result = await fullSync({ server: [{ uid: 1 }, { uid: 2 }, { uid: 3, partial: true }], stored: uids(1, 2, 3) });
        assert.deepStrictEqual(result, { indexed: [1, 2, 3], queued: [], deleted: [], changed: [] });
    });

    await t.test('a partial row next to a deleted message keeps both until a pass can tell them apart', async () => {
        const result = await fullSync({ server: [{ uid: 1 }, { uid: 3, partial: true }, { uid: 5 }], stored: uids(1, 2, 3, 5) });
        assert.deepStrictEqual(result, { indexed: [1, 2, 3, 5], queued: [], deleted: [], changed: [] });
    });

    const FLAGS = ['\\Seen', '\\Flagged', '\\Answered', '$Label1'];
    const mailboxState = random => {
        const stored = [];
        const server = [];
        let uid = 0;
        const count = 1 + Math.floor(random() * 40);
        for (let i = 0; i < count; i++) {
            uid += 1 + Math.floor(random() * 3);
            const flags = FLAGS.filter(() => random() < 0.3);
            const where = random();
            if (where < 0.7) {
                stored.push({ uid, flags });
                server.push({ uid, flags: random() < 0.15 ? FLAGS.filter(() => random() < 0.3) : flags, partial: random() < 0.05 });
            } else if (where < 0.85) {
                stored.push({ uid, flags });
            } else {
                server.push({ uid, flags, partial: random() < 0.05 });
            }
        }
        return { stored, server };
    };

    await t.test('property: with partial rows, nothing on the server is reported deleted and gaps with no partial row are', async () => {
        await forAll(
            mailboxState,
            async state => {
                const result = await fullSync(state);
                const full = state.server.filter(message => !message.partial).map(message => message.uid);
                const partial = state.server.filter(message => message.partial).map(message => message.uid);
                const serverUids = state.server.map(message => message.uid);
                const gone = state.stored.map(message => message.uid).filter(uid => !serverUids.includes(uid));

                for (const uid of result.deleted) {
                    assert.ok(gone.includes(uid), `uid ${uid} is on the server but was reported deleted`);
                }
                for (const uid of gone) {
                    const before = Math.max(0, ...full.filter(other => other < uid));
                    const after = Math.min(Infinity, ...full.filter(other => other > uid));
                    if (!partial.some(other => other > before && other < after)) {
                        assert.ok(result.deleted.includes(uid), `uid ${uid} is gone with no partial row next to it`);
                    }
                }
                for (const uid of full) {
                    assert.ok(result.indexed.includes(uid), `uid ${uid} was fetched in full but is not indexed`);
                }
            },
            { runs: 200 }
        );
    });

    await t.test('property: with no partial rows, the index ends up equal to the server', async () => {
        await forAll(
            random => {
                const state = mailboxState(random);
                state.server.forEach(message => delete message.partial);
                return state;
            },
            async state => {
                const result = await fullSync(state);
                const serverUids = state.server.map(message => message.uid);
                const storedUids = state.stored.map(message => message.uid);
                assert.deepStrictEqual(result.indexed, serverUids);
                assert.deepStrictEqual(
                    result.queued,
                    serverUids.filter(uid => !storedUids.includes(uid))
                );
                assert.deepStrictEqual(
                    result.deleted,
                    storedUids.filter(uid => !serverUids.includes(uid))
                );
            },
            { runs: 150 }
        );
    });

    await t.test('an unchanged folder does not cost a Redis round trip per message', async () => {
        const counting = countingRedis(redis);
        const list = Array.from({ length: 300 }, (v, i) => ({ uid: i + 1 }));
        const harness = await createSyncHarness({ server: list, stored: list, redisClient: counting.client });
        try {
            counting.reset();
            await harness.sync.runFullSync();
            assert.deepStrictEqual(harness.events, { deleted: [], changed: [] });
            assert.ok(counting.roundTrips() < 30, `${counting.roundTrips()} round trips for 300 unchanged messages`);
        } finally {
            await harness.cleanup();
        }
    });

    await t.test('new and deleted messages are written a chunk at a time, not one round trip each', async () => {
        const counting = countingRedis(redis);
        // 200 new messages, and every other one of 200 indexed messages gone from the server
        const stored = Array.from({ length: 200 }, (v, i) => ({ uid: i + 1 }));
        const server = stored.filter(entry => entry.uid % 2).concat(Array.from({ length: 200 }, (v, i) => ({ uid: 1000 + i })));
        const harness = await createSyncHarness({ server, stored, redisClient: counting.client });
        try {
            counting.reset();
            await harness.sync.runFullSync();
            assert.strictEqual(harness.events.deleted.length, 100);
            assert.strictEqual((await harness.queuedUids()).length, 200);
            assert.ok(counting.roundTrips() < 40, `${counting.roundTrips()} round trips for 200 new and 100 deleted messages`);
        } finally {
            await harness.cleanup();
        }
    });

    await t.test('changed messages are indexed a chunk at a time, not one round trip each', async () => {
        const counting = countingRedis(redis);
        // a bulk mark-as-read of 300 messages
        const stored = Array.from({ length: 300 }, (v, i) => ({ uid: i + 1 }));
        const server = stored.map(entry => ({ uid: entry.uid, flags: ['\\Seen'] }));
        const harness = await createSyncHarness({ server, stored, redisClient: counting.client });
        try {
            counting.reset();
            await harness.sync.runFullSync();
            assert.strictEqual(harness.events.changed.length, 300);
            assert.ok(counting.roundTrips() < 30, `${counting.roundTrips()} round trips for 300 changed messages`);
        } finally {
            await harness.cleanup();
        }
    });

    await t.test('messages gone from the end are removed a chunk at a time', async () => {
        const counting = countingRedis(redis);
        // a mass deletion: 1200 indexed messages, the server keeps the first 10
        const stored = Array.from({ length: 1200 }, (v, i) => ({ uid: i + 1 }));
        const harness = await createSyncHarness({ server: stored.slice(0, 10), stored, redisClient: counting.client });
        try {
            counting.reset();
            await harness.sync.runFullSync();
            assert.strictEqual(harness.events.deleted.length, 1190);
            assert.deepStrictEqual(
                await harness.indexedUids(),
                stored.slice(0, 10).map(entry => entry.uid)
            );
            assert.ok(counting.roundTrips() < 30, `${counting.roundTrips()} round trips for 1190 deleted messages`);
        } finally {
            await harness.cleanup();
        }
    });
});

test('a deleted message leaves nothing queued for announcing', async () => {
    // processDeleted() used to drop the queued entry itself, one round trip per message; the
    // expunge now does it in the same pipeline
    const harness = await createSyncHarness({ server: uids(1, 3), stored: uids(1, 2, 3, 4) });
    try {
        await redis.zadd(harness.keys.notifications, 2, JSON.stringify({ uid: 2 }), 4, JSON.stringify({ uid: 4 }));
        await harness.sync.runFullSync();
        assert.deepStrictEqual(
            harness.events.deleted.sort((a, b) => a - b),
            [2, 4]
        );
        assert.deepStrictEqual(await harness.queuedUids(), []);
    } finally {
        await harness.cleanup();
    }
});

test('runFastSync', async t => {
    async function fastSync(state) {
        const harness = await createSyncHarness(state);
        try {
            if (state.storedUidNext) {
                await redis.hset(harness.keys.mailbox, 'uidNext', String(state.storedUidNext));
            }
            await harness.sync.runFastSync();
            return { queued: await harness.queuedUids(), uidNext: Number(await redis.hget(harness.keys.mailbox, 'uidNext')) };
        } finally {
            await harness.cleanup();
        }
    }

    await t.test('queues only messages above the stored UIDNEXT and moves it on', async () => {
        assert.deepStrictEqual(await fastSync({ server: uids(3, 5, 6, 9), storedStatus: { uidNext: 5 }, storedUidNext: 5 }), {
            queued: [5, 6, 9],
            uidNext: 10
        });
    });

    await t.test('nothing new, nothing queued', async () => {
        assert.deepStrictEqual(await fastSync({ server: uids(3, 4), storedStatus: { uidNext: 5 }, storedUidNext: 5 }), { queued: [], uidNext: 5 });
    });

    await t.test('partial rows are skipped', async () => {
        assert.deepStrictEqual(
            await fastSync({ server: [{ uid: 5 }, { uid: 6, partial: true }, { uid: 7 }], storedStatus: { uidNext: 5 }, storedUidNext: 5 }),
            {
                queued: [5, 7],
                uidNext: 8
            }
        );
    });

    await t.test('property: queues exactly the full rows at or above the stored UIDNEXT', async () => {
        await forAll(
            gen.record({
                server: gen.array(gen.integer(1, 60), 0, 25),
                partial: gen.array(gen.boolean(), 25, 25),
                uidNext: gen.integer(1, 60)
            }),
            async ({ server, partial, uidNext }) => {
                const list = [...new Set(server)].sort((a, b) => a - b).map((uid, i) => ({ uid, partial: partial[i] && i % 3 === 0 }));
                const result = await fastSync({ server: list, storedStatus: { uidNext }, storedUidNext: uidNext });
                const expected = list.filter(message => !message.partial && message.uid >= uidNext).map(message => message.uid);
                assert.deepStrictEqual(result.queued, expected);
                assert.strictEqual(result.uidNext, Math.max(uidNext, ...expected.map(uid => uid + 1)));
            },
            { runs: 150 }
        );
    });

    await t.test('a missing or broken stored UIDNEXT queues everything fetched', async () => {
        assert.deepStrictEqual(await fastSync({ server: uids(2, 3), storedStatus: { uidNext: 1 } }), { queued: [2, 3], uidNext: 4 });
        assert.deepStrictEqual(await fastSync({ server: uids(2, 3), storedStatus: { uidNext: 1 }, storedUidNext: 'x' }), { queued: [2, 3], uidNext: 4 });
    });

    await t.test('new messages cost a fixed number of round trips, not two each', async () => {
        const counting = countingRedis(redis);
        const list = Array.from({ length: 200 }, (v, i) => ({ uid: i + 10 }));
        const harness = await createSyncHarness({ server: list, storedStatus: { uidNext: 10 }, redisClient: counting.client });
        try {
            await redis.hset(harness.keys.mailbox, 'uidNext', '10');
            counting.reset();
            await harness.sync.runFastSync();
            assert.strictEqual((await harness.queuedUids()).length, 200);
            assert.ok(counting.roundTrips() < 10, `${counting.roundTrips()} round trips for 200 new messages`);
        } finally {
            await harness.cleanup();
        }
    });

    // The queue and UIDNEXT move together: UIDNEXT moved past a message that was never queued means
    // that message is never announced
    await t.test('a failed queue write leaves UIDNEXT where it was', async () => {
        const failing = new Proxy(redis, {
            get(target, name) {
                if (name === 'multi') {
                    return () => {
                        const multi = target.multi();
                        multi.zadd = () => {
                            multi.call('NOSUCHCOMMAND');
                            return multi;
                        };
                        return multi;
                    };
                }
                const value = target[name];
                return typeof value === 'function' ? value.bind(target) : value;
            }
        });
        const harness = await createSyncHarness({ server: uids(10, 11), storedStatus: { uidNext: 10 }, redisClient: failing });
        try {
            await redis.hset(harness.keys.mailbox, 'uidNext', '10');
            // the transaction is refused as a whole, so neither write lands
            await harness.sync
                .queueNewMessages([
                    { uid: 10, flags: new Set() },
                    { uid: 11, flags: new Set() }
                ])
                .catch(() => {});
            assert.strictEqual(await redis.hget(harness.keys.mailbox, 'uidNext'), '10');
            assert.deepStrictEqual(await harness.queuedUids(), []);
        } finally {
            await harness.cleanup();
        }
    });
});

test('a FETCH that finds no mailbox selected ends the pass', async () => {
    // ImapFlow 2.6.0 throws NoMailboxSelected where it used to yield nothing. Taken for an empty
    // folder, nothing had been fetched, so the trailing pass expunged every indexed message and
    // sent a messageDeleted for each. The pass now stops without touching the index
    const harness = await createSyncHarness({ server: uids(1, 2, 3), stored: uids(1, 2, 3) });
    try {
        let fetches = 0;
        // what ImapFlow's fetch() iterator does once no mailbox is selected: reject on the first read
        harness.server.fetch = () => ({
            [Symbol.asyncIterator]: () => ({
                next: async () => {
                    fetches++;
                    const err = new Error('No mailbox is currently selected');
                    err.code = 'NoMailboxSelected';
                    throw err;
                }
            })
        });

        await assert.rejects(harness.sync.runFullSync(), err => err.code === 'IMAPConnectionClosing' && err.cause?.code === 'NoMailboxSelected');
        assert.strictEqual(fetches, 1, 'not retried');
        assert.deepStrictEqual(harness.events.deleted, []);
        assert.deepStrictEqual(await harness.indexedUids(), [1, 2, 3]);
    } finally {
        await harness.cleanup();
    }
});

// Several fast sync passes over one folder, with the stored status in Redis. The session's UIDNEXT
// behaves as ImapFlow keeps it: SELECT sets it, and after that only a FETCH that returns a newer UID
// moves it, because an EXISTS carries none
test('runFastSync over several passes', async t => {
    const range = (from, to) => Array.from({ length: to - from + 1 }, (entry, i) => ({ uid: from + i }));

    async function withFolder(messages, run) {
        const harness = await createSyncHarness({ server: messages, liveStatus: true });
        const session = { uidNext: 1 };

        const fetch = harness.server.fetch.bind(harness.server);
        harness.server.fetch = async function* (...args) {
            for await (const message of fetch(...args)) {
                session.uidNext = Math.max(session.uidNext, (message.uid || 0) + 1);
                yield message;
            }
        };
        harness.mailbox.getMailboxStatus = () => ({
            path: 'INBOX',
            highestModseq: false,
            messages: harness.server.messages.length,
            uidValidity: 1n,
            uidNext: session.uidNext
        });

        const folder = {
            // what the FETCH of the session is answered from
            show: view => {
                harness.server.messages = view;
            },
            // a new session, which reads the UIDNEXT the server reports; false for a server that has none
            select(view, uidNext = (view.at(-1)?.uid || 0) + 1) {
                harness.server.messages = view;
                session.uidNext = uidNext;
            },
            arrive: (...list) => harness.server.messages.push(...uids(...list)),
            // runs a pass and answers what it queued as new
            async pass() {
                await harness.sync.runFastSync();
                const queued = await harness.queuedUids();
                await redis.del(harness.keys.notifications);
                return queued;
            },
            stored: () => harness.mailbox.getStoredStatus()
        };
        folder.select(messages);

        try {
            await run(folder);
        } finally {
            await harness.cleanup();
        }
    }

    // Regression: the pass stored the UIDNEXT from before the arrival it had just queued and nothing
    // else, so the next arrival brought the previous message along, and a reconnect the last one
    await t.test('an arrival is announced once', async () => {
        await withFolder(range(1, 3), async folder => {
            assert.deepStrictEqual(await folder.pass(), [1, 2, 3]);
            for (const arrived of [[4], [5], [8, 9, 11], [12]]) {
                folder.arrive(...arrived);
                assert.deepStrictEqual(await folder.pass(), arrived);
                assert.deepStrictEqual(await folder.pass(), [], 'a pass without an arrival');
            }
        });
    });

    await t.test('a reconnect announces nothing again', async () => {
        await withFolder(range(1, 3), async folder => {
            await folder.pass();
            folder.arrive(4);
            assert.deepStrictEqual(await folder.pass(), [4]);

            folder.select(range(1, 5));
            assert.deepStrictEqual(await folder.pass(), [5]);
            const stored = await folder.stored();
            assert.strictEqual(stored.uidNext, 6);
            assert.strictEqual(stored.announcedUids, false, 'nothing above the UIDNEXT the server reported');
        });
    });

    // A customer report from Tencent Exmail: INBOX was answered with the messages of another folder,
    // and what arrived in INBOX meanwhile was found only because UIDNEXT had not moved past them
    await t.test('mail that arrived while the server answered with another folder is announced', async () => {
        await withFolder(range(1, 14), async folder => {
            await folder.pass();

            folder.show(range(500, 520));
            assert.deepStrictEqual(
                await folder.pass(),
                range(500, 520).map(message => message.uid)
            );

            folder.select(range(1, 16));
            assert.deepStrictEqual(await folder.pass(), [15, 16]);

            // and once the folder itself gets to those UIDs, they are new messages
            folder.select(range(1, 510));
            assert.deepStrictEqual(
                await folder.pass(),
                range(17, 510).map(message => message.uid)
            );
        });
    });

    await t.test('a server that reports no UIDNEXT', async () => {
        await withFolder(range(1, 3), async folder => {
            await folder.pass();
            folder.select(range(1, 4), false);
            assert.deepStrictEqual(await folder.pass(), [4]);
            folder.select(range(1, 5), false);
            assert.deepStrictEqual(await folder.pass(), [5]);
        });
    });

    await t.test('property: over random arrivals, deletions and reconnects every message is announced once', async () => {
        await forAll(
            gen.array(gen.integer(0, 9), 1, 25),
            async steps => {
                await withFolder(range(1, 3), async folder => {
                    let view = range(1, 3);
                    let next = 4;
                    const announced = await folder.pass();
                    const visible = new Set(announced);
                    for (const step of steps) {
                        if (step < 5) {
                            // one to three arrivals, with a UID already gone before them for some
                            next += step % 2;
                            for (let i = 0; i <= step % 3; i++) {
                                visible.add(next);
                                view.push({ uid: next++ });
                            }
                        } else if (step < 7) {
                            view.splice(step % (view.length + 1), 1);
                        }
                        if (step >= 7) {
                            view = view.slice();
                            folder.select(view, next);
                        } else {
                            folder.show(view);
                        }
                        announced.push(...(await folder.pass()));
                    }
                    const gone = [...visible].filter(uid => !announced.includes(uid) && view.some(message => message.uid === uid));
                    assert.deepStrictEqual(gone, [], 'on the server and never announced');
                    assert.strictEqual(new Set(announced).size, announced.length, 'announced twice');
                });
            },
            { runs: 40 }
        );
    });
});

test('fastSyncStatus', async t => {
    const server = { path: 'INBOX', uidValidity: 1n, uidNext: 10, messages: 3 };

    await t.test('the snapshot is stored as it is when nothing is above its UIDNEXT', () => {
        assert.strictEqual(fastSyncStatus({ announcedUids: false }, server, uids(7, 9)), server);
    });

    await t.test('keeps UIDNEXT and adds the UIDs at or above it', () => {
        assert.deepStrictEqual(fastSyncStatus({ announcedUids: false }, server, uids(9, 10, 11, 14)), Object.assign({ announcedUids: '10:11,14' }, server));
    });

    await t.test('replaces the UIDs of the previous pass', () => {
        assert.strictEqual(fastSyncStatus({ announcedUids: '10:11' }, server, uids(9)).announcedUids, '');
    });
});

test('packUids and packedUidMatcher', () => {
    assert.strictEqual(packUids([]), '');
    assert.strictEqual(packUids([4, 7, 8, 9, 11]), '4,7:9,11');

    const matches = packedUidMatcher('4,7:9,11');
    assert.deepStrictEqual(
        [3, 4, 5, 6, 7, 8, 9, 10, 11, 12].filter(uid => matches(uid)),
        [4, 7, 8, 9, 11]
    );
    for (const empty of ['', false, undefined]) {
        assert.strictEqual(packedUidMatcher(empty)(1), false);
    }
});
