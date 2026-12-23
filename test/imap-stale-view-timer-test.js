'use strict';

// The stale view check of the main mailbox runs at the end of every resync pass, and on a timer of
// its own between passes when its quiet period is the shorter one (the providers stale-view.js
// lists get 5 minutes against the 15 minute pass). Without the timer a missed message on such a
// host waited for the pass anyway, and the two probes a reconnect takes held it for up to 45
// minutes. See scheduleStaleViewCheck() in lib/email-client/imap-client.js.

const test = require('node:test');
const assert = require('node:assert').strict;

const { IMAPClient } = require('../lib/email-client/imap-client');
const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');

registerRedisTeardown(redis);

const noopLogger = {
    trace() {},
    debug() {},
    info() {},
    warn() {},
    error() {},
    fatal() {},
    child() {
        return noopLogger;
    }
};

const MINUTE = 60 * 1000;

function makeClient({ interval = 5 * MINUTE, resyncDelay = 15 * MINUTE } = {}) {
    const client = new IMAPClient('stale-timer-account', {
        logger: noopLogger,
        accountLogger: { enabled: false, log() {} },
        redis: {}
    });
    client.imapClient = { id: 'conn-1', usable: true };
    client.resyncDelay = resyncDelay;
    client.staleView = { clientId: 'conn-1', state: null, interval };
    return client;
}

test('scheduleStaleViewCheck', async t => {
    t.beforeEach(() => t.mock.timers.enable({ apis: ['setTimeout'] }));
    t.afterEach(() => t.mock.timers.reset());

    await t.test('runs the check every interval while it is shorter than the resync pass', async () => {
        const client = makeClient();
        let checks = 0;
        client.checkStaleMainView = async () => {
            checks++;
        };

        client.scheduleStaleViewCheck();
        t.mock.timers.tick(5 * MINUTE - 1);
        assert.equal(checks, 0);
        t.mock.timers.tick(1);
        assert.equal(checks, 1);

        // the check arms the next one once it has finished
        await new Promise(resolve => setImmediate(resolve));
        t.mock.timers.tick(5 * MINUTE);
        assert.equal(checks, 2);
        clearTimeout(client.staleViewTimer);
    });

    await t.test('leaves it to the resync pass when the interval is not shorter', () => {
        const client = makeClient({ interval: 15 * MINUTE });
        client.scheduleStaleViewCheck();
        assert.equal(client.staleViewTimer, null);
    });

    await t.test('arms nothing without a check state for the current connection', () => {
        const client = makeClient();
        client.staleView = null;
        client.scheduleStaleViewCheck();
        assert.equal(client.staleViewTimer, null);

        const replaced = makeClient();
        replaced.imapClient = { id: 'conn-2', usable: true };
        replaced.scheduleStaleViewCheck();
        assert.equal(replaced.staleViewTimer, null);

        const dropped = makeClient();
        dropped.imapClient.usable = false;
        dropped.scheduleStaleViewCheck();
        assert.equal(dropped.staleViewTimer, null);
    });

    await t.test('arms nothing on a closed or paused connection', () => {
        for (const flag of ['isClosed', 'isClosing', 'paused']) {
            const client = makeClient();
            client[flag] = true;
            client.scheduleStaleViewCheck();
            assert.equal(client.staleViewTimer, null, flag);
        }
    });

    await t.test('a failed check still arms the next one', async () => {
        const client = makeClient();
        let checks = 0;
        client.checkStaleMainView = async () => {
            checks++;
            throw new Error('STATUS refused');
        };

        await client.runStaleViewCheck();
        assert.equal(checks, 1);
        assert.ok(client.staleViewTimer);
        t.mock.timers.tick(5 * MINUTE);
        assert.equal(checks, 2);
        await new Promise(resolve => setImmediate(resolve));
        clearTimeout(client.staleViewTimer);
    });
});

// A connected Coremail client without IDLE, whose server reports no UIDNEXT, wired into
// checkStaleMainView() up to the network: `session` is what the primary connection sees,
// `server` what a second one is told
function makeCoremailClient(session, server) {
    const client = makeClient();
    const uidValidity = 1n;
    let closed = 0;
    client.imapClient = {
        id: 'conn-1',
        usable: true,
        host: 'mail.example.edu.cn',
        greeting: 'Coremail System IMap Server Ready(example[0])',
        capabilities: new Map([['IMAP4rev1', true]]),
        close: () => {
            closed++;
        }
    };
    client.main = { path: 'INBOX' };
    client.mailboxes.set('INBOX', {
        path: 'INBOX',
        isSelected: () => true,
        getStoredStatus: async () => ({ uidNext: false, uidValidity }),
        getMailboxStatus: () => ({ uidNext: false, uidValidity, messages: session.messages })
    });
    const queries = [];
    client.getCommandConnection = async () => ({
        usable: true,
        status: async (path, query) => {
            queries.push(query);
            return { path, uidValidity, messages: server.messages };
        }
    });
    return { client, queries, closed: () => closed };
}

test('checkStaleMainView on Coremail', async t => {
    // past the 5 minute quiet period and its random stretch of up to a quarter
    const STEP = 7 * MINUTE;

    t.beforeEach(() => t.mock.timers.enable({ apis: ['Date'], now: 0 }));
    t.afterEach(() => t.mock.timers.reset());

    await t.test('reconnects after two checks find another message count', async () => {
        const { client, queries, closed } = makeCoremailClient({ messages: 3 }, { messages: 4 });
        await client.checkStaleMainView();
        assert.equal(queries.length, 0, 'the first pass only records a baseline');
        t.mock.timers.tick(STEP);
        await client.checkStaleMainView();
        assert.equal(queries.length, 1);
        assert.equal(queries[0].messages, true);
        assert.equal(closed(), 0);
        t.mock.timers.tick(STEP);
        await client.checkStaleMainView();
        assert.equal(closed(), 1);
    });

    await t.test('leaves a connection alone that sees what the server holds', async () => {
        const { client, queries, closed } = makeCoremailClient({ messages: 4 }, { messages: 4 });
        for (let i = 0; i < 4; i++) {
            await client.checkStaleMainView();
            t.mock.timers.tick(STEP);
        }
        assert.equal(queries.length, 3);
        assert.equal(closed(), 0);
    });
});
