'use strict';

// Regression tests for Subconnection lifecycle cleanup.
//
// start(): same defect class as in IMAPClient.start() - removeAllListeners()
// on the replaced client strips the 'close' handler that removes the client
// from parent.connections and updates the Redis connection counter, so every
// subconnection reconnect leaked the previous ImapFlow instance.
//
// close(): must drop the pending 'changes' debounce timer. The mailboxMissing
// disable path closes the subconnection while the parent's listeners are still
// attached, so a surviving timer would emit on the closed instance and trigger
// a pointless sync for the removed folder.

const test = require('node:test');
const assert = require('node:assert').strict;
const EventEmitter = require('events').EventEmitter;

const { Subconnection } = require('../lib/email-client/imap/subconnection');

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

function makeFakePrevClient({ closeThrows } = {}) {
    const prev = new EventEmitter();
    prev.context = { disabled: false };
    prev.closed = false;
    prev.close = () => {
        prev.closed = true;
        if (closeThrows) {
            throw new Error('close failed');
        }
    };
    return prev;
}

function makeSubconnection({ getImapConfig } = {}) {
    const hSetExistsCalls = [];
    const stopError = new Error('stop after cleanup');

    const configCalls = [];

    const parent = {
        connections: new Set(),
        redis: {
            hSetExists: async (...args) => {
                hSetExistsCalls.push(args);
                return 1;
            }
        },
        getAccountKey: () => 'iad:test-account',
        // Mirrors IMAPClient.untrackConnection() - subconnections delegate
        // their connection-count bookkeeping to the parent
        assertNotThrottled: () => {},
        holdForThrottling: async () => null,
        untrackConnection: async imapClient => {
            if (parent.connections.delete(imapClient)) {
                await parent.redis.hSetExists(parent.getAccountKey(), 'connections', parent.connections.size.toString());
            }
        },
        // The subconnection builds its config through the parent. The default throws to abort
        // start() right after the previous-client cleanup
        getImapConfig: async (accountData, ctx) => {
            configCalls.push({ accountData, ctx });
            if (getImapConfig) {
                return await getImapConfig(accountData, ctx);
            }
            throw stopError;
        }
    };

    const subconnection = new Subconnection({
        parent,
        account: 'test-account',
        mailbox: { path: 'INBOX' },
        logger: noopLogger
    });

    return { subconnection, parent, hSetExistsCalls, stopError, configCalls };
}

test('Subconnection.start() builds its config as itself', async () => {
    // A subconnection passes itself as the context so a credential failure of its own does not
    // notify or park the account - its notify() is a no-op for exactly that reason. The parent used
    // to be reached through an injected zero-argument arrow that silently dropped the context, so
    // getImapConfig() fell back to the primary connection and reported on it instead.
    const { subconnection, configCalls, stopError } = makeSubconnection();

    await assert.rejects(
        () => subconnection.start(),
        err => err === stopError
    );

    assert.equal(configCalls.length, 1);
    assert.equal(configCalls[0].ctx, subconnection, 'the subconnection must be the reporting context');
    assert.equal(configCalls[0].accountData, null, 'the subconnection loads no account data of its own');
});

test('Subconnection.start() previous client cleanup', async t => {
    await t.test('removes the replaced client from parent connection tracking', async () => {
        const { subconnection, parent, hSetExistsCalls, stopError } = makeSubconnection();
        const prev = makeFakePrevClient();
        subconnection.imapClient = prev;
        parent.connections.add(prev);

        await assert.rejects(() => subconnection.start(), stopError);

        assert.equal(prev.closed, true);
        assert.equal(prev.context.disabled, true);
        assert.equal(subconnection.imapClient, null);
        assert.equal(parent.connections.has(prev), false, 'replaced client must be dropped from the parent connections set');

        const counterWrites = hSetExistsCalls.filter(args => args[1] === 'connections');
        assert.equal(counterWrites.length, 1, 'connection counter must be updated once');
        assert.equal(counterWrites[0][2], '0');
    });

    await t.test('cleanup still runs when close() throws', async () => {
        const { subconnection, parent, hSetExistsCalls, stopError } = makeSubconnection();
        const prev = makeFakePrevClient({ closeThrows: true });
        subconnection.imapClient = prev;
        parent.connections.add(prev);

        await assert.rejects(() => subconnection.start(), stopError);

        assert.equal(parent.connections.has(prev), false);
        assert.equal(hSetExistsCalls.filter(args => args[1] === 'connections').length, 1);
    });

    await t.test('leaves an error sink on the replaced client', async () => {
        // Same reasoning as in IMAPClient.start(): the replaced client is closed
        // but its socket teardown continues, and an ImapFlow client with no
        // 'error' listener rethrows the failure into the global handler
        const { subconnection, parent, stopError } = makeSubconnection();
        const prev = makeFakePrevClient();
        subconnection.imapClient = prev;
        parent.connections.add(prev);

        await assert.rejects(() => subconnection.start(), stopError);

        assert.equal(prev.listenerCount('error'), 1, 'the replaced client must keep an error listener');
        assert.doesNotThrow(() => prev.emit('error', Object.assign(new Error('read ECONNRESET'), { code: 'ECONNRESET' })));
    });

    await t.test('untracks the client when connect() bails after close()', async () => {
        // start() registers the new client in parent connection tracking
        // before connect() runs its isClosing/isClosed check. When close()
        // lands during start()'s awaits, connect() bails without opening a
        // socket, so the 'close' listener never fires - the bail path must
        // drop the tracking entry itself
        const { subconnection, parent, hSetExistsCalls } = makeSubconnection({
            getImapConfig: async () => ({
                host: '127.0.0.1',
                port: 9993,
                secure: false,
                auth: { user: 'u', pass: 'p' }
            })
        });

        // close() landed while start() was awaiting the IMAP config
        subconnection.isClosed = true;

        await subconnection.start();

        assert.equal(parent.connections.size, 0, 'the bailed client must be dropped from parent connection tracking');
        const counterWrites = hSetExistsCalls.filter(args => args[1] === 'connections');
        assert.equal(counterWrites[counterWrites.length - 1][2], '0', 'the connection counter must be written back to zero');
    });
});

test('Subconnection.close() timer cleanup', async t => {
    await t.test('drops the pending changes debounce', t => {
        t.mock.timers.enable({ apis: ['setTimeout'] });

        const { subconnection } = makeSubconnection();
        let changesEmitted = 0;
        subconnection.on('changes', () => changesEmitted++);

        // Arm the debounce as a flags/exists notification would, then close
        // before it fires
        subconnection.requestSync();
        subconnection.close();

        t.mock.timers.tick(1000);

        assert.equal(changesEmitted, 0, 'a closed subconnection must not emit changes');
        assert.equal(subconnection.emitTimer, false, 'close() must drop the debounce timer handle');
    });
});
