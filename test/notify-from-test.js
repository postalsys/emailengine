'use strict';

// isBeforeNotifyFrom (lib/email-client/notify-from.js): IMAP INTERNALDATE has whole seconds, so a
// message from the second an account was added must not be dropped as older than its notifyFrom.

const test = require('node:test');
const assert = require('node:assert').strict;

const { isBeforeNotifyFrom } = require('../lib/email-client/notify-from');
const { Mailbox } = require('../lib/email-client/imap/mailbox');
const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');

// lib/email-client/imap/mailbox.js opens Redis when it loads
registerRedisTeardown(redis);

const notifyFrom = new Date('2026-12-07T00:23:32.259Z');

test('a message from the same second as notifyFrom is announced', () => {
    // INTERNALDATE "07-Dec-2026 02:23:32 +0200", as the server reported it
    assert.equal(isBeforeNotifyFrom(new Date('2026-12-07T00:23:32.000Z'), notifyFrom), false);
    assert.equal(isBeforeNotifyFrom(new Date('2026-12-07T00:23:33.000Z'), notifyFrom), false);
});

test('a message from an earlier second is not', () => {
    assert.equal(isBeforeNotifyFrom(new Date('2026-12-07T00:23:31.000Z'), notifyFrom), true);
    assert.equal(isBeforeNotifyFrom(new Date('2026-12-07T00:23:31.999Z'), notifyFrom), true);
});

test('notifyFrom as it is stored (an ISO string) works the same', () => {
    assert.equal(isBeforeNotifyFrom(new Date('2026-12-07T00:23:32.000Z'), notifyFrom.toISOString()), false);
    assert.equal(isBeforeNotifyFrom('2026-12-07T00:23:31.000Z', notifyFrom.toISOString()), true);
});

test('without notifyFrom, or with a date that does not parse, nothing is dropped', () => {
    assert.equal(isBeforeNotifyFrom(new Date(0), null), false);
    assert.equal(isBeforeNotifyFrom(new Date(0), undefined), false);
    assert.equal(isBeforeNotifyFrom(new Date('invalid'), notifyFrom), false);
    assert.equal(isBeforeNotifyFrom(new Date(0), 'not a date'), false);
    // a server that sent no INTERNALDATE: queued as null, which new Date() reads as 1970
    assert.equal(isBeforeNotifyFrom(null, notifyFrom), false);
    assert.equal(isBeforeNotifyFrom(undefined, notifyFrom), false);
});

test('Mailbox#shouldSkipArrival goes by when the server received the message', async t => {
    const skip = (messageInfo, messageData) =>
        Mailbox.prototype.shouldSkipArrival.call(
            { connection: { notifyFrom }, previouslyConnected: 0, path: 'INBOX', logger: { debug() {} } },
            messageInfo,
            messageData,
            {}
        );

    await t.test('a message received in the second the account was added is announced', () => {
        assert.equal(skip({ date: '2026-12-07T00:23:32.000Z' }, { uid: 1, internalDate: new Date('2026-12-07T00:23:32.000Z') }), false);
    });

    await t.test('a message received now with an old Date header is announced', () => {
        assert.equal(skip({ date: '2026-01-01T00:00:00.000Z' }, { uid: 1, internalDate: new Date('2026-12-07T00:30:00.000Z') }), false);
    });

    await t.test('a message received before notifyFrom is not', () => {
        assert.equal(skip({ date: '2026-12-07T00:30:00.000Z' }, { uid: 1, internalDate: new Date('2026-12-07T00:20:00.000Z') }), true);
    });

    await t.test('without an INTERNALDATE the Date header decides', () => {
        assert.equal(skip({ date: '2026-12-07T00:20:00.000Z' }, { uid: 1 }), true);
        assert.equal(skip({ date: '2026-12-07T00:20:00.000Z' }, { uid: 1, internalDate: null }), true);
        assert.equal(skip({ date: '2026-12-07T00:30:00.000Z' }, { uid: 1 }), false);
    });
});
