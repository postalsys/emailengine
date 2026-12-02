'use strict';

// A message another connection already listed can be unknown to the session that reads it, and
// a server need not push the EXISTS to a session that is selected but not idling. The read gives
// that session one NOOP to catch up, for a UID it has not seen yet, and no more.

const test = require('node:test');
const assert = require('node:assert').strict;

const { Mailbox } = require('../lib/email-client/imap/mailbox');

function client({ uidNext, answers }) {
    const calls = [];
    const pending = [...answers];
    return {
        calls,
        mailbox: { uidNext },
        async fetchOne(uid) {
            calls.push(`fetch ${uid}`);
            return pending.shift();
        },
        async noop() {
            calls.push('noop');
        }
    };
}

const fetchOne = (connectionClient, uid) => Mailbox.prototype.fetchOneSeeingNewMail.call({}, connectionClient, uid, { uid: true });

test('reading a message the session has not seen yet', async t => {
    await t.test('a found message is returned without a NOOP', async () => {
        const c = client({ uidNext: 10, answers: [{ uid: 12 }] });
        assert.deepEqual(await fetchOne(c, 12), { uid: 12 });
        assert.deepEqual(c.calls, ['fetch 12']);
    });

    await t.test('a miss on a UID past the session UIDNEXT gets one NOOP and one more FETCH', async () => {
        const c = client({ uidNext: 10, answers: [false, { uid: 12 }] });
        assert.deepEqual(await fetchOne(c, 12), { uid: 12 });
        assert.deepEqual(c.calls, ['fetch 12', 'noop', 'fetch 12']);

        const atNext = client({ uidNext: 12, answers: [{}, false] });
        assert.equal(await fetchOne(atNext, 12), false);
        assert.deepEqual(atNext.calls, ['fetch 12', 'noop', 'fetch 12']);
    });

    await t.test('a miss on a UID the session already knows of stands', async () => {
        const c = client({ uidNext: 20, answers: [false] });
        assert.equal(await fetchOne(c, 12), false);
        assert.deepEqual(c.calls, ['fetch 12']);
    });

    await t.test('no NOOP without a known UIDNEXT', async () => {
        const c = client({ uidNext: undefined, answers: [false] });
        assert.equal(await fetchOne(c, 12), false);
        assert.deepEqual(c.calls, ['fetch 12']);
    });
});
