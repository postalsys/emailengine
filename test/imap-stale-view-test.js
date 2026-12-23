'use strict';

// A server can keep a long-lived IMAP session alive while its view of the selected mailbox stops
// moving: no EXISTS arrives, and FETCH or SEARCH on that session answer from the frozen view, so
// the account stays "connected" and receives nothing until it reconnects. Observed on a Zoho
// hosted mailbox for more than nine days, while LIST and STATUS of other folders kept answering
// OK every resync pass. stale-view.js decides when a second connection looks at the main mailbox
// and when what it sees is reason enough to drop the primary connection.
//
// Pure: no Redis, no connections - the module under test is dependency-free.

const test = require('node:test');
const assert = require('node:assert').strict;

const {
    staleCheckInterval,
    knownUidNext,
    viewMark,
    planStaleViewProbe,
    evaluateStaleViewProbe,
    STALE_CONFIRMATIONS
} = require('../lib/email-client/imap/stale-view');

const MINUTE = 60 * 1000;
const INTERVAL = 60 * MINUTE;
const UIDVALIDITY = 1717171717n;

const known = (uidNext, uidValidity = UIDVALIDITY) => ({ uidNext, uidValidity });
const server = (uidNext, uidValidity = UIDVALIDITY) => ({ path: 'INBOX', uidNext, uidValidity });

// Runs planStaleViewProbe() from a fresh connection until the first pass that probes
const quietUntilProbe = (uidNext, start) => {
    let first = planStaleViewProbe(null, uidNext, start, INTERVAL);
    let second = planStaleViewProbe(first.state, uidNext, start + INTERVAL, INTERVAL);
    assert.equal(second.probe, true);
    return second.state;
};

test('knownUidNext', async t => {
    await t.test('a healthy session is ahead of the store by the message it just fetched', () => {
        // A partial sync stores the snapshot it took before fetching, and ImapFlow moves the
        // session's UIDNEXT once the FETCH returns the new UID. The arrival has to count, or a
        // quiet account that received one message would keep being probed
        assert.equal(knownUidNext(100, 101), 101);
        const baseline = planStaleViewProbe(null, 100, 0, INTERVAL).state;
        assert.equal(planStaleViewProbe(baseline, knownUidNext(100, 101), INTERVAL, INTERVAL).probe, false);
    });

    await t.test('a session that knows the server UIDNEXT is not behind a lagging store', () => {
        // A message delivered and expunged before the primary fetched it leaves the stored
        // UIDNEXT behind for good on a CONDSTORE server; the SELECT of the session after a
        // reconnect reports the server's value, so the check must not reconnect again
        const state = { checkedAt: 0, mark: 101, confirmations: 1 };
        const result = evaluateStaleViewProbe(state, known(knownUidNext(100, 101)), server(101), INTERVAL);
        assert.equal(result.ahead, false);
        assert.equal(result.state.confirmations, 0);
    });

    await t.test('falls back to whichever value is available', () => {
        assert.equal(knownUidNext(100, false), 100);
        assert.equal(knownUidNext(false, 100), 100);
        assert.equal(knownUidNext(false, false), false);
        assert.equal(knownUidNext(0, undefined), false);
    });
});

test('planStaleViewProbe', async t => {
    await t.test('does nothing while the check is disabled', () => {
        for (const interval of [0, false, null, undefined]) {
            assert.deepEqual(planStaleViewProbe(null, 100, 0, interval), { probe: false, state: null });
        }
    });

    await t.test('does nothing without a known UIDNEXT to compare against', () => {
        for (const uidNext of [false, 0, undefined]) {
            assert.deepEqual(planStaleViewProbe(null, uidNext, 0, INTERVAL), { probe: false, state: null });
        }
    });

    await t.test('the first pass on a connection only records a baseline', () => {
        const result = planStaleViewProbe(null, 100, 1000, INTERVAL);
        assert.equal(result.probe, false);
        assert.deepEqual(result.state, { checkedAt: 1000, mark: 100, confirmations: 0 });
    });

    await t.test('probes once the known UIDNEXT has not moved for the interval', () => {
        const baseline = planStaleViewProbe(null, 100, 0, INTERVAL).state;
        assert.equal(planStaleViewProbe(baseline, 100, INTERVAL - 1, INTERVAL).probe, false);
        assert.equal(planStaleViewProbe(baseline, 100, INTERVAL, INTERVAL).probe, true);
    });

    await t.test('a probe that never answers waits a whole interval before the next one', () => {
        const baseline = planStaleViewProbe(null, 100, 0, INTERVAL).state;
        const probed = planStaleViewProbe(baseline, 100, INTERVAL, INTERVAL);
        assert.equal(probed.probe, true);
        // the probe failed, so evaluateStaleViewProbe() never ran; the next resync pass follows
        assert.equal(planStaleViewProbe(probed.state, 100, INTERVAL + MINUTE, INTERVAL).probe, false);
        assert.equal(planStaleViewProbe(probed.state, 100, 2 * INTERVAL, INTERVAL).probe, true);
    });

    await t.test('an arrival seen by the primary connection starts the quiet period over', () => {
        const baseline = planStaleViewProbe(null, 100, 0, INTERVAL).state;
        const result = planStaleViewProbe(baseline, 101, INTERVAL, INTERVAL);
        assert.equal(result.probe, false);
        assert.deepEqual(result.state, { checkedAt: INTERVAL, mark: 101, confirmations: 0 });
    });
});

test('evaluateStaleViewProbe', async t => {
    await t.test('a server that is not ahead clears the confirmations', () => {
        const state = { checkedAt: 0, mark: 100, confirmations: 1 };
        const result = evaluateStaleViewProbe(state, known(100), server(100), INTERVAL);
        assert.deepEqual(result, { stale: false, ahead: false, state: { checkedAt: INTERVAL, mark: 100, confirmations: 0 } });
    });

    await t.test('one probe finding the server ahead is not enough', () => {
        const state = quietUntilProbe(100, 0);
        const result = evaluateStaleViewProbe(state, known(100), server(167), INTERVAL);
        assert.equal(result.ahead, true);
        assert.equal(result.stale, false);
        assert.equal(result.state.confirmations, 1);
    });

    await t.test(`${STALE_CONFIRMATIONS} probes in a row finding the server ahead mark the view stale`, () => {
        let state = quietUntilProbe(100, 0);
        let now = INTERVAL;
        let result;
        for (let i = 0; i < STALE_CONFIRMATIONS; i++) {
            result = evaluateStaleViewProbe(state, known(100), server(167), now);
            now += INTERVAL;
            state = planStaleViewProbe(result.state, 100, now, INTERVAL).state;
        }
        assert.equal(result.stale, true);
        // the next connection's streak does not inherit this one
        assert.equal(result.state.confirmations, 0);
    });

    await t.test('an arrival seen while the probe was running proves the connection alive', () => {
        const state = { checkedAt: 0, mark: 100, confirmations: 1 };
        const result = evaluateStaleViewProbe(state, known(101), server(167), INTERVAL);
        assert.deepEqual(result, { stale: false, ahead: false, state: { checkedAt: INTERVAL, mark: 101, confirmations: 0 } });
    });

    await t.test('a frozen session is behind the server even when it agrees with the store', () => {
        // The stale session reports the UIDNEXT it had when its view stopped moving
        const state = { checkedAt: 0, mark: 236, confirmations: 1 };
        assert.equal(evaluateStaleViewProbe(state, known(knownUidNext(236, 236)), server(303), INTERVAL).stale, true);
    });

    await t.test('UIDs of another folder incarnation are not compared', () => {
        const state = { checkedAt: 0, mark: 100, confirmations: 1 };
        assert.equal(evaluateStaleViewProbe(state, known(100), server(167, 99n), INTERVAL).ahead, false);
        assert.equal(evaluateStaleViewProbe(state, known(100, false), server(167), INTERVAL).ahead, false);
    });

    await t.test('a STATUS answer without UIDNEXT is not a finding', () => {
        const state = { checkedAt: 0, mark: 100, confirmations: 1 };
        for (const answer of [null, { path: 'INBOX', uidValidity: UIDVALIDITY }]) {
            const result = evaluateStaleViewProbe(state, known(100), answer, INTERVAL);
            assert.equal(result.ahead, false);
            assert.equal(result.state.confirmations, 0);
        }
    });

    await t.test('without a known UIDNEXT the check has no state', () => {
        const state = { checkedAt: 0, mark: 100, confirmations: 1 };
        assert.deepEqual(evaluateStaleViewProbe(state, known(false), server(167), INTERVAL), { stale: false, ahead: false, state: null });
    });
});

test('a server that reports no UIDNEXT', async t => {
    // Coremail (163.com, 126.com) answers "* STATUS INBOX (MESSAGES 4 UIDVALIDITY 1)" whatever is asked
    const session = (messages, uidNext = false) => ({ uidNext, uidValidity: UIDVALIDITY, messages });
    const status = (messages, uidValidity = UIDVALIDITY) => ({ path: 'INBOX', uidValidity, messages });

    await t.test('the message count marks the view until a UIDNEXT is known', () => {
        assert.equal(viewMark(session(4)), 'messages:4');
        assert.equal(viewMark(session(0)), 'messages:0');
        assert.equal(viewMark(session(4, 101)), 101);
        assert.equal(viewMark({ uidNext: false }), false);
    });

    await t.test('two probes in a row with another count mark the view stale', () => {
        // with and without a UIDNEXT derived from a fetched UID, for arrivals and deletions
        for (const known of [session(4), session(4, 101), session(0)]) {
            for (const count of [known.messages + 1, known.messages + 2]) {
                const first = evaluateStaleViewProbe(quietUntilProbe(viewMark(known), 0), known, status(count), INTERVAL);
                assert.equal(first.ahead, true);
                assert.equal(first.stale, false);
                assert.equal(evaluateStaleViewProbe(first.state, known, status(count), 2 * INTERVAL).stale, true);
            }
        }
        assert.equal(evaluateStaleViewProbe(quietUntilProbe(101, 0), session(4, 101), status(3), INTERVAL).ahead, true);
    });

    await t.test('an equal count clears the confirmations', () => {
        const state = { checkedAt: 0, mark: 101, confirmations: 1 };
        const result = evaluateStaleViewProbe(state, session(4, 101), status(4), INTERVAL);
        assert.equal(result.ahead, false);
        assert.equal(result.state.confirmations, 0);
    });

    await t.test('a count of another folder incarnation is not compared', () => {
        const state = { checkedAt: 0, mark: 101, confirmations: 1 };
        assert.equal(evaluateStaleViewProbe(state, session(4, 101), status(5, 99n), INTERVAL).ahead, false);
    });

    await t.test('UIDNEXT decides when both sides have one', () => {
        const state = { checkedAt: 0, mark: 101, confirmations: 1 };
        const answer = Object.assign(status(3), { uidNext: 101 });
        assert.equal(evaluateStaleViewProbe(state, session(4, 101), answer, INTERVAL).ahead, false);
    });
});

test('staleCheckInterval', async t => {
    await t.test('Coremail without IDLE is checked by default, and a configured value still wins', () => {
        assert.equal(staleCheckInterval(null, 'mail.example.edu.cn', true), 5 * MINUTE);
        assert.equal(staleCheckInterval(null, 'mail.example.edu.cn', false), 0);
        assert.equal(staleCheckInterval(INTERVAL, 'imap.126.com', true), INTERVAL);
        assert.equal(staleCheckInterval(0, 'imap.126.com', true), 0);
    });

    await t.test('without a configured value only the listed providers are checked', () => {
        assert.equal(staleCheckInterval(null, 'imap.feishu.cn'), 5 * MINUTE);
        assert.equal(staleCheckInterval(null, 'IMAP.FEISHU.CN'), 5 * MINUTE);
        assert.equal(staleCheckInterval(undefined, 'imap.larksuite.com'), 5 * MINUTE);
        assert.equal(staleCheckInterval(null, 'imap.gmail.com'), 0);
        assert.equal(staleCheckInterval(null, ''), 0);
        assert.equal(staleCheckInterval(null, undefined), 0);
    });

    await t.test('a host that only ends in the same letters is not the provider', () => {
        assert.equal(staleCheckInterval(null, 'imap.notfeishu.cn'), 0);
        assert.equal(staleCheckInterval(null, 'imap.feishu.cn.example.com'), 0);
    });

    await t.test('a configured value applies to every host', () => {
        assert.equal(staleCheckInterval(INTERVAL, 'imap.gmail.com'), INTERVAL);
        assert.equal(staleCheckInterval(INTERVAL, 'imap.feishu.cn'), INTERVAL);
    });

    await t.test('0 turns the check off everywhere, a value that is not a duration too', () => {
        assert.equal(staleCheckInterval(0, 'imap.feishu.cn'), 0);
        assert.equal(staleCheckInterval('soon', 'imap.feishu.cn'), 0);
        assert.equal(staleCheckInterval(NaN, 'imap.feishu.cn'), 0);
        assert.equal(staleCheckInterval(-1, 'imap.feishu.cn'), 0);
    });
});
