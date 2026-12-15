'use strict';

// The learned IDLE interval end to end, as the accounts of one host meet it: the real IMAPClient
// state (learnedIdleInterval) and close recording (recordIdleClose) and applyIdleSettings(), driven
// by simulated servers on a fake clock. What is simulated here is only the server and the timing of
// connections: when a session ends for the restart interval it ran, and how long the reconnect
// backoff waits.
//
// Generated: one to four accounts connecting at random offsets, against a server that cuts a
// session after a random quiet time, or one that ends every session at a random age whatever the
// client does. Every account learns on its own: the interval was shared per host at first, and a
// host with tens of thousands of accounts then learned a short interval from unrelated drops and
// could never relax it (the last tests here).

const test = require('node:test');
const assert = require('node:assert').strict;

require('./helpers/mock-db').installDbMock();

const { ImapFlow } = require('imapflow');
const { IMAPClient } = require('../lib/email-client/imap-client');
const { ReconnectBackoff } = require('../lib/email-client/reconnect-backoff');
const { STABLE_CONNECTION_TIME } = require('../lib/consts');
const { applyIdleSettings } = require('../lib/email-client/imap/idle-settings');
const { STABLE_SESSION, RELAX_AFTER } = require('../lib/email-client/imap/adaptive-idle');
const { createMockLogger } = require('./helpers/mock-logger');
const { forAll, gen } = require('./helpers/property');

const SECOND = 1000;
const MINUTE = 60 * SECOND;
const HOST = 'imap.example.nl';
// login and SELECT, after which ImapFlow waits its auto-IDLE delay before the first IDLE is written
const SETUP = 1 * SECOND;

// The auto-IDLE delay ImapFlow itself picks for a connection config
const autoIdleDelayFor = config => new ImapFlow({ host: '127.0.0.1', port: 1, auth: { user: 'u', pass: 'p' }, logger: false, ...config }).autoIdleDelay;
// The close backoff a short-lived primary connection reconnects through, as IMAPClient builds it,
// without the jitter
const closeBackoff = () => new ReconnectBackoff({ baseDelay: 2000, maxDelay: 30000, jitter: 0 });

// When a session that ran `maxIdleTime` ends: `{ endsAt, lastWrite }` relative to connecting, or
// endsAt Infinity for one the server keeps
function sessionEnd(server, maxIdleTime, autoIdleDelay) {
    const idleStart = SETUP + autoIdleDelay;
    if (server.quietLimit) {
        if (maxIdleTime && maxIdleTime < server.quietLimit) {
            return { endsAt: Infinity };
        }
        return { endsAt: idleStart + server.quietLimit, lastWrite: idleStart };
    }
    // a session cap: the last write is the last IDLE restart before it
    let lastWrite = idleStart;
    while (maxIdleTime && lastWrite + maxIdleTime < server.sessionCap) {
        lastWrite += maxIdleTime;
    }
    return { endsAt: server.sessionCap, lastWrite };
}

async function simulate(t, { server, offsets, horizon, blips = [] }) {
    let clock = 1.8e12;
    t.mock.timers.enable({ apis: ['Date'], now: clock });
    const setClock = at => {
        clock = at;
        t.mock.timers.setTime(at);
    };
    try {
        const accounts = offsets.map((offset, i) => {
            const client = Object.assign(Object.create(IMAPClient.prototype), { account: `a${i}`, logger: createMockLogger() });
            return { client, backoff: closeBackoff(), connectAt: clock + offset, session: null };
        });
        const connect = async account => {
            const config = { host: HOST };
            applyIdleSettings(config, {}, account.client.learnedIdleInterval(HOST));
            const autoIdleDelay = autoIdleDelayFor(config);
            const end = sessionEnd(server, config.maxIdleTime, autoIdleDelay);
            account.session = {
                connectedAt: clock,
                ran: config.maxIdleTime,
                endsAt: clock + end.endsAt,
                lastWrite: clock + (end.lastWrite || 0)
            };
            // a network blip the server had nothing to do with, on a session it would have kept: at
            // a random point of the IDLE restart cycle, so its quiet time is anything up to the interval
            const blip = account.session.endsAt === Infinity && blips.shift();
            if (blip) {
                account.session.endsAt = clock + blip.after;
                account.session.lastWrite = account.session.endsAt - Math.floor(blip.phase * (config.maxIdleTime || autoIdleDelay));
            }
            account.connectAt = Infinity;
        };
        const end = 1.8e12 + horizon;
        for (;;) {
            const next = accounts
                .flatMap(account => [
                    { at: account.connectAt, account, connect: true },
                    { at: account.session ? account.session.endsAt : Infinity, account }
                ])
                .sort((a, b) => a.at - b.at)[0];
            if (!(next.at < end)) {
                break;
            }
            setClock(next.at);
            if (next.connect) {
                await connect(next.account);
                continue;
            }
            const { session } = next.account;
            next.account.client.recordIdleClose({
                options: { host: HOST },
                connectedAt: session.connectedAt,
                lastClientWrite: session.lastWrite,
                idlingAtClose: true,
                maxIdleTime: session.ran || false,
                context: {}
            });
            next.account.session = null;
            // a session that did not prove itself stable goes through the growing close backoff
            const age = clock - session.connectedAt;
            next.account.connectAt = clock + (age >= STABLE_CONNECTION_TIME ? 0 : next.account.backoff.nextDelay());
        }
        for (const account of accounts) {
            account.state = account.client.idleLearning ? account.client.idleLearning.state : null;
        }
        return { accounts, now: clock };
    } finally {
        t.mock.timers.reset();
    }
}

const offsets = gen.array(gen.integer(0, 90 * SECOND), 1, 4);

test('every account of a host that cuts quiet sessions ends with an interval it runs and survives', async t => {
    await forAll(
        gen.record({ quietLimit: gen.integer(20, 120), offsets }),
        async ({ quietLimit, offsets }) => {
            const server = { quietLimit: quietLimit * SECOND };
            const { accounts } = await simulate(t, { server, offsets, horizon: 2 * 3600 * 1000 });
            for (const { state, session } of accounts) {
                assert.ok(state && state.interval, 'an interval was learned');
                assert.ok(!(state.cappedUntil > 0), 'never taken for a session cap');
                assert.ok(state.interval < server.quietLimit);
                assert.ok(session && session.endsAt === Infinity, 'every account ends on a session the server keeps');
                assert.strictEqual(session.ran, state.interval);
            }
        },
        { runs: 150 }
    );
});

test('network blips on a working interval never cap an account or lift its interval past the limit', async t => {
    const blip = gen.record({ after: gen.integer(31 * MINUTE, 6 * 3600 * 1000), phase: random => random() });
    await forAll(
        gen.record({ quietLimit: gen.integer(20, 120), offsets, blips: gen.array(blip, 1, 30) }),
        async ({ quietLimit, offsets, blips }) => {
            const server = { quietLimit: quietLimit * SECOND };
            // long enough for blipped sessions over 30 minutes to relax the interval too
            const { accounts } = await simulate(t, { server, offsets, blips, horizon: 48 * 3600 * 1000 });
            for (const { state } of accounts) {
                assert.ok(state && state.interval, 'an interval is still learned');
                assert.ok(!(state.cappedUntil > 0), 'never taken for a session cap');
                assert.ok(state.interval < server.quietLimit, `interval ${state.interval} below the limit ${server.quietLimit}`);
            }
        },
        { runs: 100 }
    );
});

test('every account of a host that caps session age recognises it and is left alone', async t => {
    await forAll(
        gen.record({ sessionCap: gen.integer(3, 15), offsets }),
        async ({ sessionCap, offsets }) => {
            const server = { sessionCap: sessionCap * MINUTE };
            const { accounts, now } = await simulate(t, { server, offsets, horizon: 12 * server.sessionCap });
            for (const { state, session } of accounts) {
                assert.ok(state && state.cappedUntil > now, 'recognised as a session cap');
                assert.strictEqual(state.interval, null);
                // back on the default, and nothing learned during the cooldown
                assert.ok(!session || !session.ran || session.connectedAt < now - 2 * server.sessionCap);
            }
        },
        { runs: 150 }
    );
});

// A healthy host with very many accounts: sessions are cut now and then by things that have
// nothing to do with an idle timer, each account seeing one such drop at most every few hours.
// Shared per host, any two of those drops that happened to agree taught every account of the host
// a short interval (22.5 seconds on a host with some 60 000 accounts), and the next drop anywhere
// reset the run of stable sessions that relaxing waits for.
const client = account => Object.assign(Object.create(IMAPClient.prototype), { account, logger: createMockLogger() });
const droppedIdle = (now, quiet = 30 * SECOND) => ({
    options: { host: HOST },
    connectedAt: now - quiet - 15 * SECOND,
    lastClientWrite: now - quiet,
    idlingAtClose: true,
    maxIdleTime: false,
    context: {}
});

test('unrelated drops across the accounts of a large host teach no account an interval', () => {
    const start = 1.8e12;
    const accounts = Array.from({ length: 2000 }, (entry, i) => client(`a${i}`));
    // one drop per account, a minute apart, all after the same quiet time
    accounts.forEach((account, i) => account.recordIdleClose(droppedIdle(start + i * MINUTE), start + i * MINUTE));
    for (const account of accounts) {
        assert.strictEqual(account.learnedIdleInterval(HOST), null);
        assert.ok(!account.logger.entries.some(entry => /IDLE restart interval/.test(entry.msg)));
    }
});

test('an account that learned an interval relaxes it on its own long sessions, whatever other accounts drop', () => {
    const start = 1.8e12;
    const learner = client('learner');
    const other = client('other');
    learner.recordIdleClose(droppedIdle(start), start);
    learner.recordIdleClose(droppedIdle(start + MINUTE), start + MINUTE);
    assert.strictEqual(learner.learnedIdleInterval(HOST), 18 * SECOND);
    assert.strictEqual(learner.learnedIdleInterval('imap.other.example'), null, 'learned for that host only');
    assert.strictEqual(other.learnedIdleInterval(HOST), null, 'and for that account only');
    assert.ok(learner.logger.entries.some(entry => entry.level === 'warn' && entry.msg === 'Learned an IDLE restart interval for the account'));

    for (let i = 1; i <= RELAX_AFTER; i++) {
        const at = start + i * (STABLE_SESSION + MINUTE);
        // another account of the host drops between every two of the learner's long sessions
        other.recordIdleClose(droppedIdle(at - SECOND), at - SECOND);
        learner.recordIdleClose({ options: { host: HOST }, connectedAt: at - STABLE_SESSION, lastClientWrite: at, maxIdleTime: 18 * SECOND, context: {} }, at);
    }
    assert.strictEqual(learner.learnedIdleInterval(HOST), 27 * SECOND);
    assert.ok(learner.logger.entries.some(entry => entry.level === 'info' && entry.msg === 'Relaxed the learned IDLE restart interval of the account'));
});

test('recordIdleClose() measures from when the connection closed, keeps nothing for a close that says nothing', () => {
    const account = client('a');
    const closedAt = 1.8e12;
    // lastClientWrite 30 s before the close: two of them teach 18 s, whatever the handler awaited
    account.recordIdleClose(droppedIdle(closedAt), closedAt);
    assert.ok(account.idleLearning, 'a pending drop is kept');
    account.recordIdleClose(droppedIdle(closedAt + MINUTE), closedAt + MINUTE);
    assert.strictEqual(account.learnedIdleInterval(HOST.toUpperCase()), 18 * SECOND);

    const quiet = client('b');
    quiet.recordIdleClose({ options: { host: HOST }, connectedAt: null, context: {} }, closedAt);
    quiet.recordIdleClose({ options: { host: HOST }, connectedAt: closedAt - 3600 * SECOND, lastClientWrite: closedAt, context: {} }, closedAt);
    quiet.recordIdleClose({ connectedAt: closedAt - 45 * SECOND, lastClientWrite: closedAt - 30 * SECOND, idlingAtClose: true, context: {} }, closedAt);
    assert.strictEqual(quiet.idleLearning ?? null, null);

    // a pending drop that a long session ends leaves nothing behind
    const cleared = client('c');
    cleared.recordIdleClose(droppedIdle(closedAt), closedAt);
    cleared.recordIdleClose({ options: { host: HOST }, connectedAt: closedAt - 3600 * SECOND, lastClientWrite: closedAt, context: {} }, closedAt + MINUTE);
    assert.strictEqual(cleared.idleLearning, null);
});

test('what an account learned on one host is dropped when it moves to another', () => {
    const account = client('a');
    const at = 1.8e12;
    account.recordIdleClose(droppedIdle(at), at);
    account.recordIdleClose(droppedIdle(at + MINUTE), at + MINUTE);
    assert.strictEqual(account.learnedIdleInterval(HOST), 18 * SECOND);
    account.recordIdleClose(Object.assign(droppedIdle(at + 2 * MINUTE), { options: { host: 'imap.other.example' } }), at + 2 * MINUTE);
    assert.strictEqual(account.learnedIdleInterval(HOST), null);
    assert.strictEqual(account.idleLearning.host, 'imap.other.example');

    // a close on the new host that teaches nothing still drops it, so the account is no longer counted as learned
    for (const host of ['imap.other.example', 'mail.zxcs.nl']) {
        const moved = client('b');
        moved.recordIdleClose(droppedIdle(at), at);
        moved.recordIdleClose(droppedIdle(at + MINUTE), at + MINUTE);
        assert.strictEqual(moved.learnedIdleInterval(HOST), 18 * SECOND);
        const closedAt = at + 2 * 3600 * SECOND;
        moved.recordIdleClose({ options: { host }, connectedAt: closedAt - 3600 * SECOND, lastClientWrite: closedAt, context: {} }, closedAt);
        assert.strictEqual(moved.idleLearning, null, host);
    }
});

test('an account on a host that caps sessions whatever the client does (Vimexx) learns nothing', () => {
    const at = 1.8e12;
    for (const host of ['mail.zxcs.nl', 'MAIL.ZXCS.NL', 'web0123.zxcs.nl', 'zxcs.nl']) {
        const account = client('a');
        // sessions that end at the same age over and over, as theirs do
        for (let i = 0; i < 4; i++) {
            account.recordIdleClose(Object.assign(droppedIdle(at + i * 6 * MINUTE, 120 * SECOND), { options: { host } }), at + i * 6 * MINUTE);
        }
        assert.strictEqual(account.idleLearning, undefined, host);
        assert.strictEqual(account.learnedIdleInterval(host), null);
        assert.deepStrictEqual(account.logger.entries, []);
    }
    // the same drops on a host that merely ends in the name do teach
    const other = client('b');
    for (let i = 0; i < 2; i++) {
        other.recordIdleClose(Object.assign(droppedIdle(at + i * 6 * MINUTE, 120 * SECOND), { options: { host: 'mail.notzxcs.nl' } }), at + i * 6 * MINUTE);
    }
    assert.strictEqual(other.learnedIdleInterval('mail.notzxcs.nl'), 72 * SECOND);
});

test('IMAPClient.close() marks the connection as closed on purpose, so nothing is learned from it', () => {
    // Regression: a pause, a worker shutdown, a move to another worker or a requested reconnect
    // closed the primary connection without marking it, and the close handler took it for a
    // server drop (an idling session an operator paused was enough to cap a host for a day)
    const primary = Object.assign(droppedIdle(Date.now()), { close() {} });
    const closing = Object.assign(client('a'), { imapClient: primary, commandClient: null, closeSubconnections() {} });
    closing.close();
    assert.strictEqual(primary.context.disabled, true);
    closing.recordIdleClose(primary);
    assert.strictEqual(closing.idleLearning ?? null, null, 'no observation');
});
