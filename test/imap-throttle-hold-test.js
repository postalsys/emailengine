'use strict';

// Gmail over IMAP cuts off an account past its command or bandwidth limit: `* BYE [OVERQUOTA]` in
// the middle of a session, `NO [ALERT]` at login. EmailEngine took the refused login for a refused
// credential, threw the access token away, and reconnected within 30 seconds every time, which kept
// the account throttled (recorded on 2026-12-31: 38 cut sessions and 22 refused logins in 36
// minutes). Pinned here: the hold itself, and the real IMAPClient against a scripted server.

const test = require('node:test');
const assert = require('node:assert').strict;
const crypto = require('node:crypto');

const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const { startMockImapServer, mockImapConnection, waitForCondition } = require('./integration/helpers');
const { noopLogger } = require('./helpers/auth-failure');
const { IMAPClient } = require('../lib/email-client/imap-client');
const { Subconnection } = require('../lib/email-client/imap/subconnection');
const { assignRelayStatus } = require('../lib/email-client/imap/connection-errors');
const { ThrottleHold, throttleRefusal, HOLD_BASE_DELAY, HOLD_JITTER } = require('../lib/email-client/imap/throttle-hold');
const { MAX_BACKOFF_DELAY, STABLE_CONNECTION_TIME, THROTTLED_UNTIL_FIELD } = require('../lib/consts');

registerRedisTeardown(redis);

const THROTTLED = 'Account exceeded command or bandwidth limits.';
const LOGIN_REFUSAL = `NO [ALERT] ${THROTTLED} (Failure)`;
const SESSION_CUT = `* BYE [OVERQUOTA] ${THROTTLED}`;

const isBetween = (value, min, max) => assert.ok(value >= min && value <= max, `${value} is not between ${min} and ${max}`);
const poll = (check, message) => waitForCondition(check, { interval: 10, timeout: 5000, message });

test('ThrottleHold', async t => {
    await t.test('grows while the server keeps throttling, up to the longest backoff', () => {
        const hold = new ThrottleHold();
        let now = Date.now();
        const lengths = [];
        for (let i = 0; i < 5; i++) {
            assert.equal(hold.start(now), true);
            lengths.push(hold.remaining(now));
            now = hold.until;
        }
        [HOLD_BASE_DELAY, HOLD_BASE_DELAY * 2, HOLD_BASE_DELAY * 4, MAX_BACKOFF_DELAY, MAX_BACKOFF_DELAY].forEach((expected, i) =>
            isBetween(lengths[i], expected, expected + HOLD_JITTER)
        );
    });

    await t.test('counts one incident once, however many connections report it', () => {
        const hold = new ThrottleHold();
        const now = Date.now();
        hold.start(now);
        const until = hold.until;
        assert.equal(hold.start(now + 1000), false);
        assert.equal(hold.until, until);
        assert.equal(hold.backoff.attempts, 1);
    });

    await t.test('starts over once the account was served for a while', () => {
        const hold = new ThrottleHold();
        hold.start(Date.now());
        hold.start(hold.until + STABLE_CONNECTION_TIME - 1);
        isBetween(hold.backoff.attempts, 2, 2);
        const now = hold.until + STABLE_CONNECTION_TIME;
        hold.start(now);
        isBetween(hold.remaining(now), HOLD_BASE_DELAY, HOLD_BASE_DELAY + HOLD_JITTER);
    });

    await t.test('a released hold is over, and the next one still grows', () => {
        const hold = new ThrottleHold();
        const now = Date.now();
        hold.start(now);
        hold.release(now + 1);
        assert.equal(hold.remaining(now + 1), 0);
        hold.start(now + 2);
        isBetween(hold.remaining(now + 2), HOLD_BASE_DELAY * 2, HOLD_BASE_DELAY * 2 + HOLD_JITTER);
    });
});

test('a command cut off by the throttling BYE is answered with 429', () => {
    const cut = reason => Object.assign(new Error('Connection not available'), { code: 'NoConnection', reason });
    assert.equal(assignRelayStatus(cut(THROTTLED)).statusCode, 429);
    assert.equal(assignRelayStatus(cut('Session expired')).statusCode, 503);
});

// A real IMAPClient logged in to a scripted server. `sessions` holds the logged in connections, in
// order, with their send()
async function createAccount(t, { auth = { user: 'testuser', pass: 'pass' }, capabilities, onCommand } = {}) {
    const account = `throttle-${crypto.randomBytes(6).toString('hex')}`;
    const sessions = [];
    const logins = [];
    const mock = await startMockImapServer({
        inbox: true,
        capabilities,
        onCommand(command) {
            if (['LOGIN', 'AUTHENTICATE'].includes(command.cmd)) {
                logins.push(command.cmd);
            }
            if (onCommand && onCommand(command)) {
                return true;
            }
            if (command.cmd === 'LOGIN') {
                sessions.push(command);
            }
            return false;
        }
    });

    const client = new IMAPClient(account, { runIndex: 1, logger: noopLogger, accountLogger: { enabled: false, log() {}, reload: async () => {} }, redis });
    const accountData = { account, imap: { auth }, path: '*' };
    const invalidated = [];
    const notifications = [];
    client.logger = noopLogger;
    client.accountObject = {
        account,
        loadAccountData: async () => accountData,
        invalidateAccessToken: async () => invalidated.push(true),
        // createCommandConnection() is called directly below
        getLock: () => null
    };
    client.getImapConfig = async () => mockImapConnection(mock.port, { id: client.cid, auth, logger: false });
    client.notificationHandler = { notify: async (mailbox, event, data) => notifications.push({ event, data }) };
    // the sync is not what is tested
    client.syncMailboxes = async () => {
        client.state = 'connected';
        await client.setStateVal();
    };
    await redis.hset(client.getAccountKey(), { account, state: 'init' });

    t.after(async () => {
        client.close();
        await mock.close();
        const keys = await redis.keys(`*${account}*`);
        if (keys.length) {
            await redis.del(...keys);
        }
    });

    return {
        client,
        sessions,
        logins,
        invalidated,
        errors: () => notifications.filter(({ event }) => /Error$/.test(event)),
        stored: field => redis.hget(client.getAccountKey(), field)
    };
}

const isThrottledAnswer = err => {
    assert.equal(err.statusCode, 429);
    assert.equal(err.code, 'ETHROTTLE');
    isBetween(err.retryAfter, HOLD_BASE_DELAY / 1000 - 10, (HOLD_BASE_DELAY + HOLD_JITTER) / 1000);
    return true;
};

const messageId = Buffer.alloc(8).toString('base64url');

async function assertHeld({ client, errors, stored }) {
    assert.equal(client.state, 'connectError');
    assert.equal(await stored('state'), 'connectError');
    isBetween(new Date(await stored(THROTTLED_UNTIL_FIELD)).getTime() - Date.now(), HOLD_BASE_DELAY - 10 * 1000, HOLD_BASE_DELAY + HOLD_JITTER);

    assert.deepEqual(
        errors().map(({ event, data }) => [event, data.serverResponseCode]),
        [['connectError', 'ETHROTTLE']]
    );
    assert.match(errors()[0].data.response, /exceeded command or bandwidth limits/);

    // the reconnect waits the hold out, instead of 30 seconds at most
    isBetween(client.reconnectTimer._idleTimeout, HOLD_BASE_DELAY - 10 * 1000, HOLD_BASE_DELAY + HOLD_JITTER);

    // neither a request nor a connection of its own reaches the server
    await assert.rejects(client.getMessage(messageId), isThrottledAnswer);
    await assert.rejects(client.listMessages({ path: 'INBOX' }), isThrottledAnswer);
    await assert.rejects(client.createCommandConnection('test'), isThrottledAnswer);
}

test('a login refused by throttling', async t => {
    const account = await createAccount(t, {
        auth: { user: 'testuser', accessToken: 'good-token' },
        capabilities: 'IMAP4rev1 ID SASL-IR AUTH=OAUTHBEARER',
        onCommand({ tag, cmd, send }) {
            if (cmd !== 'AUTHENTICATE') {
                return false;
            }
            send(`+ ${Buffer.from(JSON.stringify({ status: 'invalid_request', scope: 'https://mail.google.com/' })).toString('base64')}`);
            setTimeout(() => send(`${tag} ${LOGIN_REFUSAL}`), 20);
            return true;
        }
    });
    const { client, logins, invalidated } = account;

    await client.init();

    await assertHeld(account);
    assert.equal(invalidated.length, 0, 'the access token is fine and must be kept');
    assert.equal(logins.length, 1, 'the retry loop must not log in again during the hold');
    assert.equal(client._connecting, false, 'a requested reconnect must not have to wait for the hold');

    await t.test('a reconnect nobody asked for waits as well', async () => {
        clearTimeout(client.reconnectTimer);
        client.reconnectTimer = null;
        await client.reconnect();
        assert.equal(logins.length, 1);
        assert.ok(client.reconnectTimer);
    });

    await t.test('a paused account drops the timer, and resuming it keeps to the hold', async () => {
        await client.pause();
        assert.equal(client.reconnectTimer, null);
        await client.resume();
        await poll(() => client.reconnectTimer, 'no reconnect was scheduled');
        assert.equal(logins.length, 1);
    });

    await t.test('a requested reconnect logs in at once, and a server that still refuses gets a longer hold', async () => {
        clearTimeout(client.reconnectTimer);
        client.reconnectTimer = null;
        const scheduled = setTimeout(() => {}, 60 * 1000);
        client.reconnectTimer = scheduled;
        await client.reconnect(true);
        assert.equal(logins.length, 2);
        assert.equal(scheduled._destroyed, true, 'the attempt takes the place of the scheduled one');
        isBetween(client.throttleHold.remaining(), HOLD_BASE_DELAY * 2 - 10 * 1000, HOLD_BASE_DELAY * 2 + HOLD_JITTER);
    });
});

test('the hold outlives the client that started it', async t => {
    const { client, logins, stored } = await createAccount(t);
    const accountKey = client.getAccountKey();
    assert.equal(await throttleRefusal(redis, accountKey), null);

    await redis.hset(accountKey, THROTTLED_UNTIL_FIELD, new Date(Date.now() + HOLD_BASE_DELAY).toISOString());
    await client.init();
    assert.equal(logins.length, 0, 'a restarted worker keeps to the hold');
    isBetween(client.reconnectTimer._idleTimeout, HOLD_BASE_DELAY - 10 * 1000, HOLD_BASE_DELAY);
    // what the IMAP proxy answers a login for the account with
    isThrottledAnswer(await throttleRefusal(redis, accountKey));

    await client.releaseThrottleHold();
    assert.equal(await stored(THROTTLED_UNTIL_FIELD), null);
    // the worker connects with a new client then, which has no attempt scheduled
    clearTimeout(client.reconnectTimer);
    client.reconnectTimer = null;
    await client.init();
    assert.equal(logins.length, 1, 'a requested reconnect does not');
    assert.equal(client.reconnectTimer, null);
});

test('a session cut by throttling', async t => {
    const account = await createAccount(t);
    const { client, sessions, logins } = account;
    await client.init();
    assert.equal(client.state, 'connected');

    // a connection that proved itself stable reconnects right away after any other close
    client.imapClient.context.startedAt = Date.now() - STABLE_CONNECTION_TIME * 2;
    sessions[0].send(SESSION_CUT);
    await poll(() => client.reconnectTimer, 'no reconnect was scheduled');

    await assertHeld(account);
    assert.equal(logins.length, 1);
});

test('any other close of the session does not hold the account', async t => {
    const { client, sessions, errors, stored } = await createAccount(t);
    await client.init();
    sessions[0].send('* BYE Session expired');
    await poll(() => client.reconnectTimer, 'no reconnect was scheduled');
    assert.equal(client.state, 'disconnected');
    assert.equal(client.throttleHold.remaining(), 0);
    isBetween(client.reconnectTimer._idleTimeout, 1, 30 * 1000 + 1000);
    assert.equal(errors().length, 0);
    assert.equal(await stored(THROTTLED_UNTIL_FIELD), null);
});

test('throttling the command connection holds the requests of the whole account', async t => {
    const { client, sessions } = await createAccount(t);
    await client.init();
    const commandClient = await client.createCommandConnection('test');
    assert.equal(sessions.length, 2);

    sessions[1].send(SESSION_CUT);
    await poll(() => client.throttleHold.remaining(), 'the hold did not start');
    assert.equal(client.imapClient.usable, true);
    await assert.rejects(client.getMessage(messageId), isThrottledAnswer);
    // a step of an operation that already runs on a working connection goes on
    assert.doesNotThrow(() => client.checkIMAPConnection({ connectionClient: client.imapClient }));
    assert.equal(commandClient.usable, false);
});

test('a subconnection reports the throttling and does not log in during the hold', async t => {
    const { client, sessions, logins } = await createAccount(t);
    await client.init();
    const subconnection = new Subconnection({ parent: client, account: client.account, mailbox: { path: 'INBOX' }, logger: noopLogger });
    t.after(() => subconnection.close());

    await subconnection.start();
    assert.equal(sessions.length, 2);
    subconnection._connecting = true; // the test calls start() itself
    sessions[1].send(SESSION_CUT);
    await poll(() => client.throttleHold.remaining(), 'the hold did not start');

    await assert.rejects(subconnection.start(), isThrottledAnswer);
    assert.equal(logins.length, 2);
});
