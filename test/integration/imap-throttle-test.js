'use strict';

// An account the mail server throttles, end to end: the state, the webhook-facing error and the
// answer to API requests. The account sits in `connectError` for minutes, and the API worker refuses
// a request for an account in that state before the IMAP worker sees it, so the 429 with Retry-After
// depends on both. The rules of the hold are in test/imap-throttle-hold-test.js.
//
// Hermetic: a mock IMAP server on localhost, no external service or credential.

const test = require('node:test');
const assert = require('node:assert').strict;
const crypto = require('crypto');
const supertest = require('supertest');
const config = require('@zone-eu/wild-config');
const { ACCESS_TOKEN, waitForCondition, waitForAccountConnected, startMockImapServer, mockImapConnection } = require('./helpers');

const server = supertest.agent(`http://127.0.0.1:${config.api.port}`).auth(ACCESS_TOKEN, { type: 'bearer' });

const THROTTLED = 'Account exceeded command or bandwidth limits.';
const STATE_TIMEOUT = 30000;

async function registerAccount(t, onCommand) {
    const account = `throttled-${crypto.randomBytes(4).toString('hex')}`;
    const mock = await startMockImapServer({ inbox: true, onCommand });
    t.after(async () => {
        try {
            await server.delete(`/v1/account/${account}`);
        } catch (err) {
            // the account might not exist if the test failed early
        }
        await mock.close();
    });
    await server
        .post('/v1/account')
        .send({ account, name: `Throttling test (${account})`, imap: mockImapConnection(mock.port) })
        .expect(200);
    return account;
}

async function assertThrottled(account) {
    const accountData = await waitForCondition(
        async () => {
            const { body } = await server.get(`/v1/account/${account}`).expect(200);
            assert.notEqual(body.state, 'authenticationError', 'the credentials are fine');
            return body.state === 'connectError' ? body : false;
        },
        { interval: 100, timeout: STATE_TIMEOUT, message: `Account ${account} did not report connectError` }
    );
    assert.match(accountData.lastError.response, /exceeded command or bandwidth limits/);
    assert.equal(accountData.lastError.serverResponseCode, 'ETHROTTLE');

    const requests = [
        // refused in the API worker, by the account state
        server.get(`/v1/account/${account}/messages?path=INBOX`),
        // answered by the IMAP worker, whatever the state
        server.get(`/v1/account/${account}/mailboxes?counters=true`)
    ];
    for (const response of await Promise.all(requests)) {
        assert.equal(response.status, 429, `${response.request.url}: ${JSON.stringify(response.body)}`);
        assert.equal(response.body.code, 'ETHROTTLE');
        const wait = Number(response.headers['retry-after']);
        assert.ok(wait > 60 && wait <= 130, `Retry-After was ${response.headers['retry-after']}`);
    }
}

test('An account throttled at login', async t => {
    let logins = 0;
    const account = await registerAccount(t, ({ tag, cmd, send }) => {
        if (cmd !== 'LOGIN') {
            return false;
        }
        logins++;
        send(`${tag} NO [ALERT] ${THROTTLED} (Failure)`);
        return true;
    });

    await assertThrottled(account);
    assert.equal(logins, 1, 'no request and no retry logs in during the hold');
});

test('An account throttled in the middle of a session', async t => {
    let session;
    let logins = 0;
    const account = await registerAccount(t, ({ cmd, send }) => {
        if (cmd === 'LOGIN') {
            logins++;
            session = { send };
        }
        return false;
    });
    await waitForAccountConnected(server, account, STATE_TIMEOUT);

    session.send(`* BYE [OVERQUOTA] ${THROTTLED}`);

    await assertThrottled(account);
    assert.equal(logins, 1, 'no request and no retry logs in during the hold');
});
