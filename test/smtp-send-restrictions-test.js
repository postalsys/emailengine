'use strict';

// The per-token send restrictions on the built-in SMTP server (lib/smtp-auth.js,
// lib/auth-token.js): a reply-only token can not log in at all, and a send-limited token's
// session counts one unit of the token's send quota per submitted message, with a 4xx reply once
// the quota is spent. Runs against the test Redis (db 13) with real tokens.

const test = require('node:test');
const assert = require('node:assert').strict;
const crypto = require('crypto');

const { createSmtpAuthHandler, reserveSmtpSend } = require('../lib/smtp-auth');
const { validateAuthToken } = require('../lib/auth-token');
const tokens = require('../lib/tokens');
const { redis } = require('../lib/db');
const { REDIS_PREFIX } = require('../lib/consts');
const registerRedisTeardown = require('./helpers/redis-teardown');

const ACCOUNT = `smtp-send-limit-${crypto.randomBytes(4).toString('hex')}`;
const accountCache = new Map();
const onAuth = createSmtpAuthHandler({ accountCache, call: async () => ({}) });

// TEST-NET-3, so the failed-login budgets of other suites are untouched
const session = remoteAddress => ({ eeAuthEnabled: true, remoteAddress });

const created = [];
async function provision(opts) {
    const token = await tokens.provision(Object.assign({ account: ACCOUNT, scopes: ['smtp'], description: 'smtp send restrictions test', nolog: true }, opts));
    created.push(token);
    return token;
}

test.before(async () => {
    await redis.hset(`${REDIS_PREFIX}iad:${ACCOUNT}`, 'account', ACCOUNT);
});

registerRedisTeardown(redis, async () => {
    for (const token of created) {
        await tokens.delete(token).catch(() => false);
    }
    await redis.del(`${REDIS_PREFIX}iad:${ACCOUNT}`).catch(() => false);
});

test('SMTP send restrictions', async t => {
    await t.test('a reply-only token is refused at login with a reason naming it', async () => {
        const token = await provision({ restrictions: { replyOnly: true } });
        await assert.rejects(() => onAuth({ username: ACCOUNT, password: token }, session('203.0.113.71')), /can only send replies/);

        const verdict = await validateAuthToken({ password: token, account: ACCOUNT, requiredScope: 'smtp', remoteAddress: '203.0.113.71' });
        assert.deepStrictEqual([verdict.authenticated, verdict.reason], [false, 'replyOnly']);
    });

    await t.test('a reply-only token is refused by the IMAP proxy too, where it could store a message to reply to', async () => {
        const token = await provision({ scopes: ['imap-proxy'], restrictions: { replyOnly: true } });
        const verdict = await validateAuthToken({ password: token, account: ACCOUNT, requiredScope: 'imap-proxy', remoteAddress: '203.0.113.72' });
        assert.strictEqual(verdict.authenticated, false);
        assert.strictEqual(verdict.reason, 'replyOnly');

        // a send limit alone does not keep a token off the IMAP proxy
        const limited = await provision({ scopes: ['imap-proxy'], restrictions: { sendRateLimit: { maxMessages: 5, timeWindow: 3600 } } });
        const allowed = await validateAuthToken({ password: limited, account: ACCOUNT, requiredScope: 'imap-proxy', remoteAddress: '203.0.113.72' });
        assert.strictEqual(allowed.authenticated, true);
    });

    await t.test('an accepted login keeps the token id and restrictions on the session', async () => {
        const token = await provision({ restrictions: { sendRateLimit: { maxMessages: 2, timeWindow: 3600 } } });
        const sess = session('203.0.113.73');
        await onAuth({ username: ACCOUNT, password: token }, sess);
        assert.strictEqual(sess.eeTokenAuth.tokenId, tokens.tokenId(token));
        assert.deepStrictEqual(sess.eeTokenAuth.restrictions, { sendRateLimit: { maxMessages: 2, timeWindow: 3600 } });
    });

    await t.test('each message counts one; past the limit the reply is a 451', async () => {
        const token = await provision({ restrictions: { sendRateLimit: { maxMessages: 2, timeWindow: 3600 } } });
        const sess = session('203.0.113.74');
        await onAuth({ username: ACCOUNT, password: token }, sess);

        await reserveSmtpSend(sess);
        const release = await reserveSmtpSend(sess);
        await assert.rejects(
            () => reserveSmtpSend(sess),
            err => {
                assert.strictEqual(err.responseCode, 451);
                assert.match(err.message, /Send limit reached: this token may submit 2 messages per hour/);
                return true;
            }
        );

        // A message that failed to queue gives its unit back
        await release();
        await reserveSmtpSend(sess);
    });

    await t.test('a session without a token is not counted', async () => {
        const release = await reserveSmtpSend({ eeAuthEnabled: false });
        assert.strictEqual(typeof release, 'function');
        await release();
        // nor one with a token that carries no limit
        const token = await provision({});
        const sess = session('203.0.113.75');
        await onAuth({ username: ACCOUNT, password: token }, sess);
        for (let i = 0; i < 5; i++) {
            await reserveSmtpSend(sess);
        }
    });

    await t.test('the quota counter is the one the REST routes use', async () => {
        let seen;
        const reserve = async (key, count, allowed, windowSize) => {
            seen = { key, count, allowed, windowSize };
            return { success: true, release: async () => {} };
        };
        await reserveSmtpSend({ eeTokenAuth: { tokenId: 'abc', restrictions: { sendRateLimit: { maxMessages: 7, timeWindow: 60 } } } }, { reserve });
        assert.deepStrictEqual(seen, { key: 'send:abc', count: 1, allowed: 7, windowSize: 60 });
    });
});
