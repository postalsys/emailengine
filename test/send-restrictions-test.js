'use strict';

// The per-token send restrictions (lib/send-restrictions.js): the reply-only rules, the message
// count a request spends, the send quota and its 429, the no-spend pre-check the MCP confirmation
// uses, the SMTP and scope rules, and the MCP instruction sentence; then reserveWindowQuota() and
// peekWindowQuota() (lib/rate-limit.js) against the test Redis, the counter behind the quota. The
// route extension that applies all of it is tested in test/send-guard-test.js.

const test = require('node:test');
const assert = require('node:assert').strict;
const crypto = require('crypto');

const {
    replyOnlyViolation,
    messageCount,
    describeSendLimit,
    reserveSendQuota,
    enforceSendRestrictions,
    precheckSendRestrictions,
    smtpLoginRefusal,
    replyOnlyScopeConflict,
    sendRestrictionsInstruction
} = require('../lib/send-restrictions');
const { reserveWindowQuota, peekWindowQuota, rateLimitWindowKey } = require('../lib/rate-limit');
const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');

registerRedisTeardown(redis);

const REPLY = { reference: { message: 'AAAAAQAACnA', action: 'reply' }, text: 'Thanks' };

// A reserve stand-in that counts in memory, the shape reserveWindowQuota() resolves with
function memoryReserve() {
    const counts = new Map();
    const calls = [];
    const reserve = async (key, count, allowed, windowSize) => {
        calls.push({ key, count, allowed, windowSize });
        const used = counts.get(key) || 0;
        if (used + count > allowed) {
            return { success: false, ttl: 42.2 };
        }
        counts.set(key, used + count);
        return { success: true, release: async () => counts.set(key, counts.get(key) - count) };
    };
    return { reserve, counts, calls };
}

test('replyOnlyViolation', async t => {
    await t.test('a plain reply passes, with the fields a reply may carry', () => {
        assert.equal(replyOnlyViolation(REPLY), null);
        assert.equal(
            replyOnlyViolation({
                reference: { message: 'x', action: 'reply-all', inline: true },
                subject: 'Re',
                html: '<p>x</p>',
                from: { address: 'a@b.c' },
                sendAt: new Date()
            }),
            null
        );
        // joi defaults the action to reply
        assert.equal(replyOnlyViolation({ reference: { message: 'x' } }), null);
        // empty lists set nothing
        assert.equal(replyOnlyViolation(Object.assign({ to: [], cc: [], attachments: [] }, REPLY)), null);
    });

    for (const field of ['to', 'cc', 'bcc', 'replyTo', 'envelope', 'attachments', 'mailMerge', 'template', 'raw']) {
        await t.test(`refuses ${field}`, () => {
            const refusal = replyOnlyViolation(Object.assign({ [field]: field === 'template' || field === 'raw' ? 'x' : [{ address: 'a@b.c' }] }, REPLY));
            assert.equal(refusal.field, field);
            assert.match(refusal.message, new RegExp(`"${field}" is not allowed`));
        });
    }

    await t.test('refuses every custom header, however the name is disguised', () => {
        // nodemailer drops whitespace, control characters and colons from a header name before it
        // title-cases it, so each of these becomes a real Bcc header and reaches the envelope
        for (const name of ['Bcc', 'BCC', 'Bcc ', ' bcc', 'B\tcc', 'Bc:c', 'b\u0000cc', 'Reply-To', 'X-Ticket']) {
            const refusal = replyOnlyViolation(Object.assign({ headers: { [name]: 'attacker@example.com' } }, REPLY));
            assert.equal(refusal && refusal.field, 'headers', JSON.stringify(name));
        }
        // an empty header object sets nothing
        assert.equal(replyOnlyViolation(Object.assign({ headers: {} }, REPLY)), null);
    });

    await t.test('requires a referenced message to reply to', () => {
        assert.equal(replyOnlyViolation({ text: 'x' }).field, 'reference.message');
        assert.equal(replyOnlyViolation({ reference: { threadId: 'abc' }, text: 'x' }).field, 'reference.message');
        assert.equal(replyOnlyViolation(null).field, 'reference.message');
    });

    await t.test('refuses forwarding and its options', () => {
        assert.equal(replyOnlyViolation({ reference: { message: 'x', action: 'forward' } }).field, 'reference.action');
        assert.equal(replyOnlyViolation({ reference: { message: 'x', action: 'reply', forwardAttachments: true } }).field, 'reference.forwardAttachments');
        assert.equal(replyOnlyViolation({ reference: { message: 'x', ignoreMissing: true } }).field, 'reference.ignoreMissing');
    });
});

test('messageCount and describeSendLimit', () => {
    assert.equal(messageCount({ text: 'x' }), 1);
    assert.equal(messageCount(null), 1);
    assert.equal(messageCount({ mailMerge: [{}, {}, {}] }), 3);
    assert.equal(messageCount({ dryRun: true, mailMerge: [{}, {}] }), 0);

    assert.equal(describeSendLimit({ maxMessages: 20, timeWindow: 3600 }), '20 messages per hour');
    assert.equal(describeSendLimit({ maxMessages: 1, timeWindow: 60 }), '1 message per minute');
    assert.equal(describeSendLimit({ maxMessages: 5, timeWindow: 86400 }), '5 messages per day');
    assert.equal(describeSendLimit({ maxMessages: 5, timeWindow: 7200 }), '5 messages per 2 hours');
    assert.equal(describeSendLimit({ maxMessages: 5, timeWindow: 90 }), '5 messages per 90 seconds');
});

test('reserveSendQuota', async t => {
    await t.test('without a limit nothing is counted', async () => {
        const { reserve, calls } = memoryReserve();
        await reserveSendQuota({ tokenId: 'a', restrictions: { replyOnly: true }, count: 3, reserve });
        await reserveSendQuota({ tokenId: 'a', restrictions: null, count: 3, reserve });
        await reserveSendQuota({ tokenId: 'a', restrictions: { sendRateLimit: { maxMessages: 2, timeWindow: 60 } }, count: 0, reserve });
        assert.equal(calls.length, 0);
    });

    await t.test('counts per token and answers 429 with ttl and Retry-After when spent', async () => {
        const { reserve, calls } = memoryReserve();
        const restrictions = { sendRateLimit: { maxMessages: 2, timeWindow: 3600 } };
        await reserveSendQuota({ tokenId: 'tok', restrictions, count: 2, reserve });
        assert.deepEqual(calls[0], { key: 'send:tok', count: 2, allowed: 2, windowSize: 3600 });

        await assert.rejects(reserveSendQuota({ tokenId: 'tok', restrictions, count: 1, reserve }), err => {
            assert.equal(err.output.statusCode, 429);
            assert.equal(err.output.payload.code, 'SendRateLimited');
            assert.equal(err.output.payload.ttl, 43);
            assert.equal(err.output.headers['Retry-After'], 43);
            assert.match(err.message, /Send limit reached: this token may submit 2 messages per hour/);
            return true;
        });
    });

    await t.test('a request larger than the whole limit says so', async () => {
        const { reserve } = memoryReserve();
        await assert.rejects(
            reserveSendQuota({ tokenId: 'big', restrictions: { sendRateLimit: { maxMessages: 2, timeWindow: 60 } }, count: 5, reserve }),
            /Send limit exceeded: .* this request would send 5/
        );
    });
});

test('enforceSendRestrictions and precheckSendRestrictions', async t => {
    const SUBMIT = 'POST /v1/account/{account}/submit';
    const DRAFT = 'POST /v1/account/{account}/message/{message}/submit';
    const DELIVERY_TEST = 'POST /v1/delivery-test/account/{account}';
    const tokenData = restrictions => ({ id: 'tok-1', restrictions });

    await t.test('a credential without send restrictions passes untouched', async () => {
        const { reserve, calls } = memoryReserve();
        await enforceSendRestrictions({ tokenData: {}, routeKey: SUBMIT, payload: { to: [{ address: 'a@b.c' }] }, reserve });
        await enforceSendRestrictions({ tokenData: undefined, routeKey: SUBMIT, payload: {}, reserve });
        await enforceSendRestrictions({ tokenData: tokenData({ addresses: ['1.2.3.4'], replyOnly: false }), routeKey: SUBMIT, payload: {}, reserve });
        assert.equal(calls.length, 0);
    });

    await t.test('reply-only refuses with 403 ReplyOnly naming the field', async () => {
        await assert.rejects(
            enforceSendRestrictions({
                tokenData: tokenData({ replyOnly: true }),
                routeKey: SUBMIT,
                payload: Object.assign({ to: [{ address: 'x@y.z' }] }, REPLY)
            }),
            err => {
                assert.equal(err.output.statusCode, 403);
                assert.equal(err.output.payload.code, 'ReplyOnly');
                assert.equal(err.output.payload.field, 'to');
                return true;
            }
        );
        await enforceSendRestrictions({ tokenData: tokenData({ replyOnly: true }), routeKey: SUBMIT, payload: REPLY });
    });

    await t.test('reply-only refuses every other sending route outright', async () => {
        for (const routeKey of [DRAFT, DELIVERY_TEST]) {
            await assert.rejects(enforceSendRestrictions({ tokenData: tokenData({ replyOnly: true }), routeKey, payload: REPLY }), err => {
                assert.equal(err.output.payload.code, 'ReplyOnly');
                assert.match(err.message, /does not send a reply to a stored message/);
                return true;
            });
        }
    });

    await t.test('a refused reply spends no quota', async () => {
        const { reserve, calls } = memoryReserve();
        await assert.rejects(
            enforceSendRestrictions({
                tokenData: tokenData({ replyOnly: true, sendRateLimit: { maxMessages: 5, timeWindow: 60 } }),
                routeKey: SUBMIT,
                payload: { text: 'x' },
                reserve
            })
        );
        assert.equal(calls.length, 0);
    });

    await t.test('a mail merge spends one per entry, any other sending route one', async () => {
        const { reserve, calls } = memoryReserve();
        const limited = tokenData({ sendRateLimit: { maxMessages: 10, timeWindow: 60 } });
        await enforceSendRestrictions({ tokenData: limited, routeKey: SUBMIT, payload: { mailMerge: [{}, {}, {}, {}] }, reserve });
        await enforceSendRestrictions({ tokenData: limited, routeKey: DRAFT, payload: { mailMerge: [{}] }, reserve });
        await enforceSendRestrictions({ tokenData: limited, routeKey: DELIVERY_TEST, payload: {}, reserve });
        assert.deepEqual(
            calls.map(call => call.count),
            [4, 1, 1]
        );
    });

    await t.test('the pre-check refuses what the reservation would, without spending anything', async () => {
        const limited = tokenData({ sendRateLimit: { maxMessages: 3, timeWindow: 3600 } });
        const peek = used => async (key, windowSize) => {
            assert.equal(key, 'send:tok-1');
            assert.equal(windowSize, 3600);
            return { count: used, ttl: 12 };
        };
        await precheckSendRestrictions({ tokenData: limited, routeKey: SUBMIT, payload: { text: 'x' }, peek: peek(2) });
        await assert.rejects(precheckSendRestrictions({ tokenData: limited, routeKey: SUBMIT, payload: { text: 'x' }, peek: peek(3) }), err => {
            assert.equal(err.output.statusCode, 429);
            assert.equal(err.output.payload.ttl, 12);
            return true;
        });
        await assert.rejects(
            precheckSendRestrictions({ tokenData: tokenData({ replyOnly: true }), routeKey: DRAFT, payload: {} }),
            err => err.output.payload.code === 'ReplyOnly'
        );
        // nothing to check, nothing peeked
        await precheckSendRestrictions({ tokenData: tokenData(null), routeKey: SUBMIT, payload: {}, peek: () => assert.fail('peeked') });
    });
});

test('smtpLoginRefusal, replyOnlyScopeConflict and the MCP instruction', () => {
    assert.match(smtpLoginRefusal({ replyOnly: true }), /only send replies/);
    assert.equal(smtpLoginRefusal({ sendRateLimit: { maxMessages: 1, timeWindow: 1 } }), null);
    assert.equal(smtpLoginRefusal(null), null);

    assert.match(replyOnlyScopeConflict(['api', 'smtp'], { replyOnly: true }), /SMTP scope/);
    assert.match(replyOnlyScopeConflict(['*'], { replyOnly: true }), /SMTP scope/);
    assert.match(replyOnlyScopeConflict(undefined, { replyOnly: true }), /SMTP scope/, 'no scope list is every scope');
    assert.match(replyOnlyScopeConflict(['api', 'imap-proxy'], { replyOnly: true }), /IMAP proxy scope/);
    assert.equal(replyOnlyScopeConflict(['api', 'mcp'], { replyOnly: true }), null);
    assert.equal(replyOnlyScopeConflict(['smtp'], { replyOnly: false }), null);

    assert.equal(sendRestrictionsInstruction(null), null);
    assert.equal(sendRestrictionsInstruction({ addresses: ['1.2.3.4'] }), null);
    assert.match(sendRestrictionsInstruction({ replyOnly: true }), /^This credential can only reply to stored messages/);
    assert.match(sendRestrictionsInstruction({ sendRateLimit: { maxMessages: 20, timeWindow: 3600 } }), /at most 20 messages per hour.*429/);
    assert.match(
        sendRestrictionsInstruction({ replyOnly: true, sendRateLimit: { maxMessages: 2, timeWindow: 60 } }),
        /reply.*, and may send at most 2 messages per minute/
    );
});

test('reserveWindowQuota against Redis', async t => {
    const key = () => `unit-test:send-quota:${crypto.randomBytes(8).toString('hex')}`;

    await t.test('reserves all units or none', async () => {
        const subject = key();
        assert.equal((await reserveWindowQuota(subject, 3, 5, 60)).success, true);
        const refused = await reserveWindowQuota(subject, 3, 5, 60);
        assert.equal(refused.success, false);
        assert.equal(refused.count, 3, 'the count as it was');
        const windowKey = rateLimitWindowKey(subject, 60).windowKey;
        assert.equal(await redis.get(windowKey), '3', 'a refusal spends nothing');
        assert.equal((await reserveWindowQuota(subject, 2, 5, 60)).success, true, 'what still fits is admitted');
    });

    await t.test('release() gives an admitted reservation back once', async () => {
        const subject = key();
        const windowKey = rateLimitWindowKey(subject, 60).windowKey;
        await reserveWindowQuota(subject, 1, 5, 60);
        const second = await reserveWindowQuota(subject, 2, 5, 60);
        await second.release();
        await second.release();
        assert.equal(await redis.get(windowKey), '1');
        assert.ok((await redis.ttl(windowKey)) > 0, 'the counter keeps its expiry');
    });

    await t.test('peekWindowQuota() reads the count without spending', async () => {
        const subject = key();
        assert.equal((await peekWindowQuota(subject, 60)).count, 0);
        await reserveWindowQuota(subject, 2, 5, 60);
        const peeked = await peekWindowQuota(subject, 60);
        assert.equal(peeked.count, 2);
        assert.ok(peeked.ttl > 0 && peeked.ttl <= 60);
        assert.equal((await peekWindowQuota(subject, 60)).count, 2);
    });

    await t.test('a release after the counter expired does not recreate it', async () => {
        const subject = key();
        const windowKey = rateLimitWindowKey(subject, 60).windowKey;
        const reservation = await reserveWindowQuota(subject, 1, 5, 60);
        await redis.del(windowKey);
        await reservation.release();
        assert.equal(await redis.exists(windowKey), 0);
    });
});
