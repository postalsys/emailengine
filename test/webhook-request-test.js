'use strict';

// Regression test for the webhook delivery socket leak (Commit 5).
//
// The webhook delivery drained the undici response body only on the !res.ok path;
// on a 2xx response the body was never read. With keepAlive a connection is only
// returned to the pool once its body is consumed, so successful (the common case)
// deliveries pinned pooled sockets. sendWebhookRequest() now drains on every path.

const test = require('node:test');
const assert = require('node:assert').strict;

const { sendWebhookRequest, parseRetryAfter, isUnrecoverableWebhookError, serializeDelivery, MAX_DRAIN_BYTES } = require('../lib/webhook-request');

// The delivery timeout is an unref'd AbortSignal.timeout timer. On Node 20 the event loop can
// drain before it fires, which the test runner reports as a pending promise; a real worker always
// has other open handles, so keep one alive for the duration of this file only.
const eventLoopHold = setInterval(() => {}, 1000);
test.after(() => clearInterval(eventLoopHold));

function fakeResponse(overrides) {
    let drained = false;
    const res = Object.assign(
        {
            ok: true,
            status: 200,
            statusText: 'OK',
            async text() {
                drained = true;
                return '';
            }
        },
        overrides
    );
    return {
        res,
        wasDrained: () => drained
    };
}

test('sendWebhookRequest drains the body on a successful (2xx) response', async () => {
    const { res, wasDrained } = fakeResponse({ ok: true, status: 200 });
    const fakeFetch = async () => res;

    const status = await sendWebhookRequest(fakeFetch, 'http://webhook.test/hook', { method: 'post' });

    assert.strictEqual(status, 200);
    assert.strictEqual(wasDrained(), true, 'success path must drain the response body to release the pooled socket');
});

test('sendWebhookRequest drains the body and throws with statusCode on a non-2xx response', async () => {
    const { res, wasDrained } = fakeResponse({ ok: false, status: 503, statusText: 'Service Unavailable' });
    const fakeFetch = async () => res;

    await assert.rejects(
        () => sendWebhookRequest(fakeFetch, 'http://webhook.test/hook', { method: 'post' }),
        err => {
            assert.strictEqual(err.statusCode, 503, 'error should carry the HTTP status code');
            return true;
        }
    );

    assert.strictEqual(wasDrained(), true, 'failure path must also drain the response body');
});

test('parseRetryAfter reads seconds and HTTP dates, and nothing else', () => {
    const now = Date.parse('2026-12-15T10:00:00Z');
    assert.strictEqual(parseRetryAfter('120', now), 120000);
    assert.strictEqual(parseRetryAfter(' 5 ', now), 5000);
    assert.strictEqual(parseRetryAfter('0', now), 0);
    assert.strictEqual(parseRetryAfter('Tue, 15 Dec 2026 10:01:30 GMT', now), 90000);
    // a time that has passed, and everything that is neither form
    for (const value of ['Tue, 15 Dec 2026 09:59:00 GMT', '', null, undefined, '-5', '1.5', '1e3', '0x10', 'soon', '5, 10', '99999999999']) {
        assert.strictEqual(parseRetryAfter(value, now), 0, String(value));
    }
});

test('sendWebhookRequest carries Retry-After on a 429 or 503 only', async () => {
    const answer = (status, header) => async () => fakeResponse({ ok: false, status, headers: new Headers(header ? { 'retry-after': header } : {}) }).res;
    const failure = fetch => sendWebhookRequest(fetch, 'http://webhook.test/hook', { method: 'post' }).then(assert.fail, err => err);

    assert.strictEqual((await failure(answer(429, '30'))).retryAfter, 30000);
    assert.strictEqual((await failure(answer(503, '7'))).retryAfter, 7000);
    for (const [status, header] of [
        [429, null],
        [429, 'whenever'],
        [500, '30'],
        [404, '30']
    ]) {
        const err = await failure(answer(status, header));
        assert.strictEqual(err.statusCode, status);
        assert.ok(!('retryAfter' in err), `${status} ${header}`);
    }
    // a response object without headers, as older fakes of fetch return
    assert.ok(!('retryAfter' in (await failure(async () => fakeResponse({ ok: false, status: 429 }).res))));
});

// Wall-clock timeout: the notify worker runs with concurrency 1 by default, so a
// hung endpoint with no request timeout used to stall all webhook deliveries.

test('sendWebhookRequest always passes an abort signal to fetch, even without an explicit timeout', async () => {
    const { res } = fakeResponse({});
    let seenOptions;
    const fakeFetch = async (url, options) => {
        seenOptions = options;
        return res;
    };

    await sendWebhookRequest(fakeFetch, 'http://webhook.test/hook', { method: 'post' });

    assert.ok(seenOptions.signal instanceof AbortSignal, 'fetch must receive an abort signal so a hung request cannot stall the worker');
});

test('sendWebhookRequest strips the timeout option from the fetch options', async () => {
    const { res } = fakeResponse({});
    let seenOptions;
    const fakeFetch = async (url, options) => {
        seenOptions = options;
        return res;
    };

    await sendWebhookRequest(fakeFetch, 'http://webhook.test/hook', { method: 'post', timeout: 5000 });

    assert.strictEqual(seenOptions.timeout, undefined, 'timeout is consumed by sendWebhookRequest, not forwarded to fetch');
    assert.strictEqual(seenOptions.method, 'post');
});

test('sendWebhookRequest rejects a hung request with ETIMEDOUT after the timeout', async () => {
    const hungFetch = (url, options) =>
        new Promise((resolve, reject) => {
            options.signal.addEventListener('abort', () => reject(options.signal.reason));
        });

    await assert.rejects(
        () => sendWebhookRequest(hungFetch, 'http://webhook.test/hook', { method: 'post', timeout: 50 }),
        err => {
            assert.strictEqual(err.code, 'ETIMEDOUT', 'timeouts should surface as ETIMEDOUT delivery errors');
            return true;
        }
    );
});

test('sendWebhookRequest rejects a hung response body with ETIMEDOUT instead of swallowing it', async () => {
    const timeoutErr = new Error('body read aborted');
    timeoutErr.name = 'TimeoutError';
    const { res } = fakeResponse({
        text: () => Promise.reject(timeoutErr)
    });
    const fakeFetch = async () => res;

    await assert.rejects(
        () => sendWebhookRequest(fakeFetch, 'http://webhook.test/hook', { method: 'post', timeout: 5000 }),
        err => {
            assert.strictEqual(err.code, 'ETIMEDOUT');
            return true;
        }
    );
});

test('sendWebhookRequest still ignores non-timeout drain errors', async () => {
    const { res } = fakeResponse({
        status: 204,
        statusText: 'No Content',
        text: () => Promise.reject(new Error('read failed'))
    });
    const fakeFetch = async () => res;

    const status = await sendWebhookRequest(fakeFetch, 'http://webhook.test/hook', { method: 'post' });
    assert.strictEqual(status, 204);
});

// Egress policy plumbing. A validateTarget callback both vets the destination before the request
// and switches redirect handling to manual, because fetch() would otherwise follow a Location
// header to a destination the policy never got to inspect. See lib/egress-filter.js

test('sendWebhookRequest vets the destination before issuing the request', async () => {
    let fetched = false;
    const fakeFetch = async () => {
        fetched = true;
        return fakeResponse().res;
    };

    await assert.rejects(
        sendWebhookRequest(fakeFetch, 'http://169.254.169.254/hook', {
            method: 'post',
            validateTarget: async () => {
                let err = new Error('Refusing to deliver to a blocked address');
                err.code = 'EEGRESSBLOCKED';
                throw err;
            }
        }),
        err => err.code === 'EEGRESSBLOCKED'
    );

    assert.strictEqual(fetched, false, 'a blocked destination must never be contacted');
});

test('sendWebhookRequest switches to manual redirects only when a target validator is set', async () => {
    let seenOptions;
    const fakeFetch = async (url, options) => {
        seenOptions = options;
        return fakeResponse().res;
    };

    await sendWebhookRequest(fakeFetch, 'http://webhook.test/hook', { method: 'post', validateTarget: async () => {} });
    assert.strictEqual(seenOptions.redirect, 'manual');
    // The callback itself must not leak into the fetch options
    assert.ok(!('validateTarget' in seenOptions));

    // With the policy off there is nothing to vet, so fetch keeps following redirects as before
    await sendWebhookRequest(fakeFetch, 'http://webhook.test/hook', { method: 'post' });
    assert.strictEqual(seenOptions.redirect, undefined);
});

test('sendWebhookRequest reports a redirect instead of following it', async () => {
    // undici returns the 3xx itself under redirect:'manual'
    const { res } = fakeResponse({ ok: false, status: 307, statusText: 'Temporary Redirect' });
    const fakeFetch = async () => res;

    await assert.rejects(
        sendWebhookRequest(fakeFetch, 'http://webhook.test/hook', {
            method: 'post',
            validateTarget: async () => {}
        }),
        err => err.code === 'EREDIRECTNOTFOLLOWED' && err.statusCode === 307
    );
});

test('sendWebhookRequest passes a 3xx through as an ordinary failure without a validator', async () => {
    // With the policy off, redirect:'follow' is left in place and a 3xx only reaches here if the
    // caller opted out of manual handling, so it must not be reported as a redirect refusal
    const { res } = fakeResponse({ ok: false, status: 302, statusText: 'Found' });
    const fakeFetch = async () => res;

    await assert.rejects(sendWebhookRequest(fakeFetch, 'http://webhook.test/hook', { method: 'post' }), err => err.statusCode === 302 && !err.code);
});

test('isUnrecoverableWebhookError ends the retries only for egress refusals and redirects', async () => {
    const withCode = code => Object.assign(new Error('failed'), { code });

    assert.strictEqual(isUnrecoverableWebhookError(withCode('EEGRESSBLOCKED')), true);
    assert.strictEqual(isUnrecoverableWebhookError(withCode('EREDIRECTNOTFOLLOWED')), true);

    // The redirect error sendWebhookRequest itself throws is one of them
    const redirectFetch = async () => ({ ok: false, status: 302, statusText: 'Found', text: async () => '' });
    const redirectErr = await sendWebhookRequest(redirectFetch, 'https://example.com/', { validateTarget: async () => {} }).catch(err => err);
    assert.strictEqual(isUnrecoverableWebhookError(redirectErr), true);

    // Everything else keeps the full retry schedule, 4xx included
    for (const err of [withCode('ETIMEDOUT'), withCode('ECONNREFUSED'), Object.assign(new Error('Unauthorized'), { statusCode: 401 }), new Error('x')]) {
        assert.strictEqual(isUnrecoverableWebhookError(err), false);
    }
    assert.strictEqual(isUnrecoverableWebhookError(null), false);
    assert.strictEqual(isUnrecoverableWebhookError(undefined), false);
});

test('sendWebhookRequest stops draining a response body past the cap', async () => {
    // A receiver streaming an endless (or inflated) body used to be buffered whole by res.text()
    // until the delivery timeout. The drain now reads at most MAX_DRAIN_BYTES and cancels the
    // stream, and the delivery itself is still reported by its status
    const chunk = new Uint8Array(64 * 1024);
    let reads = 0;
    let cancelled = false;
    const res = {
        ok: true,
        status: 200,
        statusText: 'OK',
        body: {
            getReader() {
                return {
                    async read() {
                        reads++;
                        return { done: false, value: chunk };
                    },
                    async cancel() {
                        cancelled = true;
                    }
                };
            }
        },
        async text() {
            throw new Error('text() must not be used on a streaming body');
        }
    };

    const status = await sendWebhookRequest(async () => res, 'http://webhook.test/hook', { method: 'post' });

    assert.strictEqual(status, 200);
    assert.strictEqual(cancelled, true, 'the stream must be cancelled once the cap is reached');
    assert.ok(reads <= MAX_DRAIN_BYTES / chunk.byteLength + 1, `read ${reads} chunks, the drain must stop at the cap`);
});

test('a header value fetch would refuse is reported without the value', async () => {
    for (const value of ['Bearer secret\nX: y', 'Bearer secret\r', 'secret\0']) {
        await assert.rejects(
            sendWebhookRequest(fetch, 'http://127.0.0.1:1/', { method: 'post', headers: { Authorization: value }, body: '{}' }),
            err => err.code === 'EINVALIDHEADER' && err.message.includes('Authorization') && !err.message.includes('secret')
        );
    }
    const { settingsSchema } = require('../lib/schemas');
    const { error } = settingsSchema.webhooksCustomHeaders.validate([{ key: 'Authorization', value: 'Bearer secret\nX: y' }]);
    assert.match(error.message, /must not contain line breaks/);
    assert.doesNotMatch(error.message, /secret/);
    assert.ifError(settingsSchema.webhooksCustomHeaders.validate([{ key: 'Authorization', value: 'Bearer secret' }]).error);
});

// Links signed before purposes had keys of their own carry a plain HMAC of the service secret, which is
// also what signs a webhook body
test('the signature of a webhook body is not one of a tracking link', async t => {
    const tools = require('../lib/tools');
    const { signServiceData, verifyServiceSignature, SIGNING_PURPOSE } = tools;
    const secret = 'service secret';
    const { getServiceSecret } = tools;
    tools.getServiceSecret = async () => secret;
    t.after(() => Object.assign(tools, { getServiceSecret }));
    const raw = body => require('node:crypto').createHmac('sha256', secret).update(body).digest('base64url');
    for (const act of ['open', 'click', 'unsub']) {
        await t.test(act, async () => {
            const payload = { act, acc: 'user1', msg: '<m@example.com>', url: 'https://example.com/' };
            const body = serializeDelivery(payload);
            assert.deepEqual(JSON.parse(body), payload, 'the same JSON for the receiver');
            for (const purpose of [SIGNING_PURPOSE.TRACKING, SIGNING_PURPOSE.UNSUBSCRIBE]) {
                assert.equal(await verifyServiceSignature(body, raw(body), purpose), false);
                const link = JSON.stringify(payload);
                assert.equal(await verifyServiceSignature(link, raw(link), purpose), true, 'an old link still works');
                assert.equal(await verifyServiceSignature(link, signServiceData(secret, link, purpose), purpose), true);
            }
        });
    }
    assert.equal(serializeDelivery({ event: 'messageNew' }), '{"event":"messageNew"}');
});
