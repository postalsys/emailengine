'use strict';

const { createHmac } = require('crypto');
const packageData = require('../package.json');
const { DEFAULT_WEBHOOK_REQUEST_TIMEOUT } = require('./consts');
const { readBodyCapped } = require('./egress-fetch');

/**
 * The headers every webhook request starts from, a real delivery and a test probe alike
 * @param {string} [authorization] - Basic auth taken from the target URL
 * @returns {Object}
 */
function baseDeliveryHeaders(authorization) {
    const headers = {
        'Content-Type': 'application/json',
        'User-Agent': `${packageData.name}/${packageData.version} (+${packageData.homepage})`
    };
    if (authorization) {
        headers.Authorization = authorization;
    }
    return headers;
}

/**
 * Signs a request body into X-EE-Wh-Signature, the header a receiver verifies with the service secret
 * @param {Object} headers - Request headers, modified in place
 * @param {Buffer|string} body - The exact bytes that are sent
 * @param {string} secret - The service secret
 */
function signDelivery(headers, body, secret) {
    headers['X-EE-Wh-Signature'] = createHmac('sha256', secret).update(body).digest('base64url');
}

/**
 * Moves the event id of a payload into its header, where a receiver finds it: it is not part of the
 * JSON body. One place for real and for test deliveries, or a test would show another shape
 * @param {Object} headers - Request headers, updated in place
 * @param {Object} payload - What the target gets, updated in place
 */
function applyEventId(headers, payload) {
    if (payload.eventId) {
        headers['X-EE-Wh-Event-Id'] = payload.eventId;
        payload.eventId = undefined;
    }
}

// The `act` values of tracking and unsubscribe links (lib/add-trackers.js, buildUnsubscribeUrl())
const LINK_ACTS = new Set(['open', 'click', 'unsub']);

/**
 * Serializes a delivery body. A body that reads as a tracking or unsubscribe link ends with a
 * newline: verifyServiceSignature() still accepts links signed with the raw service secret, the key
 * of the webhook signature, and refuses that one ending. It is still the same JSON for a receiver
 * @param {*} payload - What the target gets
 * @returns {string}
 */
function serializeDelivery(payload) {
    const body = JSON.stringify(payload);
    return payload && LINK_ACTS.has(payload.act) ? `${body}\n` : body;
}

// How much of a response body is read before the connection is dropped instead. The body is never
// used, it is read only so the pooled socket can be reused, and undici inflates a compressed one,
// so a receiver answering a POST with an endless or a bomb body would otherwise be buffered in
// memory until the delivery timeout
const MAX_DRAIN_BYTES = 1024 * 1024;

/**
 * Builds the error for a redirect that was deliberately not followed.
 *
 * Carries `statusCode` like every other non-2xx failure, because that is the field the admin UI
 * webhook error block prints as "HTTP response"; without it the operator is told a redirect
 * happened but not which one.
 *
 * @param {number} status - The 3xx status the endpoint answered with
 * @returns {Error} Error tagged with code EREDIRECTNOTFOLLOWED
 */
function redirectNotFollowedError(status) {
    let err = new Error('Webhook endpoint returned a redirect, which is not followed. Configure the webhook to use the final URL.');
    err.code = 'EREDIRECTNOTFOLLOWED';
    err.statusCode = status;
    return err;
}

// The answers a receiver uses to say "not now": only on these is Retry-After read
const RETRY_AFTER_STATUSES = new Set([429, 503]);

/**
 * How long a Retry-After header asks the sender to wait, in milliseconds
 * @param {string|null} value - The header: a number of seconds, or an HTTP date
 * @param {number} [now] - Current time, epoch ms
 * @returns {number} 0 when the header is absent, malformed or names a time that has passed
 */
function parseRetryAfter(value, now = Date.now()) {
    value = (value || '').toString().trim();
    if (!value) {
        return 0;
    }
    if (/^\d{1,10}$/.test(value)) {
        return Number(value) * 1000;
    }
    // a date has letters in it; Date.parse() alone would also take "5.5" or "-1" for a year
    const date = /[a-z]/i.test(value) ? Date.parse(value) : NaN;
    return date > now ? date - now : 0;
}

// undici refuses such a value in an error that quotes it, and the value is usually a credential. The
// error is stored and logged, so it names the header only. The settings refuse such a value now, but
// one can be stored already
function assertHeaderValues(headers) {
    for (const [name, value] of Object.entries(headers || {})) {
        if (/[\0\r\n]/.test(value)) {
            const err = new Error(`The value of the custom header "${name}" contains a line break or a NUL character`);
            err.code = 'EINVALIDHEADER';
            throw err;
        }
    }
}

/**
 * Performs a single webhook HTTP delivery and always drains the response body.
 *
 * The webhook response body is never used, but with undici's keepAlive dispatcher
 * a connection is only returned to the pool once its body has been consumed.
 * Draining on every path (success and failure) prevents successful deliveries -
 * the common, high-volume case - from pinning pooled sockets.
 *
 * Every attempt is capped by a wall-clock timeout (options.timeout, falling back
 * to DEFAULT_WEBHOOK_REQUEST_TIMEOUT). The notify worker runs with concurrency 1
 * by default, so an unbounded request against a hung endpoint would stall all
 * webhook deliveries; the abort signal also covers reading the response body.
 *
 * @param {Function} fetchImpl - fetch implementation (undici fetch)
 * @param {string} url - Destination URL
 * @param {Object} options - fetch options (method, body, headers, dispatcher) plus
 *   an optional `timeout` in milliseconds
 * @returns {Promise<number>} Resolves with the HTTP status code on success
 * @throws {Error} On a non-2xx response the error carries a `statusCode` property;
 *   a 429 or 503 naming a wait in Retry-After also carries it as `retryAfter`, in milliseconds;
 *   on timeout the error carries code 'ETIMEDOUT'; on an unfollowed redirect both,
 *   see redirectNotFollowedError()
 */
async function sendWebhookRequest(fetchImpl, url, options) {
    let { timeout, validateTarget, ...fetchOptions } = options || {};
    assertHeaderValues(fetchOptions.headers);
    timeout = timeout || DEFAULT_WEBHOOK_REQUEST_TIMEOUT;

    if (validateTarget) {
        // fetch() follows redirects on its own, which would let a permitted destination hand us a
        // Location pointing at one the policy rejects. There is no hook to vet the intermediate
        // hops, so redirects are surfaced to the operator instead of followed. Deliveries are
        // machine-to-machine POSTs; a receiver that redirects should be reconfigured to publish
        // its final URL. Setting the egress policy to `off` restores the previous behavior.
        fetchOptions.redirect = 'manual';
        await validateTarget(url);
    }

    // Armed after the target check so a slow DNS resolution is not charged against the delivery's
    // own timeout budget
    fetchOptions.signal = AbortSignal.timeout(timeout);

    const isTimeoutError = err => err && (err.name === 'TimeoutError' || (err.cause && err.cause.name === 'TimeoutError'));

    const throwTimeout = () => {
        let err = new Error(`Webhook request timed out after ${Math.round(timeout / 1000)}s`);
        err.code = 'ETIMEDOUT';
        throw err;
    };

    let res;
    try {
        res = await fetchImpl(url, fetchOptions);
    } catch (err) {
        if (isTimeoutError(err)) {
            throwTimeout();
        }
        throw err;
    }

    // Drain the body regardless of status so the socket can be reused. A body past the cap has its
    // stream cancelled instead, which closes the connection rather than returning it to the pool
    try {
        await readBodyCapped(res, MAX_DRAIN_BYTES);
    } catch (err) {
        if (isTimeoutError(err)) {
            // a body that never finishes is the same stall as a request that
            // never connects, so surface it instead of ignoring the drain error
            throwTimeout();
        }
        // ignore other drain errors, the oversized body included
    }

    // With redirect:'manual' undici hands back the 3xx itself (deliberately, unlike the browser
    // spec's opaque redirect), which would otherwise be reported as a generic non-2xx failure
    // carrying only the status. Name the actual problem instead.
    if (validateTarget && res.status >= 300 && res.status < 400) {
        throw redirectNotFollowedError(res.status);
    }

    if (!res.ok) {
        let err = new Error(res.statusText || `Invalid response: ${res.status} ${res.statusText}`);
        err.statusCode = res.status;
        if (RETRY_AFTER_STATUSES.has(res.status)) {
            // how long the receiver asked to be left alone, for lib/webhook-penalty.js
            const retryAfter = parseRetryAfter(res.headers && res.headers.get('retry-after'));
            if (retryAfter) {
                err.retryAfter = retryAfter;
            }
        }
        throw err;
    }

    return res.status;
}

// Neither of these changes on a retry: the egress policy rejects the same destination every time,
// and an endpoint configured to redirect keeps redirecting. Such a delivery is final on its first
// failure, which decides both the log level and whether the remaining attempts are spent. Every
// other failure, 4xx included, keeps the full retry schedule (see .claude/rules/workers.md).
function isUnrecoverableWebhookError(err) {
    return !!err && (err.code === 'EEGRESSBLOCKED' || err.code === 'EREDIRECTNOTFOLLOWED');
}

module.exports = {
    sendWebhookRequest,
    parseRetryAfter,
    isUnrecoverableWebhookError,
    baseDeliveryHeaders,
    signDelivery,
    applyEventId,
    serializeDelivery,
    MAX_DRAIN_BYTES
};
