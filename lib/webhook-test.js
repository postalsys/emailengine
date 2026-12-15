'use strict';

// A one-off test delivery to a webhook target: the admin Webhooks page's "Test" button and
// POST /v1/webhooks/test. It goes out through the same request function, dispatcher and egress
// check as a real delivery, and is signed the way one is, so a receiver that verifies
// X-EE-Wh-Signature accepts the probe as it would accept the events.
//
// The probe is a `test` event by default, which proves the connection and the signature. It can
// instead be a sample of a real event (`messageNew` and the others in
// lib/payload-examples-webhooks.json), so a receiver can be shown to handle the event it was
// written for before any mailbox produces one. A sample is marked `test: true` in the signed
// body and names a placeholder account, so a receiver can tell it from a real event and nothing
// in it can be fetched back.

const crypto = require('crypto');
const Joi = require('joi');
const { fetch: fetchCmd } = require('undici');
const { splitUrlCredentials, httpAgent, getServiceSecret } = require('./tools');
const { validateWebhookTarget, noRedirectValidator } = require('./webhook-egress');
const { sendWebhookRequest, baseDeliveryHeaders, signDelivery } = require('./webhook-request');
const { isReservedDeliveryHeader } = require('./webhook-routing');
const { NONCE_BYTES, TEST_WEBHOOK_EVENT } = require('./consts');

const SAMPLE_PAYLOADS = require('./payload-examples-webhooks.json');

// The events a test can send: the plain probe, then every event a sample exists for
const SAMPLE_EVENTS = SAMPLE_PAYLOADS.map(entry => entry.content.event);
const TEST_EVENT_CHOICES = [TEST_WEBHOOK_EVENT].concat(SAMPLE_EVENTS);

// The `event` option of the test routes
const testEventSchema = Joi.string()
    .valid(...TEST_EVENT_CHOICES)
    .default(TEST_WEBHOOK_EVENT)
    .example('messageNew')
    .description(
        'What to send. The default `test` event checks the connection and the signature. Any other value sends a sample of that event, marked `test: true` and naming a placeholder account, so the receiver can be checked against the payload it will get'
    )
    .label('TestWebhookEvent');

/**
 * The sample payloads as an event of this instance sent now would carry them
 * @param {string} serviceUrl - The instance's service URL
 * @returns {Array} `{ key, name, content }` entries, safe to modify
 */
function samplePayloads(serviceUrl) {
    const date = new Date().toISOString();
    const samples = structuredClone(SAMPLE_PAYLOADS);
    for (const { content } of samples) {
        if (typeof content.serviceUrl === 'string') {
            content.serviceUrl = serviceUrl;
        }
        if (typeof content.date === 'string') {
            content.date = date;
        }
        for (const key of ['date', 'created']) {
            if (content.data && typeof content.data[key] === 'string') {
                content.data[key] = date;
            }
        }
    }
    return samples;
}

/**
 * The payload of a test delivery, before a route's own output is applied to it
 * @param {string} serviceUrl - The instance's service URL
 * @param {string} [account] - Account ID for the plain probe, when the test is for an account's target
 * @param {string} [event] - One of TEST_EVENT_CHOICES, the plain probe when omitted
 * @returns {Object}
 */
function testEventPayload(serviceUrl, account, event) {
    if (event && event !== TEST_WEBHOOK_EVENT) {
        const sample = samplePayloads(serviceUrl).find(entry => entry.content.event === event);
        if (!sample) {
            throw new Error(`No sample for the event ${event}`);
        }
        // the sample's own placeholder account stays: a real one would make its ids look fetchable
        return Object.assign(sample.content, { test: true });
    }
    return {
        serviceUrl,
        account: account || null,
        date: new Date().toISOString(),
        event: TEST_WEBHOOK_EVENT,
        data: {
            nonce: crypto.randomBytes(NONCE_BYTES).toString('base64url')
        }
    };
}

/**
 * The body a route's target gets for a test: a sample event goes through the route's own output
 * (its template, field selection or map script), as the real event would, so a receiver that
 * only accepts that shape (a chat webhook) is tested with it. The route's filter is not asked:
 * the test sends the event whether or not the route would.
 * @param {Object} handler - The route as Webhooks.getHandler() returns it
 * @param {Object} payload - testEventPayload()
 * @returns {Promise<string|null>} JSON, or null when the route's output gives nothing to send
 */
async function routeTestBody(handler, payload) {
    if (payload.event !== TEST_WEBHOOK_EVENT && handler && typeof handler.mapFn === 'function') {
        const mapped = await handler.mapFn(payload);
        return mapped === null || typeof mapped === 'undefined' || mapped === false ? null : JSON.stringify(mapped);
    }
    return JSON.stringify(payload);
}

/**
 * The body of a test event, as the receiver gets it
 * @param {string} serviceUrl - The instance's service URL
 * @param {string} [account] - Account ID, when the test is for an account's target
 * @param {string} [event] - One of TEST_EVENT_CHOICES, the plain probe when omitted
 * @returns {string} JSON
 */
function testEventBody(serviceUrl, account, event) {
    return JSON.stringify(testEventPayload(serviceUrl, account, event));
}

/**
 * Posts a test delivery and reports how it went. Never throws for a failed delivery: the result
 * says why it failed, which is the point of a test.
 *
 * @param {Object} options
 * @param {string} options.url - Target URL, credentials in it are sent as basic auth
 * @param {Array} [options.customHeaders] - `{ key, value }` headers to add, the X-EE-Wh-* and
 *     framing headers excepted, as for a real delivery
 * @param {string} options.body - Request body
 * @param {Object} options.logger - Logger instance
 * @param {boolean} [options.noRedirects] - Never follow a redirect, even with the egress policy off
 *     (a route whose target a restricted credential set, see lib/webhook-delivery.js)
 * @returns {Promise<Object>} `{ success, duration }`, plus `error`, `code` and `statusCode` on failure
 */
async function sendTestWebhook(options) {
    const { url, customHeaders, body, logger, noRedirects } = options;

    const { url: parsed, authorization } = splitUrlCredentials(url);
    const headers = baseDeliveryHeaders(authorization);

    for (const header of [].concat(customHeaders || [])) {
        if (header && header.key && !isReservedDeliveryHeader(header.key)) {
            headers[header.key] = header.value;
        }
    }

    signDelivery(headers, body, await getServiceSecret());

    const start = Date.now();
    try {
        await sendWebhookRequest(fetchCmd, parsed.toString(), {
            method: 'post',
            body,
            headers,
            dispatcher: httpAgent.webhook,
            validateTarget: validateWebhookTarget || (noRedirects ? noRedirectValidator : undefined)
        });
        return { success: true, duration: Date.now() - start };
    } catch (err) {
        // undici wraps a connection failure in a generic "fetch failed"; the cause is the part
        // worth reporting back
        const failure = err.cause || err;
        // the parsed URL, not the given one, so embedded basic-auth credentials stay out of the log
        logger.warn({ msg: 'Failed to post test webhook', webhooks: parsed.toString(), event: TEST_WEBHOOK_EVENT, err: failure });
        return {
            success: false,
            duration: Date.now() - start,
            error: failure.message,
            code: failure.code,
            // Same field the stored webhookErrorFlag carries, so a probe and a failed delivery are
            // described the same way
            statusCode: failure.statusCode
        };
    }
}

module.exports = { sendTestWebhook, testEventBody, testEventPayload, routeTestBody, samplePayloads, testEventSchema, SAMPLE_EVENTS, TEST_EVENT_CHOICES };
