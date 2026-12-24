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
const { groupEvents } = require('./webhook-event-groups');
const { NONCE_BYTES, TEST_WEBHOOK_EVENT, listWebhookEvents } = require('./consts');

// What every webhook event looks like: one fictional exchange about an order, told through the
// payloads the producers of the events build. The first entry of an event is the one a test sends;
// further ones are variants (a Gmail API account, an AI summary) the route form offers to try a
// filter on. Entries of events this build does not have (calendar support switched off) are left out
const EVENT_LABELS = new Map(listWebhookEvents().map(({ name, description }) => [name, description.split(' - ')[0]]));
const SAMPLE_PAYLOADS = require('./payload-examples-webhooks.json')
    .filter(entry => EVENT_LABELS.has(entry.content.event))
    .map(entry => ({ ...entry, name: entry.name || `${entry.key} - ${EVENT_LABELS.get(entry.content.event)}` }));

// The events a test can send: the plain probe, then every event a sample exists for
const SAMPLE_EVENTS = [...new Set(SAMPLE_PAYLOADS.map(entry => entry.content.event))];
const TEST_EVENT_CHOICES = [TEST_WEBHOOK_EVENT].concat(SAMPLE_EVENTS);

// The `event` option of the test routes
const testEventSchema = Joi.string()
    .valid(...TEST_EVENT_CHOICES)
    .default(TEST_WEBHOOK_EVENT)
    .example('messageNew')
    .description(
        'The default `test` event checks the connection and the signature. Any other value sends a sample of that event, marked `test: true` and naming a placeholder account'
    )
    .label('TestWebhookEvent');

const DAY = 24 * 3600 * 1000;
const ISO_INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{3})?Z$/;
const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

/**
 * Moves every date in a sample along with its event, so a message still arrived seconds before
 * the event and a meeting is still two days away. A time on a full minute (a meeting, a due date)
 * was picked by someone and moves by whole days, to stay on the minute
 * @param {*} value - Sample content
 * @param {number} offset - How far to move, in milliseconds
 * @returns {*} A copy
 */
function shiftDates(value, offset) {
    if (Array.isArray(value)) {
        return value.map(entry => shiftDates(entry, offset));
    }
    if (value && typeof value === 'object') {
        return Object.fromEntries(Object.entries(value).map(([key, entry]) => [key, shiftDates(entry, offset)]));
    }
    if (typeof value !== 'string') {
        return value;
    }
    const days = Math.floor(offset / DAY) * DAY;
    if (ISO_DATE.test(value)) {
        return new Date(Date.parse(value) + days).toISOString().slice(0, 10);
    }
    if (!ISO_INSTANT.test(value)) {
        return value;
    }
    const time = Date.parse(value);
    const moved = new Date(time + (time % (60 * 1000) ? offset : days)).toISOString();
    return value.includes('.') ? moved : moved.replace(/\.\d{3}Z$/, 'Z');
}

/**
 * The sample payloads as an event of this instance sent now would carry them
 * @param {string} serviceUrl - The instance's service URL
 * @param {number} [now] - Current time, epoch ms
 * @returns {Array} `{ key, name, content }` entries, safe to modify
 */
function samplePayloads(serviceUrl, now = Date.now()) {
    return SAMPLE_PAYLOADS.map(({ key, name, content }) => ({ key, name, content: currentSample(content, serviceUrl, now) }));
}

function currentSample(content, serviceUrl, now) {
    return Object.assign(shiftDates(content, now - Date.parse(content.date)), { serviceUrl: serviceUrl || null });
}

/**
 * The sample of one event, as an event of this instance sent now would carry it
 * @param {string} event - One of SAMPLE_EVENTS
 * @param {string} serviceUrl - The instance's service URL
 * @returns {Object} The event, safe to modify
 */
function sampleEventPayload(event, serviceUrl) {
    const sample = SAMPLE_PAYLOADS.find(entry => entry.content.event === event);
    if (!sample) {
        throw new Error(`No sample for the event ${event}`);
    }
    return currentSample(sample.content, serviceUrl, Date.now());
}

/**
 * The samples as the options of a select, in the categories of the event pickers
 * @param {boolean} [variants] - List every sample under its key, not one per event under its name
 * @returns {Array} `{ label, options: [{ value, label }] }` groups
 */
function sampleOptions(variants) {
    const byEvent = SAMPLE_EVENTS.map(event => ({ name: event, entries: SAMPLE_PAYLOADS.filter(entry => entry.content.event === event) }));
    return groupEvents(byEvent).map(group => ({
        label: group.label,
        options: group.events.flatMap(({ name, entries }) =>
            variants ? entries.map(entry => ({ value: entry.key, label: entry.name })) : [{ value: name, label: entries[0].name }]
        )
    }));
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
        // the sample's own placeholder account stays: a real one would make its ids look fetchable
        return Object.assign(sampleEventPayload(event, serviceUrl), { test: true });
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

module.exports = {
    sendTestWebhook,
    testEventBody,
    testEventPayload,
    routeTestBody,
    samplePayloads,
    sampleEventPayload,
    sampleOptions,
    testEventSchema,
    SAMPLE_EVENTS,
    TEST_EVENT_CHOICES
};
