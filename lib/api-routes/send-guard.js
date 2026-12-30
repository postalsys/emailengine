'use strict';

// The one place the per-token send restrictions (reply-only, the send limit) meet the API: a
// server extension that runs for every route whose grant action is `send` - which is every route
// declaring IMPACT.SENDS (permission-map IMPACT_ACTIONS), so a sending route added later is
// covered without a line of its own. MCP tool calls are injected requests and pass it too.
//
// onPreHandler runs after authentication and payload validation, so the rules see the payload the
// handler will act on. The quota units it reserves are given back in onPreResponse when the
// request then failed, so a message that was never queued does not count against the token.
// test/send-guard-test.js asserts every sending route resolves to it.

const { routeGrant, routeKey, ACTION } = require('./permission-map');
const {
    enforceSendRestrictions,
    enforceRequeueLimit,
    enforceNotifyRestrictions,
    notifiesPeople,
    queueingOutcomeUnknown,
    assertReplyOnlyWrite
} = require('../send-restrictions');

/**
 * Whether a route sends mail, which is what puts it under the send restrictions.
 *
 * @param {Object} route - `request.route` or a `server.table()` entry
 * @returns {Boolean}
 */
function sendsMail(route) {
    return routeGrant(route).action === ACTION.SEND;
}

function failed(response) {
    if (!response) {
        return true;
    }
    if (response.isBoom) {
        return true;
    }
    return typeof response.statusCode === 'number' && response.statusCode >= 400;
}

/**
 * Registers the send restriction extensions.
 *
 * @param {Object} server - the Hapi server
 * @param {Object} [opts]
 * @param {Function} [opts.reserve] - quota counter, for tests
 */
function registerSendGuard(server, opts) {
    const reserve = opts && opts.reserve;

    server.ext('onPreHandler', async (request, h) => {
        if (!sendsMail(request.route)) {
            const tokenData = request.auth && request.auth.artifacts;
            const key = routeKey(request.route.method, request.route.path);
            // A reply-only token may not store a message either, see assertReplyOnlyWrite()
            assertReplyOnlyWrite(tokenData, key);
            // a retry or send-now delivers a queued message, which the send limit counts, and a calendar
            // write can email the people an event names
            const enforce = notifiesPeople(key, request.payload) ? enforceNotifyRestrictions : enforceRequeueLimit;
            request.app.releaseSendQuota = await enforce({ tokenData, routeKey: key, payload: request.payload, reserve });
            return h.continue;
        }
        request.app.releaseSendQuota = await enforceSendRestrictions({
            tokenData: request.auth && request.auth.artifacts,
            routeKey: routeKey(request.route.method, request.route.path),
            payload: request.payload,
            reserve
        });
        return h.continue;
    });

    server.ext('onPreResponse', async (request, h) => {
        const release = request.app && request.app.releaseSendQuota;
        if (release && failed(request.response) && !queueingOutcomeUnknown(request.response)) {
            request.app.releaseSendQuota = null;
            await release().catch(err => request.logger.error({ msg: 'Failed to give back send quota', err }));
        }
        return h.continue;
    });
}

module.exports = { registerSendGuard, sendsMail };
