'use strict';

// The two routes calendar and contacts push notifications arrive at (lib/pim/push.js). Both are
// unauthenticated, like the Graph mail notification routes: a notification is only acted on when it
// names a subscription or channel stored for the account and carries that one's secret, and all it
// can do is start a sync round sooner. Both answer 202 to anything else, since an error makes the
// provider retry or drop the subscription.

const Joi = require('joi');
const { redis } = require('../db');
const { failAction } = require('../tools');
const { accountIdSchema } = require('../schemas');
const { graphNotificationEntries, partitionGraphEntries, graphValidationResponse, logRejectedGraphEntries } = require('../graph-notifications');
const { PimIndex } = require('./index-store');
const { loadPushStates, findSubscription, matchNotification, NOTIFICATION_PATHS } = require('./push');

const routeOptions = (description, query) => ({
    description,
    validate: {
        options: { stripUnknown: true, abortEarly: false, convert: true },
        failAction,
        query
    },
    plugins: { crumb: false },
    auth: false
});

// Fire-and-forget: the provider expects a quick answer, and the round runs in the account's worker
function dispatch(call, request, args) {
    call({ cmd: 'pimCall', account: request.query.account, op: 'notify', args, timeout: 10000 }).catch(err => {
        request.logger.warn({ msg: 'Failed to pass a calendar or contacts notification to the worker', account: request.query.account, err });
    });
}

async function handleGraphNotification(call, request, h) {
    const handshake = graphValidationResponse(request, h, 'calendar-contacts');
    if (handshake) {
        return handshake;
    }
    const states = await loadPushStates(new PimIndex(redis, request.query.account));
    const lookup = id => {
        const found = findSubscription(states, id);
        return found ? { clientState: found.sub.secret } : null;
    };
    const { valid, rejected } = partitionGraphEntries(graphNotificationEntries(request.payload), lookup, entry => ({
        changeType: entry.changeType,
        lifecycleEvent: entry.lifecycleEvent
    }));
    logRejectedGraphEntries(request, rejected, {
        msg: 'Calendar or contacts notification validation failed - potential security issue',
        securityEvent: 'webhook_validation_failure'
    });

    // feature -> whether a lifecycle notification asks to renew its subscriptions
    const features = new Map();
    for (const entry of valid) {
        const { feature } = findSubscription(states, entry.subscriptionId);
        const renew = !!entry.lifecycleEvent && entry.lifecycleEvent !== 'missed';
        features.set(feature, features.get(feature) || renew);
    }
    for (const [feature, renew] of features) {
        dispatch(call, request, { feature, renew });
    }
    return h.response(Buffer.alloc(0)).code(202);
}

async function handleGoogleNotification(call, request, h) {
    const headers = request.headers;
    // the first message of every channel only confirms it was created
    if (headers['x-goog-resource-state'] === 'sync') {
        return h.response(Buffer.alloc(0)).code(200);
    }
    const states = await loadPushStates(new PimIndex(redis, request.query.account), ['calendar']);
    const feature = matchNotification(states, headers['x-goog-channel-id'], headers['x-goog-channel-token']);
    if (!feature) {
        request.logger.warn({
            msg: 'Calendar notification validation failed - potential security issue',
            securityEvent: 'webhook_validation_failure',
            account: request.query.account,
            channel: String(headers['x-goog-channel-id'] || '').slice(0, 128)
        });
        return h.response(Buffer.alloc(0)).code(202);
    }
    dispatch(call, request, { feature });
    return h.response(Buffer.alloc(0)).code(200);
}

function registerPimNotificationRoutes(server, { call }) {
    server.route({
        method: 'POST',
        path: NOTIFICATION_PATHS.graph,
        handler: (request, h) => handleGraphNotification(call, request, h),
        options: routeOptions(
            'MS Graph calendar and contacts notification handler',
            Joi.object({
                account: accountIdSchema.required(),
                validationToken: Joi.string().max(1024)
            }).label('PimGraphNotificationQuery')
        )
    });

    server.route({
        method: 'POST',
        path: NOTIFICATION_PATHS.google,
        handler: (request, h) => handleGoogleNotification(call, request, h),
        options: routeOptions(
            'Google Calendar notification handler',
            Joi.object({
                account: accountIdSchema.required()
            }).label('PimGoogleNotificationQuery')
        )
    });
}

module.exports = { registerPimNotificationRoutes };
