'use strict';

// Who is setting a webhook target over the API and what lib/webhook-route-policy.js needs to know
// to judge it, for the custom routes and the global target alike. And what a caller that may not
// read the target is told about a delivery that failed.

const Joi = require('joi');
const settings = require('../settings');
const { apiHost, apiPort } = require('../api-listener');
const { isRestrictedCredential, isBoundCredential } = require('./route-helpers');

/**
 * The writer, as lib/webhook-route-policy.js reads it
 *
 * @param {Object} request - hapi request
 * @returns {{tokenId: String|null, account: String|null, unrestricted: Boolean}}
 */
function webhookWriter(request) {
    const tokenData = (request.auth && request.auth.artifacts) || {};
    return {
        tokenId: tokenData.id || null,
        account: tokenData.account || null,
        unrestricted: !isBoundCredential(request) && !isRestrictedCredential(request)
    };
}

/**
 * The allowlist and the instance's own addresses, for assertTargetAllowed()
 *
 * @returns {Promise<Object>}
 */
async function targetContext() {
    const stored = await settings.getMulti('webhookRouteTargetHosts', 'serviceUrl');
    return { allowedHosts: stored.webhookRouteTargetHosts || [], serviceUrl: stored.serviceUrl, apiHost: apiHost(), apiPort: apiPort() };
}

const targetUrlSchema = Joi.string()
    .uri({ scheme: ['http', 'https'], allowRelative: false })
    .max(2048)
    .example('https://hooks.example.com/emailengine');

const webhookRouteIdSchema = Joi.string().max(256).required().example('AAABgS-UcAYAAAABAA').description('Webhook route ID');

/**
 * Why a delivery to the default target failed, for the caller at hand. The target is a protected
 * setting and a connection error quotes its host, so only an unrestricted token gets the message;
 * any other gets the HTTP status or the error code.
 *
 * @param {Object} request - hapi request
 * @param {string} message - The recorded failure
 * @param {Object} failure
 * @param {number} [failure.statusCode]
 * @param {string} [failure.code]
 * @returns {string}
 */
function targetFailureMessage(request, message, { statusCode, code }) {
    if (!message || webhookWriter(request).unrestricted) {
        return message;
    }
    if (statusCode) {
        return `Request failed with status ${statusCode}`;
    }
    return `The delivery failed${code ? ` (${code})` : ''}. The admin interface shows the details`;
}

module.exports = { webhookWriter, targetContext, targetUrlSchema, webhookRouteIdSchema, targetFailureMessage };
