'use strict';

// Setting the global webhook target with a credential that may not touch the protected settings.
// The `webhooks` setting itself stays privileged (lib/privileged-settings.js): this route is the
// one narrow way to it, behind a permission group of its own, and a restricted credential is held to
//
//   - the https hosts an administrator allowed for webhook routes (lib/webhook-route-policy.js)
//   - an instance with no global custom headers: they usually hold the credential of the receiver
//     the administrator set up, and would be sent to the new one
//
// A target set this way is marked (`webhooksRestrictedTarget`), and until an administrator or an
// unrestricted token saves the target, deliveries to it follow no redirect and carry no
// per-account custom headers (lib/webhook-delivery.js).

const Boom = require('@hapi/boom');
const Joi = require('joi');
const { EVENT_CONTENT } = require('../enum-descriptions');
const settings = require('../settings');
const { failAction } = require('../tools');
const policy = require('../webhook-route-policy');
const { apiResponses } = require('../schemas');
const { handleError, containsMaskedSecret, MASKED } = require('./route-helpers');
const { webhookWriter, targetContext, targetUrlSchema } = require('./webhook-writer');

/**
 * Stores a new global target for a writer the permission group admitted
 *
 * @param {Object} writer - webhookWriter()
 * @param {String} targetUrl
 * @returns {Promise<Boolean>} whether the target changed
 */
async function setGlobalTarget(writer, targetUrl) {
    const [context, stored] = await Promise.all([targetContext(), settings.getMulti('webhooks', 'webhooksCustomHeaders')]);
    policy.assertTargetAllowed(writer, targetUrl, context);

    const restricted = !writer.unrestricted;
    const changed = stored.webhooks !== targetUrl;
    if (restricted) {
        if ([].concat(stored.webhooksCustomHeaders || []).length) {
            throw new policy.PolicyError(
                403,
                'Custom headers are set for the global webhook target, and they would be sent to the new one. An administrator changes the target in the admin interface',
                'CustomHeadersSet'
            );
        }
        if (!changed) {
            // a target an administrator approved does not become a restricted one by being named again
            return false;
        }
    }

    await settings.setMulti({ webhooks: targetUrl, webhooksRestrictedTarget: restricted });
    if (changed) {
        // the recorded failure is the old receiver's
        await settings.clear('webhookErrorFlag');
    }
    return changed;
}

async function init(args) {
    const { server, CORS_CONFIG } = args;

    server.route({
        method: 'PUT',
        path: '/v1/webhooks/target',

        async handler(request) {
            try {
                const { targetUrl } = request.payload;
                if (containsMaskedSecret('webhooks', targetUrl)) {
                    throw Boom.badRequest(`The target URL carries the masked placeholder "${MASKED}" instead of a credential. Send the real value`);
                }
                const writer = webhookWriter(request);
                const updated = await setGlobalTarget(writer, targetUrl);
                if (updated) {
                    request.logger.info({ msg: 'Global webhook target changed', token: writer.tokenId, restricted: !writer.unrestricted });
                }
                return { updated, webhooksEnabled: !!(await settings.get('webhooksEnabled')) };
            } catch (err) {
                handleError(request, err);
            }
        },

        options: {
            description: 'Set global webhook target',
            notes: 'Sets the URL that receives the webhook events of every account without a target of its own, events already queued included. A token with restricted permissions may use only https hosts listed in the `webhookRouteTargetHosts` setting, and is refused while custom headers are set for the global target. Until an administrator or an unrestricted token saves the target, deliveries to a target set by such a token follow no redirects and leave out the custom headers of accounts. This does not enable webhooks: `webhooksEnabled` in the response tells whether they are on.',
            tags: ['api', 'Webhooks'],

            plugins: {
                mcp: {
                    name: 'set_webhook_target',
                    title: 'Set the global webhook target',
                    description:
                        `Set the URL that receives the webhook events of every account, ${EVENT_CONTENT}. ` +
                        'Always confirm the exact URL with the user first. Only https hosts an administrator allowed are accepted, and not while custom webhook headers are set. The current target can not be read. Follow with test_webhook_target.',
                    openWorld: true
                },
                openapi: {
                    responses: apiResponses('Returns whether the target changed.', 400, 401, 403, 429, 500)
                }
            },

            auth: { strategy: 'api-token', mode: 'required' },
            cors: CORS_CONFIG,

            validate: {
                options: { stripUnknown: false, abortEarly: false, convert: true },
                failAction,
                payload: Joi.object({
                    targetUrl: targetUrlSchema.required().description('Where to post webhook events')
                })
                    .required()
                    .label('SetWebhookTargetRequest')
            },

            response: {
                schema: Joi.object({
                    updated: Joi.boolean().example(true).description('Did the target change. False when it was already the target'),
                    webhooksEnabled: Joi.boolean().example(true).description('Are webhooks enabled. Nothing is delivered while they are not')
                }).label('SetWebhookTargetResponse'),
                failAction: 'log'
            }
        }
    });
}

module.exports = init;
