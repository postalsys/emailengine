'use strict';

const Boom = require('@hapi/boom');
const Joi = require('joi');
const settings = require('../settings');
const { failAction } = require('../tools');
const { handleError, throwNotFound } = require('./route-helpers');
const { IMPACT } = require('./operation-impact');
const { apiResponses } = require('../schemas');
const { webhooks: Webhooks } = require('../webhooks');
const { compileFilter, hasScripts } = require('../webhook-filter');
const { compileAiFilter } = require('../ai-filter');
const { readAiSelection } = require('../llm-pre-process');
const { sampleEventPayload, SAMPLE_EVENTS } = require('../webhook-test');

// Dry runs of the two stored code-free filters: would this webhook route deliver an event, and
// would this email be sent to the AI provider. The admin pages have the same test on their filter
// editors. Nothing is sent, and a script is never run: it is operator code, and these are reads.

const validateOptions = { stripUnknown: false, abortEarly: false, convert: true };

// Checked by hand rather than with .valid(): the list of every event would be most of the MCP
// tool's schema, and the filters this checks name their events as plain strings too
const sampleEventSchema = Joi.string()
    .max(64)
    .custom(value => {
        if (!SAMPLE_EVENTS.includes(value)) {
            throw new Error('there is no such webhook event');
        }
        return value;
    })
    .example('messageNew')
    .description('Check a sample of this webhook event, for example `messageNew` or `messageSent`')
    .label('CheckWebhookRouteEvent');

// A sample as an account the route covers would produce it. Its own placeholder account would fail
// every account rule, which says nothing about the rest of the filter
function sampleEvent(event, route, filter, serviceUrl) {
    const content = sampleEventPayload(event, serviceUrl);
    const account = route.account || [].concat(filter.accounts || [])[0];
    return account ? Object.assign(content, { account }) : content;
}

/**
 * Whether a stored webhook route would deliver an event, the rules of the queueing code applied in
 * its order: the account binding first, then the filter
 *
 * @param {Object} route - The stored route, with its content
 * @param {Object} payload - The event, as the webhook carries it
 * @returns {Object} `{ matches, reason }` or `{ matches, body }`
 */
function checkRoute(route, payload) {
    if (route.account && payload.account !== route.account) {
        return { matches: false, reason: 'the route is bound to another account' };
    }
    const { explain, project } = compileFilter(route.content.filter);
    const reason = explain(payload);
    return reason ? { matches: false, reason } : { matches: true, body: project ? project(payload) : payload };
}

function registerCheckWebhookRoute(server, { CORS_CONFIG }) {
    server.route({
        method: 'POST',
        path: '/v1/webhookRoutes/webhookRoute/{webhookRoute}/check',

        async handler(request) {
            try {
                const route = await Webhooks.get(request.params.webhookRoute);
                if (!route || (request.app.enforceAccount && route.account !== request.app.enforceAccount)) {
                    throwNotFound('Requested webhook route was not found');
                }
                if (hasScripts(route.content) || !(route.content && route.content.filter)) {
                    throw Boom.badRequest('This route runs scripts. Only a route with a code-free filter can be checked');
                }

                const { serviceUrl, webhooksEnabled } = await settings.getMulti('serviceUrl', 'webhooksEnabled');
                const payload = request.payload.payload || sampleEvent(request.payload.event, route, route.content.filter, serviceUrl);
                return Object.assign({ enabled: !!route.enabled, webhooksEnabled: !!webhooksEnabled }, checkRoute(route, payload));
            } catch (err) {
                handleError(request, err);
            }
        },

        options: {
            description: 'Check webhook route filter',
            notes: "Tells whether the filter of a webhook route selects an event, and why not, or the body the receiver would get. Send either `event`, to check a sample of that event from an account the route covers, or `payload`, a whole event as a webhook carries it. Nothing is delivered. The answer is about the filter: `enabled` and `webhooksEnabled` tell whether the route and the instance's webhooks are on. A route that runs scripts can not be checked.",
            tags: ['api', 'Webhooks'],

            plugins: {
                mcp: {
                    name: 'check_webhook_route',
                    title: 'Check webhook route filter',
                    description:
                        "Check whether a webhook route's stored filter selects an event, and why not, or see the body the receiver would get. Send either `event` for a sample or `payload` for a whole event. Nothing is delivered."
                },
                openapi: {
                    'x-ee-impact': IMPACT.READONLY,
                    responses: apiResponses('Returns the decision of the filter.', 400, 401, 403, 404, 429, 500)
                }
            },

            auth: { strategy: 'api-token', mode: 'required' },
            cors: CORS_CONFIG,

            validate: {
                options: validateOptions,
                failAction,
                params: Joi.object({
                    webhookRoute: Joi.string().max(256).required().example('AAABgS-UcAYAAAABAA').description('Webhook route ID')
                }).label('CheckWebhookRouteParams'),
                payload: Joi.object({
                    event: sampleEventSchema,
                    payload: Joi.object()
                        .unknown()
                        .example({ event: 'messageNew', account: 'example', path: 'INBOX', data: { subject: 'Hello' } })
                        .description('Check this event, in the form a webhook carries it: `event`, `account`, `path` and `data`')
                        .label('CheckWebhookRoutePayload')
                })
                    .xor('event', 'payload')
                    .required()
                    .label('CheckWebhookRouteRequest')
            },

            response: {
                schema: Joi.object({
                    matches: Joi.boolean().example(false).description('Does the route select the event'),
                    reason: Joi.string().example('the route takes no events').description('Why the event is not selected. Only present if matches=false'),
                    body: Joi.object()
                        .unknown()
                        .example({ event: 'messageNew', account: 'example', data: { subject: 'Hello' } })
                        .description('What the receiver would get. Only present if matches=true')
                        .label('CheckWebhookRouteBody'),
                    enabled: Joi.boolean().example(true).description('Is the route enabled. A disabled route delivers nothing'),
                    webhooksEnabled: Joi.boolean().example(true).description('Are webhooks enabled for the instance. Nothing is delivered while they are not')
                }).label('CheckWebhookRouteResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerCheckAiFilter(server, { CORS_CONFIG }) {
    server.route({
        method: 'POST',
        path: '/v1/settings/aiFilter/check',

        async handler(request) {
            try {
                const { enabled, filter, script } = await readAiSelection();
                if (script) {
                    throw Boom.badRequest('Messages are selected by a script. Only the code-free openAiPreProcessingFilter can be checked');
                }

                const reason = filter ? compileAiFilter(filter).explain(request.payload.message) : null;
                return Object.assign({ matches: !reason, hasFilter: !!filter, processingEnabled: enabled }, reason ? { reason } : {});
            } catch (err) {
                handleError(request, err);
            }
        },

        options: {
            description: 'Check AI processing filter',
            notes: 'Tells whether the stored `openAiPreProcessingFilter` selects an email for AI processing, and why not. Nothing is sent to the AI provider. The answer is about the filter: `processingEnabled` tells whether AI processing is on and has an API key. When the deprecated filter script is in use there is nothing to check.',
            tags: ['api', 'Settings'],

            plugins: {
                mcp: {
                    name: 'check_ai_filter',
                    title: 'Check AI processing filter',
                    description:
                        'Check whether the stored openAiPreProcessingFilter selects an email for AI processing, and why not. Nothing is sent to the AI provider.'
                },
                openapi: {
                    'x-ee-impact': IMPACT.READONLY,
                    responses: apiResponses('Returns the decision of the filter.', 400, 401, 403, 429, 500)
                }
            },

            auth: { strategy: 'api-token', mode: 'required' },
            cors: CORS_CONFIG,

            validate: {
                options: validateOptions,
                failAction,
                payload: Joi.object({
                    message: Joi.object()
                        .unknown()
                        .required()
                        .example({ account: 'example', path: 'INBOX', subject: 'Hello', from: { address: 'sender@example.com' } })
                        .description('The email, as `data` of a messageNew webhook carries it, with its `account` and folder `path` added')
                        .label('CheckAiFilterMessage')
                })
                    .required()
                    .label('CheckAiFilterRequest')
            },

            response: {
                schema: Joi.object({
                    matches: Joi.boolean().example(true).description('Does the filter select the email. Always true without a filter'),
                    reason: Joi.string()
                        .example('the message is not in a listed folder')
                        .description('Why the email is not selected. Only present if matches=false'),
                    hasFilter: Joi.boolean().example(true).description('Is a filter stored. Without one every new email is selected'),
                    processingEnabled: Joi.boolean()
                        .example(true)
                        .description('Is AI processing on, with an API key set. No email is processed while it is not')
                }).label('CheckAiFilterResponse'),
                failAction: 'log'
            }
        }
    });
}

async function init(args) {
    const { server } = args;
    registerCheckWebhookRoute(server, args);
    registerCheckAiFilter(server, args);
}

module.exports = init;
