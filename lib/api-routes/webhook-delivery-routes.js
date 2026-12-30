'use strict';

const Joi = require('joi');
const logger = require('../logger');
const webhookFailures = require('../webhook-failures');
const { failAction } = require('../tools');
const { handleError, throwNotFound } = require('./route-helpers');
const { accountIdSchema, apiResponses, apiBoolean } = require('../schemas');
const { routeScopes, routeParams, scopedLabel, mcpFor, pagingQuery } = require('./scoped-routes');
const { targetFailureMessage } = require('./webhook-writer');
const { IMPACT } = require('./operation-impact');
const { GROUP, ACTION } = require('./permission-map');
const tokenPermissions = require('../token-permissions');
const { webhooks: Webhooks } = require('../webhooks');
const { MCP_MAX_PAGE_SIZE } = require('../consts');

// The webhook deliveries that failed for good (list, retry, remove) and the ones not made yet
// (list only). Like the outbox routes they exist for the whole instance and for one account (see
// scoped-routes.js); every delivery ID the account form is given has to belong to that account.
const SCOPES = routeScopes({ instance: '/v1/webhooks/failed', account: '/v1/account/{account}/webhooks/failed' });
const QUEUED_SCOPES = routeScopes({ instance: '/v1/webhooks/queued', account: '/v1/account/{account}/webhooks/queued' });

const deliveryIdParam = {
    delivery: Joi.string().max(256).example('1543').description('Failed webhook delivery ID, as the listing returns it').required()
};

// What every listed delivery carries, whatever its state
const deliveryFields = {
    id: Joi.string().example('1543').description('Delivery ID'),
    event: Joi.string().example('messageNew').description('Webhook event type'),
    eventId: Joi.string().allow(null).example('c4a2bd7e-3a50-4b5d-a0d1-29fa2c9e2b6c').description('Event identifier, as sent in the webhook payload'),
    account: Joi.string().allow(null).example('user123').description('Account the event is about'),
    path: Joi.string().allow(null).example('INBOX').description('Folder the event is about'),
    messageId: Joi.string().allow(null).example('<test123@example.com>').description('Message-ID of the message the event is about'),
    route: Joi.object({
        id: Joi.string().example('AAABgS-UcAYAAAABAA').description('Webhook route ID'),
        name: Joi.string()
            .allow(null)
            .example('Send to Slack')
            .description('Webhook route name. Null when the route no longer exists or the token may not read it')
    })
        .allow(null)
        .description('The custom webhook route the delivery was for. Null for the default webhook target')
        .label('FailedWebhookDeliveryRoute'),
    created: Joi.date().iso().allow(null).example('2026-10-21T08:02:11.120Z').description('When the event was queued'),
    attemptsMade: Joi.number().integer().example(10).description('Delivery attempts made'),
    attempts: Joi.number().integer().example(10).description('Delivery attempts allowed')
};

// The error label names the listing it is part of, as a type name in the OpenAPI document
const errorSchema = label =>
    Joi.object({
        message: Joi.string().example('Request failed with status 503').description('Why the last attempt failed'),
        code: Joi.string().allow(null).example('ECONNREFUSED').description('Error code, when the failure carried one'),
        statusCode: Joi.number().integer().allow(null).example(503).description('HTTP status the receiver answered with, when it answered'),
        permanent: Joi.boolean().example(false).description('True when retrying could not help, so the delivery was given up on early')
    })
        .allow(null)
        .label(label);

const failedDeliverySchema = Joi.object({
    ...deliveryFields,
    failed: Joi.date().iso().allow(null).example('2026-10-21T09:40:43.301Z').description('When the last attempt failed'),
    error: errorSchema('FailedWebhookDeliveryError')
}).label('FailedWebhookDelivery');

const queuedDeliverySchema = Joi.object({
    ...deliveryFields,
    state: Joi.string()
        .valid(...webhookFailures.QUEUED_STATES)
        .example('delayed')
        .description('Queue state')
        .label('QueuedWebhookDeliveryState'),
    nextAttempt: Joi.date().iso().allow(null).example('2026-10-21T09:50:43.301Z').description('When a delayed delivery is due. Null in the other states'),
    error: errorSchema('QueuedWebhookDeliveryError').description('Why the last attempt failed. Null when nothing has been attempted yet')
}).label('QueuedWebhookDelivery');

const READ_ROUTES = { action: ACTION.READ, group: GROUP.WEBHOOK };

// Whether the caller may read a custom route, by the rule of GET /v1/webhookRoutes/webhookRoute/{webhookRoute}:
// a narrowed token needs read on the webhook group, a bound one a route bound to its account
async function mayReadRoute(request, id) {
    const tokenData = (request.auth && request.auth.artifacts) || {};
    if (!tokenPermissions.check({ tokenData, operation: READ_ROUTES }).allowed) {
        return false;
    }
    if (!tokenData.account) {
        return true;
    }
    const meta = await Webhooks.getMeta(id);
    return !!meta && meta.account === tokenData.account;
}

// Runs a listing for the request. A caller that may not read the target of a delivery, the default
// one or the one of a custom route, is told its failure without the host, and not the route's name
async function listFor(request, list) {
    const result = await list(Object.assign({ logger }, request.query, request.params.account ? { account: request.params.account } : {}));
    const routeIds = new Set(result.deliveries.filter(({ route }) => route).map(({ route }) => route.id));
    const readable = new Map(await Promise.all(Array.from(routeIds, async id => [id, await mayReadRoute(request, id)])));
    for (const { route, error } of result.deliveries) {
        if (route && readable.get(route.id)) {
            continue;
        }
        if (route) {
            route.name = null;
        }
        if (error) {
            error.message = targetFailureMessage(request, error.message, error);
        }
    }
    return result;
}

function registerListFailed(server, ctx, scope) {
    const { CORS_CONFIG } = ctx;

    const query = pagingQuery();
    if (scope.isInstance) {
        query.account = accountIdSchema.description('List only the deliveries of this account');
    }

    server.route({
        method: 'GET',
        path: scope.prefix,

        async handler(request) {
            try {
                return await listFor(request, webhookFailures.list);
            } catch (err) {
                handleError(request, err);
            }
        },

        options: {
            description: scope.isInstance ? 'List failed webhook deliveries' : 'List failed webhook deliveries of an account',
            notes: 'Lists webhook deliveries that failed for good, most recent first: every attempt failed, or the failure was permanent. Each entry says what the event was about and why the last attempt failed; the event payload itself is not included. With an account filter, the most recent failed deliveries of the whole queue are scanned for that account, and `scanLimited` says when the scan stopped before the end of the queue. How many failed deliveries are kept is set by EENGINE_QUEUE_KEEP_FAILED and EENGINE_QUEUE_KEEP_FAILED_AGE.',
            tags: ['api', 'Webhooks'],

            plugins: {
                mcp: mcpFor(scope, {
                    name: 'list_failed_webhooks',
                    title: 'List failed webhook deliveries',
                    description:
                        'List the webhook deliveries that failed for good, most recent first: the event, the account and message it was about, the route it was for and why the last attempt failed. Use it after a receiver outage to find what to replay with retry_failed_webhook.',
                    bounds: { pageSize: MCP_MAX_PAGE_SIZE }
                }),
                openapi: {
                    responses: apiResponses('Returns a page of failed webhook deliveries.', 400, 401, 403, 429, 500)
                }
            },

            auth: {
                strategy: 'api-token',
                mode: 'required'
            },
            cors: CORS_CONFIG,

            validate: {
                options: {
                    stripUnknown: false,
                    abortEarly: false,
                    convert: true
                },
                failAction,

                params: routeParams(scope),
                query: Joi.object(query).label(scopedLabel(scope, 'FailedWebhookDeliveriesFilter'))
            },

            response: {
                schema: Joi.object({
                    total: Joi.number().integer().example(12).description('How many matching entries').label('TotalNumber'),
                    page: Joi.number().integer().example(0).description('Current page (0-based index)').label('PageNumber'),
                    pages: Joi.number().integer().example(1).description('Total page count').label('PagesNumber'),
                    scanLimited: Joi.boolean()
                        .example(false)
                        .description('True when an account filter was applied and the scan stopped before the end of the failed deliveries'),
                    deliveries: Joi.array().items(failedDeliverySchema).label('FailedWebhookDeliveryList')
                }).label('FailedWebhookDeliveriesResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerListQueued(server, ctx, scope) {
    const { CORS_CONFIG } = ctx;

    const query = Object.assign(pagingQuery(), {
        state: Joi.string()
            .valid(...webhookFailures.QUEUED_STATES)
            .default('waiting')
            .example('delayed')
            .description(
                'Which deliveries to list: `waiting` for a free worker (or for a paused queue), `delayed` until a retry or a penalised target is due, or `active`, being sent right now'
            )
            .label('QueuedWebhookStateFilter'),
        webhookRoute: Joi.string().max(256).example('AAABgS-UcAYAAAABAA').description('List only the deliveries of this custom webhook route')
    });
    if (scope.isInstance) {
        query.account = accountIdSchema.description('List only the deliveries of this account');
    }

    server.route({
        method: 'GET',
        path: scope.prefix,

        async handler(request) {
            try {
                return await listFor(request, webhookFailures.listQueued);
            } catch (err) {
                handleError(request, err);
            }
        },

        options: {
            description: scope.isInstance ? 'List queued webhook deliveries' : 'List queued webhook deliveries of an account',
            notes: 'Lists the webhook deliveries that have not been made yet, one queue state at a time. Each entry says what the event is about, when a delayed one is due and why its last attempt failed; the event payload itself is not included. With an account or a route filter only the head of the state is scanned, and `scanLimited` says when the scan stopped before the end.',
            tags: ['api', 'Webhooks'],

            plugins: {
                mcp: mcpFor(scope, {
                    name: 'list_queued_webhooks',
                    title: 'List queued webhook deliveries',
                    description:
                        'List webhook deliveries that have not been made yet: the event, the account and message it is about, its route, when a delayed one is due and why its last attempt failed. Use it to find out why a webhook has not arrived. list_failed_webhooks has the ones that were given up on.',
                    bounds: { pageSize: MCP_MAX_PAGE_SIZE }
                }),
                openapi: {
                    responses: apiResponses('Returns a page of queued webhook deliveries.', 400, 401, 403, 429, 500)
                }
            },

            auth: {
                strategy: 'api-token',
                mode: 'required'
            },
            cors: CORS_CONFIG,

            validate: {
                options: {
                    stripUnknown: false,
                    abortEarly: false,
                    convert: true
                },
                failAction,

                params: routeParams(scope),
                query: Joi.object(query).label(scopedLabel(scope, 'QueuedWebhookDeliveriesFilter'))
            },

            response: {
                schema: Joi.object({
                    total: Joi.number().integer().example(12).description('How many matching entries').label('TotalNumber'),
                    page: Joi.number().integer().example(0).description('Current page (0-based index)').label('PageNumber'),
                    pages: Joi.number().integer().example(1).description('Total page count').label('PagesNumber'),
                    scanLimited: Joi.boolean()
                        .example(false)
                        .description('True when a filter was applied and the scan stopped before the end of the queued deliveries'),
                    deliveries: Joi.array().items(queuedDeliverySchema).label('QueuedWebhookDeliveryList')
                }).label('QueuedWebhookDeliveriesResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerRetryFailed(server, ctx, scope) {
    const { CORS_CONFIG } = ctx;

    server.route({
        method: 'POST',
        path: `${scope.prefix}/{delivery}/retry`,

        async handler(request) {
            try {
                const result = await webhookFailures.retry({ id: request.params.delivery, account: request.params.account, logger });
                if (!result) {
                    throwNotFound('Requested webhook delivery was not found');
                }
                return result;
            } catch (err) {
                handleError(request, err);
            }
        },

        options: {
            description: 'Retry a failed webhook delivery',
            notes: 'Puts a webhook delivery that failed for good back into the queue with a fresh set of attempts. It is sent to the target the event was queued for, with the payload it was queued with. A delivery that is not in the failed state answers 409 with `code` NotFailed.',
            tags: ['api', 'Webhooks'],

            plugins: {
                mcp: mcpFor(scope, {
                    name: 'retry_failed_webhook',
                    title: 'Retry failed webhook delivery',
                    description:
                        'Send a failed webhook delivery again, by the id list_failed_webhooks returned, with a fresh set of attempts. It goes to the target it was queued for, with the payload it was queued with.'
                }),
                openapi: {
                    responses: apiResponses('Returns a retry marker. The delivery is waiting for an attempt again.', 400, 401, 403, 404, 409, 429, 500)
                }
            },

            auth: {
                strategy: 'api-token',
                mode: 'required'
            },
            cors: CORS_CONFIG,

            validate: {
                options: {
                    stripUnknown: false,
                    abortEarly: false,
                    convert: true
                },
                failAction,

                params: routeParams(scope, deliveryIdParam).label(scopedLabel(scope, 'FailedWebhookDeliveryParams'))
            },

            response: {
                schema: Joi.object({
                    retried: apiBoolean().default(true).description('Was the delivery put back into the queue'),
                    id: Joi.string().example('1543').description('Delivery ID')
                }).label('RetryFailedWebhookDeliveryResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerDeleteFailed(server, ctx, scope) {
    const { CORS_CONFIG } = ctx;

    server.route({
        method: 'DELETE',
        path: `${scope.prefix}/{delivery}`,

        async handler(request) {
            try {
                const result = await webhookFailures.del({ id: request.params.delivery, account: request.params.account, logger });
                if (!result) {
                    throwNotFound('Requested webhook delivery was not found');
                }
                return result;
            } catch (err) {
                handleError(request, err);
            }
        },

        options: {
            description: 'Remove a failed webhook delivery',
            notes: 'Removes a webhook delivery that failed for good from the queue, so it is not kept for inspection or a retry. A delivery that is not in the failed state answers 409 with `code` NotFailed.',
            tags: ['api', 'Webhooks'],

            plugins: {
                mcp: mcpFor(scope, {
                    name: 'remove_failed_webhook',
                    title: 'Remove failed webhook delivery',
                    description:
                        'Remove a failed webhook delivery from the queue, by the id list_failed_webhooks returned, so it is no longer kept for a retry. Confirm with the user before calling this.'
                }),
                openapi: {
                    'x-ee-impact': IMPACT.DESTRUCTIVE,
                    responses: apiResponses('Returns a deletion marker.', 400, 401, 403, 404, 409, 429, 500)
                }
            },

            auth: {
                strategy: 'api-token',
                mode: 'required'
            },
            cors: CORS_CONFIG,

            validate: {
                options: {
                    stripUnknown: false,
                    abortEarly: false,
                    convert: true
                },
                failAction,

                params: routeParams(scope, deliveryIdParam).label(scopedLabel(scope, 'FailedWebhookDeliveryParams'))
            },

            response: {
                schema: Joi.object({
                    deleted: apiBoolean().default(true).description('Was the delivery removed'),
                    id: Joi.string().example('1543').description('Delivery ID')
                }).label('DeleteFailedWebhookDeliveryResponse'),
                failAction: 'log'
            }
        }
    });
}

async function init(args) {
    const { server, CORS_CONFIG } = args;
    const ctx = { CORS_CONFIG };

    for (const scope of QUEUED_SCOPES.all) {
        registerListQueued(server, ctx, scope);
    }
    for (const scope of SCOPES.all) {
        registerListFailed(server, ctx, scope);
        registerRetryFailed(server, ctx, scope);
        registerDeleteFailed(server, ctx, scope);
    }
}

module.exports = init;
