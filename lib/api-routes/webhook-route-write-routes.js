'use strict';

// Creating, changing, testing and deleting custom webhook routes over the API, and so over MCP.
// The `webhook-routes` permission group admits the request (lib/api-routes/permission-map.js); what
// the credential may then write is decided by lib/webhook-route-policy.js:
//
//   - only an unrestricted API token may write filter and map scripts, which run with full server
//     privileges. Every other credential (narrowed, account-bound, MCP) writes the code-free
//     filter (lib/webhook-filter.js) and can not touch a route that runs scripts
//   - a restricted credential may target only https hosts listed in `webhookRouteTargetHosts`,
//     never this instance, and holds a limited number of routes
//   - an account-bound token's routes are bound to its account: they deliver only that account's
//     events, and it sees and changes only those routes
//
// Every route records who created and last changed it (`createdBy` / `updatedBy`: a token id, or
// "admin" for the admin interface), and keeps working after that token is revoked.

const Boom = require('@hapi/boom');
const Joi = require('joi');
const { webhooks: Webhooks } = require('../webhooks');
const settings = require('../settings');
const { redis } = require('../db');
const { accountExists } = require('../account');
const { sendTestWebhook, testEventPayload, routeTestBody, testEventSchema } = require('../webhook-test');
const { TEST_WEBHOOK_EVENT } = require('../consts');
const { failAction } = require('../tools');
const { apiHost, apiPort } = require('../api-listener');
const { filterSchema, normalizeFilter, hasScripts } = require('../webhook-filter');
const { SCRIPT_ROUTES_REMOVAL_DATE } = require('../deprecations');
const policy = require('../webhook-route-policy');
const { IMPACT } = require('./operation-impact');
const { handleError, throwNotFound, containsMaskedSecret, isMaskedRoundTrip, isRestrictedCredential, isBoundCredential, MASKED } = require('./route-helpers');
const { settingsSchema, apiResponses, accountIdSchema } = require('../schemas');

const routeIdSchema = Joi.string().max(256).required().example('AAABgS-UcAYAAAABAA').description('Webhook route ID');

// Fields shared by create and update. `content` carries the scripts; the MCP tools leave it out of
// their schemas, and the handlers refuse it to every credential but an unrestricted token.
const routeFields = {
    name: Joi.string().trim().max(256).example('New mail to CRM').description('Name of the route').label('WebhookRouteName'),
    description: Joi.string().allow('').max(1024).example('Forwards new Inbox messages to the CRM').description('What the route is for'),
    enabled: Joi.boolean().example(true).description('Deliver events through this route'),
    targetUrl: Joi.string()
        .uri({ scheme: ['http', 'https'], allowRelative: false })
        .max(2048)
        .example('https://hooks.example.com/emailengine')
        .description('Where the route posts its events'),
    customHeaders: settingsSchema.webhooksCustomHeaders
        .description('Custom HTTP headers added to webhook requests for this route')
        .label('WebhookRouteCustomHeaders'),
    account: accountIdSchema
        .allow(null)
        .description(
            "Bind the route to one account: it then delivers only that account's events. Set automatically, and fixed, for an account-bound token. null removes the binding"
        )
        .optional(),
    filter: filterSchema,
    content: Joi.object({
        fn: Joi.string()
            .max(1024 * 1024)
            .allow('', null)
            .example('return payload.event === "messageNew";')
            .description('Filter script'),
        map: Joi.string()
            .max(1024 * 1024)
            .allow('', null)
            .example('return { id: payload.data.id };')
            .description('Map script')
    })
        .description(
            `Deprecated: filter and map scripts stop running after ${SCRIPT_ROUTES_REMOVAL_DATE}. Use filter instead, whose conditions replace the filter script and whose fields or template replace the map script. Scripts run with full server privileges, so only an unrestricted API token may set them. Use filter or content, never both`
        )
        .meta({ deprecated: true })
        .label('WebhookRouteScripts')
};

const writeResponseSchema = Joi.object({
    id: Joi.string().example('AAABgS-UcAYAAAABAA').description('Webhook route ID'),
    created: Joi.boolean().example(true).description('Was the route created'),
    updated: Joi.boolean().example(true).description('Was the route updated'),
    deleted: Joi.boolean().example(true).description('Was the route deleted')
}).label('WebhookRouteWriteResponse');

// Who is writing, as lib/webhook-route-policy.js reads it
function routeWriter(request) {
    const tokenData = (request.auth && request.auth.artifacts) || {};
    return {
        tokenId: tokenData.id || null,
        account: tokenData.account || null,
        unrestricted: !isBoundCredential(request) && !isRestrictedCredential(request)
    };
}

async function policyContext() {
    const stored = await settings.getMulti('webhookRouteTargetHosts', 'serviceUrl');
    return { allowedHosts: stored.webhookRouteTargetHosts || [], serviceUrl: stored.serviceUrl, apiHost: apiHost(), apiPort: apiPort() };
}

// The stored route for a write, held to the caller's account binding
async function loadRoute(request) {
    const route = await Webhooks.get(request.params.webhookRoute);
    if (!route || (request.app.enforceAccount && route.account !== request.app.enforceAccount)) {
        throwNotFound('Requested webhook route was not found');
    }
    return route;
}

async function assertAccountExists(account) {
    if (account && !(await accountExists(redis, account))) {
        throwNotFound('Requested account was not found');
    }
}

// The route content a write stores, or null to keep the stored one
function contentFor(payload) {
    if (payload.filter) {
        return { filter: normalizeFilter(payload.filter) };
    }
    if (payload.content) {
        if (!hasScripts(payload.content)) {
            throw Boom.badRequest('A route with scripts needs a filter script (content.fn)');
        }
        return { fn: payload.content.fn || null, map: payload.content.map || null };
    }
    return null;
}

function refuseMask(key) {
    throw Boom.badRequest(
        `The value for "${key}" carries the masked placeholder "${MASKED}" instead of a credential. Send the real value, or leave the key out to keep the stored one`
    );
}

async function createRoute(request) {
    const writer = routeWriter(request);
    const payload = request.payload;

    policy.assertScriptRules(writer, { setsScripts: 'content' in payload, existingHasScripts: false });
    const content = contentFor(payload);

    const account = policy.resolveRouteAccount(writer, payload.account, null);
    policy.assertFilterMatchesAccount(content.filter, account);
    await assertAccountExists(account);

    policy.assertTargetAllowed(writer, payload.targetUrl, await policyContext());
    policy.assertRouteCaps(writer, await Webhooks.countOwned(writer.tokenId));

    const result = await Webhooks.create(
        Object.assign(
            {
                name: payload.name,
                description: payload.description || '',
                enabled: payload.enabled !== false,
                targetUrl: payload.targetUrl,
                customHeaders: payload.customHeaders || [],
                account: account || undefined
            },
            policy.writerMeta(writer, { created: true })
        ),
        content
    );

    return { id: result.id, created: true };
}

// The target an update sets, or null when it keeps the stored one. A masked echo of the stored URL
// is not a change; any other masked value is refused
function newTarget(payload, existing) {
    if (!('targetUrl' in payload) || payload.targetUrl === existing.targetUrl) {
        return null;
    }
    if (containsMaskedSecret('targetUrl', payload.targetUrl)) {
        if (!isMaskedRoundTrip('targetUrl', payload.targetUrl, existing.targetUrl)) {
            refuseMask('targetUrl');
        }
        return null;
    }
    return payload.targetUrl;
}

// The custom headers an update stores, or undefined to keep the stored ones
function headerChanges(payload, existing, writer, retargeted) {
    const sent = 'customHeaders' in payload;
    const masked = sent && containsMaskedSecret('customHeaders', payload.customHeaders);
    if (masked && !isMaskedRoundTrip('customHeaders', payload.customHeaders, existing.customHeaders)) {
        refuseMask('customHeaders');
    }
    if (retargeted && !writer.unrestricted) {
        // The stored headers were written for the old receiver, usually its credential. A
        // restricted writer moving the route keeps only headers it sends in full: an absent list
        // and a masked echo of the stored one both clear them
        return sent && !masked ? payload.customHeaders : [];
    }
    return sent && !masked ? payload.customHeaders : undefined;
}

async function updateRoute(request) {
    const writer = routeWriter(request);
    const payload = request.payload;
    const existing = await loadRoute(request);

    policy.assertScriptRules(writer, { setsScripts: 'content' in payload, existingHasScripts: hasScripts(existing.content) });
    const content = contentFor(payload);

    const account = policy.resolveRouteAccount(writer, payload.account, existing.account);
    const accountMoved = account !== (existing.account || null);
    policy.assertFilterMatchesAccount((content || existing.content || {}).filter, account);
    if (accountMoved) {
        await assertAccountExists(account);
    }

    const target = newTarget(payload, existing);
    const context = await policyContext();
    if (target) {
        policy.assertTargetAllowed(writer, target, context);
    } else if (payload.enabled === true || content || accountMoved) {
        // Switching a route on or changing what it sends keeps delivering to the stored target,
        // so a restricted writer is held to the allowlist for that target as well
        policy.assertTargetAllowed(writer, existing.targetUrl, context);
    }

    const changes = Object.assign({ account: account || undefined }, policy.writerMeta(writer, { retargeted: !!target }));
    for (const key of ['name', 'description', 'enabled']) {
        if (key in payload) {
            changes[key] = payload[key];
        }
    }
    if (target) {
        changes.targetUrl = target;
    }
    const headers = headerChanges(payload, existing, writer, !!target);
    if (headers) {
        changes.customHeaders = headers;
    }

    await Webhooks.update(existing.id, changes, content);
    return { id: existing.id, updated: true };
}

function writeOptions(CORS_CONFIG, extra) {
    return Object.assign(
        {
            tags: ['api', 'Webhooks'],
            auth: { strategy: 'api-token', mode: 'required' },
            cors: CORS_CONFIG
        },
        extra
    );
}

const validateOptions = { stripUnknown: false, abortEarly: false, convert: true };

const SCRIPT_NOTE = `Filter and map scripts (\`content\`) are deprecated and stop running after ${SCRIPT_ROUTES_REMOVAL_DATE}: the filter's \`conditions\` replace a filter script, its \`fields\` or \`template\` a map script. Scripts run with full server privileges, so only an unrestricted API token may set them. Every other token, MCP tokens included, uses the code-free \`filter\`, may target only https hosts listed in the \`webhookRouteTargetHosts\` setting, and can not change a route that runs scripts.`;

function registerCreateWebhookRoute(server, { CORS_CONFIG }) {
    server.route({
        method: 'POST',
        path: '/v1/webhookRoutes',

        async handler(request) {
            try {
                return await createRoute(request);
            } catch (err) {
                handleError(request, err);
            }
        },

        options: writeOptions(CORS_CONFIG, {
            description: 'Create webhook route',
            notes: `Creates a custom webhook route: a target URL that receives the events its filter selects, beside the global webhook target. ${SCRIPT_NOTE} A route created with an account-bound token is bound to that account.`,
            plugins: {
                mcp: {
                    name: 'create_webhook_route',
                    title: 'Create webhook route',
                    description:
                        'Create a webhook route that posts the events its filter selects to targetUrl. Confirm the target and events with the user first. filter.events is required; accounts, paths and conditions narrow it, and fields or template shape the delivered body.',
                    omit: ['content'],
                    openWorld: true
                },
                openapi: { responses: apiResponses('Returns the id of the created route.', 400, 401, 403, 404, 429, 500) }
            },
            validate: {
                options: validateOptions,
                failAction,
                payload: Joi.object(
                    Object.assign({}, routeFields, {
                        name: routeFields.name.required(),
                        targetUrl: routeFields.targetUrl.required(),
                        enabled: routeFields.enabled.default(true)
                    })
                )
                    .xor('filter', 'content')
                    .label('CreateWebhookRouteRequest')
            },
            response: { schema: writeResponseSchema, failAction: 'log' }
        })
    });
}

function registerUpdateWebhookRoute(server, { CORS_CONFIG }) {
    server.route({
        method: 'PUT',
        path: '/v1/webhookRoutes/webhookRoute/{webhookRoute}',

        async handler(request) {
            try {
                return await updateRoute(request);
            } catch (err) {
                handleError(request, err);
            }
        },

        options: writeOptions(CORS_CONFIG, {
            description: 'Update webhook route',
            notes: `Changes a webhook route. Send only the fields to change; \`filter\` or \`content\` replaces the route's whole selection. ${SCRIPT_NOTE} When a restricted token changes the target URL without sending \`customHeaders\`, the stored headers are removed.`,
            plugins: {
                mcp: {
                    name: 'update_webhook_route',
                    title: 'Update webhook route',
                    description:
                        "Change a webhook route's name, target, enabled state or filter. Send only the fields to change. Confirm a new target with the user first; a new target sent without customHeaders drops the stored ones.",
                    omit: ['content'],
                    openWorld: true
                },
                openapi: { responses: apiResponses('Returns the id of the updated route.', 400, 401, 403, 404, 429, 500) }
            },
            validate: {
                options: validateOptions,
                failAction,
                params: Joi.object({ webhookRoute: routeIdSchema }).label('UpdateWebhookRouteParams'),
                payload: Joi.object(routeFields).nand('filter', 'content').min(1).label('UpdateWebhookRouteRequest')
            },
            response: { schema: writeResponseSchema, failAction: 'log' }
        })
    });
}

function registerDeleteWebhookRoute(server, { CORS_CONFIG }) {
    server.route({
        method: 'DELETE',
        path: '/v1/webhookRoutes/webhookRoute/{webhookRoute}',

        async handler(request) {
            try {
                const route = await loadRoute(request);
                await Webhooks.del(route.id);
                return { id: route.id, deleted: true };
            } catch (err) {
                handleError(request, err);
            }
        },

        options: writeOptions(CORS_CONFIG, {
            description: 'Delete webhook route',
            notes: 'Deletes a webhook route. Deliveries already queued for it are dropped.',
            plugins: {
                mcp: {
                    name: 'delete_webhook_route',
                    title: 'Delete webhook route',
                    description: 'Delete a webhook route. Its queued deliveries are dropped.'
                },
                openapi: {
                    'x-ee-impact': IMPACT.DESTRUCTIVE,
                    responses: apiResponses('Returns the id of the deleted route.', 400, 401, 403, 404, 429, 500)
                }
            },
            validate: {
                options: validateOptions,
                failAction,
                params: Joi.object({ webhookRoute: routeIdSchema }).label('DeleteWebhookRouteParams')
            },
            response: { schema: writeResponseSchema, failAction: 'log' }
        })
    });
}

function registerTestWebhookRoute(server, { CORS_CONFIG }) {
    server.route({
        method: 'POST',
        path: '/v1/webhookRoutes/webhookRoute/{webhookRoute}/test',

        async handler(request) {
            try {
                const route = await loadRoute(request);
                const event = (request.payload && request.payload.event) || TEST_WEBHOOK_EVENT;
                if (!route.targetUrl) {
                    return { success: false, target: 'route', event, error: 'Webhook URL is not set', code: 'NoWebhookTarget' };
                }
                const payload = testEventPayload(await settings.get('serviceUrl'), route.account, event);
                // a sample event reaches the target the way the route would send it
                const body = await routeTestBody(event !== TEST_WEBHOOK_EVENT ? await Webhooks.getHandler(route.id) : null, payload);
                if (!body) {
                    return { success: false, target: 'route', event, error: 'The route produces no payload for this event', code: 'NoWebhookPayload' };
                }
                const result = await sendTestWebhook({
                    url: route.targetUrl,
                    customHeaders: route.customHeaders,
                    body,
                    logger: request.logger,
                    noRedirects: !!route.restrictedTarget
                });
                return Object.assign({ target: 'route', event }, result);
            } catch (err) {
                handleError(request, err);
            }
        },

        options: writeOptions(CORS_CONFIG, {
            description: 'Test webhook route',
            notes: "Posts a `test` event to the route's target with its custom headers, signed like a real delivery, and reports whether the receiver accepted it. Set `event` to send a sample of a real event instead: it carries `test: true` and a placeholder account, and goes through the route's own output (template, field selection or map script) whether or not its filter would match.",
            plugins: {
                mcp: {
                    name: 'test_webhook_route',
                    title: 'Test webhook route',
                    description:
                        "Post a signed test event, or with `event` a sample of a real event shaped by the route's output, to a webhook route's target and report whether the receiver answered 2xx.",
                    openWorld: true
                },
                openapi: {
                    responses: apiResponses(
                        'Returns the result of the test delivery. A failed delivery is reported in the result, not as an error status.',
                        400,
                        401,
                        403,
                        404,
                        429,
                        500
                    )
                }
            },
            validate: {
                options: validateOptions,
                failAction,
                params: Joi.object({ webhookRoute: routeIdSchema }).label('TestWebhookRouteParams'),
                payload: Joi.object({ event: testEventSchema }).allow(null).label('TestWebhookRouteRequest')
            },
            response: {
                schema: Joi.object({
                    success: Joi.boolean().example(true).description('Did the receiver accept the test event with a 2xx response'),
                    event: Joi.string().example('test').description('The event that was sent'),
                    target: Joi.string().valid('route').example('route').description('Which configured target was tested').label('TestWebhookRouteTarget'),
                    duration: Joi.number().integer().example(182).description('How long the delivery took, in milliseconds'),
                    error: Joi.string().example('Request failed with status 503').description('Why the delivery failed. Only present if success=false'),
                    code: Joi.string().example('ECONNREFUSED').description('Error code. Only present if success=false'),
                    statusCode: Joi.number().integer().example(503).description('HTTP status the receiver answered with, when it answered with an error')
                }).label('TestWebhookRouteResponse'),
                failAction: 'log'
            }
        })
    });
}

async function init(args) {
    const { server } = args;
    registerCreateWebhookRoute(server, args);
    registerUpdateWebhookRoute(server, args);
    registerDeleteWebhookRoute(server, args);
    registerTestWebhookRoute(server, args);
}

module.exports = init;
