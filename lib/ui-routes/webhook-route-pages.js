'use strict';

// The webhook route pages: the list, the create and edit forms, the detail page and delete. Moved
// out of admin-entities-routes.js unchanged.

const Boom = require('@hapi/boom');
const Joi = require('joi');

const settings = require('../settings');
const { formBoolean } = require('../schemas');
const { listPageView } = require('./list-filters');
const { WEBHOOK_STATUS_LABELS, LIST_FILTER_QUERY, LIST_FILTERS } = require('./entity-list-filters');
const { webhooks, webhookStatus } = require('../webhooks');
const consts = require('../consts');
const { adminUrl } = require('./route-helpers');
const { accountPickerSelections } = require('./filter-account-selections');
const { parseCustomHeaders } = require('./form-lists');
const { targetHost } = require('../webhook-routing');
const { writerMeta, ADMIN_WRITER } = require('../webhook-route-policy');
const { describeWriter, filterSummary, contentFromForm } = require('./webhook-route-form');
const { eventOptions, groupEvents } = require('../webhook-event-groups');
const {
    filterFormSchema,
    filterFormValues,
    filterFromForm,
    conditionRows,
    opOptions,
    outputModeFlags,
    CONDITION_FIELD_SUGGESTIONS
} = require('./webhook-route-filter-form');
const { compileFilter, hasScripts } = require('../webhook-filter');
const { SCRIPT_ROUTES_REMOVAL_LABEL, SCRIPT_ROUTES_CONVERSION_URL } = require('../deprecations');
const exampleWebhookPayloads = require('../payload-examples-webhooks.json');

const { DEFAULT_PAGE_SIZE } = consts;

const notificationTypes = consts.listWebhookEvents();

async function getExampleWebhookPayloads() {
    let serviceUrl = await settings.get('serviceUrl');
    let date = new Date().toISOString();

    let examplePayloads = structuredClone(exampleWebhookPayloads);

    examplePayloads.forEach(payload => {
        if (payload && payload.content) {
            if (typeof payload.content.serviceUrl === 'string') {
                payload.content.serviceUrl = serviceUrl;
            }

            if (typeof payload.content.date === 'string') {
                payload.content.date = date;
            }

            if (payload.content.data && typeof payload.content.data.date === 'string') {
                payload.content.data.date = date;
            }

            if (payload.content.data && typeof payload.content.data.created === 'string') {
                payload.content.data.created = date;
            }
        }
    });
    return examplePayloads;
}

// What every render of the create and edit forms needs besides the values. `webhook` is the stored
// route on the edit form: its scripts are what keeps the deprecated Scripts mode on offer, so a
// new route is only ever offered the event filter
async function formViewContext(values, webhook) {
    return {
        selectedAccounts: await accountPickerSelections(values && values.filterAccounts),
        scriptsOffered: !!webhook && hasScripts(webhook.content),
        examplePayloadsJson: JSON.stringify(await getExampleWebhookPayloads()),
        notificationTypesJson: JSON.stringify(notificationTypes),
        scriptEnvJson: JSON.stringify((await settings.get('scriptEnv')) || '{}'),
        examplePayloadOptions: exampleWebhookPayloads.map(entry => ({ key: entry.key, name: entry.name })),
        eventGroups: groupEvents(eventOptions(notificationTypes, [].concat((values && values.filterEvents) || []))),
        conditionRows: conditionRows(values || {}),
        conditionOpsBlank: opOptions('equals'),
        conditionFieldSuggestions: CONDITION_FIELD_SUGGESTIONS,
        ...outputModeFlags(values || {}),
        scriptRemovalLabel: SCRIPT_ROUTES_REMOVAL_LABEL,
        scriptConversionUrl: SCRIPT_ROUTES_CONVERSION_URL,
        routeModeScripts: !!values && values.routeMode === 'scripts',
        routeModeFilter: !values || values.routeMode !== 'scripts'
    };
}

// Webhook routes

function registerGetWebhooks(server) {
    server.route({
        method: 'GET',
        path: '/admin/webhooks',
        async handler(request, h) {
            // Every route is checked for scripts, not only this page's, so the notice counts them all
            const [data, scriptRouteIds, webhooksEnabled] = await Promise.all([
                webhooks.list(request.query.page - 1, request.query.pageSize, request.query.query, { status: request.query.status }),
                webhooks.getScriptRouteIds(),
                settings.get('webhooksEnabled')
            ]);

            const listView = listPageView({ path: '/admin/webhooks', current: request.query, filters: LIST_FILTERS.webhooks, data });

            let newLink = new URL('/admin/webhooks/new', 'http://localhost');

            return h.view(
                'webhooks/index',
                {
                    pageTitle: 'Webhook Routes',
                    menuWebhooks: true,

                    searchTarget: '/admin/webhooks',
                    searchPlaceholder: 'Search for webhook routes…',
                    query: request.query.query,
                    total: data.total,

                    newLink: newLink.pathname + newLink.search,

                    ...listView,

                    webhooksEnabled,

                    scriptRouteCount: scriptRouteIds.size,
                    scriptRemovalLabel: SCRIPT_ROUTES_REMOVAL_LABEL,
                    scriptConversionUrl: SCRIPT_ROUTES_CONVERSION_URL,

                    webhooks: data.webhooks.map(entry =>
                        Object.assign(entry, {
                            statusLabel: WEBHOOK_STATUS_LABELS[webhookStatus(entry)],
                            targetHost: targetHost(entry.targetUrl),
                            usesScripts: scriptRouteIds.has(entry.id)
                        })
                    )
                },
                {
                    layout: 'app'
                }
            );
        },

        options: {
            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                async failAction(request, h /*, err*/) {
                    return h.redirect('/admin/webhooks').takeover();
                },

                query: Joi.object({
                    page: Joi.number().integer().min(1).max(1000000).default(1),
                    pageSize: Joi.number().integer().min(1).max(250).default(DEFAULT_PAGE_SIZE),
                    query: Joi.string().empty('').example('bounce').description('Filter by search term'),
                    status: LIST_FILTER_QUERY.webhookStatus
                })
            }
        }
    });
}

function registerGetWebhooksNew(server) {
    server.route({
        method: 'GET',
        path: '/admin/webhooks/new',
        async handler(request, h) {
            const values = {
                name: '',
                description: '',

                contentFnJson: JSON.stringify(`/*
// The following example passes webhooks for new emails that appear in the Inbox of the user "testaccount".
// NB! Gmail webhooks are always emitted from the "All Mail" folder, not the Inbox, so we need to check both the path and label values.

const isInbox = payload.path === 'INBOX' || payload.data?.labels?.includes('\\\\Inbox');
if (payload.event === 'messageNew' && payload.account === 'testaccount' && isInbox) {
    return true;
}
*/

return true; // pass all`),
                contentMapJson: JSON.stringify(`// By default the output payload is returned unmodified.

return payload;`),
                ...filterFormValues(null)
            };

            return h.view(
                'webhooks/new',
                {
                    pageTitle: 'Webhook Routes',
                    menuWebhooks: true,
                    values,

                    ...(await formViewContext(values))
                },
                {
                    layout: 'app'
                }
            );
        },

        options: {
            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                async failAction(request, h /*, err*/) {
                    return h.redirect('/admin/webhooks').takeover();
                },

                query: Joi.object({})
            }
        }
    });
}

function registerPostWebhooksNew(server) {
    server.route({
        method: 'POST',
        path: '/admin/webhooks/new',
        async handler(request, h) {
            try {
                // Parsed inside the try, so a malformed filter or map re-renders the form with the
                // field error instead of escaping as a 500
                let { content, customHeaders } = contentFromForm(request.payload, parseWebhookForm, null);

                let createRequest = await webhooks.create(
                    Object.assign(
                        {
                            name: request.payload.name,
                            description: request.payload.description,
                            targetUrl: request.payload.targetUrl,
                            enabled: request.payload.enabled,
                            customHeaders
                        },
                        writerMeta(ADMIN_WRITER, { created: true })
                    ),
                    content
                );

                await request.flash({ type: 'info', message: `Webhook route created` });
                return h.redirect(adminUrl`/admin/webhooks/webhook/${createRequest.id}`);
            } catch (err) {
                await request.flash({ type: 'danger', message: `Couldn't create webhook route. Try again.` });
                request.logger[err.details ? 'debug' : 'error']({ msg: 'Failed to create webhook route', err });

                return h.view(
                    'webhooks/new',
                    {
                        pageTitle: 'Webhook Routes',
                        menuWebhooks: true,
                        values: request.payload,
                        errors: err.details,

                        ...(await formViewContext(request.payload))
                    },
                    {
                        layout: 'app'
                    }
                );
            }
        },
        options: {
            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                async failAction(request, h, err) {
                    let errors = {};

                    if (err.details) {
                        err.details.forEach(detail => {
                            if (!errors[detail.path]) {
                                errors[detail.path] = detail.message;
                            }
                        });
                    }

                    await request.flash({ type: 'danger', message: `Couldn't create webhook route. Try again.` });
                    request.logger.debug({ msg: 'Failed to create webhook route', err });

                    return h
                        .view(
                            'webhooks/new',
                            {
                                pageTitle: 'Webhook Routes',
                                menuWebhooks: true,
                                values: request.payload,
                                errors,

                                ...(await formViewContext(request.payload))
                            },
                            {
                                layout: 'app'
                            }
                        )
                        .takeover();
                },

                payload: Joi.object({
                    name: Joi.string().max(256).example('Transaction receipt').description('Name of the routing').label('RoutingName').required(),
                    description: Joi.string()
                        .allow('')
                        .max(1024)
                        .example('Something about the routing')
                        .description('Optional description of the webhook routing')
                        .label('RoutingDescription'),
                    targetUrl: Joi.string()
                        .uri({
                            scheme: ['http', 'https'],
                            allowRelative: false
                        })
                        .allow('')
                        .default('')
                        .example('https://myservice.com/imap/webhooks')
                        .description('Webhook target URL'),
                    enabled: formBoolean().default(false).example(false).description('Is the routing enabled'),
                    customHeaders: Joi.string()
                        .allow('')
                        .trim()
                        .max(10 * 1024)
                        .default('')
                        .description('Custom request headers'),
                    contentFnJson: Joi.string()
                        .max(1024 * 1024)
                        .default('')
                        .allow('')
                        .trim()
                        .description('Filter function'),
                    contentMapJson: Joi.string()
                        .max(1024 * 1024)
                        .default('')
                        .allow('')
                        .trim()
                        .description('Map function'),
                    ...filterFormSchema
                })
            }
        }
    });
}

function registerGetWebhooksWebhook(server) {
    server.route({
        method: 'GET',
        path: '/admin/webhooks/webhook/{webhook}',
        async handler(request, h) {
            let webhook = await webhooks.get(request.params.webhook);
            if (!webhook) {
                let error = Boom.boomify(new Error('Webhook Route was not found.'), { statusCode: 404 });
                throw error;
            }

            webhook.targetUrlShort = targetHost(webhook.targetUrl) || false;
            webhook.filterSummary = webhook.content && webhook.content.filter ? filterSummary(webhook.content.filter, notificationTypes) : null;
            webhook.usesScripts = !webhook.filterSummary && hasScripts(webhook.content);
            webhook.createdByView = await describeWriter(webhook.createdBy);
            webhook.updatedByView = webhook.updatedBy && webhook.updatedBy !== webhook.createdBy ? await describeWriter(webhook.updatedBy) : null;

            const errorLog = ((await webhooks.getErrorLog(webhook.id)) || []).map(entry => {
                if (entry.error && typeof entry.error === 'string') {
                    entry.error = entry.error
                        .replace(/\r?\n/g, '\n')
                        .replace(/^\s+at\s+.*$/gm, '')
                        .replace(/\n+/g, '\n')
                        .trim()
                        .replace(/(evalmachine.<anonymous>:)(\d+)/, (o, p, n) => p + (Number(n) - 1));
                }
                return entry;
            });

            return h.view(
                'webhooks/webhook',
                {
                    pageTitle: 'Webhook Routes',
                    menuWebhooks: true,
                    webhook,
                    scriptRemovalLabel: SCRIPT_ROUTES_REMOVAL_LABEL,
                    scriptConversionUrl: SCRIPT_ROUTES_CONVERSION_URL,

                    errorLog
                },
                {
                    layout: 'app'
                }
            );
        },

        options: {
            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                async failAction(request, h /*, err*/) {
                    return h.redirect('/admin/webhooks').takeover();
                },

                params: Joi.object({
                    webhook: Joi.string()
                        .base64({ paddingRequired: false, urlSafe: true })
                        .max(512)
                        .example('AAAAAQAACnA')
                        .required()
                        .description('Webhook Route ID')
                })
            }
        }
    });
}

function registerGetWebhooksWebhookEdit(server) {
    server.route({
        method: 'GET',
        path: '/admin/webhooks/webhook/{webhook}/edit',
        async handler(request, h) {
            let webhook = await webhooks.get(request.params.webhook);
            if (!webhook) {
                let error = Boom.boomify(new Error('Webhook Route not found.'), { statusCode: 404 });
                throw error;
            }

            const values = {
                webhook: webhook.id,
                name: webhook.name,
                description: webhook.description,
                targetUrl: webhook.targetUrl,
                enabled: webhook.enabled,
                contentFnJson: JSON.stringify(webhook.content.fn || ''),
                contentMapJson: JSON.stringify(webhook.content.map || ''),
                ...filterFormValues(webhook.content),

                customHeaders: []
                    .concat(webhook.customHeaders || [])
                    .map(entry => `${entry.key}: ${entry.value}`.trim())
                    .join('\n')
            };

            return h.view(
                'webhooks/edit',
                {
                    pageTitle: 'Webhook Routes',
                    menuWebhooks: true,

                    webhook,

                    values,

                    ...(await formViewContext(values, webhook))
                },
                {
                    layout: 'app'
                }
            );
        },

        options: {
            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                async failAction(request, h /*, err*/) {
                    return h.redirect('/admin/webhooks').takeover();
                },

                params: Joi.object({
                    webhook: Joi.string()
                        .base64({ paddingRequired: false, urlSafe: true })
                        .max(512)
                        .example('AAAAAQAACnA')
                        .required()
                        .description('Webhook Route ID')
                })
            }
        }
    });
}

function registerPostWebhooksEdit(server) {
    server.route({
        method: 'POST',
        path: '/admin/webhooks/edit',
        async handler(request, h) {
            try {
                // Parsed inside the try, so a malformed filter or map re-renders the form with the
                // field error instead of escaping as a 500
                let existing = (await webhooks.getMeta(request.payload.webhook)) || {};
                let { content, customHeaders } = contentFromForm(request.payload, parseWebhookForm, existing.account || null);

                // a target the operator chose drops the restricted-writer marker (writerMeta)
                let changes = Object.assign(
                    {
                        name: request.payload.name,
                        description: request.payload.description,
                        targetUrl: request.payload.targetUrl,
                        enabled: request.payload.enabled,
                        customHeaders
                    },
                    writerMeta(ADMIN_WRITER, { retargeted: request.payload.targetUrl !== existing.targetUrl })
                );

                await webhooks.update(request.payload.webhook, changes, content);

                await request.flash({ type: 'info', message: `Webhook route saved` });
                return h.redirect(adminUrl`/admin/webhooks/webhook/${request.payload.webhook}`);
            } catch (err) {
                await request.flash({ type: 'danger', message: `Couldn't save webhook route. Try again.` });
                request.logger[err.details ? 'debug' : 'error']({ msg: 'Failed to update webhook route', err });

                let webhook = await webhooks.get(request.payload.webhook);
                if (!webhook) {
                    let error = Boom.boomify(new Error('Webhook Route not found.'), { statusCode: 404 });
                    throw error;
                }

                return h.view(
                    'webhooks/edit',
                    {
                        pageTitle: 'Webhook Routes',
                        menuWebhooks: true,

                        webhook,

                        values: request.payload,
                        errors: err.details,

                        ...(await formViewContext(request.payload, webhook))
                    },
                    {
                        layout: 'app'
                    }
                );
            }
        },
        options: {
            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                async failAction(request, h, err) {
                    let errors = {};

                    if (err.details) {
                        err.details.forEach(detail => {
                            if (!errors[detail.path]) {
                                errors[detail.path] = detail.message;
                            }
                        });
                    }

                    await request.flash({ type: 'danger', message: `Couldn't save webhook route. Try again.` });
                    request.logger.debug({ msg: 'Failed to update webhook route', err });

                    let webhook = await webhooks.get(request.payload.webhook);
                    if (!webhook) {
                        let error = Boom.boomify(new Error('Webhook Route not found.'), { statusCode: 404 });
                        throw error;
                    }

                    return h
                        .view(
                            'webhooks/edit',
                            {
                                pageTitle: 'Webhook Routes',
                                menuWebhooks: true,

                                webhook,

                                values: request.payload,
                                errors,

                                ...(await formViewContext(request.payload, webhook))
                            },
                            {
                                layout: 'app'
                            }
                        )
                        .takeover();
                },

                payload: Joi.object({
                    webhook: Joi.string()
                        .base64({ paddingRequired: false, urlSafe: true })
                        .max(512)
                        .example('AAAAAQAACnA')
                        .required()
                        .description('Webhook Route ID'),

                    name: Joi.string().max(256).example('Transaction receipt').description('Name of the routing').label('RoutingName').required(),
                    description: Joi.string()
                        .allow('')
                        .max(1024)
                        .example('Something about the routing')
                        .description('Optional description of the webhook routing')
                        .label('RoutingDescription'),
                    targetUrl: Joi.string()
                        .uri({
                            scheme: ['http', 'https'],
                            allowRelative: false
                        })
                        .allow('')
                        .default('')
                        .example('https://myservice.com/imap/webhooks')
                        .description('Webhook target URL'),
                    enabled: formBoolean().default(false).example(false).description('Is the routing enabled'),
                    customHeaders: Joi.string()
                        .allow('')
                        .trim()
                        .max(10 * 1024)
                        .default('')
                        .description('Custom request headers'),
                    contentFnJson: Joi.string()
                        .max(1024 * 1024)
                        .default('')
                        .allow('')
                        .trim()
                        .description('Filter function'),
                    contentMapJson: Joi.string()
                        .max(1024 * 1024)
                        .default('')
                        .allow('')
                        .trim()
                        .description('Map function'),
                    ...filterFormSchema
                })
            }
        }
    });
}

function registerPostWebhooksDelete(server) {
    server.route({
        method: 'POST',
        path: '/admin/webhooks/delete',
        async handler(request, h) {
            try {
                await webhooks.del(request.payload.webhook);

                await request.flash({ type: 'info', message: `Webhook route deleted` });

                let accountWebhooksLink = new URL('/admin/webhooks', 'http://localhost');

                return h.redirect(accountWebhooksLink.pathname + accountWebhooksLink.search);
            } catch (err) {
                await request.flash({ type: 'danger', message: `Couldn't delete webhook route. Try again.` });
                request.logger.error({ msg: 'Failed to delete webhook route', err, webhook: request.payload.webhook, remoteAddress: request.app.ip });
                return h.redirect(adminUrl`/admin/webhooks/webhook/${request.payload.webhook}`);
            }
        },
        options: {
            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                async failAction(request, h, err) {
                    await request.flash({ type: 'danger', message: `Couldn't delete webhook route. Try again.` });
                    request.logger.debug({ msg: 'Failed to delete webhook route', err });

                    return h.redirect('/admin/webhooks').takeover();
                },

                payload: Joi.object({
                    webhook: Joi.string()
                        .base64({ paddingRequired: false, urlSafe: true })
                        .max(512)
                        .example('AAAAAQAACnA')
                        .required()
                        .description('Webhook Route ID')
                })
            }
        }
    });
}

// Template routes
// Runs the form's code-free filter against a sample event, for the "Test the filter" panel. The
// same parse (filterFromForm) and evaluation (compileFilter) a saved route goes through, so the
// verdict is the delivery path's verdict. Nothing is stored and nothing is sent
function registerPostWebhooksTestFilter(server) {
    server.route({
        method: 'POST',
        path: '/admin/webhooks/test-filter',
        async handler(request) {
            let filter;
            try {
                filter = filterFromForm(request.payload, null);
            } catch (err) {
                const message = err.details ? Object.values(err.details)[0] : err.message;
                return { error: `Fix the filter first: ${message}` };
            }

            let payload;
            try {
                payload = JSON.parse(request.payload.samplePayload || '');
            } catch (err) {
                return { error: `The event payload is not valid JSON: ${err.message}` };
            }

            const { explain, project } = compileFilter(filter);
            const reason = explain(payload);
            if (reason) {
                return { matches: false, reason };
            }
            return { matches: true, verdict: 'Sent. The receiver gets this body:', body: project ? project(payload) : payload };
        },
        options: {
            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                async failAction(request, h, err) {
                    return h.response({ error: `The test could not run: ${err.message}` }).takeover();
                },

                payload: Joi.object({
                    ...filterFormSchema,
                    samplePayload: Joi.string()
                        .max(1024 * 1024)
                        .allow('')
                        .description('The event to test the filter with, as JSON')
                })
            }
        }
    });
}

function init(args) {
    const { server } = args;

    registerGetWebhooks(server);
    registerGetWebhooksNew(server);
    registerPostWebhooksNew(server);
    registerGetWebhooksWebhook(server);
    registerGetWebhooksWebhookEdit(server);
    registerPostWebhooksEdit(server);
    registerPostWebhooksDelete(server);
    registerPostWebhooksTestFilter(server);
}

// The fields of the webhook route form that are not stored as typed: the filter and map scripts
// arrive JSON-encoded from the editor, and the custom headers as "Key: value" lines. Throws with
// `details` naming the field for a script that is not a JSON string, so the form re-renders with
// that field marked.
function parseWebhookForm(payload) {
    let scripts = {};
    for (let [field, key] of [
        ['contentFnJson', 'contentFn'],
        ['contentMapJson', 'contentMap']
    ]) {
        try {
            if (payload[field] === '') {
                scripts[key] = null;
            } else {
                scripts[key] = JSON.parse(payload[field]);
                if (typeof scripts[key] !== 'string') {
                    throw new Error('Invalid Format');
                }
            }
        } catch (err) {
            err.details = {
                [field]: 'Invalid JSON'
            };
            throw err;
        }
    }

    let customHeaders = parseCustomHeaders(payload.customHeaders);

    return { contentFn: scripts.contentFn, contentMap: scripts.contentMap, customHeaders };
}

module.exports = init;
