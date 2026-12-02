'use strict';

const Boom = require('@hapi/boom');
const Joi = require('joi');

const settings = require('../settings');
const { redis } = require('../db');
const getSecret = require('../get-secret');
const { failAction, verifyAccountInfo } = require('../tools');
const { templateSchemas, accountIdSchema, formBoolean, mailboxAddressSchema } = require('../schemas');
const { requireTlsFormField } = require('./connection-security-form');
const { Account, accountExists, accountSummary } = require('../account');
const { Gateway, gatewaySmtpConfig, gatewayState } = require('../gateway');
const { listPageView } = require('./list-filters');
const tokenRoutes = require('./token-routes');
const { GATEWAY_STATE_LABELS, WEBHOOK_STATUS_LABELS, LIST_FILTER_QUERY, LIST_FILTERS } = require('./entity-list-filters');
const { templates } = require('../templates');
const { webhooks, webhookStatus } = require('../webhooks');
const consts = require('../consts');
const wellKnownServices = require('nodemailer/lib/well-known/services.json');
const { isClientError, adminUrl, submittedValues } = require('./route-helpers');
const { parseCustomHeaders } = require('./form-lists');
const exampleWebhookPayloads = require('../payload-examples-webhooks.json');

const { DEFAULT_PAGE_SIZE } = consts;

const notificationTypes = Object.keys(consts)
    .map(key => {
        if (/_NOTIFY$/.test(key)) {
            return key.replace(/_NOTIFY$/, '');
        }
        return false;
    })
    .filter(key => key)
    .map(key => ({
        key,
        name: consts[`${key}_NOTIFY`],
        description: consts[`${key}_DESCRIPTION`]
    }));

const CODE_FORMATS = [
    {
        format: 'html',
        name: 'HTML'
    },
    {
        format: 'markdown',
        name: 'Markdown'
    }
];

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

// Webhook routes

function registerGetWebhooks(server) {
    server.route({
        method: 'GET',
        path: '/admin/webhooks',
        async handler(request, h) {
            let data = await webhooks.list(request.query.page - 1, request.query.pageSize, request.query.query, { status: request.query.status });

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

                    webhooksEnabled: await settings.get('webhooksEnabled'),

                    webhooks: data.webhooks.map(entry => Object.assign(entry, { statusLabel: WEBHOOK_STATUS_LABELS[webhookStatus(entry)] }))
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

return payload;`)
            };

            return h.view(
                'webhooks/new',
                {
                    pageTitle: 'Webhook Routes',
                    menuWebhooks: true,
                    values,

                    examplePayloadsJson: JSON.stringify(await getExampleWebhookPayloads()),
                    notificationTypesJson: JSON.stringify(notificationTypes),
                    scriptEnvJson: JSON.stringify((await settings.get('scriptEnv')) || '{}')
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
                let { contentFn, contentMap, customHeaders } = parseWebhookForm(request.payload);

                let createRequest = await webhooks.create(
                    {
                        name: request.payload.name,
                        description: request.payload.description,
                        targetUrl: request.payload.targetUrl,
                        enabled: request.payload.enabled,

                        customHeaders
                    },
                    {
                        fn: contentFn,
                        map: contentMap
                    }
                );

                await request.flash({ type: 'info', message: `Webhook route created` });
                return h.redirect(adminUrl`/admin/webhooks/webhook/${createRequest.id}`);
            } catch (err) {
                await request.flash({ type: 'danger', message: `Couldn't create webhook route. Try again.` });
                request.logger.error({ msg: 'Failed to create webhook route', err });

                return h.view(
                    'webhooks/new',
                    {
                        pageTitle: 'Webhook Routes',
                        menuWebhooks: true,
                        values: request.payload,
                        errors: err.details,

                        examplePayloadsJson: JSON.stringify(await getExampleWebhookPayloads()),
                        notificationTypesJson: JSON.stringify(notificationTypes),
                        scriptEnvJson: JSON.stringify((await settings.get('scriptEnv')) || '{}')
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

                                examplePayloadsJson: JSON.stringify(await getExampleWebhookPayloads()),
                                notificationTypesJson: JSON.stringify(notificationTypes),
                                scriptEnvJson: JSON.stringify((await settings.get('scriptEnv')) || '{}')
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
                        .description('Map function')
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

            webhook.targetUrlShort = webhook.targetUrl ? new URL(webhook.targetUrl).hostname : false;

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

                    examplePayloadsJson: JSON.stringify(await getExampleWebhookPayloads()),
                    notificationTypesJson: JSON.stringify(notificationTypes),
                    scriptEnvJson: JSON.stringify((await settings.get('scriptEnv')) || '{}')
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
                let { contentFn, contentMap, customHeaders } = parseWebhookForm(request.payload);

                await webhooks.update(
                    request.payload.webhook,
                    {
                        name: request.payload.name,
                        description: request.payload.description,
                        targetUrl: request.payload.targetUrl,
                        enabled: request.payload.enabled,

                        customHeaders
                    },
                    {
                        fn: contentFn,
                        map: contentMap
                    }
                );

                await request.flash({ type: 'info', message: `Webhook route saved` });
                return h.redirect(adminUrl`/admin/webhooks/webhook/${request.payload.webhook}`);
            } catch (err) {
                await request.flash({ type: 'danger', message: `Couldn't save webhook route. Try again.` });
                request.logger.error({ msg: 'Failed to update webhook route', err });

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

                        examplePayloadsJson: JSON.stringify(await getExampleWebhookPayloads()),
                        notificationTypesJson: JSON.stringify(notificationTypes),
                        scriptEnvJson: JSON.stringify((await settings.get('scriptEnv')) || '{}')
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

                                examplePayloadsJson: JSON.stringify(await getExampleWebhookPayloads()),
                                notificationTypesJson: JSON.stringify(notificationTypes),
                                scriptEnvJson: JSON.stringify((await settings.get('scriptEnv')) || '{}')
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
                        .description('Map function')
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

function registerGetTemplates(server) {
    server.route({
        method: 'GET',
        path: '/admin/templates',
        async handler(request, h) {
            // The pill and the note only show who the account is; a deleted one reads as its id
            let [data, account] = await Promise.all([
                templates.list(request.query.account, request.query.page - 1, request.query.pageSize, request.query.query),
                accountSummary(redis, request.query.account)
            ]);
            data.account = account || undefined;

            const listView = listPageView({ path: '/admin/templates', current: request.query, filters: LIST_FILTERS.templates(data.account), data });

            let newLink = new URL('/admin/templates/new', 'http://localhost');
            if (request.query.account) {
                newLink.searchParams.append('account', request.query.account);
            }

            return h.view(
                'templates/index',
                {
                    pageTitle: 'Templates',
                    menuTemplates: true,

                    searchTarget: '/admin/templates',
                    searchPlaceholder: 'Search for templates…',
                    query: request.query.query,
                    total: data.total,

                    account: data.account,
                    newLink: newLink.pathname + newLink.search,

                    ...listView,

                    templates: data.templates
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
                    return h.redirect('/admin/templates').takeover();
                },

                query: Joi.object({
                    account: LIST_FILTER_QUERY.account,
                    page: Joi.number().integer().min(1).max(1000000).default(1),
                    pageSize: Joi.number().integer().min(1).max(250).default(DEFAULT_PAGE_SIZE),
                    query: Joi.string().empty('').example('newsletter').description('Filter by search term')
                })
            }
        }
    });
}

function registerGetTemplatesTemplate(server) {
    server.route({
        method: 'GET',
        path: '/admin/templates/template/{template}',
        async handler(request, h) {
            let template = await templates.get(request.params.template);
            if (!template) {
                let error = Boom.boomify(new Error('Template not found.'), { statusCode: 404 });
                throw error;
            }

            let account = await loadTemplateAccount(template.account);

            let accountTemplatesLink = new URL('/admin/templates', 'http://localhost');
            if (account) {
                accountTemplatesLink.searchParams.append('account', account.account);
            }

            return h.view(
                'templates/template',
                {
                    pageTitle: 'Templates',
                    menuTemplates: true,

                    account,

                    accountTemplatesLink: accountTemplatesLink.pathname + accountTemplatesLink.search,

                    format: CODE_FORMATS.find(entry => entry.format === template.format),

                    template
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
                    return h.redirect('/admin/templates').takeover();
                },

                params: Joi.object({
                    template: Joi.string()
                        .base64({ paddingRequired: false, urlSafe: true })
                        .max(512)
                        .example('AAAAAQAACnA')
                        .required()
                        .description('Template ID')
                })
            }
        }
    });
}

function registerGetTemplatesTemplateEdit(server) {
    server.route({
        method: 'GET',
        path: '/admin/templates/template/{template}/edit',
        async handler(request, h) {
            let template = await templates.get(request.params.template);
            if (!template) {
                let error = Boom.boomify(new Error('Template not found.'), { statusCode: 404 });
                throw error;
            }

            let account = await loadTemplateAccount(template.account);

            let accountTemplatesLink = new URL('/admin/templates', 'http://localhost');
            if (account) {
                accountTemplatesLink.searchParams.append('account', account.account);
            }

            const values = {
                template: template.id,
                name: template.name,
                description: template.description,
                subject: template.content.subject,
                format: template.format,
                previewText: template.content.previewText
            };

            return h.view(
                'templates/edit',
                {
                    pageTitle: 'Templates',
                    menuTemplates: true,

                    account,

                    accountTemplatesLink: accountTemplatesLink.pathname + accountTemplatesLink.search,

                    template,

                    formats: CODE_FORMATS.map(format => Object.assign({ selected: format.format === values.format }, format)),

                    values,

                    contentHtmlJson: JSON.stringify(template.content.html || ''),
                    contentTextJson: JSON.stringify(template.content.text || '')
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
                    return h.redirect('/admin/templates').takeover();
                },

                params: Joi.object({
                    template: Joi.string()
                        .base64({ paddingRequired: false, urlSafe: true })
                        .max(512)
                        .example('AAAAAQAACnA')
                        .required()
                        .description('Template ID')
                })
            }
        }
    });
}

function registerPostTemplatesEdit(server) {
    server.route({
        method: 'POST',
        path: '/admin/templates/edit',
        async handler(request, h) {
            try {
                await templates.update(
                    request.payload.template,
                    {
                        name: request.payload.name,
                        description: request.payload.description,
                        format: request.payload.format
                    },
                    {
                        subject: request.payload.subject,
                        html: request.payload.contentHtml,
                        text: request.payload.contentText,
                        previewText: request.payload.previewText
                    }
                );

                await request.flash({ type: 'info', message: `Template saved` });
                return h.redirect(adminUrl`/admin/templates/template/${request.payload.template}`);
            } catch (err) {
                await request.flash({ type: 'danger', message: `Couldn't save template. Try again.` });
                request.logger.error({ msg: 'Failed to update template', err });

                let template = await templates.get(request.payload.template);
                if (!template) {
                    let error = Boom.boomify(new Error('Template not found.'), { statusCode: 404 });
                    throw error;
                }

                let account = await loadTemplateAccount(template.account);

                let accountTemplatesLink = new URL('/admin/templates', 'http://localhost');
                if (account) {
                    accountTemplatesLink.searchParams.append('account', account.account);
                }

                return h.view(
                    'templates/edit',
                    {
                        pageTitle: 'Templates',
                        menuTemplates: true,

                        account,

                        accountTemplatesLink: accountTemplatesLink.pathname + accountTemplatesLink.search,

                        template,

                        formats: CODE_FORMATS.map(format => Object.assign({ selected: format.format === request.payload.format }, format)),

                        values: request.payload,
                        errors: err.details,

                        contentHtmlJson: JSON.stringify(request.payload.contentHtml || ''),
                        contentTextJson: JSON.stringify(request.payload.contentText || '')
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

                    await request.flash({ type: 'danger', message: `Couldn't save template. Try again.` });
                    request.logger.debug({ msg: 'Failed to update template', err });

                    let template = await templates.get(request.payload.template);
                    if (!template) {
                        let error = Boom.boomify(new Error('Template not found.'), { statusCode: 404 });
                        throw error;
                    }

                    let account = await loadTemplateAccount(template.account);

                    let accountTemplatesLink = new URL('/admin/templates', 'http://localhost');
                    if (account) {
                        accountTemplatesLink.searchParams.append('account', account.account);
                    }

                    return h
                        .view(
                            'templates/edit',
                            {
                                pageTitle: 'Templates',
                                menuTemplates: true,

                                account,

                                accountTemplatesLink: accountTemplatesLink.pathname + accountTemplatesLink.search,

                                template,

                                formats: CODE_FORMATS.map(format => Object.assign({ selected: format.format === request.payload.format }, format)),

                                values: request.payload,
                                errors,

                                contentHtmlJson: JSON.stringify(request.payload.contentHtml || ''),
                                contentTextJson: JSON.stringify(request.payload.contentText || '')
                            },
                            {
                                layout: 'app'
                            }
                        )
                        .takeover();
                },

                payload: Joi.object({
                    template: Joi.string()
                        .base64({ paddingRequired: false, urlSafe: true })
                        .max(512)
                        .example('AAAAAQAACnA')
                        .required()
                        .description('Template ID'),

                    name: Joi.string().max(256).example('Transaction receipt').description('Name of the template').label('TemplateName').required(),
                    description: Joi.string()
                        .allow('')
                        .max(1024)
                        .example('Something about the template')
                        .description('Optional description of the template')
                        .label('TemplateDescription'),
                    format: Joi.string().valid('html', 'markdown').default('html').description('Markup language for HTML ("html" or "markdown")'),
                    subject: templateSchemas.subject,
                    contentText: templateSchemas.text,
                    contentHtml: templateSchemas.html,
                    previewText: templateSchemas.previewText
                })
            }
        }
    });
}

function registerGetTemplatesNew(server) {
    server.route({
        method: 'GET',
        path: '/admin/templates/new',
        async handler(request, h) {
            let account = await loadTemplateAccount(request.query.account);

            let accountTemplatesLink = new URL('/admin/templates', 'http://localhost');
            if (account) {
                accountTemplatesLink.searchParams.append('account', account.account);
            }

            const values = {
                account: request.query.account,
                name: '',
                description: '',
                subject: '',
                format: 'html',
                contentHtml: '',
                contentText: '',
                previewText: ''
            };

            return h.view(
                'templates/new',
                {
                    pageTitle: 'Templates',
                    menuTemplates: true,

                    account,

                    accountTemplatesLink: accountTemplatesLink.pathname + accountTemplatesLink.search,

                    formats: CODE_FORMATS.map(format => Object.assign({ selected: format.format === values.format }, format)),

                    values,

                    contentHtmlJson: JSON.stringify(''),
                    contentTextJson: JSON.stringify('')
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
                    return h.redirect('/admin/templates').takeover();
                },

                query: Joi.object({
                    account: accountIdSchema.default(null)
                })
            }
        }
    });
}

function registerPostTemplatesNew(server) {
    server.route({
        method: 'POST',
        path: '/admin/templates/new',
        async handler(request, h) {
            // The account is a hidden field carried over from an account page, so an unknown ID is
            // a stale page or a crafted post. Refused up front: a template stored under it could
            // never be opened again.
            if (request.payload.account && !(await accountExists(redis, request.payload.account))) {
                await request.flash({ type: 'danger', message: `No account found with ID "${request.payload.account}"` });
                return h.redirect('/admin/templates');
            }

            try {
                let createRequest = await templates.create(
                    request.payload.account,
                    {
                        name: request.payload.name,
                        description: request.payload.description,
                        format: request.payload.format
                    },
                    {
                        subject: request.payload.subject,
                        html: request.payload.contentHtml,
                        text: request.payload.contentText,
                        previewText: request.payload.previewText
                    }
                );

                await request.flash({ type: 'info', message: `Template created` });
                return h.redirect(adminUrl`/admin/templates/template/${createRequest.id}`);
            } catch (err) {
                await request.flash({ type: 'danger', message: `Couldn't create template. Try again.` });
                request.logger.error({ msg: 'Failed to create template', err });

                let account = await loadTemplateAccount(request.payload.account);

                let accountTemplatesLink = new URL('/admin/templates', 'http://localhost');
                if (account) {
                    accountTemplatesLink.searchParams.append('account', account.account);
                }

                return h.view(
                    'templates/new',
                    {
                        pageTitle: 'Templates',
                        menuTemplates: true,

                        account,

                        accountTemplatesLink: accountTemplatesLink.pathname + accountTemplatesLink.search,

                        formats: CODE_FORMATS.map(format => Object.assign({ selected: format.format === request.payload.format }, format)),

                        values: request.payload,
                        errors: err.details,

                        contentHtmlJson: JSON.stringify(request.payload.contentHtml || ''),
                        contentTextJson: JSON.stringify(request.payload.contentText || '')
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

                    await request.flash({ type: 'danger', message: `Couldn't create template. Try again.` });
                    request.logger.debug({ msg: 'Failed to create template', err });

                    let account = await loadTemplateAccount(request.payload.account);

                    let accountTemplatesLink = new URL('/admin/templates', 'http://localhost');
                    if (account) {
                        accountTemplatesLink.searchParams.append('account', account.account);
                    }

                    return h
                        .view(
                            'templates/new',
                            {
                                pageTitle: 'Templates',
                                menuTemplates: true,

                                account,

                                accountTemplatesLink: accountTemplatesLink.pathname + accountTemplatesLink.search,

                                formats: CODE_FORMATS.map(format => Object.assign({ selected: format.format === request.payload.format }, format)),

                                values: request.payload,
                                errors,

                                contentHtmlJson: JSON.stringify(request.payload.contentHtml || ''),
                                contentTextJson: JSON.stringify(request.payload.contentText || '')
                            },
                            {
                                layout: 'app'
                            }
                        )
                        .takeover();
                },

                payload: Joi.object({
                    account: accountIdSchema.default(null),

                    name: Joi.string().max(256).example('Transaction receipt').description('Name of the template').label('TemplateName').required(),
                    description: Joi.string()
                        .allow('')
                        .max(1024)
                        .example('Something about the template')
                        .description('Optional description of the template')
                        .label('TemplateDescription'),
                    format: Joi.string().valid('html', 'markdown').default('html').description('Markup language for HTML ("html" or "markdown")'),
                    subject: templateSchemas.subject,
                    contentText: templateSchemas.text,
                    contentHtml: templateSchemas.html,
                    previewText: templateSchemas.previewText
                })
            }
        }
    });
}

function registerPostTemplatesDelete(server) {
    server.route({
        method: 'POST',
        path: '/admin/templates/delete',
        async handler(request, h) {
            try {
                let templateResponse = await templates.del(request.payload.template);

                await request.flash({ type: 'info', message: `Template deleted` });

                let accountTemplatesLink = new URL('/admin/templates', 'http://localhost');
                if (templateResponse && templateResponse.account) {
                    accountTemplatesLink.searchParams.append('account', templateResponse.account);
                }

                return h.redirect(accountTemplatesLink.pathname + accountTemplatesLink.search);
            } catch (err) {
                await request.flash({ type: 'danger', message: `Couldn't delete template. Try again.` });
                request.logger.error({ msg: 'Failed to delete the template', err, template: request.payload.template, remoteAddress: request.app.ip });
                return h.redirect(adminUrl`/admin/templates/template/${request.payload.template}`);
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
                    await request.flash({ type: 'danger', message: `Couldn't delete template. Try again.` });
                    request.logger.error({ msg: 'Failed to delete the template', err });

                    return h.redirect('/admin/templates').takeover();
                },

                payload: Joi.object({
                    template: Joi.string()
                        .base64({ paddingRequired: false, urlSafe: true })
                        .max(512)
                        .example('AAAAAQAACnA')
                        .required()
                        .description('Template ID')
                })
            }
        }
    });
}

function registerPostTemplatesTest(server, args) {
    const { call } = args;

    server.route({
        method: 'POST',
        path: '/admin/templates/test',
        async handler(request) {
            try {
                request.logger.debug({
                    msg: 'Trying to send test message',
                    template: request.payload.template,
                    account: request.payload.account,
                    to: request.payload.to
                });

                let template = await templates.get(request.payload.template);
                if (!template) {
                    return {
                        error: 'Template was not found'
                    };
                }

                let accountId = template.account || request.payload.account;
                if (!accountId) {
                    return { error: 'Account ID not provided' };
                }

                let accountObject = new Account({ redis, account: accountId, call, secret: await getSecret() });

                let account;
                try {
                    account = await accountObject.loadAccountData();
                } catch (err) {
                    return {
                        error: err.message
                    };
                }

                try {
                    return await accountObject.queueMessage(
                        {
                            account: account.account,
                            template: template.id,
                            from: {
                                name: account.name,
                                address: account.email
                            },
                            to: [{ name: '', address: request.payload.to }],
                            render: {
                                params: request.payload.params || {}
                            },
                            copy: false,
                            deliveryAttempts: 0
                        },
                        { source: 'ui' }
                    );
                } catch (err) {
                    return {
                        error: err.message
                    };
                }
            } catch (err) {
                request.logger.error({ msg: 'Failed to send test message', err });
                return {
                    success: false,
                    error: err.message
                };
            }
        },
        options: {
            tags: ['test'],
            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                failAction,

                payload: Joi.object({
                    account: accountIdSchema.default(null),
                    template: Joi.string()
                        .base64({ paddingRequired: false, urlSafe: true })
                        .max(512)
                        .example('AAAAAQAACnA')
                        .required()
                        .description('Template ID'),
                    to: mailboxAddressSchema.required().description('Recipient address'),
                    params: Joi.object().description('Optional handlebars values').unknown()
                })
            }
        }
    });
}

// Gateway routes

function registerGetGateways(server) {
    server.route({
        method: 'GET',
        path: '/admin/gateways',
        async handler(request, h) {
            let gatewayObject = new Gateway({ redis });

            let gateways = await gatewayObject.listGateways(request.query.page - 1, request.query.pageSize, request.query.query, {
                state: request.query.state
            });

            const listView = listPageView({ path: '/admin/gateways', current: request.query, filters: LIST_FILTERS.gateways, data: gateways });

            // A page past the end lists nothing, and the view renders its page links only
            // around a non-empty listing, so it would show "No gateways found" with no way
            // back - send it to the last page instead
            if (gateways.pages && request.query.page > gateways.pages) {
                return h.redirect(listView.pageUrl(gateways.pages));
            }

            return h.view(
                'gateways/index',
                {
                    pageTitle: 'Gateways',
                    menuGateways: true,

                    searchTarget: '/admin/gateways',
                    searchPlaceholder: 'Search for gateways…',
                    query: request.query.query,
                    total: gateways.total,

                    ...listView,

                    gateways: gateways.gateways.map(entry => {
                        let label = Object.assign({}, GATEWAY_STATE_LABELS[gatewayState(entry)]);
                        if (entry.lastError) {
                            label.error = entry.lastError.response;
                        }

                        return Object.assign(entry, {
                            timeStr: entry.lastUse ? entry.lastUse.toISOString() : null,
                            label
                        });
                    })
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
                    return h.redirect('/admin/gateways').takeover();
                },

                query: Joi.object({
                    page: Joi.number().integer().min(1).max(1000000).default(1),
                    pageSize: Joi.number().integer().min(1).max(250).default(DEFAULT_PAGE_SIZE),
                    query: Joi.string().empty('').example('relay').description('Filter by search term'),
                    state: LIST_FILTER_QUERY.gatewayState
                })
            }
        }
    });
}

function registerGetGatewaysNew(server) {
    server.route({
        method: 'GET',
        path: '/admin/gateways/new',
        async handler(request, h) {
            return h.view(
                'gateways/new',
                {
                    pageTitle: 'Gateways',
                    menuGateways: true,
                    wellKnownServices: JSON.stringify(Object.keys(wellKnownServices).map(key => Object.assign({ key }, wellKnownServices[key]))),
                    // a new gateway requires STARTTLS unless the operator unticks it
                    values: { requireTLS: true }
                },
                {
                    layout: 'app'
                }
            );
        }
    });
}

function registerGetGatewaysGateway(server) {
    server.route({
        method: 'GET',
        path: '/admin/gateways/gateway/{gateway}',
        async handler(request, h) {
            let gatewayObject = new Gateway({ gateway: request.params.gateway, redis, secret: await getSecret() });
            let gatewayData = await gatewayObject.loadGatewayData();

            let label = {};
            if (gatewayData.deliveries && !gatewayData.lastError) {
                label.type = 'success';
                label.name = 'Connected';
            } else if (gatewayData.lastError) {
                label.type = 'error';
                label.name = 'Error';
                label.error = gatewayData.lastError.response;
            } else {
                label.type = 'info';
                label.name = 'Not used';
            }

            return h.view(
                'gateways/gateway',
                {
                    pageTitle: 'Gateways',
                    menuGateways: true,
                    wellKnownServices: JSON.stringify(Object.keys(wellKnownServices).map(key => Object.assign({ key }, wellKnownServices[key]))),

                    gateway: gatewayData,
                    label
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

                async failAction(request, h, err) {
                    await request.flash({ type: 'danger', message: `Invalid gateway request: ${err.message}` });
                    return h.redirect('/admin/gateways').takeover();
                },

                params: Joi.object({
                    gateway: Joi.string().max(256).required().example('sendgun').description('Gateway ID')
                })
            }
        }
    });
}

function registerGetGatewaysEdit(server) {
    server.route({
        method: 'GET',
        path: '/admin/gateways/edit/{gateway}',
        async handler(request, h) {
            let gatewayObject = new Gateway({ gateway: request.params.gateway, redis, secret: await getSecret() });
            let gatewayData = await gatewayObject.loadGatewayData();

            let hasSMTPPass = !!gatewayData.pass;
            delete gatewayData.pass;

            return h.view(
                'gateways/edit',
                {
                    pageTitle: 'Gateways',
                    menuGateways: true,
                    wellKnownServices: JSON.stringify(Object.keys(wellKnownServices).map(key => Object.assign({ key }, wellKnownServices[key]))),
                    // STARTTLS is required unless the stored gateway says otherwise
                    values: Object.assign({}, gatewayData, { requireTLS: gatewayData.requireTLS !== false }),
                    gatewayData,
                    hasSMTPPass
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

                async failAction(request, h, err) {
                    await request.flash({ type: 'danger', message: `Invalid gateway request: ${err.message}` });
                    return h.redirect('/admin/gateways').takeover();
                },

                params: Joi.object({
                    gateway: Joi.string().max(256).required().example('sendgun').description('Gateway ID')
                })
            }
        }
    });
}

function registerPostGatewaysNew(server) {
    server.route({
        method: 'POST',
        path: '/admin/gateways/new',
        async handler(request, h) {
            try {
                let gatewayData = {
                    gateway: request.payload.gateway || null,
                    name: request.payload.name || null,
                    host: request.payload.host || null,
                    port: request.payload.port || null,
                    secure: request.payload.secure || null,
                    requireTLS: request.payload.requireTLS,
                    user: request.payload.user || null,
                    pass: request.payload.pass || null,
                    tls: {}
                };

                let gatewayObject = new Gateway({ redis, secret: await getSecret() });
                let result = await gatewayObject.create(gatewayData);

                if (result.state === 'new') {
                    await request.flash({ type: 'success', message: `Added new SMTP gateway`, result });
                } else {
                    await request.flash({ type: 'success', message: `Updated SMTP gateway`, result });
                }

                return h.redirect(adminUrl`/admin/gateways/gateway/${result.gateway}?state=${result.state}`);
            } catch (err) {
                await request.flash({ type: 'danger', message: `Couldn't add gateway. Try again.` });
                request.logger.error({ msg: 'Failed to add new gateway', err });

                return h.view(
                    'gateways/new',
                    {
                        pageTitle: 'Gateways',
                        menuGateways: true,
                        wellKnownServices: JSON.stringify(Object.keys(wellKnownServices).map(key => Object.assign({ key }, wellKnownServices[key]))),
                        // the submitted password is not echoed back into the page
                        values: submittedValues(request, 'pass'),
                        errors: err.details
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

                    await request.flash({ type: 'danger', message: `Couldn't add gateway. Try again.` });
                    request.logger.debug({ msg: 'Failed to add new gateway', err });

                    return h
                        .view(
                            'gateways/new',
                            {
                                pageTitle: 'Gateways',
                                menuGateways: true,
                                wellKnownServices: JSON.stringify(Object.keys(wellKnownServices).map(key => Object.assign({ key }, wellKnownServices[key]))),
                                values: submittedValues(request, 'pass'),

                                errors
                            },
                            {
                                layout: 'app'
                            }
                        )
                        .takeover();
                },

                payload: Joi.object({
                    gateway: Joi.string().empty('').trim().max(256).default(null).example('sendgun').description('Gateway ID').label('Gateway ID'),

                    name: Joi.string().empty('').max(256).example('John Smith').description('Account Name').label('Gateway Name').required(),

                    user: Joi.string().empty('').trim().max(1024).default(null).label('UserName'),
                    pass: Joi.string().empty('').max(1024).default(null).label('Password'),

                    host: Joi.string().hostname().example('smtp.gmail.com').description('Hostname to connect to').label('Hostname').required(),
                    port: Joi.number()
                        .integer()
                        .min(1)
                        .max(64 * 1024)
                        .example(465)
                        .description('Service port number')
                        .label('Port')
                        .required(),

                    secure: formBoolean().default(false).example(true).description('Should connection use TLS. Usually true for port 465').label('TLS'),
                    requireTLS: requireTlsFormField()
                })
            }
        }
    });
}

function registerPostGatewaysEdit(server) {
    server.route({
        method: 'POST',
        path: '/admin/gateways/edit',
        async handler(request, h) {
            try {
                let gatewayData = {
                    gateway: request.payload.gateway || null,
                    name: request.payload.name || null,
                    host: request.payload.host || null,
                    port: request.payload.port || null,
                    secure: request.payload.secure || null,
                    requireTLS: request.payload.requireTLS,
                    user: request.payload.user || null
                };

                if (request.payload.pass) {
                    gatewayData.pass = request.payload.pass;
                }

                if (!request.payload.user && !request.payload.pass) {
                    gatewayData.pass = null;
                }

                let gatewayObject = new Gateway({ gateway: request.payload.gateway, redis, secret: await getSecret() });
                let result = await gatewayObject.update(gatewayData);

                await request.flash({ type: 'success', message: `Updated SMTP gateway`, result });

                return h.redirect(adminUrl`/admin/gateways/gateway/${result.gateway}`);
            } catch (err) {
                await request.flash({ type: 'danger', message: `Couldn't save gateway. Try again.` });
                request.logger.error({ msg: 'Failed to update gateway', err });

                let gatewayObject = new Gateway({ gateway: request.payload.gateway, redis, secret: await getSecret() });
                let gatewayData = await gatewayObject.loadGatewayData();

                let hasSMTPPass = !!gatewayData.pass;

                return h.view(
                    'gateways/edit',
                    {
                        pageTitle: 'Gateways',
                        menuGateways: true,
                        wellKnownServices: JSON.stringify(Object.keys(wellKnownServices).map(key => Object.assign({ key }, wellKnownServices[key]))),
                        hasSMTPPass,
                        gatewayData,
                        values: submittedValues(request, 'pass'),
                        errors: err.details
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

                    await request.flash({ type: 'danger', message: `Couldn't save gateway. Try again.` });
                    request.logger.debug({ msg: 'Failed to update gateway', err });

                    let gatewayObject = new Gateway({ gateway: request.payload.gateway, redis, secret: await getSecret() });
                    let gatewayData = await gatewayObject.loadGatewayData();

                    let hasSMTPPass = !!gatewayData.pass;

                    return h
                        .view(
                            'gateways/edit',
                            {
                                pageTitle: 'Gateways',
                                menuGateways: true,
                                wellKnownServices: JSON.stringify(Object.keys(wellKnownServices).map(key => Object.assign({ key }, wellKnownServices[key]))),
                                hasSMTPPass,
                                gatewayData,
                                values: submittedValues(request, 'pass'),

                                errors
                            },
                            {
                                layout: 'app'
                            }
                        )
                        .takeover();
                },

                payload: Joi.object({
                    gateway: Joi.string().empty('').trim().max(256).default(null).example('sendgun').description('Gateway ID').label('Gateway ID').required(),

                    name: Joi.string().empty('').max(256).example('John Smith').description('Account Name').label('Gateway Name').required(),

                    user: Joi.string().empty('').trim().max(1024).default(null).label('UserName'),
                    pass: Joi.string().empty('').max(1024).default(null).label('Password'),

                    host: Joi.string().hostname().example('smtp.gmail.com').description('Hostname to connect to').label('Hostname').required(),
                    port: Joi.number()
                        .integer()
                        .min(1)
                        .max(64 * 1024)
                        .example(465)
                        .description('Service port number')
                        .label('Port')
                        .required(),

                    secure: formBoolean().default(false).example(true).description('Should connection use TLS. Usually true for port 465').label('TLS'),
                    requireTLS: requireTlsFormField()
                })
            }
        }
    });
}

function registerPostGatewaysTest(server) {
    server.route({
        method: 'POST',
        path: '/admin/gateways/test',
        async handler(request) {
            let { gateway, host, port, user, pass, secure, requireTLS } = request.payload;

            try {
                if (user && !pass && gateway) {
                    let gatewayObject = new Gateway({ gateway, redis, secret: await getSecret() });
                    try {
                        let gatewayData = await gatewayObject.loadGatewayData();
                        // The stored password is only ever sent to the server it was stored for:
                        // the form names any host it likes, and a write-only secret must not be
                        // extractable by pointing the test at one's own server
                        if (gatewayData && gatewayData.host === host && Number(gatewayData.port) === Number(port) && gatewayData.user === user) {
                            pass = gatewayData.pass || '';
                        }
                    } catch (err) {
                        // ignore
                    }
                }

                let accountData = {
                    smtp: gatewaySmtpConfig({ host, port, secure, requireTLS, user, pass })
                };

                let verifyResult = await verifyAccountInfo(redis, accountData, request.logger.child({ gateway, action: 'verify-gateway' }));

                if (verifyResult) {
                    if (verifyResult.smtp && verifyResult.smtp.error && verifyResult.smtp.code) {
                        switch (verifyResult.smtp.code) {
                            case 'EDNS':
                                verifyResult.smtp.error = request.app.gt.gettext('Server hostname was not found');
                                break;
                            case 'EAUTH':
                                verifyResult.smtp.error = request.app.gt.gettext('Invalid username or password');
                                break;
                            case 'ENOAUTH':
                                verifyResult.smtp.error = request.app.gt.gettext('Authentication credentials were not provided');
                                break;
                            case 'EOAUTH2':
                                verifyResult.smtp.error = request.app.gt.gettext('OAuth2 authentication failed');
                                break;
                            case 'ETLS':
                                verifyResult.smtp.error = request.app.gt.gettext('TLS protocol error');
                                break;
                            case 'ESOCKET':
                                if (/openssl/.test(verifyResult.smtp.error)) {
                                    verifyResult.smtp.error = request.app.gt.gettext('TLS protocol error');
                                }
                                break;
                            case 'ETIMEDOUT':
                                verifyResult.smtp.error = request.app.gt.gettext('Connection timed out');
                                break;
                            case 'ECONNECTION':
                                verifyResult.smtp.error = request.app.gt.gettext('Could not connect to server');
                                break;
                            case 'EPROTOCOL':
                                verifyResult.smtp.error = request.app.gt.gettext('Unexpected server response');
                                break;
                        }
                    }
                }

                return verifyResult.smtp;
            } catch (err) {
                request.logger.error({ msg: 'Failed to verify gateway SMTP settings', host, port, user, pass: !!pass, err });
                return {
                    success: false,
                    error: err.message
                };
            }
        },
        options: {
            tags: ['test'],
            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                failAction,

                payload: Joi.object({
                    gateway: Joi.string().empty('').trim().max(256).example('sendgun').description('Gateway ID'),
                    user: Joi.string().empty('').trim().max(1024).label('UserName'),
                    pass: Joi.string().empty('').max(1024).label('Password'),
                    host: Joi.string().hostname().example('smtp.gmail.com').description('Hostname to connect to').label('Hostname'),
                    port: Joi.number()
                        .integer()
                        .min(1)
                        .max(64 * 1024)
                        .example(465)
                        .description('Service port number')
                        .label('Port'),
                    secure: formBoolean().default(false).example(true).description('Should connection use TLS. Usually true for port 465').label('TLS'),
                    requireTLS: requireTlsFormField()
                })
            }
        }
    });
}

function registerPostGatewaysDelete(server) {
    server.route({
        method: 'POST',
        path: '/admin/gateways/delete/{gateway}',
        async handler(request, h) {
            try {
                let gatewayObject = new Gateway({ redis, gateway: request.params.gateway, secret: await getSecret() });

                let { deleted } = await gatewayObject.delete();
                if (deleted) {
                    await request.flash({ type: 'info', message: `Gateway deleted` });
                } else {
                    await request.flash({ type: 'danger', message: `Requested gateway was not found` });
                }

                return h.redirect('/admin/gateways');
            } catch (err) {
                if (isClientError(err) && err.output.statusCode === 404) {
                    // Already gone (a stale tab, a double submit): say so and land on the
                    // listing rather than on the deleted gateway's page
                    await request.flash({ type: 'danger', message: `Requested gateway was not found` });
                    return h.redirect('/admin/gateways');
                }

                await request.flash({ type: 'danger', message: `Couldn't delete gateway. Try again.` });
                request.logger.error({ msg: 'Failed to delete the gateway', err, gateway: request.params.gateway, remoteAddress: request.app.ip });
                return h.redirect(adminUrl`/admin/gateways/gateway/${request.params.gateway}`);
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
                    await request.flash({ type: 'danger', message: `Couldn't delete gateway. Try again.` });
                    request.logger.debug({ msg: 'Failed to delete the gateway', err });

                    return h.redirect('/admin/gateways').takeover();
                },

                params: Joi.object({
                    gateway: Joi.string().max(256).required().example('sendgun').description('Gateway ID')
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
    registerGetTemplates(server);
    registerGetTemplatesTemplate(server);
    registerGetTemplatesTemplateEdit(server);
    registerPostTemplatesEdit(server);
    registerGetTemplatesNew(server);
    registerPostTemplatesNew(server);
    registerPostTemplatesDelete(server);
    registerPostTemplatesTest(server, args);
    registerGetGateways(server);
    registerGetGatewaysNew(server);
    registerGetGatewaysGateway(server);
    registerGetGatewaysEdit(server);
    registerPostGatewaysNew(server);
    registerPostGatewaysEdit(server);
    registerPostGatewaysTest(server);
    registerPostGatewaysDelete(server);
    // The access token pages live in their own module
    tokenRoutes({ server });
}

// The account a template belongs to, for the template pages. A template can outlive its account
// (deleted since, or stored before the create form checked the ID), and a missing account is
// then rendered as no account rather than turning the template itself into a 404 nobody can
// open or delete.
async function loadTemplateAccount(account) {
    // The pages show the name and address only, so the summary read: one HMGET, nothing decrypted
    return (await accountSummary(redis, account)) || undefined;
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
