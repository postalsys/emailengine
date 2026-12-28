'use strict';

// Admin UI routes for the remaining /admin/config/* pages: webhooks, service URL/branding,
// logging, and license. Extracted verbatim from lib/routes-ui.js. The notificationTypes /
// configWebhooksSchema / configLoggingSchema consts moved with the routes (only these config
// pages use them). The AI page lives in ./ai-config-routes.js, registered from init() here.

const Joi = require('joi');
const config = require('@zone-eu/wild-config');

const settings = require('../settings');
const consts = require('../consts');
const getSecret = require('../get-secret');
const { timezoneOptions } = require('../timezones');
const { Queue } = require('bullmq');
const { redis, submitQueue, notifyQueue, queueConf, logBullErrors } = require('../db');
const { getByteSize, formatByteSize, failAction, readEnvValue, readEnvList, maybeReloadTlsCertificates } = require('../tools');
const { sendTestWebhook, testEventPayload, testEventSchema, sampleOptions } = require('../webhook-test');
const licenseRoutes = require('./license-routes');
const aiConfigRoutes = require('./ai-config-routes');
const { isSecureOrigin } = require('../security-headers');
const { mcpFeatureEnabled } = require('../mcp');
const { mcpResource } = require('../mcp/oauth');
const { serverUrl } = require('../openapi');
const { MCP_SECTIONS } = require('../token-permission-view');

const { locales } = require('../translations');
const { settingsSchema, formBoolean } = require('../schemas');
const { mcpToolGrants } = require('./route-helpers');
const { eventOptions, groupEvents } = require('../webhook-event-groups');
const { sendRestrictionsView } = require('./token-form');
const { mcpToolCatalog } = require('./mcp-tool-catalog');
const { parseCustomHeaders } = require('./form-lists');
const { targetHostsFromForm } = require('./webhook-route-form');
const { webhooks } = require('../webhooks');

const { registerSettingsPage } = require('./settings-page');
const { overridableFormValues, overridableSettingsFromForm, toFormValue, fromFormValue } = require('./overridable-fields');
const { writeOverridableSettings } = require('../env-setting-overrides');
const { sentryFormState, UPGRADE_URL } = require('../license-limits');

const {
    REDIS_PREFIX,
    DEFAULT_MAX_LOG_LINES,
    MAX_LOG_LINES,
    DEFAULT_DELIVERY_ATTEMPTS,
    DEFAULT_WEBHOOK_ATTEMPTS,
    DEFAULT_WEBHOOK_RETRY_DELAY,
    MIN_WEBHOOK_RETRY_DELAY,
    MAX_WEBHOOK_RETRY_DELAY,
    DEFAULT_GMAIL_EXPORT_BATCH_SIZE,
    DEFAULT_OUTLOOK_EXPORT_BATCH_SIZE
} = consts;

config.api = config.api || {
    port: 3000,
    host: '127.0.0.1',
    proxy: false
};

const ADMIN_ACCESS_ADDRESSES = readEnvList('EENGINE_ADMIN_ACCESS_ADDRESSES');

const IMAP_INDEXERS = [
    {
        id: 'full',
        name: 'Full',
        hint: 'Default. Detects new, deleted and updated emails. Slower, and keeps a larger index in Redis.'
    },
    {
        id: 'fast',
        name: 'Fast',
        hint: 'Detects new emails only, with a small index in Redis. Updated and deleted emails are not noticed.'
    }
];

const notificationTypes = consts.listWebhookEvents();

const configWebhooksSchema = {
    webhooksEnabled: formBoolean().default(false).description('Enable Webhooks'),
    // no default: absent means the field was not on the page, and the stored list is kept
    webhookRouteTargetHosts: Joi.string()
        .allow('')
        .max(64 * 1024),
    webhooks: Joi.string()
        .uri({
            scheme: ['http', 'https'],
            allowRelative: false
        })
        .allow('')
        .example('https://myservice.com/imap/webhooks')
        .description('Webhook URL'),
    notifyAll: formBoolean().default(false),
    headersAll: formBoolean().default(false),
    notifyHeaders: Joi.string().empty('').trim(),
    notifyText: formBoolean().default(false),
    notifyWebSafeHtml: formBoolean().default(false),
    notifyMarkdown: formBoolean().default(false),
    notifyNewContentOnly: formBoolean().default(false),
    disableThreadCollapse: formBoolean().default(false),

    notifyTextSize: Joi.alternatives().try(
        Joi.number().empty('').integer().min(0),
        // If it's a string, parse and convert it to bytes
        Joi.string().custom((value, helpers) => {
            let nr = getByteSize(value);
            if (typeof nr !== 'number' || nr < 0) {
                return helpers.error('any.invalid');
            }
            return nr;
        }, 'Byte size conversion')
    ),

    notifyCalendarEvents: formBoolean().default(false),
    inboxNewOnly: formBoolean().default(false),

    notifyAttachments: formBoolean().default(false),
    notifyAttachmentSize: Joi.alternatives().try(
        Joi.number().empty('').integer().min(0),
        // If it's a string, parse and convert it to bytes
        Joi.string().custom((value, helpers) => {
            let nr = getByteSize(value);
            if (typeof nr !== 'number' || nr < 0) {
                return helpers.error('any.invalid');
            }
            return nr;
        }, 'Byte size conversion')
    ),

    customHeaders: Joi.string()
        .allow('')
        .trim()
        .max(10 * 1024)
        .description('Custom request headers'),

    // Only on the page while a script uses it, so no default: an absent key keeps the stored value,
    // and an emptied field ('' allowed, not turned into a missing key) clears it
    scriptEnv: settingsSchema.scriptEnv.empty().allow(''),

    webhooksDeliveryAttempts: settingsSchema.webhooksDeliveryAttempts,
    // seconds on the form, milliseconds in the setting
    webhooksRetryDelay: Joi.number()
        .integer()
        .empty('')
        .allow(null)
        .min(MIN_WEBHOOK_RETRY_DELAY / 1000)
        .max(MAX_WEBHOOK_RETRY_DELAY / 1000)
};

for (let type of notificationTypes) {
    configWebhooksSchema[`notify_${type.name}`] = formBoolean().default(false);
}

const configLoggingSchema = {
    all: formBoolean().default(false).description('Enable logs for all accounts'),
    maxLogLines: Joi.number().integer().empty('').min(0).max(MAX_LOG_LINES).default(DEFAULT_MAX_LOG_LINES),
    sentryEnabled: settingsSchema.sentryEnabled.default(false),
    sentryDsn: settingsSchema.sentryDsn.default('')
};

function registerConfigWebhooksPage(server) {
    registerSettingsPage(server, {
        path: '/admin/config/webhooks',
        view: 'config/webhooks',
        pageTitle: 'Webhooks',
        menuKey: 'menuConfigWebhooks',
        schema: configWebhooksSchema,

        async loadValues() {
            const notifyHeaders = (await settings.get('notifyHeaders')) || [];
            const webhookEvents = (await settings.get('webhookEvents')) || [];
            // the body content switches, one round trip
            const bodySwitches = await settings.getMulti('notifyText', 'notifyWebSafeHtml', 'notifyMarkdown', 'notifyNewContentOnly');
            const notifyTextSize = Number(await settings.get('notifyTextSize')) || 0;
            const notifyCalendarEvents = (await settings.get('notifyCalendarEvents')) || false;

            const notifyAttachments = (await settings.get('notifyAttachments')) || false;
            const notifyAttachmentSize = Number(await settings.get('notifyAttachmentSize')) || 0;

            const inboxNewOnly = (await settings.get('inboxNewOnly')) || false;
            const customHeaders = (await settings.get('webhooksCustomHeaders')) || [];
            const { webhooksDeliveryAttempts, webhooksRetryDelay } = await settings.getMulti('webhooksDeliveryAttempts', 'webhooksRetryDelay');

            let webhooksEnabled = await settings.get('webhooksEnabled');
            let values = {
                webhooksEnabled: webhooksEnabled !== null ? !!webhooksEnabled : false,
                webhooks: (await settings.get('webhooks')) || '',

                notifyAll: webhookEvents.includes('*'),
                inboxNewOnly,

                headersAll: notifyHeaders.includes('*'),
                notifyHeaders: notifyHeaders
                    .filter(entry => entry !== '*')
                    .map(entry => entry.replace(/^mime|^dkim|-id$|^.|-./gi, c => c.toUpperCase()))
                    .join('\n'),
                notifyText: !!bodySwitches.notifyText,
                notifyWebSafeHtml: !!bodySwitches.notifyWebSafeHtml,
                notifyMarkdown: !!bodySwitches.notifyMarkdown,
                notifyNewContentOnly: !!bodySwitches.notifyNewContentOnly,
                ...(await overridableFormValues('disableThreadCollapse')),
                notifyTextSize: notifyTextSize ? formatByteSize(notifyTextSize) : '',
                notifyCalendarEvents,

                notifyAttachments,
                notifyAttachmentSize: notifyAttachmentSize ? formatByteSize(notifyAttachmentSize) : '',

                customHeaders: []
                    .concat(customHeaders || [])
                    .map(entry => `${entry.key}: ${entry.value}`.trim())
                    .join('\n'),

                scriptEnv: (await settings.get('scriptEnv')) || '',
                webhookRouteTargetHosts: ((await settings.get('webhookRouteTargetHosts')) || []).join('\n'),

                webhooksDeliveryAttempts: webhooksDeliveryAttempts || '',
                webhooksRetryDelay: (Number(webhooksRetryDelay) && toFormValue('webhooksRetryDelay', Number(webhooksRetryDelay))) || ''
            };

            // per-event checkbox states under their form field names, so the GET render
            // and the error re-renders (which see the raw payload) share one shape
            for (let type of notificationTypes) {
                values[`notify_${type.name}`] = webhookEvents.includes(type.name);
            }

            return values;
        },

        async viewContext(request, values) {
            return {
                defaultWebhookAttempts: DEFAULT_WEBHOOK_ATTEMPTS,
                defaultWebhookRetryDelay: DEFAULT_WEBHOOK_RETRY_DELAY / 1000,
                // what "Send test webhook" can send besides the plain connection test
                sampleEventGroups: sampleOptions(),
                eventGroups: groupEvents(
                    eventOptions(
                        notificationTypes,
                        notificationTypes.map(type => type.name).filter(name => values[`notify_${name}`])
                    )
                ),

                webhookErrorFlag: await settings.get('webhookErrorFlag'),
                restrictedTarget: await settings.get('webhooksRestrictedTarget'),

                // Scripts are deprecated without a word to anyone who never used them: the script
                // variables only show while a route or the AI filter still runs a script
                scriptsInUse: await webhooks.scriptsInUse()
            };
        },

        async applySettings(request) {
            const data = {
                webhooksEnabled: request.payload.webhooksEnabled,
                webhooks: request.payload.webhooks,
                notifyText: request.payload.notifyText,
                notifyWebSafeHtml: request.payload.notifyWebSafeHtml,
                notifyMarkdown: request.payload.notifyMarkdown,
                notifyNewContentOnly: request.payload.notifyNewContentOnly,
                ...overridableSettingsFromForm(request.payload, 'disableThreadCollapse'),
                notifyTextSize: request.payload.notifyTextSize || 0,
                notifyCalendarEvents: request.payload.notifyCalendarEvents,

                notifyAttachments: request.payload.notifyAttachments,
                notifyAttachmentSize: request.payload.notifyAttachmentSize,

                inboxNewOnly: request.payload.inboxNewOnly,

                // Absent while no script is in use: the page then leaves the field out, and the
                // stored variables stay as they are
                ...(typeof request.payload.scriptEnv === 'string' ? { scriptEnv: request.payload.scriptEnv } : {}),
                ...(typeof request.payload.webhookRouteTargetHosts === 'string'
                    ? { webhookRouteTargetHosts: targetHostsFromForm(request.payload.webhookRouteTargetHosts) }
                    : {}),

                // a cleared field falls back to the built-in policy
                webhooksDeliveryAttempts: request.payload.webhooksDeliveryAttempts || null,
                webhooksRetryDelay: request.payload.webhooksRetryDelay ? fromFormValue('webhooksRetryDelay', request.payload.webhooksRetryDelay) : null,

                webhookEvents: notificationTypes.filter(type => !!request.payload[`notify_${type.name}`]).map(type => type.name),
                notifyHeaders: (request.payload.notifyHeaders || '')
                    .split(/\r?\n/)
                    .map(line => line.toLowerCase().trim())
                    .filter(line => line)
            };

            // Absent only from a request that did not render the field, keep the stored headers then
            if (typeof request.payload.customHeaders === 'string') {
                data.webhooksCustomHeaders = parseCustomHeaders(request.payload.customHeaders);
            }

            if (request.payload.notifyAll) {
                data.webhookEvents.push('*');
            }

            if (request.payload.headersAll) {
                data.notifyHeaders.push('*');
            }

            await writeOverridableSettings(data);

            if (!data.webhooksEnabled) {
                // clear error message (if exists)
                await settings.clear('webhookErrorFlag');
            }
        }
    });
}

function registerConfigServicePage(server, args) {
    const { call } = args;

    registerSettingsPage(server, {
        path: '/admin/config/service',
        view: 'config/service',
        pageTitle: 'General',
        menuKey: 'menuConfigService',
        schema: {
            serviceUrl: settingsSchema.serviceUrl,
            queueKeep: settingsSchema.queueKeep.default(0),
            // Days and megabytes on the form, seconds and bytes in the settings; blank clears the
            // setting, so the environment or the default applies again
            queueKeepFailed: settingsSchema.queueKeepFailed.allow(null).default(null),
            queueKeepFailedAge: Joi.number().empty('').positive().precision(2).allow(null).default(null),
            queueKeepFailedContent: settingsSchema.queueKeepFailedContent.allow(null).default(null),
            queueKeepFailedContentSize: Joi.number().empty('').min(0).precision(2).allow(null).default(null),
            enableApiProxy: settingsSchema.enableApiProxy.default(false),

            locale: settingsSchema.locale
                .empty('')
                .valid(...locales.map(locale => locale.locale))
                .default('en'),

            timezone: settingsSchema.timezone.empty('')
        },

        async loadValues() {
            const storedValues = await settings.getMulti('serviceUrl', 'queueKeep', 'enableApiProxy', 'locale', 'timezone');

            return {
                serviceUrl: storedValues.serviceUrl || null,
                queueKeep: storedValues.queueKeep || 0,
                ...(await overridableFormValues('queueKeepFailed', 'queueKeepFailedAge', 'queueKeepFailedContent', 'queueKeepFailedContentSize')),
                enableApiProxy: storedValues.enableApiProxy || false,

                locale: storedValues.locale || false,
                timezone: storedValues.timezone || false
            };
        },

        async viewContext(request, values) {
            return {
                locales: locales.map(locale => Object.assign({ selected: locale.locale === values.locale }, locale)),

                timezones: timezoneOptions(values.timezone)
            };
        },

        async applySettings(request) {
            let data = {
                queueKeep: request.payload.queueKeep,
                ...overridableSettingsFromForm(
                    request.payload,
                    'queueKeepFailed',
                    'queueKeepFailedAge',
                    'queueKeepFailedContent',
                    'queueKeepFailedContentSize'
                ),
                enableApiProxy: request.payload.enableApiProxy,
                locale: request.payload.locale,
                timezone: request.payload.timezone
            };

            // Written when emptied too: the schema accepts a blank field, and skipping the
            // write would leave the old URL in place after a save meant to clear it
            data.serviceUrl = request.payload.serviceUrl ? new URL(request.payload.serviceUrl).origin : null;

            // While no timezone is stored the select starts on a blank "Not set" choice, and saving it
            // leaves the setting alone: the next admin page load fills it in from the browser
            // (/admin/config/browser). Without that choice the select started on the first zone in
            // the list, and saving the page before the browser had reported stored Pacific/Midway
            if (!data.timezone) {
                delete data.timezone;
            }

            // Compared before the write, and only for the reload: this form submits the service URL
            // on every save, so reloading on the write alone would hand three listeners a new
            // certificate every time somebody changed the timezone.
            const serviceUrlChanged = data.serviceUrl !== (await settings.get('serviceUrl'));

            await writeOverridableSettings(data);

            // The service URL names the first hostname EmailEngine serves TLS for, so changing it
            // here changes what the listeners have to offer exactly as the TLS page's own hostname
            // list does. Without this the listeners kept answering with a certificate for the
            // previous name until something restarted them.
            await maybeReloadTlsCertificates(call, request.logger, serviceUrlChanged ? ['serviceUrl'] : [], { action: 'settings' });
        }
    });
}

// What the Security page says about device-bound sessions: whether the setting can take effect on
// this instance (an https Service URL, which browsers require), and whether the browser looking at
// the page is bound right now, which is the one way an operator can see it working
async function dbscStatus(request) {
    const dbsc = request.server.app.dbsc;
    const [serviceUrl, currentBound] = await Promise.all([settings.get('serviceUrl'), !!dbsc && dbsc.isBound(request)]);
    return { active: isSecureOrigin(serviceUrl), currentBound };
}

function registerConfigSecurityPage(server) {
    registerSettingsPage(server, {
        path: '/admin/config/security',
        view: 'config/security',
        pageTitle: 'Security',
        menuKey: 'menuConfigSecurity',
        schema: {
            serviceSecret: settingsSchema.serviceSecret,
            ignoreMailCertErrors: settingsSchema.ignoreMailCertErrors.default(false),
            tokenAuditLog: settingsSchema.tokenAuditLog.default(false),
            dbscEnabled: settingsSchema.dbscEnabled.default(false),
            tokenLogEntries: settingsSchema.tokenLogEntries.allow(null).default(null),
            // days on the form, seconds in the setting
            tokenLogAge: Joi.number().empty('').positive().precision(2).allow(null).default(null),

            // Following options can only be changed via the UI
            enableOAuthTokensApi: formBoolean().description('If true, then allow using using the OAuth tokens API endpoint').default(false),
            enableTokens: formBoolean().default(false)
        },

        async loadValues() {
            const storedValues = await settings.getMulti(
                'serviceSecret',
                'disableTokens',
                'enableOAuthTokensApi',
                'ignoreMailCertErrors',
                'tokenAuditLog',
                'dbscEnabled'
            );

            return {
                ...(await overridableFormValues('tokenLogEntries', 'tokenLogAge')),
                serviceSecret: storedValues.serviceSecret || null,
                enableTokens: !storedValues.disableTokens,
                enableOAuthTokensApi: storedValues.enableOAuthTokensApi || false,
                ignoreMailCertErrors: storedValues.ignoreMailCertErrors || false,
                tokenAuditLog: storedValues.tokenAuditLog || false,
                dbscEnabled: storedValues.dbscEnabled || false
            };
        },

        async viewContext(request) {
            const [encryption, dbsc] = await Promise.all([getSecret(), dbscStatus(request)]);
            return {
                encryption,
                adminAccessLimit: ADMIN_ACCESS_ADDRESSES && ADMIN_ACCESS_ADDRESSES.length,
                dbsc
            };
        },

        async applySettings(request) {
            let data = {
                disableTokens: !request.payload.enableTokens,
                enableOAuthTokensApi: request.payload.enableOAuthTokensApi,
                ignoreMailCertErrors: request.payload.ignoreMailCertErrors,
                tokenAuditLog: request.payload.tokenAuditLog,
                dbscEnabled: request.payload.dbscEnabled,
                ...overridableSettingsFromForm(request.payload, 'tokenLogEntries', 'tokenLogAge')
            };

            // Only overwrite the service secret when a non-empty value is provided: an empty
            // stored secret would break HMAC signing/verification for every hosted-form/tracking
            // link, so a blank field means "keep the current secret", never "clear it". Tell the
            // admin the field was ignored - silently dropping it would make the success flash
            // read as if a clear-to-rotate took effect.
            if (request.payload.serviceSecret) {
                data.serviceSecret = request.payload.serviceSecret;
            } else if (await settings.get('serviceSecret')) {
                await request.flash({ type: 'warning', message: `Service secret was left unchanged - type a new value to rotate it` });
            }

            await writeOverridableSettings(data);
        }
    });
}

function registerConfigEmailProcessingPage(server) {
    registerSettingsPage(server, {
        path: '/admin/config/email-processing',
        view: 'config/email-processing',
        pageTitle: 'Email processing',
        menuKey: 'menuConfigEmailProcessing',
        schema: {
            deliveryAttempts: settingsSchema.deliveryAttempts.default(DEFAULT_DELIVERY_ATTEMPTS),
            imapIndexer: settingsSchema.imapIndexer.default('full'),
            trackOpens: settingsSchema.trackOpens.default(false),
            trackClicks: settingsSchema.trackClicks.default(false),
            resolveGmailCategories: settingsSchema.resolveGmailCategories.default(false),
            gmailExportBatchSize: settingsSchema.gmailExportBatchSize.empty('').default(DEFAULT_GMAIL_EXPORT_BATCH_SIZE),
            outlookExportBatchSize: settingsSchema.outlookExportBatchSize.empty('').default(DEFAULT_OUTLOOK_EXPORT_BATCH_SIZE)
        },

        async loadValues() {
            const storedValues = await settings.getMulti(
                'trackSentMessages',
                'serviceUrl',
                'deliveryAttempts',
                'imapIndexer',
                'trackClicks',
                'trackOpens',
                'resolveGmailCategories',
                'gmailExportBatchSize',
                'outlookExportBatchSize'
            );

            let trackSentMessages = storedValues.trackSentMessages || false;

            const values = {
                serviceUrl: storedValues.serviceUrl || null,
                deliveryAttempts: storedValues.deliveryAttempts,

                imapIndexer: storedValues.imapIndexer || 'full',

                trackClicks: storedValues.trackClicks,
                trackOpens: storedValues.trackOpens,

                resolveGmailCategories: storedValues.resolveGmailCategories || false,

                gmailExportBatchSize: storedValues.gmailExportBatchSize || DEFAULT_GMAIL_EXPORT_BATCH_SIZE,
                outlookExportBatchSize: storedValues.outlookExportBatchSize || DEFAULT_OUTLOOK_EXPORT_BATCH_SIZE
            };

            if (typeof values.trackClicks !== 'boolean') {
                values.trackClicks = trackSentMessages;
            }

            if (typeof values.trackOpens !== 'boolean') {
                values.trackOpens = trackSentMessages;
            }

            if (typeof values.deliveryAttempts !== 'number') {
                values.deliveryAttempts = DEFAULT_DELIVERY_ATTEMPTS;
            }

            return values;
        },

        // the tracking-card footer links to the service URL, which is not a form field
        async errorValues(request) {
            return Object.assign({}, request.payload, {
                serviceUrl: (await settings.get('serviceUrl')) || null
            });
        },

        async viewContext(request, values) {
            return {
                imapIndexers: structuredClone(IMAP_INDEXERS).map(entry => {
                    if (entry.id === values.imapIndexer) {
                        entry.selected = true;
                    }
                    return entry;
                })
            };
        },

        async applySettings(request) {
            await settings.setMulti({
                deliveryAttempts: request.payload.deliveryAttempts,
                imapIndexer: request.payload.imapIndexer,
                trackOpens: request.payload.trackOpens,
                trackClicks: request.payload.trackClicks,
                resolveGmailCategories: request.payload.resolveGmailCategories,
                gmailExportBatchSize: request.payload.gmailExportBatchSize,
                outlookExportBatchSize: request.payload.outlookExportBatchSize
            });
        }
    });
}

function registerConfigBrandingPage(server) {
    registerSettingsPage(server, {
        path: '/admin/config/branding',
        view: 'config/branding',
        pageTitle: 'Branding',
        menuKey: 'menuConfigBranding',
        schema: {
            pageBrandName: settingsSchema.pageBrandName.default(''),
            templateHeader: settingsSchema.templateHeader.default(''),
            templateHtmlHead: settingsSchema.templateHtmlHead.default('')
        },

        async loadValues() {
            const storedValues = await settings.getMulti('pageBrandName', 'templateHeader', 'templateHtmlHead');

            return {
                pageBrandName: storedValues.pageBrandName || '',
                templateHeader: storedValues.templateHeader || '',
                templateHtmlHead: storedValues.templateHtmlHead || ''
            };
        },

        async applySettings(request) {
            await settings.setMulti({
                pageBrandName: request.payload.pageBrandName,
                templateHeader: request.payload.templateHeader,
                templateHtmlHead: request.payload.templateHtmlHead
            });
        }
    });
}

function registerConfigMcpPage(server) {
    registerSettingsPage(server, {
        path: '/admin/config/mcp',
        view: 'config/mcp',
        pageTitle: 'MCP',
        menuKey: 'menuConfigMcp',
        schema: {
            mcpEnabled: settingsSchema.mcpEnabled.default(false),
            mcpOAuthEnabled: settingsSchema.mcpOAuthEnabled.default(false)
        },

        async loadValues() {
            const storedValues = await settings.getMulti('mcpEnabled', 'mcpOAuthEnabled');

            return {
                mcpEnabled: !!storedValues.mcpEnabled,
                mcpOAuthEnabled: !!storedValues.mcpOAuthEnabled
            };
        },

        async viewContext(request) {
            const { serviceUrl, mcpOAuthEnabled, tokenAuditLog } = await settings.getMulti('serviceUrl', 'mcpOAuthEnabled', 'tokenAuditLog');

            // The configured public address when a Service URL is set (the same derivation the
            // OAuth metadata publishes as the resource identifier), otherwise the address this
            // request arrived on - the same request-derived answer /swagger.json publishes
            let configuredOrigin = null;
            try {
                configuredOrigin = serviceUrl ? new URL(serviceUrl).origin : null;
            } catch (err) {
                // an unparseable serviceUrl setting falls back to the request address
            }

            const mcpUrl = mcpResource(configuredOrigin || serverUrl(request));

            // The catalog and the endpoint read one registry (lib/mcp/tools.js), so this list is
            // exactly what an agent receives from tools/list - the operator approves what they
            // can see, not a prose summary of it. The badge collapses the annotation hints back
            // into the one action they were derived from.
            const mcpTools = mcpToolGrants(server, request.logger);

            const toolCatalog = mcpToolCatalog(server, mcpTools, request.logger);

            const serviceUrlConfigured = !!configuredOrigin;

            // Which precondition blocks the OAuth connection method right now, or null when it
            // is ready: the stored setting first (the page-local action), then a usable Service
            // URL. This is what oauthOrigin() checks minus the mcpEnabled setting - deliberately,
            // because the Connect tab's own "endpoint not enabled" alert owns that state and the
            // badge must not double-report it; null with the deployment gate off for the same
            // reason. The one value drives both the method tab's badge and the panel's warning,
            // so the two cannot disagree. Stored state on purpose, not the posted form value:
            // it reports what a connector would actually get today. The blocked method's tab
            // stays clickable - a disabled tab cannot explain how to enable itself - and carries
            // a "not enabled" badge instead.
            let oauthMethodBlocker = null;
            if (mcpFeatureEnabled) {
                if (!mcpOAuthEnabled) {
                    oauthMethodBlocker = 'setting';
                } else if (!serviceUrlConfigured) {
                    oauthMethodBlocker = 'serviceUrl';
                }
            }

            return {
                mcpFeatureEnabled,
                mcpUrl,
                serviceUrlConfigured,
                oauthMethodBlocker,
                toolCatalog,
                // The same catalog reduced to what the tool count needs: one entry per tool with
                // the operation it dispatches under, the scopes that reach it and whether it can
                // be bound to an account
                mcpTools,
                // The two access sections with their levels and what each mints: the generator's
                // radio groups render through the shared mcp_access_levels partial and its script
                // mints from the same table the consent prompt does, so a level added there is
                // offered here without a second list to update
                mcpSections: MCP_SECTIONS,
                // The reply-only and send limit controls the generator offers beside a level that
                // can send, and the audit log notice, as on the consent prompt and the token form
                ...sendRestrictionsView(tokenAuditLog),
                // The same gate as the token pages: minting needs an authenticated admin
                // session on this request, not just a password existing in Redis
                canProvision: request.auth.isAuthenticated
            };
        },

        async applySettings(request) {
            await settings.setMulti({
                mcpEnabled: request.payload.mcpEnabled,
                mcpOAuthEnabled: request.payload.mcpOAuthEnabled
            });
        }
    });
}

function registerPostConfigBrandingPreview(server) {
    server.route({
        method: 'POST',
        path: '/admin/config/branding/preview',
        async handler(request, h) {
            return h.view(
                'config/service-preview',
                {
                    pageBrandName: request.payload.pageBrandName,
                    embeddedTemplateHeader: request.payload.templateHeader,
                    embeddedTemplateHtmlHead: request.payload.templateHtmlHead
                },
                {
                    layout: 'public'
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
                    request.logger.debug({ msg: 'Failed to process preview', err });
                    return h.redirect('/admin').takeover();
                },

                payload: Joi.object({
                    pageBrandName: settingsSchema.pageBrandName.default(''),
                    templateHeader: settingsSchema.templateHeader.default(''),
                    templateHtmlHead: settingsSchema.templateHtmlHead.default('')
                })
            }
        }
    });
}

function registerPostConfigClearError(server) {
    server.route({
        method: 'POST',
        path: '/admin/config/clear-error',
        async handler(request) {
            switch (request.payload.alert) {
                case 'open-ai':
                    await redis.del(`${REDIS_PREFIX}:openai:error`);
                    break;

                case 'webhook-default':
                    await settings.clear('webhookErrorFlag');
                    break;

                case 'document-store': {
                    // The removal warning (workers/api.js) keys on this setting alone. The other
                    // documentStore* values stay in the hash, so a downgrade finds its
                    // configuration where it left it. The queued indexing jobs are another
                    // matter: they carry message text, nothing trims them any more, and closing
                    // the notice is the operator saying they are not going back
                    await settings.clear('documentStoreEnabled');

                    const documentsQueue = logBullErrors(new Queue('documents', queueConf), 'queue:documents');
                    try {
                        await documentsQueue.obliterate({ force: true });
                    } catch (err) {
                        request.logger.error({ msg: 'Failed to remove the queued Document Store jobs', err });
                    } finally {
                        await documentsQueue.close();
                    }
                    break;
                }

                case 'webhook-route':
                    if (request.payload.entry) {
                        await redis.hdel(`${REDIS_PREFIX}wh:c`, `${request.payload.entry}:webhookErrorFlag`);
                    }
                    break;
            }

            return { success: true };
        },
        options: {
            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                failAction,

                payload: Joi.object({
                    alert: Joi.string().required().max(1024),
                    entry: Joi.string().empty('').max(1024).trim()
                })
            }
        }
    });
}

function registerPostConfigServiceClean(server) {
    server.route({
        method: 'POST',
        path: '/admin/config/service/clean',
        async handler(request) {
            let errors = [];

            for (let queue of [submitQueue, notifyQueue]) {
                for (let type of ['failed', 'completed']) {
                    try {
                        await queue.clean(1000, 100000, type);
                        request.logger.trace({ msg: 'Queue cleaned', queue: queue.name, type });
                    } catch (err) {
                        request.logger.error({ msg: 'Failed to clean queue', queue: queue.name, type, err });
                        errors.push(err.message);
                    }
                }
            }

            if (errors.length) {
                return { success: false, error: 'Cleaning failed for some queues' };
            }

            return { success: true };
        },
        options: {
            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                }
            }
        }
    });
}

function registerConfigLoggingPage(server) {
    registerSettingsPage(server, {
        path: '/admin/config/logging',
        view: 'config/logging',
        pageTitle: 'Logging',
        menuKey: 'menuConfigLogging',
        schema: configLoggingSchema,

        async loadValues() {
            let logs = (await settings.get('logs')) || {};
            let sentryValues = await settings.getMulti('sentryEnabled', 'sentryDsn');

            return {
                all: !!logs.all,
                maxLogLines: typeof logs.maxLogLines === 'undefined' ? DEFAULT_MAX_LOG_LINES : logs.maxLogLines,
                sentryEnabled: !!sentryValues.sentryEnabled,
                sentryDsn: sentryValues.sentryDsn || ''
            };
        },

        async viewContext(request, values) {
            return Object.assign(sentryFormState(request.app.licenseInfo, readEnvValue('SENTRY_DSN'), values.sentryEnabled), {
                upgradeUrl: UPGRADE_URL,
                // reporting was turned on by trial activation, not by the operator; disclosed
                // on the page because saving the form converts it into an explicit choice. The
                // view shows it only while nothing else manages the setting (sentryLocked)
                sentryTrialManaged: !!(await settings.get('sentryAutoEnabled'))
            });
        },

        async applySettings(request) {
            const data = {
                logs: {
                    all: !!request.payload.all,
                    maxLogLines: request.payload.maxLogLines || 0
                }
            };

            if (!sentryFormState(request.app.licenseInfo, readEnvValue('SENTRY_DSN')).sentryLocked) {
                // the form renders these fields as disabled when the DSN is pinned by the
                // environment or the license, so do not overwrite the stored values in that case
                data.sentryEnabled = !!request.payload.sentryEnabled;
                data.sentryDsn = request.payload.sentryDsn || '';
            }

            await settings.setMulti(data);
        }
    });
}

function registerPostConfigLoggingReconnect(server, args) {
    const { call } = args;

    server.route({
        method: 'POST',
        path: '/admin/config/logging/reconnect',
        async handler(request) {
            try {
                let requested = 0;
                for (let account of request.payload.accounts) {
                    request.logger.info({ msg: 'Request reconnect for logging', account });
                    try {
                        await call({ cmd: 'update', account });
                        requested++;
                    } catch (err) {
                        request.logger.error({ msg: 'Reconnect request failed', action: 'request_reconnect', account, err });
                    }
                }

                return {
                    success: true,
                    accounts: requested
                };
            } catch (err) {
                request.logger.error({ msg: 'Failed to request reconnect', err, accounts: request.payload.accounts });
                return { success: false, error: err.message };
            }
        },
        options: {
            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                failAction,

                payload: Joi.object({
                    accounts: Joi.array()
                        .items(Joi.string().max(256))
                        .default([])
                        .example(['account-id-1', 'account-id-2'])
                        .description('Request reconnect for listed accounts')
                        .label('LoggedAccounts')
                })
            }
        }
    });
}

function registerPostConfigWebhooksTest(server) {
    server.route({
        method: 'POST',
        path: '/admin/config/webhooks/test',
        async handler(request) {
            const webhooks = request.payload.webhooks;
            if (!webhooks) {
                return {
                    success: false,
                    target: webhooks,
                    error: 'Webhook URL is not set'
                };
            }

            // The same request a delivery makes, through the same function and dispatcher, rather
            // than a lookalike: a probe that reimplements delivery can only prove that the
            // reimplementation works
            const result = await sendTestWebhook({
                url: webhooks,
                customHeaders: parseCustomHeaders(request.payload.customHeaders),
                body: request.payload.payload,
                payload: testEventPayload(await settings.get('serviceUrl'), null, request.payload.event),
                logger: request.logger
            });

            return Object.assign({ target: webhooks }, result);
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
                    webhooks: Joi.string()
                        .uri({
                            scheme: ['http', 'https'],
                            allowRelative: false
                        })
                        .allow('')
                        .example('https://myservice.com/imap/webhooks')
                        .description('Webhook URL'),
                    customHeaders: Joi.string()
                        .allow('')
                        .trim()
                        .max(10 * 1024)
                        .default('')
                        .description('Custom request headers'),
                    payload: Joi.string()
                        .max(1024 * 1024)
                        .empty('')
                        .trim()
                        .description('Example JSON payload'),
                    event: testEventSchema
                })
            }
        }
    });
}

// Webhook, template, gateway, and token routes are in admin-entities-routes.js

function init(args) {
    const { server } = args;

    registerConfigWebhooksPage(server);
    registerConfigServicePage(server, args);
    registerConfigSecurityPage(server);
    registerConfigEmailProcessingPage(server);
    registerConfigBrandingPage(server);
    registerConfigMcpPage(server);
    aiConfigRoutes(args);
    registerPostConfigBrandingPreview(server);
    registerPostConfigClearError(server);
    registerPostConfigServiceClean(server);
    registerConfigLoggingPage(server);
    registerPostConfigLoggingReconnect(server, args);
    registerPostConfigWebhooksTest(server);
    licenseRoutes(server, args);
}

module.exports = init;
