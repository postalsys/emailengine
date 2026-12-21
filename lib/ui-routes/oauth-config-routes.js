'use strict';

// Admin UI routes for OAuth2 application config (/admin/config/oauth*): listing apps,
// per-app view/edit/delete, creating apps, adding accounts, provider subscriptions, and
// app verification. Extracted verbatim from lib/routes-ui.js. AZURE_CLOUDS and the
// getPubSubAppsForSelect render helper move with the routes (only the OAuth app config pages use
// them); the gmailService authentication method pieces live in gmail-service-auth.js.

const Joi = require('joi');
const util = require('util');
const Boom = require('@hapi/boom');

const settings = require('../settings');
const consts = require('../consts');
const { redis } = require('../db');
const getSecret = require('../get-secret');
const { Account } = require('../account');
const { oauth2Apps, OAUTH_PROVIDERS, oauth2ProviderData, SERVICE_ACCOUNT_PROVIDERS, isAuthMethodLocked } = require('../oauth2-apps');
const { verifyOAuth2App } = require('../oauth/verify-app');
const { authMethodContext, gmailServiceAuthRoutes } = require('./gmail-service-auth');
const { isSendOnlyGmailApp } = require('../oauth/scope-checker');
const { oauthCreateSchema, oauthUpdateSchema, accountIdSchema, formBoolean, googleProjectIdSchema } = require('../schemas');
const { throwAsBoom, adminUrl, submittedValues, windowedPageLinks } = require('./route-helpers');
const { listPageView } = require('./list-filters');
const { LIST_FILTER_QUERY, LIST_FILTERS } = require('./entity-list-filters');
const { baseScopesContext, accessCardContext, submittedAppRecord, appGuideUrl } = require('./oauth-form-context');
const { microsoftAuthorityContext } = require('../oauth/microsoft-authority');
const { mailAccessSchema } = require('../oauth/access-levels');
const pubSubForm = require('./pubsub-choices');
const { registerPostConfigOauthScopesPreview } = require('./oauth-scopes-preview');
const { appPermissions, baseScopeLabel } = require('../oauth/app-permissions');
const { registerSecretExpiryRoutes, secretExpiryContext, secretListBadge } = require('./oauth-secret-expiry-routes');

const { DEFAULT_PAGE_SIZE } = consts;

const AZURE_CLOUDS = [
    {
        id: 'global',
        name: 'Azure global service',
        description: 'Regular Microsoft cloud accounts'
    },

    {
        id: 'gcc-high',
        name: 'GCC High',
        description: 'Microsoft Graph for US Government L4'
    },

    {
        id: 'dod',
        name: 'DoD',
        description: 'Microsoft Graph for US Government L5 (DOD)'
    },

    {
        id: 'china',
        name: 'Azure China',
        description: 'Microsoft Graph China operated by 21Vianet'
    }
];

/**
 * View context for re-rendering the new or edit OAuth2 app form after a failed save, from the
 * submitted fields. One function for the handler's catch and the validation failAction of both
 * forms, so the four copies cannot drift again: the secret fields are blanked (the edit page
 * never echoes a stored secret, and the API masks them), and on the edit form the
 * authentication method stays locked once the app has one.
 *
 * @param {Object} request - the Hapi request carrying the submitted payload
 * @param {Object} [appData] - the stored app when editing, absent when creating
 * @param {Object} [errors] - field errors to show
 * @returns {Promise<Object>}
 */
// The field a refused save points at: the Pub/Sub app, or the Left out scopes of a Mail.ru app
function saveFieldErrors(err) {
    if (err && err.code === 'RequiredScopeLeftOut') {
        return { skipScopes: err.message };
    }
    return pubSubForm.pubSubFieldErrors(err) || err.details;
}

async function appFormErrorContext(request, appData, errors) {
    const payload = request.payload;
    const provider = appData ? appData.provider : payload.provider;
    const providerData = appData ? oauth2ProviderData(appData.provider, appData.cloud) : oauth2ProviderData(provider);

    const serviceUrl = await settings.get('serviceUrl');
    let defaultRedirectUrl = `${serviceUrl}/oauth`;
    if (provider === 'outlook') {
        defaultRedirectUrl = defaultRedirectUrl.replace(/^http:\/\/127\.0\.0\.1\b/i, 'http://localhost');
    }

    const context = {
        pageTitle: 'OAuth2 Apps',
        menuOauthApps: true,

        [`active${providerData.caseName}`]: true,
        providerData,
        defaultRedirectUrl,

        pubSubApps: await pubSubForm.pubSubChoices(payload.pubSubApp),

        ...baseScopesContext(payload.baseScopes),

        azureClouds: structuredClone(AZURE_CLOUDS).map(entry => {
            entry.selected = payload.cloud === entry.id;
            return entry;
        }),

        // The submitted fields, not the stored app: without them the new-app form loses its
        // provider on a validation error and the next submit is bounced to /admin
        values: submittedValues(request, 'clientSecret', 'serviceKey', 'externalAccount'),

        authorityCommon: payload.authority === 'common',
        authorityOrganizations: payload.authority === 'organizations',
        authorityConsumers: payload.authority === 'consumers',
        authorityTenant: payload.authority === 'tenant',

        errors
    };

    if (appData) {
        Object.assign(context, {
            appData,
            hasClientSecret: !!appData.clientSecret,
            hasServiceKey: !!appData.serviceKey,
            hasExternalAccount: !!appData.externalAccount,
            ...authMethodContext(appData.authMethod, isAuthMethodLocked(appData))
        });
    } else {
        Object.assign(context, { actionCreate: true, ...authMethodContext(payload.authMethod) });
    }

    // the scope list as the submitted fields would have it; an edit keeps what the form cannot change
    Object.assign(context, accessCardContext(Object.assign({}, appData, payload, { provider }), providerData, { create: !appData, errors }));

    return context;
}

function registerGetConfigOauth(server) {
    server.route({
        method: 'GET',
        path: '/admin/config/oauth',
        async handler(request, h) {
            let data = await oauth2Apps.list(request.query.page - 1, request.query.pageSize, {
                query: request.query.query,
                provider: request.query.provider
            });

            const listView = listPageView({ path: '/admin/config/oauth', current: request.query, filters: LIST_FILTERS.oauthApps, data });

            data.apps.forEach(app => {
                app.providerData = oauth2ProviderData(app.provider);
                // a badge only for a secret that needs attention
                app.secretBadge = secretListBadge(secretExpiryContext(app));
                switch (app.baseScopes) {
                    case 'api':
                        app.baseScopesText = 'API';
                        break;
                    case 'pubsub':
                        app.baseScopesText = 'Cloud Pub/Sub';
                        break;
                    case 'imap':
                    default:
                        app.baseScopesText = 'IMAP and SMTP';
                        break;
                }
            });

            let newLink = new URL('/admin/config/oauth/new', 'http://localhost');

            return h.view(
                'config/oauth/index',
                {
                    pageTitle: 'OAuth2 Apps',
                    menuOauthApps: true,
                    activeApplications: true,

                    newLink: newLink.pathname + newLink.search,

                    searchTarget: '/admin/config/oauth',
                    searchPlaceholder: 'Search for OAuth2 applications…',
                    query: request.query.query,
                    total: data.total,

                    ...listView,

                    apps: data.apps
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
                    return h.redirect('/admin/config/oauth').takeover();
                },

                query: Joi.object({
                    page: Joi.number().integer().min(1).max(1000000).default(1),
                    pageSize: Joi.number().integer().min(1).max(250).default(DEFAULT_PAGE_SIZE),
                    query: Joi.string().empty('').example('Gmail').description('Filter accounts by search term').label('AppQuery'),
                    provider: LIST_FILTER_QUERY.oauthProvider
                })
            }
        }
    });
}

// GET /admin/config/oauth/subscriptions - Gmail Pub/Sub subscriptions list
function registerGetConfigOauthSubscriptions(server) {
    server.route({
        method: 'GET',
        path: '/admin/config/oauth/subscriptions',
        async handler(request, h) {
            try {
                let data = await oauth2Apps.list(request.query.page - 1, request.query.pageSize, { pubsub: true });

                let gmailSubscriptionTtl = await settings.get('gmailSubscriptionTtl');

                // Compute human-readable expiration for each app
                // meta.subscriptionExpiration is:
                //   undefined - no data yet (app predates this feature or ensurePubsub hasn't run)
                //   null      - indefinite (no TTL set, ensurePubsub confirmed this)
                //   "Ns"      - TTL in seconds (e.g. "2678400s" for 31 days)
                let gt = request.app.gt;
                for (let app of data.apps) {
                    if (!app.pubSubSubscription) {
                        app.expirationLabel = '';
                        continue;
                    }

                    let meta = app.meta || {};
                    if (!('subscriptionExpiration' in meta)) {
                        app.expirationLabel = gt.gettext('Unknown');
                        continue;
                    }

                    let seconds = parseInt(meta.subscriptionExpiration, 10);
                    if (seconds > 0) {
                        let days = Math.round(seconds / 86400);
                        app.expirationLabel = util.format(gt.ngettext('%d day', '%d days', days), days);
                    } else {
                        app.expirationLabel = gt.gettext('Indefinite');
                    }
                }

                let nextPage = false;
                let prevPage = false;

                let getPagingUrl = page => {
                    let url = new URL(`admin/config/oauth/subscriptions`, 'http://localhost');

                    if (page) {
                        url.searchParams.append('page', page);
                    }

                    if (request.query.pageSize !== DEFAULT_PAGE_SIZE) {
                        url.searchParams.append('pageSize', request.query.pageSize);
                    }

                    return url.pathname + url.search;
                };

                if (data.pages > data.page + 1) {
                    nextPage = getPagingUrl(data.page + 2);
                }

                if (data.page > 0) {
                    prevPage = getPagingUrl(data.page);
                }

                return h.view(
                    'config/oauth/subscriptions',
                    {
                        pageTitle: 'OAuth2 Apps',
                        menuOauthApps: true,
                        activeSubscriptions: true,

                        total: data.total,

                        showPaging: data.pages > 1,
                        nextPage,
                        prevPage,
                        firstPage: data.page === 0,
                        pageLinks: windowedPageLinks(data.pages, data.page, getPagingUrl),

                        apps: data.apps,

                        values: {
                            gmailSubscriptionTtl: typeof gmailSubscriptionTtl === 'number' ? gmailSubscriptionTtl : ''
                        }
                    },
                    {
                        layout: 'app'
                    }
                );
            } catch (err) {
                request.logger.error({ msg: 'Failed to load subscriptions page', err });
                throwAsBoom(err);
            }
        },

        options: {
            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                async failAction(request, h /*, err*/) {
                    return h.redirect('/admin/config/oauth/subscriptions').takeover();
                },

                query: Joi.object({
                    page: Joi.number().integer().min(1).max(1000000).default(1),
                    pageSize: Joi.number().integer().min(1).max(250).default(DEFAULT_PAGE_SIZE)
                })
            }
        }
    });
}

function registerPostConfigOauthSubscriptions(server) {
    server.route({
        method: 'POST',
        path: '/admin/config/oauth/subscriptions',
        async handler(request, h) {
            try {
                // Joi .empty('').allow(null) ensures this is either null or a number
                let ttl = request.payload.gmailSubscriptionTtl != null ? request.payload.gmailSubscriptionTtl : null;
                await settings.set('gmailSubscriptionTtl', ttl);

                await request.flash({ type: 'info', message: 'Configuration updated' });
                return h.redirect('/admin/config/oauth/subscriptions');
            } catch (err) {
                await request.flash({ type: 'danger', message: 'Failed to save settings' });
                request.logger.error({ msg: 'Failed to save subscription settings', err });
                return h.redirect('/admin/config/oauth/subscriptions');
            }
        },
        options: {
            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                async failAction(request, h /*, err*/) {
                    await request.flash({ type: 'danger', message: 'Invalid setting value' });
                    return h.redirect('/admin/config/oauth/subscriptions').takeover();
                },

                payload: Joi.object({
                    gmailSubscriptionTtl: Joi.number().integer().empty('').allow(null).min(0).max(365),
                    crumb: Joi.string().max(256)
                })
            }
        }
    });
}

function registerGetConfigOauthApp(server) {
    server.route({
        method: 'GET',
        path: '/admin/config/oauth/app/{app}',
        async handler(request, h) {
            let app = await oauth2Apps.get(request.params.app);
            if (!app) {
                let error = Boom.boomify(new Error('Application was not found.'), { statusCode: 404 });
                throw error;
            }

            let providerData = oauth2ProviderData(app.provider);

            // Covers both Gmail providers: the mode is decided by baseScopes, not by the provider
            let isSendOnlyGmail = isSendOnlyGmailApp(app);

            if (app.pubSubApp) {
                let pubSubApp = await oauth2Apps.get(app.pubSubApp);
                app.pubSubAppData = pubSubApp;
            }

            if (app.cloud) {
                app.cloudData = AZURE_CLOUDS.find(entry => entry.id === app.cloud);
            }

            // Service account apps scoped for email access (IMAP/SMTP or Gmail/Graph API) can register
            // accounts directly without an interactive consent flow. Pub/Sub-scoped service apps are for
            // webhook notifications only, so they must not offer the direct add-account shortcut.
            let canAddServiceAccount = SERVICE_ACCOUNT_PROVIDERS.has(app.provider) && app.enabled && app.baseScopes !== 'pubsub';

            return h.view(
                'config/oauth/app',
                {
                    pageTitle: 'OAuth2 Apps',
                    menuOauthApps: true,

                    [`active${providerData.caseName}`]: true,

                    app,

                    ...baseScopesContext(app.baseScopes),
                    // What the app has to be granted at the provider, from what it requests
                    permissions: appPermissions(app),
                    baseScopeLabel: baseScopeLabel(app.provider, app.baseScopes),
                    guideUrl: appGuideUrl(app, providerData),
                    authority: microsoftAuthorityContext(app),

                    appShowAuthMethod: app.provider === 'gmailService',
                    ...authMethodContext(app.authMethod),

                    canAddServiceAccount,

                    // when the client secret of a Microsoft app expires
                    secretExpiry: secretExpiryContext(app),

                    // how a Gmail API app learns about changes, and which apps a Pub/Sub app serves
                    notifications: await pubSubForm.notificationsContext(app),
                    usedBy: app.baseScopes === 'pubsub' ? await pubSubForm.linkedApps(app.id) : null,

                    isSendOnlyGmail,

                    providerData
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
                    return h.redirect('/admin/config/oauth').takeover();
                },

                params: Joi.object({
                    app: Joi.string().empty('').max(255).example('gmail').label('Provider').required()
                })
            }
        }
    });
}

function registerPostConfigOauthDelete(server, args) {
    const { call } = args;

    server.route({
        method: 'POST',
        path: '/admin/config/oauth/delete',
        async handler(request, h) {
            try {
                await oauth2Apps.del(request.payload.app);

                try {
                    await call({ cmd: 'googlePubSubRemove', app: request.payload.app });
                } catch (err) {
                    request.logger.error({ msg: 'Failed to notify workers about OAuth2 app deletion', err, app: request.payload.app });
                }

                await request.flash({ type: 'info', message: `OAuth2 app deleted` });

                return h.redirect('/admin/config/oauth');
            } catch (err) {
                await request.flash({ type: 'danger', message: `Couldn't delete OAuth2 app. Try again.` });
                request.logger.error({ msg: 'Failed to delete OAuth2 application', err, app: request.payload.app, remoteAddress: request.app.ip });
                return h.redirect(adminUrl`/admin/config/oauth/app/${request.payload.app}`);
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
                    await request.flash({ type: 'danger', message: `Couldn't delete OAuth2 app. Try again.` });
                    request.logger.error({ msg: 'Failed to delete the OAuth2 application', err });

                    return h.redirect('/admin/config/oauth').takeover();
                },

                payload: Joi.object({
                    app: Joi.string().empty('').max(255).example('gmail').label('Provider').required()
                })
            }
        }
    });
}

function registerPostConfigOauthAppAddAccount(server, args) {
    const { call } = args;

    server.route({
        method: 'POST',
        path: '/admin/config/oauth/app/{app}/add-account',
        async handler(request, h) {
            const appId = request.params.app;
            try {
                const app = await oauth2Apps.get(appId);
                if (!app) {
                    let error = Boom.boomify(new Error('Application was not found.'), { statusCode: 404 });
                    throw error;
                }

                // Direct account registration is only valid for email-scoped service account apps. Interactive
                // providers must use the hosted consent flow, and Pub/Sub-scoped apps grant no mailbox access.
                if (!SERVICE_ACCOUNT_PROVIDERS.has(app.provider) || !app.enabled || app.baseScopes === 'pubsub') {
                    let error = Boom.boomify(new Error('This application can not register accounts directly.'), { statusCode: 400 });
                    throw error;
                }

                let accountData = {
                    account: request.payload.account || null,
                    email: request.payload.email,
                    oauth2: {
                        provider: app.id,
                        auth: {
                            user: request.payload.email
                        }
                    }
                };

                if (request.payload.name) {
                    accountData.name = request.payload.name;
                }

                const accountObject = new Account({ redis, call, secret: await getSecret() });
                const result = await accountObject.create(accountData);

                await request.flash({ type: 'info', message: `Account ${result.state === 'existing' ? 'updated' : 'added'}` });

                return h.redirect(adminUrl`/admin/accounts/${result.account}`);
            } catch (err) {
                request.logger.error({ msg: 'Failed to register service account', err, app: appId, remoteAddress: request.app.ip });
                await request.flash({ type: 'danger', message: `Failed to add account${err.message ? `: ${err.message}` : ''}` });
                return h.redirect(adminUrl`/admin/config/oauth/app/${appId}`);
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
                    request.logger.debug({ msg: 'Failed to register service account', err, app: request.params.app });
                    await request.flash({ type: 'danger', message: `Failed to add account. Provide a valid email address.` });
                    return h.redirect(adminUrl`/admin/config/oauth/app/${request.params.app}`).takeover();
                },

                params: Joi.object({
                    app: Joi.string().empty('').max(255).example('gmail').label('Provider').required()
                }),

                payload: Joi.object({
                    account: accountIdSchema.default(null),
                    name: Joi.string().empty('').max(256).example('John Smith').description('Account Name'),
                    email: Joi.string().email().required().example('user@example.com').label('Email').description('Mailbox email address')
                })
            }
        }
    });
}

function registerPostConfigOauthVerify(server) {
    server.route({
        method: 'POST',
        path: '/admin/config/oauth/verify/{app}',
        async handler(request, h) {
            try {
                return await verifyOAuth2App(request.params.app, {
                    account: request.payload.account,
                    testConnection: request.payload.testConnection
                });
            } catch (err) {
                request.logger.error({ msg: 'Failed to verify OAuth2 application', err, app: request.params.app });
                return h.response({ error: err.message, code: err.code || null }).code(err.statusCode || 500);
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
                    request.logger.debug({ msg: 'Invalid verify request', err, app: request.params.app });
                    return h.response({ error: 'Invalid request' }).code(400).takeover();
                },

                params: Joi.object({
                    app: Joi.string().empty('').max(255).required().label('Provider')
                }),

                payload: Joi.object({
                    crumb: Joi.string().optional(),
                    account: Joi.string().trim().empty('').max(256).optional(),
                    testConnection: formBoolean().default(true)
                })
            }
        }
    });
}

function registerGetConfigOauthNew(server) {
    server.route({
        method: 'GET',
        path: '/admin/config/oauth/new',
        async handler(request, h) {
            let { provider, baseScopes } = request.query;
            let providerData = oauth2ProviderData(provider);

            // A Pub/Sub app is a gmailService app with the pubsub base scope, and the Gmail API forms link
            // here to create one, preselected. Any other provider keeps the IMAP default
            let preselectPubsub = provider === 'gmailService' && baseScopes === 'pubsub';
            // Outlook application access has the one mode, MS Graph API
            let initialScope = preselectPubsub ? 'pubsub' : provider === 'outlookService' ? 'api' : 'imap';

            let serviceUrl = await settings.get('serviceUrl');
            let defaultRedirectUrl = `${serviceUrl}/oauth`;
            if (provider === 'outlook') {
                defaultRedirectUrl = defaultRedirectUrl.replace(/^http:\/\/127\.0\.0\.1\b/i, 'http://localhost');
            }

            return h.view(
                'config/oauth/new',
                {
                    pageTitle: 'OAuth2 Apps',
                    menuOauthApps: true,

                    actionCreate: true,

                    [`active${providerData.caseName}`]: true,
                    providerData,
                    defaultRedirectUrl,

                    ...baseScopesContext(initialScope),
                    ...accessCardContext({ provider, baseScopes: initialScope }, providerData, { create: true }),

                    ...authMethodContext('serviceKey'),

                    pubSubApps: await pubSubForm.pubSubChoices(null),

                    azureClouds: structuredClone(AZURE_CLOUDS).map(entry => {
                        if (entry.id === 'global') {
                            entry.selected = true;
                        }
                        return entry;
                    }),

                    values: {
                        provider,
                        googleProjectId: request.query.googleProjectId || '',
                        redirectUrl: defaultRedirectUrl,
                        authMethod: 'serviceKey',
                        enabled: true
                    },

                    authorityCommon: true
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
                    return h.redirect('/admin/config/oauth').takeover();
                },

                query: Joi.object({
                    provider: Joi.string()
                        .empty('')
                        .valid(...Object.keys(OAUTH_PROVIDERS))
                        .label('Provider')
                        .required(),
                    baseScopes: Joi.string().empty('').valid('pubsub').label('Base scopes'),
                    // the Change notifications card's "Create a Pub/Sub app for <project>" link
                    googleProjectId: googleProjectIdSchema.allow('').failover('')
                })
            }
        }
    });
}

function registerPostConfigOauthNew(server, args) {
    const { call } = args;

    server.route({
        method: 'POST',
        path: '/admin/config/oauth/new',
        async handler(request, h) {
            try {
                // the Access card's mail level is stored as the scope lists it stands for
                let appData = submittedAppRecord(request.payload, request.payload, { create: true });
                let { autoCreate } = pubSubForm.applyNotificationChoice(appData);

                if (appData.authority === 'tenant') {
                    appData.authority = appData.tenant;
                }
                delete appData.tenant;

                let oauth2App = await oauth2Apps.create(appData);
                if (!oauth2App || !oauth2App.id) {
                    throw new Error('Unexpected result');
                }

                if (oauth2App && oauth2App.pubsubUpdates && Object.keys(oauth2App.pubsubUpdates).length > 0) {
                    await call({ cmd: 'googlePubSub', app: oauth2App.id });
                }
                await pubSubForm.setUpCompanionPubSub(oauth2App.id, autoCreate, request.payload, call);

                await request.flash({ type: 'success', message: `OAuth2 app created` });
                return h.redirect(adminUrl`/admin/config/oauth/app/${oauth2App.id}`);
            } catch (err) {
                await request.flash({ type: 'danger', message: `Couldn't register OAuth2 app. Try again.` });
                request.logger.error({ msg: 'Failed to register OAuth2 app', err });

                let { provider } = request.payload;
                if (!provider || !OAUTH_PROVIDERS.hasOwnProperty(provider)) {
                    return h.redirect('/admin');
                }

                return h.view('config/oauth/new', await appFormErrorContext(request, null, saveFieldErrors(err)), {
                    layout: 'app'
                });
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

                    await request.flash({ type: 'danger', message: `Couldn't register OAuth2 app. Try again.` });
                    request.logger.debug({ msg: 'Failed to register OAuth2 app', err });

                    let { provider } = request.payload;
                    if (!provider || !OAUTH_PROVIDERS.hasOwnProperty(provider)) {
                        return h.redirect('/admin').takeover();
                    }

                    return h.view('config/oauth/new', await appFormErrorContext(request, null, errors), { layout: 'app' }).takeover();
                },

                payload: Joi.object({ ...oauthCreateSchema, mailAccess: mailAccessSchema, ...pubSubForm.notificationFields }).tailor('web')
            }
        }
    });
}

function registerGetConfigOauthEdit(server) {
    server.route({
        method: 'GET',
        path: '/admin/config/oauth/edit/{app}',
        async handler(request, h) {
            let appData = await oauth2Apps.get(request.params.app);
            if (!appData) {
                let error = Boom.boomify(new Error('Application was not found.'), { statusCode: 404 });
                throw error;
            }

            let providerData = oauth2ProviderData(appData.provider, appData.cloud);
            let serviceUrl = await settings.get('serviceUrl');
            let defaultRedirectUrl = `${serviceUrl}/oauth`;
            if (providerData.provider === 'outlook') {
                defaultRedirectUrl = defaultRedirectUrl.replace(/^http:\/\/127\.0\.0\.1\b/i, 'http://localhost');
            }

            let values = Object.assign({}, appData, {
                clientSecret: '',
                serviceKey: '',
                externalAccount: '',
                extraScopes: [].concat(appData.extraScopes || []).join('\n'),
                skipScopes: [].concat(appData.skipScopes || []).join('\n'),

                tenant: appData.authority && !['common', 'organizations', 'consumers'].includes(appData.authority) ? appData.authority : ''
            });

            return h.view(
                'config/oauth/edit',
                {
                    pageTitle: 'OAuth2 Apps',
                    menuOauthApps: true,

                    [`active${providerData.caseName}`]: true,
                    providerData,
                    defaultRedirectUrl,

                    appData,

                    hasClientSecret: !!appData.clientSecret,
                    hasServiceKey: !!appData.serviceKey,
                    hasExternalAccount: !!appData.externalAccount,

                    ...authMethodContext(appData.authMethod, isAuthMethodLocked(appData)),

                    pubSubApps: await pubSubForm.pubSubChoices(values.pubSubApp),

                    values,

                    ...baseScopesContext(values.baseScopes),
                    ...accessCardContext(appData, providerData),

                    azureClouds: structuredClone(AZURE_CLOUDS).map(entry => {
                        entry.selected = values.cloud === entry.id;
                        return entry;
                    }),

                    authorityCommon: values.authority === 'common',
                    authorityOrganizations: values.authority === 'organizations',
                    authorityConsumers: values.authority === 'consumers',
                    authorityTenant: !!values.tenant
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
                    return h.redirect('/admin/config/oauth').takeover();
                },

                params: Joi.object({
                    app: Joi.string().empty('').max(255).example('gmail').label('Provider').required()
                })
            }
        }
    });
}

function registerPostConfigOauthEdit(server, args) {
    const { call } = args;

    server.route({
        method: 'POST',
        path: '/admin/config/oauth/edit',
        async handler(request, h) {
            let appData = await oauth2Apps.get(request.payload.app);
            if (!appData) {
                let error = Boom.boomify(new Error('Application was not found.'), { statusCode: 404 });
                throw error;
            }

            try {
                // A scope field missing from the request leaves the stored list as it is
                let updates = submittedAppRecord(request.payload, appData);
                let { autoCreate } = pubSubForm.applyNotificationChoice(updates);

                if (updates.authority === 'tenant') {
                    updates.authority = updates.tenant;
                }
                delete updates.tenant;

                let oauth2App = await oauth2Apps.update(appData.id, updates);
                if (!oauth2App || !oauth2App.id) {
                    throw new Error('Unexpected result');
                }

                if (oauth2App && oauth2App.pubsubUpdates && Object.keys(oauth2App.pubsubUpdates).length > 0) {
                    await call({ cmd: 'googlePubSub', app: oauth2App.id });
                }
                await pubSubForm.setUpCompanionPubSub(oauth2App.id, autoCreate, request.payload, call);

                await request.flash({ type: 'success', message: `OAuth2 app saved` });
                return h.redirect(adminUrl`/admin/config/oauth/app/${oauth2App.id}`);
            } catch (err) {
                await request.flash({ type: 'danger', message: `Couldn't save OAuth2 app. Try again.` });
                request.logger.error({ msg: 'Failed to update OAuth2 app', app: request.payload.app, err });

                return h.view('config/oauth/edit', await appFormErrorContext(request, appData, saveFieldErrors(err)), {
                    layout: 'app'
                });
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

                    let appData = await oauth2Apps.get(request.payload.app);
                    if (!appData) {
                        await request.flash({ type: 'danger', message: `Application not found` });
                        request.logger.warn({ msg: 'OAuth2 application not found', app: request.payload.app });
                        return h.redirect('/admin').takeover();
                    }

                    await request.flash({ type: 'danger', message: `Couldn't save OAuth2 app. Try again.` });
                    request.logger.debug({ msg: 'Failed to update OAuth2 app', err });

                    return h.view('config/oauth/edit', await appFormErrorContext(request, appData, errors), { layout: 'app' }).takeover();
                },

                payload: Joi.object({ ...oauthUpdateSchema, mailAccess: mailAccessSchema, ...pubSubForm.notificationFields })
            }
        }
    });
}

function init(args) {
    const { server } = args;

    gmailServiceAuthRoutes({ server });

    registerGetConfigOauth(server);
    registerGetConfigOauthSubscriptions(server);
    registerPostConfigOauthSubscriptions(server);
    registerGetConfigOauthApp(server);
    registerPostConfigOauthDelete(server, args);
    registerPostConfigOauthAppAddAccount(server, args);
    registerPostConfigOauthVerify(server);
    registerSecretExpiryRoutes(server);
    registerPostConfigOauthScopesPreview(server, { clouds: AZURE_CLOUDS.map(entry => entry.id) });
    pubSubForm.registerGetConfigOauthPubSubApps(server);
    registerGetConfigOauthNew(server);
    registerPostConfigOauthNew(server, args);
    registerGetConfigOauthEdit(server);
    registerPostConfigOauthEdit(server, args);
}

module.exports = init;
