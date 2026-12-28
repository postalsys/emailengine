'use strict';

const Joi = require('joi');
const Boom = require('@hapi/boom');
const { failAction } = require('../tools');
const { oauth2Apps } = require('../oauth2-apps');
const { verifyOAuth2App } = require('../oauth/verify-app');
const {
    oauthCreateSchema,
    lastErrorSchema,
    pubSubErrorSchema,
    clientSecretExpiresAtSchema,
    googleProjectIdSchema,
    googleWorkspaceAccountsSchema,
    googleTopicNameSchema,
    googleSubscriptionNameSchema,
    apiResponses,
    ENUM_DESCRIPTIONS,
    apiBoolean,
    formBoolean,
    listQuerySchema
} = require('../schemas');
const { handleError, throwNotFound, flattenOAuthAppMeta, assertNoAttachedIdentity, MASKED } = require('./route-helpers');
const { ENCRYPTED_APP_KEYS, MCP_MAX_PAGE_SIZE } = require('../consts');
const { IMPACT } = require('./operation-impact');
const { deprecated } = require('../deprecations');
const { pimAppFields } = require('../pim/account-fields');

// Stored fields that are returned on OAuth2 application objects in addition to the basic fields
const oauth2AppExtraFields = {
    extraScopes: Joi.array()
        .items(Joi.string().example('https://graph.microsoft.com/.default').label('ExtraScopeEntry'))
        .description('Additional OAuth2 scopes requested for this app')
        .label('AppExtraScopes'),
    skipScopes: Joi.array()
        .items(Joi.string().example('SMTP.Send').label('SkipScopeEntry'))
        .description('OAuth2 scopes excluded from the defaults for this app')
        .label('AppSkipScopes'),
    baseScopes: oauthCreateSchema.baseScopes
        .description('OAuth2 base scopes for this app')
        .meta({ enumDescriptions: ENUM_DESCRIPTIONS.appBaseScopes })
        .label('AppBaseScopes'),
    pubSubApp: oauthCreateSchema.pubSubApp.description('Cloud Pub/Sub app ID used for Gmail change notifications').label('AppPubSubApp'),
    authMethod: Joi.string()
        .example('serviceKey')
        .description('Authentication method for Gmail service accounts: serviceKey, externalAccount or metadataServer'),
    cloud: Joi.string().example('global').description('Azure cloud type for Outlook OAuth2 applications'),
    tenant: Joi.string()
        .example('f8cdef31-a31e-4b4a-93e4-5f571e91255a')
        .description('Deprecated and unused directory tenant value. Use the authority field instead'),
    externalAccount: Joi.string().example('******').description('External account identifier for 2-legged OAuth2 applications. Actual value is not revealed.'),
    accessToken: Joi.string().example('******').description('Access token for app-based authentication. Actual value is not revealed.'),
    pubSubTopic: Joi.string().example('projects/project-name/topics/ee-pub-12345').description('Cloud Pub/Sub topic name for Gmail change notifications'),
    pubSubSubscription: Joi.string()
        .example('projects/project-name/subscriptions/ee-sub-12345')
        .description('Cloud Pub/Sub subscription name for Gmail change notifications'),
    pubSubIamPolicy: Joi.boolean().example(true).description('Whether the IAM policy for the Cloud Pub/Sub topic has been set up'),
    clientSecretExpiresAt: Joi.date()
        .iso()
        .allow(null)
        .example('2027-06-30T00:00:00.000Z')
        .description('The client secret expiry entered by hand (Microsoft apps), used only while EmailEngine cannot read the date itself')
        .label('AppClientSecretExpiresAt'),
    secretExpiry: Joi.object({
        expiresAt: Joi.date()
            .iso()
            .allow(null)
            .example('2028-12-12T11:08:13.000Z')
            .description('When the client secret expires, or null when that is not known')
            .label('SecretExpiresAt'),
        daysLeft: Joi.number().integer().allow(null).example(42).description('Whole days left, rounded up; 0 once expired').label('SecretDaysLeft'),
        level: Joi.string()
            .valid('ok', 'warning', 'danger', 'expired')
            .allow(null)
            .example('ok')
            .description('ok, warning (30 days or fewer left), danger (7 days or fewer), expired; null when the date is not known')
            .label('SecretExpiryLevel'),
        source: Joi.string()
            .valid('graph', 'manual')
            .allow(null)
            .example('graph')
            .description('Where the date comes from: read from Microsoft Entra (graph) or entered by hand (manual)')
            .label('SecretExpirySource'),
        status: Joi.string()
            .valid('ok', 'notListed', 'unavailable', 'unchecked')
            .example('ok')
            .description(
                'Outcome of the last check against Microsoft Entra: ok, notListed (the app lists its secrets but not the one EmailEngine holds), unavailable (the check could not read them, see reason) or unchecked'
            )
            .label('SecretExpiryStatus'),
        reason: Joi.string()
            .valid('tenantUnknown', 'conditionalAccess', 'secretRejected', 'forbidden', 'network', 'failed')
            .allow(null)
            .example('conditionalAccess')
            .description('Why the last check could not read the date')
            .label('SecretExpiryReason'),
        reasonMessage: Joi.string()
            .allow(null)
            .example('A Conditional Access policy blocked the token request EmailEngine makes to read the date.')
            .description('The reason as a sentence')
            .label('SecretExpiryReasonMessage'),
        checkedAt: Joi.date().iso().allow(null).example('2026-12-13T10:20:00.000Z').description('When Microsoft Entra was last asked').label('SecretCheckedAt'),
        matched: Joi.string()
            .valid('hint', 'earliest')
            .example('hint')
            .description("How the secret was told apart from the app's other secrets: by its hint, or as the earliest to expire when Entra listed no hints")
            .label('SecretExpiryMatch')
    })
        .description('Client secret expiry of a Microsoft OAuth2 app (outlook and outlookService providers only)')
        .label('OAuth2SecretExpiry'),
    ...pimAppFields
};

function registerListOAuth2Apps(server, ctx) {
    const { CORS_CONFIG, OAuth2ProviderSchema } = ctx;

    server.route({
        method: 'GET',
        path: '/v1/oauth2',

        async handler(request) {
            try {
                let response = await oauth2Apps.list(request.query.page, request.query.pageSize, { query: request.query.query });

                for (let app of response.apps) {
                    for (let secretKey of ENCRYPTED_APP_KEYS) {
                        if (app[secretKey]) {
                            app[secretKey] = MASKED;
                        }
                    }

                    if (app.extraScopes && !app.extraScopes.length) {
                        delete app.extraScopes;
                    }

                    if (app.app) {
                        delete app.app;
                    }

                    flattenOAuthAppMeta(app);
                }

                return response;
            } catch (err) {
                handleError(request, err);
            }
        },

        options: {
            description: 'List OAuth2 applications',
            notes: 'Lists the stored OAuth2 applications, one page at a time. Client secrets and keys are not included.',
            tags: ['api', 'OAuth2 Applications'],

            plugins: {
                mcp: {
                    name: 'list_oauth2_apps',
                    title: 'List OAuth2 applications',
                    description:
                        'List the OAuth2 applications (Gmail, Outlook and other providers) that accounts can sign in through, paged. Client secrets are masked.',
                    bounds: { pageSize: MCP_MAX_PAGE_SIZE }
                },
                openapi: {
                    responses: apiResponses('Returns a page of OAuth2 applications.', 400, 401, 403, 429, 500)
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

                query: Joi.object({
                    page: Joi.number()
                        .integer()
                        .min(0)
                        .max(1024 * 1024)
                        .default(0)
                        .example(0)
                        .description('Page number (zero indexed, so use 0 for first page)')
                        .label('PageNumber'),
                    pageSize: Joi.number().integer().min(1).max(1000).default(20).example(20).description('How many entries per page').label('PageSize'),
                    query: listQuerySchema('ID, name, description, client ID, service account or Pub/Sub names', 'OAuth2AppsListQuery')
                }).label('OAuth2AppsFilter')
            },

            response: {
                schema: Joi.object({
                    total: Joi.number().integer().example(120).description('How many matching entries').label('TotalNumber'),
                    page: Joi.number().integer().example(0).description('Current page (0-based index)').label('PageNumber'),
                    pages: Joi.number().integer().example(24).description('Total page count').label('PagesNumber'),

                    apps: Joi.array()
                        .items(
                            Joi.object({
                                id: Joi.string().max(256).required().example('AAABhaBPHscAAAAH').description('OAuth2 application ID'),
                                name: Joi.string().max(256).example('My OAuth2 App').description('Display name for the app'),
                                description: Joi.string().empty('').trim().max(1024).example('App description').description('OAuth2 application description'),
                                title: Joi.string().empty('').trim().max(256).example('App title').description('Title for the application button'),
                                provider: OAuth2ProviderSchema,
                                enabled: formBoolean().example(true).description('Is the application enabled').label('AppEnabled'),
                                created: Joi.date().iso().example('2021-02-17T13:43:18.860Z').description('The time this entry was added'),
                                updated: Joi.date().iso().example('2021-02-17T13:43:18.860Z').description('The time this entry was updated'),
                                includeInListing: formBoolean().example(true).description('Is the application listed in the hosted authentication form'),

                                clientId: Joi.string()
                                    .example('4f05f488-d858-4f2c-bd12-1039062612fe')
                                    .description('Client or Application ID for 3-legged OAuth2 applications')
                                    .label('OAuth2AppListClientId'),
                                clientSecret: Joi.string()
                                    .example('******')
                                    .description('Client secret for 3-legged OAuth2 applications. Actual value is not revealed.'),
                                authority: Joi.string().example('common').description('Authorization tenant value for Outlook OAuth2 applications'),
                                redirectUrl: Joi.string()
                                    .uri({
                                        scheme: ['http', 'https'],
                                        allowRelative: false
                                    })
                                    .example('https://myservice.com/oauth')
                                    .description('Redirect URL for 3-legged OAuth2 applications')
                                    .label('OAuth2AppListRedirectUrl'),

                                serviceClient: Joi.string()
                                    .example('9103965568215821627203')
                                    .description('Service client ID for 2-legged OAuth2 applications')
                                    .label('OAuth2AppListServiceClient'),

                                googleProjectId: googleProjectIdSchema,
                                googleWorkspaceAccounts: googleWorkspaceAccountsSchema,
                                googleTopicName: googleTopicNameSchema,
                                googleSubscriptionName: googleSubscriptionNameSchema,

                                serviceClientEmail: Joi.string()
                                    .email()
                                    .example('name@project-123.iam.gserviceaccount.com')
                                    .description('Service Client Email for 2-legged OAuth2 applications'),

                                serviceKey: Joi.string()
                                    .example('******')
                                    .description('PEM formatted service secret for 2-legged OAuth2 applications. Actual value is not revealed.'),

                                ...oauth2AppExtraFields,

                                lastError: lastErrorSchema.allow(null),
                                pubSubError: pubSubErrorSchema.allow(null)
                            }).label('OAuth2ResponseItem')
                        )
                        .label('OAuth2Entries')
                }).label('OAuth2FilterResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerGetOAuth2App(server, ctx) {
    const { CORS_CONFIG, OAuth2ProviderSchema } = ctx;

    server.route({
        method: 'GET',
        path: '/v1/oauth2/{app}',

        async handler(request) {
            try {
                let app = await oauth2Apps.get(request.params.app);
                if (!app) {
                    throwNotFound();
                }

                // remove secrets
                for (let secretKey of ENCRYPTED_APP_KEYS) {
                    if (app[secretKey]) {
                        app[secretKey] = MASKED;
                    }
                }

                if (app.extraScopes && !app.extraScopes.length) {
                    delete app.extraScopes;
                }

                if (app.app) {
                    delete app.app;
                }

                if ('pubSubIamPolicy' in app) {
                    // stored as the granted binding, reported as whether there is one
                    app.pubSubIamPolicy = !!app.pubSubIamPolicy;
                }

                flattenOAuthAppMeta(app);

                return app;
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Get application info',
            notes: 'Returns stored information about an OAuth2 application. Secrets are not included.',
            tags: ['api', 'OAuth2 Applications'],

            plugins: {
                mcp: {
                    name: 'get_oauth2_app',
                    title: 'Get OAuth2 application',
                    description: 'Get one OAuth2 application: its provider, client id, scopes, redirect URL and Pub/Sub settings. Client secrets are masked.'
                },
                openapi: {
                    responses: apiResponses('Returns the OAuth2 application. Client secrets are masked.', 400, 401, 403, 404, 429, 500)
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

                params: Joi.object({
                    app: Joi.string().max(256).required().example('AAABhaBPHscAAAAH').description('OAuth2 application ID')
                })
            },

            response: {
                schema: Joi.object({
                    id: Joi.string().max(256).required().example('AAABhaBPHscAAAAH').description('OAuth2 application ID'),
                    name: Joi.string().max(256).example('My OAuth2 App').description('Display name for the app'),
                    description: Joi.string().empty('').trim().max(1024).example('App description').description('OAuth2 application description'),
                    title: Joi.string().empty('').trim().max(256).example('App title').description('Title for the application button'),
                    provider: OAuth2ProviderSchema,
                    enabled: formBoolean().example(true).description('Is the application enabled').label('AppEnabled'),
                    created: Joi.date().iso().example('2021-02-17T13:43:18.860Z').description('The time this entry was added'),
                    updated: Joi.date().iso().example('2021-02-17T13:43:18.860Z').description('The time this entry was updated'),
                    includeInListing: formBoolean().example(true).description('Is the application listed in the hosted authentication form'),

                    clientId: Joi.string()
                        .example('4f05f488-d858-4f2c-bd12-1039062612fe')
                        .description('Client or Application ID for 3-legged OAuth2 applications')
                        .label('OAuth2AppGetClientId'),
                    clientSecret: Joi.string().example('******').description('Client secret for 3-legged OAuth2 applications. Actual value is not revealed.'),
                    authority: Joi.string().example('common').description('Authorization tenant value for Outlook OAuth2 applications'),
                    redirectUrl: Joi.string()
                        .uri({
                            scheme: ['http', 'https'],
                            allowRelative: false
                        })
                        .example('https://myservice.com/oauth')
                        .description('Redirect URL for 3-legged OAuth2 applications')
                        .label('OAuth2AppGetRedirectUrl'),

                    googleProjectId: googleProjectIdSchema,
                    googleWorkspaceAccounts: googleWorkspaceAccountsSchema,
                    googleTopicName: googleTopicNameSchema,
                    googleSubscriptionName: googleSubscriptionNameSchema,

                    serviceClientEmail: Joi.string()
                        .email()
                        .example('name@project-123.iam.gserviceaccount.com')
                        .description('Service Client Email for 2-legged OAuth2 applications'),

                    serviceClient: Joi.string()
                        .example('9103965568215821627203')
                        .description('Service client ID for 2-legged OAuth2 applications')
                        .label('OAuth2AppGetServiceClient'),

                    serviceKey: Joi.string()
                        .example('******')
                        .description('PEM formatted service secret for 2-legged OAuth2 applications. Actual value is not revealed.'),

                    accounts: Joi.number().integer().example(12).description('The number of accounts registered with this application'),

                    ...oauth2AppExtraFields,

                    lastError: lastErrorSchema.allow(null),
                    pubSubError: pubSubErrorSchema.allow(null)
                }).label('ApplicationResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerCreateOAuth2App(server, ctx) {
    const { CORS_CONFIG, applyPubSubUpdates } = ctx;

    server.route({
        method: 'POST',
        path: '/v1/oauth2',

        async handler(request) {
            try {
                assertNoAttachedIdentity(request, request.payload.authMethod, 'create');
                let result = await oauth2Apps.create(request.payload);
                return await applyPubSubUpdates(result);
            } catch (err) {
                handleError(request, err);
            }
        },

        options: {
            description: 'Register OAuth2 application',
            notes: 'Registers a new OAuth2 application for a specific provider',
            tags: ['api', 'OAuth2 Applications'],

            plugins: {
                mcp: {
                    name: 'create_oauth2_app',
                    title: 'Create OAuth2 application',
                    description:
                        'Register an OAuth2 application that accounts can sign in through. Needs the provider and the client credentials created at that provider; a client secret or service key can be written but never read back. Confirm the redirect URL with the user: it is where the provider sends authorization codes and has to match what the provider has on file.'
                },
                openapi: {
                    responses: apiResponses('Returns the registered OAuth2 application.', 400, 401, 403, 429, 500)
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

                payload: Joi.object(oauthCreateSchema).tailor('api').label('CreateOAuth2App')
            },

            response: {
                schema: Joi.object({
                    id: Joi.string().max(256).required().example('AAABhaBPHscAAAAH').description('OAuth2 application ID'),
                    created: apiBoolean().default(true).description('Was the app created')
                }).label('CreateAppResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerUpdateOAuth2App(server, ctx) {
    const { CORS_CONFIG, applyPubSubUpdates } = ctx;

    server.route({
        method: 'PUT',
        path: '/v1/oauth2/{app}',

        async handler(request) {
            try {
                // The getters return every stored secret as the mask, and the mask is a perfectly
                // valid string for these fields, so a read-modify-write client used to replace the
                // real secret with "******" and break every account on the app
                const echoed = ENCRYPTED_APP_KEYS.filter(key => request.payload[key] === MASKED);
                if (echoed.length) {
                    throw Boom.badRequest(
                        `The value for ${echoed.map(key => `"${key}"`).join(', ')} is the masked placeholder "${MASKED}" instead of a secret. Send the real value, or leave the field out to keep the stored one`
                    );
                }

                let storedApp = await oauth2Apps.get(request.params.app);
                assertNoAttachedIdentity(request, storedApp && storedApp.authMethod, 'modify');

                let result = await oauth2Apps.update(request.params.app, request.payload);
                return await applyPubSubUpdates(result);
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Update OAuth2 application',
            notes: `Updates OAuth2 application information. Stored secrets (${ENCRYPTED_APP_KEYS.map(key => `\`${key}\``).join(', ')}) read back as "${MASKED}". A masked value is not the stored one - leave the field out of an update to keep the secret; sending the placeholder back is refused with 400.`,
            tags: ['api', 'OAuth2 Applications'],

            plugins: {
                mcp: {
                    name: 'update_oauth2_app',
                    title: 'Update OAuth2 application',
                    description:
                        'Update an OAuth2 application. Send only the fields to change; a client secret can be replaced but not read back. Changing the redirect URL moves where the provider sends authorization codes, so confirm that with the user.'
                },
                openapi: {
                    responses: apiResponses('Returns the updated OAuth2 application.', 400, 401, 403, 404, 429, 500)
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

                params: Joi.object({
                    app: Joi.string().max(256).required().example('AAABhaBPHscAAAAH').description('OAuth2 application ID')
                }),

                payload: Joi.object({
                    name: Joi.string().trim().empty('').max(256).example('My Gmail App').description('Application name'),
                    description: Joi.string().trim().allow('').max(1024).example('My cool app').description('Application description'),
                    title: Joi.string().allow('').trim().max(256).example('App title').description('Title for the application button'),

                    enabled: formBoolean().example(true).description('Enable this app'),

                    clientId: Joi.string()
                        .trim()
                        .allow('', null, false)
                        .max(256)
                        .example('52422112755-3uov8bjwlrullq122rdm6l8ui25ho7qf.apps.googleusercontent.com')
                        .description('Client or Application ID for 3-legged OAuth2 applications')
                        .label('UpdateOAuth2ClientId'),

                    clientSecret: Joi.string()
                        .trim()
                        .empty('')
                        .max(256)
                        .example('example-client-secret')
                        .description('Client secret for 3-legged OAuth2 applications'),

                    clientSecretExpiresAt: clientSecretExpiresAtSchema,

                    pubSubApp: Joi.string()
                        .empty('')
                        .base64({ paddingRequired: false, urlSafe: true })
                        .max(512)
                        .example('AAAAAQAACnA')
                        .description('Cloud Pub/Sub app for Gmail API webhooks')
                        .label('UpdatePubSubAppId'),

                    extraScopes: Joi.array()
                        .items(Joi.string().trim().max(255).example('User.Read').label('UpdateExtraScopeEntry'))
                        .description('OAuth2 Extra Scopes')
                        .label('UpdateOAuth2ExtraScopes'),

                    skipScopes: Joi.array()
                        .items(Joi.string().trim().max(255).example('SMTP.Send').label('UpdateSkipScopeEntry'))
                        .description('OAuth2 scopes to skip from the base set')
                        .label('UpdateOAuth2SkipScopes'),

                    ...pimAppFields,

                    serviceClient: Joi.string()
                        .trim()
                        .allow('', null, false)
                        .max(256)
                        .example('7103296518315821565203')
                        .description('Service client ID for 2-legged OAuth2 applications')
                        .label('UpdateServiceClient'),

                    googleProjectId: googleProjectIdSchema,
                    googleWorkspaceAccounts: googleWorkspaceAccountsSchema,
                    googleTopicName: googleTopicNameSchema,
                    googleSubscriptionName: googleSubscriptionNameSchema,

                    serviceClientEmail: Joi.string()
                        .email()
                        .example('name@project-123.iam.gserviceaccount.com')
                        .description('Service Client Email for 2-legged OAuth2 applications'),

                    serviceKey: Joi.string()
                        .trim()
                        .empty('')
                        .max(100 * 1024)
                        .example('-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgk...')
                        .description('PEM formatted service secret for 2-legged OAuth2 applications'),

                    authority: Joi.string()
                        .trim()
                        .empty('')
                        .max(1024)
                        .example('common')
                        .description('Authorization tenant value for Outlook OAuth2 applications')
                        .label('SupportedAccountTypes'),

                    cloud: Joi.string()
                        .trim()
                        .empty('')
                        .valid('global', 'gcc-high', 'dod', 'china')
                        .example('global')
                        .description('Azure cloud type for Outlook OAuth2 applications')
                        .meta({ enumDescriptions: ENUM_DESCRIPTIONS.azureCloud })
                        .label('AzureCloud'),

                    // The admin form's way of naming a directory tenant (authority 'tenant' plus this
                    // value). Over the API the tenant ID goes into authority itself
                    tenant: deprecated(Joi.string().trim().empty('').max(1024).example('f8cdef31-a31e-4b4a-93e4-5f571e91255a'), 'tenant').label(
                        'Directorytenant'
                    ),

                    redirectUrl: Joi.string()
                        .allow('', null, false)
                        .uri({ scheme: ['http', 'https'], allowRelative: false })
                        .example('https://myservice.com/oauth')
                        .description('Redirect URL for 3-legged OAuth2 applications')
                        .label('UpdateOAuth2RedirectUrl')
                }).label('UpdateOAuthApp')
            },

            response: {
                schema: Joi.object({
                    id: Joi.string().max(256).required().example('example').description('OAuth2 app ID'),
                    updated: Joi.boolean().example(true).description('Was the application updated')
                }).label('UpdateOAuthAppResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerDeleteOAuth2App(server, ctx) {
    const { call, CORS_CONFIG } = ctx;

    server.route({
        method: 'DELETE',
        path: '/v1/oauth2/{app}',

        async handler(request) {
            try {
                let result = await oauth2Apps.del(request.params.app);

                try {
                    await call({ cmd: 'googlePubSubRemove', app: request.params.app });
                } catch (err) {
                    request.logger.error({ msg: 'Failed to notify workers about OAuth2 app deletion', err, app: request.params.app });
                }

                return result;
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Remove OAuth2 application',
            notes: 'Deletes a stored OAuth2 application. Accounts that authenticate through it can no longer connect.',
            tags: ['api', 'OAuth2 Applications'],

            plugins: {
                mcp: {
                    name: 'delete_oauth2_app',
                    title: 'Delete OAuth2 application',
                    description:
                        'Remove an OAuth2 application. Accounts that signed in through it can no longer refresh their access tokens and stop syncing. Confirm with the user before calling this.'
                },
                openapi: {
                    'x-ee-impact': IMPACT.DESTRUCTIVE,
                    responses: apiResponses('Returns a deletion marker.', 400, 401, 403, 404, 429, 500)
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

                params: Joi.object({
                    app: Joi.string().max(256).required().example('AAABhaBPHscAAAAH').description('OAuth2 application ID')
                }).label('DeleteAppRequest')
            },

            response: {
                schema: Joi.object({
                    id: Joi.string().max(256).required().example('AAABhaBPHscAAAAH').description('OAuth2 application ID'),
                    deleted: apiBoolean().default(true).description('Was the OAuth2 application deleted'),
                    accounts: Joi.number().integer().example(12).description('The number of accounts registered with this application')
                }).label('DeleteAppRequestResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerVerifyOAuth2App(server, ctx) {
    const { CORS_CONFIG } = ctx;

    server.route({
        method: 'POST',
        path: '/v1/oauth2/{app}/verify',

        async handler(request) {
            try {
                return await verifyOAuth2App(request.params.app, {
                    account: request.payload.account,
                    testConnection: request.payload.testConnection
                });
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Verify OAuth2 application setup',
            notes: 'Runs the provider authentication chain step by step and reports which steps pass or fail, with hints for fixing failures. For service-account apps an optional mailbox address enables the delegation and live mailbox checks.',
            tags: ['api', 'OAuth2 Applications'],

            plugins: {
                mcp: {
                    name: 'verify_oauth2_app',
                    title: 'Verify OAuth2 application',
                    description:
                        'Check an OAuth2 application against its provider: the credentials, the Pub/Sub setup where it has one, and optionally the connection of one account that uses it.',
                    openWorld: true
                },
                openapi: {
                    'x-ee-impact': IMPACT.READONLY,
                    responses: apiResponses('Returns the outcome of the credential check against the provider.', 400, 401, 403, 404, 429, 500)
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

                params: Joi.object({
                    app: Joi.string().max(256).required().example('AAABhaBPHscAAAAH').description('OAuth2 application ID')
                }),

                payload: Joi.object({
                    account: Joi.string()
                        .trim()
                        .empty('')
                        .max(256)
                        .example('user@example.com')
                        .description('Mailbox address used to verify domain-wide delegation and live mailbox access'),
                    testConnection: formBoolean().default(true).description('Perform the live IMAP/API connection step when an access token is obtained')
                }).label('VerifyOAuth2AppRequest')
            },

            response: {
                schema: Joi.object({
                    app: Joi.string().max(256).required().example('AAABhaBPHscAAAAH').description('OAuth2 application ID'),
                    provider: Joi.string().example('gmailService').description('Provider type'),
                    authMethod: Joi.string().allow(null).example('externalAccount').description('Authentication method for service-account apps'),
                    account: Joi.string().allow(null).example('user@example.com').description('Mailbox used for the delegation/mailbox checks'),
                    ok: Joi.boolean().example(true).description('True when no verification step failed'),
                    steps: Joi.array()
                        .items(
                            Joi.object({
                                id: Joi.string().example('signJwt').description('Step identifier'),
                                label: Joi.string().example('Sign assertion (signJwt)').description('Human readable step name'),
                                status: Joi.string().valid('ok', 'fail', 'skip').example('ok').description('Step outcome').label('OAuth2VerifyStepStatus'),
                                message: Joi.string().allow(null).example('Assertion signed via IAM signJwt').description('Outcome detail'),
                                hint: Joi.string()
                                    .example('Grant roles/iam.serviceAccountTokenCreator to the workload principal')
                                    .description('How to fix a failed step')
                            }).label('OAuth2VerifyStep')
                        )
                        .label('OAuth2VerifySteps')
                }).label('VerifyOAuth2AppResponse'),
                failAction: 'log'
            }
        }
    });
}

async function init(args) {
    const { server, call, CORS_CONFIG, OAuth2ProviderSchema } = args;

    // Notify the worker when an app create/update changed Pub/Sub resources, and strip the
    // internal marker from the API response
    let applyPubSubUpdates = async result => {
        if (result && result.pubsubUpdates) {
            if (Object.keys(result.pubsubUpdates).length > 0) {
                await call({ cmd: 'googlePubSub', app: result.id });
            }
            delete result.pubsubUpdates;
        }
        return result;
    };

    const ctx = { call, CORS_CONFIG, OAuth2ProviderSchema, applyPubSubUpdates };

    registerListOAuth2Apps(server, ctx);
    registerGetOAuth2App(server, ctx);
    registerCreateOAuth2App(server, ctx);
    registerUpdateOAuth2App(server, ctx);
    registerDeleteOAuth2App(server, ctx);
    registerVerifyOAuth2App(server, ctx);
}

module.exports = init;
