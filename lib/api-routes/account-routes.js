'use strict';

const crypto = require('crypto');
const { redis } = require('../db');
const { Account, accountExists, authFailureDisabledAt, isImapDisabled, isOperatorDisabled, TLS_SECRETS } = require('../account');
const { formatGmailWatch } = require('../account/account-state');
const { pimAccountFields, pimAccountInfo, pimAccountMcpOmit, pimDiscoveryFields } = require('../pim/account-fields');
const getSecret = require('../get-secret');
const { oauth2Apps, SERVICE_ACCOUNT_PROVIDERS } = require('../oauth2-apps');
const settings = require('../settings');
const { autodetectImapSettings } = require('../autodetect-imap-settings');
const Boom = require('@hapi/boom');
const Joi = require('joi');
const { failAction, getSignedFormData, getLogs, verifyAccountInfo } = require('../tools');
const {
    handleError,
    maskSecrets,
    assertNoNetworkOverride,
    assertNoIdentityRetarget,
    isRestrictedCredential,
    isBoundCredential,
    MASKED,
    MASK_NOTE
} = require('./route-helpers');

const {
    settingsSchema,
    accountSchemas,
    accountIdSchema,
    accountCountersSchema,
    accountPathSchema,
    lastErrorSchema,
    imapSchema,
    imapUpdateSchema,
    smtpSchema,
    smtpUpdateSchema,
    oauth2Schema,
    oauth2UpdateSchema,
    defaultAccountTypeSchema,
    shortMailboxesSchema,
    ACCOUNT_DISPLAY_STATES,
    accountListingSchemas,
    apiResponses,
    ENUM_DESCRIPTIONS,
    apiBoolean,
    mailboxAddressSchema,
    accountProxySchema,
    verifyResultSchema,
    accountRevocationSchema,
    webhookErrorSchema
} = require('../schemas');

const { REDIS_PREFIX, MAX_FORM_TTL, NONCE_BYTES, MCP_MAX_PAGE_SIZE, OUTLOOK_SYNC_MAX_LOOKBACK } = require('../consts');
const BEHAVIOR = require('./behavior-notes');
const { IMPACT } = require('./operation-impact');
const { FIELD_USAGE } = require('../field-usage');

// OAuth2 scope list stored on the account (accountData.oauth2.scope). Reused with a per-route
// description/label where the same value is exposed under a different field name
const accountOauth2ScopesSchema = Joi.array()
    .items(Joi.string().example('https://mail.google.com/').label('AccountScopeEntry'))
    .description('OAuth2 scopes granted for this account')
    .label('AccountOauth2Scopes');

// The answer autodiscovery gives, shared by GET and POST /v1/autoconfig. One definition rather than
// two identical inline copies: the OpenAPI converter collapses structurally identical labelled
// schemas into a single component, so the two routes publish one `DiscoveredEmailSettings` type.
// One discovered server block. The IMAP and SMTP halves carry the same fields and differ only in
// their examples and their (historically inconsistent) label, so they are built rather than written
// out twice - the same reason verifyResultSchema above is a factory.
const discoveredServerSchema = (proto, label, hostExample, portExample) =>
    Joi.object({
        auth: Joi.object({
            user: Joi.string().max(256).example('myuser@gmail.com').description('Account username')
        }).label('DetectedAuthenticationInfo'),

        host: Joi.string().hostname().example(hostExample).description('Hostname to connect to'),
        port: Joi.number()
            .integer()
            .min(1)
            .max(64 * 1024)
            .example(portExample)
            .description('Service port number'),
        secure: Joi.boolean().default(false).example(true).description(`Should connection use TLS. Usually true for port ${portExample}`)
    })
        .allow(false)
        .description(`Discovered ${proto} settings. False if ${proto} settings were not found`)
        .label(label);

const discoveredEmailSettingsSchema = Joi.object({
    imap: discoveredServerSchema('IMAP', 'ResolvedServerSettings', 'imap.gmail.com', 993),
    smtp: discoveredServerSchema('SMTP', 'DiscoveredServerSettings', 'smtp.gmail.com', 465),
    appPassword: Joi.object({
        required: Joi.boolean()
            .example(true)
            .description(
                'True if the provider does not accept the regular account password for IMAP and SMTP. False if only some of its accounts need an app password, for example the ones with two-step verification turned on'
            ),
        provider: Joi.string().example('Gmail').description('Provider name'),
        credential: Joi.string()
            .example('Secure mail key')
            .description("The provider's own name for the password to use, in the provider's language. Set only if it is not called an app password"),
        warning: Joi.string()
            .example('To connect Proton Mail with IMAP, you need Proton Mail Bridge and a paid plan.')
            .description('Set if a password the user could create would not work either, explains why'),
        instructions: Joi.string()
            .example('https://support.google.com/accounts/answer/185833')
            .description("URL of the provider's instructions for setting up the password")
    })
        .unknown()
        .description('App password requirements for the provider, if known')
        .label('DiscoveredAppPasswordInfo'),
    provider: Joi.string()
        .valid('gmail', 'outlook')
        .example('outlook')
        .description(
            'OAuth2 provider the mailbox signs in with, when the address or its domain identifies one: `gmail` for Gmail and Google Workspace, `outlook` for Outlook.com and Microsoft 365. Matches the `provider` of an OAuth2 application (see `GET /v1/oauth2`), so a setup flow can offer that sign-in instead of asking for a password. Absent when unknown.'
        )
        .label('DiscoveredOAuth2Provider'),
    ...pimDiscoveryFields,
    _source: Joi.string().example('srv').description('Source for the detected info')
}).label('DiscoveredEmailSettings');

// Address to discover settings for. Same field on the GET query and the POST payload.
const autodiscoverEmailSchema = Joi.string()
    .email()
    .required()
    .example('sender@example.com')
    .description('Email address to discover email settings for')
    .label('EmailAddress');

// Shared by both autoconfig routes, which answer the same question and publish the same contract -
// including the empty result, which is the normal answer for an address whose domain describes no
// mail server anywhere. Credentials are optional and only ever reach an autodiscovery endpoint that
// refuses to answer anonymously (lib/autodetect-imap-settings.js).
const runAutoconfig = async (request, email, credentials) => {
    try {
        return await autodetectImapSettings(email, request.app.gt, credentials);
    } catch (err) {
        // autodiscovery fails routinely for unknown domains and the handler answers with a
        // regular "not found" response, so this is not an operator-visible failure
        request.logger.debug({ msg: 'API request failed', err });
        if (Boom.isBoom(err)) {
            throw err;
        }
        return { imap: false, smtp: false, _source: 'unknown' };
    }
};

const AUTOCONFIG_RESPONSES = apiResponses(
    'Returns the discovered IMAP and SMTP settings for the address, or empty values when nothing could be resolved.',
    400,
    401,
    403,
    429,
    500
);

/**
 * Validates that delegation fields are only used with OAuth2 accounts.
 */
function validateDelegationFields(payload) {
    const auth = payload.oauth2?.auth;
    const hasDelegation = auth?.delegatedUser || auth?.delegatedAccount;
    if (hasDelegation && !payload.oauth2?.provider) {
        throw Boom.badRequest('Delegation fields (delegatedUser, delegatedAccount) require oauth2.provider to be set');
    }
}

// The client key is masked in GET /v1/account/{account}. Written back it would replace the key
function assertNoMaskedKeys(payload) {
    for (const type of ['imap', 'smtp']) {
        for (const key of TLS_SECRETS) {
            if (payload?.[type]?.tls?.[key] === MASKED) {
                throw Boom.badRequest(
                    `${type}.tls.${key} holds the mask of a stored value. Leave the field out of a partial update to keep it, or send the value`
                );
            }
        }
    }
}

function registerCreateAccount(server, args) {
    const { call, oauth2Schema: oauth2SchemaArg, imapSchema: imapSchemaArg, smtpSchema: smtpSchemaArg, CORS_CONFIG } = args;

    // POST /v1/account - Create account
    server.route({
        method: 'POST',
        path: '/v1/account',

        async handler(request) {
            let accountObject = new Account({
                redis,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout']
            });

            try {
                // A narrowed provisioning token may add an account, but not route its connection
                // through a host of its own choosing - the same rule the submit routes apply
                assertNoNetworkOverride(request);
                assertNoMaskedKeys(request.payload);

                if (request.payload.oauth2 && request.payload.oauth2.authorize) {
                    // redirect to OAuth2 consent screen

                    const oAuth2Client = await oauth2Apps.getClient(request.payload.oauth2.provider);

                    // Service providers use client_credentials - no interactive authorization
                    if (SERVICE_ACCOUNT_PROVIDERS.has(oAuth2Client.provider)) {
                        throw Boom.badRequest('Application-only OAuth providers do not support interactive authorization');
                    }

                    const nonce = crypto.randomBytes(NONCE_BYTES).toString('base64url');

                    const accountData = request.payload;

                    if (accountData.oauth2.redirectUrl) {
                        accountData._meta = {
                            redirectUrl: accountData.oauth2.redirectUrl
                        };
                        delete accountData.oauth2.redirectUrl;
                    }

                    delete accountData.oauth2.authorize; // do not store this property
                    // store account data
                    await redis
                        .multi()
                        .set(`${REDIS_PREFIX}account:add:${nonce}`, JSON.stringify(accountData))
                        .expire(`${REDIS_PREFIX}account:add:${nonce}`, Math.floor(MAX_FORM_TTL / 1000))
                        .exec();

                    // Generate the url that will be used for the consent dialog.
                    let authorizeUrl;
                    switch (oAuth2Client.provider) {
                        case 'gmail': {
                            let requestData = {
                                state: `account:add:${nonce}`
                            };

                            if (accountData.email) {
                                requestData.email = accountData.email;
                            }

                            authorizeUrl = oAuth2Client.generateAuthUrl(requestData);

                            break;
                        }

                        case 'outlook':
                        case 'mailRu':
                            authorizeUrl = oAuth2Client.generateAuthUrl({
                                state: `account:add:${nonce}`
                            });
                            break;

                        default: {
                            let error = Boom.boomify(new Error('Unknown OAuth provider'), { statusCode: 400 });
                            throw error;
                        }
                    }

                    return {
                        redirect: authorizeUrl
                    };
                }

                // Validate delegation fields are only used with OAuth2 provider
                validateDelegationFields(request.payload);

                // A narrowed provisioning token may register accounts, but not one that borrows
                // another account's stored credential. Naming the mailbox of a new account on an
                // application-credentials app is what registering one is, so unlike the update
                // route this one does not ask which app the account is on
                await assertNoIdentityRetarget(request);

                let result = await accountObject.create(request.payload);
                return result;
            } catch (err) {
                handleError(request, err);
            }
        },

        options: {
            description: 'Register new account',
            notes: ['Registers new IMAP account to be synced', BEHAVIOR.CREDENTIALS_VERIFIED_LATER],
            tags: ['api', 'Account'],

            plugins: {
                mcp: {
                    name: 'create_account',
                    title: 'Create account',
                    description:
                        'Register an email account. For an OAuth2 provider set oauth2.provider to the application id (from list_oauth2_apps) and oauth2.authorize to true: the response carries a redirect URL for the user to open and sign in, and no credentials are needed. For IMAP set imap and smtp with the host, port and auth the user supplied (autodiscover_settings finds the servers). Prefer create_account_setup_link when the user can open a link themselves, so no password passes through this conversation.',
                    omit: ['proxy', 'smtpEhloName', 'webhooksCustomHeaders', 'copy', 'locale', 'tz', ...pimAccountMcpOmit]
                },
                openapi: {
                    'x-ee-behavior': [BEHAVIOR.CREDENTIALS_VERIFIED_LATER],
                    responses: apiResponses(
                        'Returns the registered account, including the generated account ID when one was not supplied.',
                        400,
                        401,
                        403,
                        404,
                        429,
                        500
                    )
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

                payload: Joi.object({
                    account: Joi.string()
                        .empty('')
                        .trim()
                        .max(256)
                        .allow(null)
                        .example('example')
                        .description('Account ID. If set to `null`, a unique ID will be generated automatically')
                        .meta({ usage: FIELD_USAGE.accountId })
                        .required(),

                    name: Joi.string().max(256).required().example('My Email Account').description('Display name for the account'),
                    email: Joi.string().empty('').email().example('user@example.com').description('Default email address of the account'),

                    expectedEmail: accountSchemas.expectedEmail,

                    path: accountPathSchema.example(['*']).label('AccountPath'),

                    subconnections: accountSchemas.subconnections,

                    webhooks: Joi.string()
                        .uri({
                            scheme: ['http', 'https'],
                            allowRelative: false
                        })
                        .allow('')
                        .example('https://myservice.com/imap/webhooks')
                        .description('Account-specific webhook URL'),

                    copy: Joi.boolean()
                        .allow(null)
                        .example(null)
                        .description('Copy submitted messages to Sent folder. Set to `null` to unset and use provider specific default.'),

                    logs: Joi.boolean().example(false).description('Store recent logs').default(false),

                    notifyFrom: accountSchemas.notifyFrom.default('now'),
                    syncFrom: accountSchemas.syncFrom,

                    proxy: accountProxySchema,
                    smtpEhloName: settingsSchema.smtpEhloName,

                    imapIndexer: accountSchemas.imapIndexer,

                    imap: Joi.object(imapSchemaArg)
                        .allow(false)
                        .description('IMAP configuration. Set to `false` when there is no IMAP access to configure.')
                        .label('ImapConfiguration'),

                    smtp: Joi.object(smtpSchemaArg)
                        .allow(false)
                        .description('SMTP configuration. Set to `false` when there is no SMTP access to configure.')
                        .label('SmtpConfiguration'),

                    oauth2: Joi.object(oauth2SchemaArg)
                        .allow(false)
                        .description('OAuth2 configuration. Set to `false` when the account does not authenticate with OAuth2.')
                        .label('OAuth2'),

                    webhooksCustomHeaders: settingsSchema.webhooksCustomHeaders.label('AccountWebhooksCustomHeaders'),

                    ...pimAccountFields,

                    locale: Joi.string()
                        .empty('')
                        .max(100)
                        .example('fr')
                        .description(
                            'Language of the text EmailEngine adds to messages sent from this account, such as the "On ... wrote:" line of an inline reply. A language tag like "sv"; a submit request can override it with its own `locale`'
                        ),
                    tz: Joi.string()
                        .empty('')
                        .max(100)
                        .example('Europe/Tallinn')
                        .description(
                            'Time zone of the dates EmailEngine writes into messages sent from this account. A submit request can override it with its own `tz`'
                        )
                })
                    .label('CreateAccount')
                    .example({
                        account: 'example',
                        name: 'Nyan Cat',
                        email: 'nyan.cat@example.com',
                        imap: {
                            auth: {
                                user: 'nyan.cat',
                                pass: 'sercretpass'
                            },
                            host: 'mail.example.com',
                            port: 993,
                            secure: true
                        },
                        smtp: {
                            auth: {
                                user: 'nyan.cat',
                                pass: 'secretpass'
                            },
                            host: 'mail.example.com',
                            port: 465,
                            secure: true
                        }
                    })
            },

            response: {
                schema: Joi.object({
                    account: accountIdSchema,
                    state: Joi.string()
                        .valid('existing', 'new')
                        .example('new')
                        .description('Whether the account was created or updated. Not present when a redirect URL is returned')
                        .meta({ enumDescriptions: ENUM_DESCRIPTIONS.entityState })
                        .label('CreateAccountState'),
                    redirect: Joi.string()
                        .uri()
                        .example('https://emailengine.example.com/oauth?account=example')
                        .description(
                            'OAuth2 authorization URL. Returned instead of account and state when the request used oauth2.authorize=true - send the user to this URL to complete the OAuth2 flow'
                        )
                        .label('CreateAccountRedirect')
                }).label('CreateAccountResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerUpdateAccount(server, args) {
    const { call, CORS_CONFIG } = args;

    // PUT /v1/account/{account} - Update account
    server.route({
        method: 'PUT',
        path: '/v1/account/{account}',

        async handler(request) {
            let accountObject = new Account({
                redis,
                account: request.params.account,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout']
            });

            try {
                // The stored credential survives a partial update, so where the connection goes is
                // the one thing a narrowed token must not decide (see the provisioning group)
                assertNoNetworkOverride(request);
                assertNoMaskedKeys(request.payload);

                // Validate delegation fields are only used with OAuth2 provider
                validateDelegationFields(request.payload);

                // Nor may a bound or narrowed token make this account authenticate as another one:
                // delegation borrows another account's token, and on an application-credentials
                // app the user field alone selects the mailbox. The app is looked up only when the
                // payload names a user and the credential is one the rule applies to.
                await assertNoIdentityRetarget(request, {
                    isServiceApp: async () => {
                        let provider = request.payload.oauth2.provider;
                        if (!provider) {
                            let accountData = await accountObject.loadAccountData();
                            provider = accountData.oauth2 && accountData.oauth2.provider;
                        }
                        let app = provider ? await oauth2Apps.get(provider) : null;
                        return !!(app && SERVICE_ACCOUNT_PROVIDERS.has(app.provider));
                    }
                });

                // Credentials in this payload came from an API client, so a credential change here
                // can mean the account was re-authorized - the only caller allowed to arm the
                // reconnect gate in update().
                return await accountObject.update(request.payload, {
                    reauthorized: true,
                    restrictedCredential: isBoundCredential(request) || isRestrictedCredential(request)
                });
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Update account info',
            notes: ['Updates account information', BEHAVIOR.CREDENTIALS_VERIFIED_LATER],
            tags: ['api', 'Account'],

            plugins: {
                mcp: {
                    name: 'update_account',
                    title: 'Update account',
                    description:
                        "Change an account's configuration: name, email, sync and notification settings, special folders, the webhook target, and the IMAP, SMTP or OAuth2 connection settings. Send only the fields to change. Changing a host makes the next connection authenticate to the new host with the stored credential, so confirm connection changes with the user.",
                    omit: ['proxy', 'smtpEhloName', 'webhooksCustomHeaders', 'copy', 'locale', 'tz', ...pimAccountMcpOmit]
                },
                openapi: {
                    'x-ee-behavior': [BEHAVIOR.CREDENTIALS_VERIFIED_LATER],
                    responses: apiResponses('Returns the account ID. Changed credentials take effect on the next connection.', 400, 401, 403, 404, 429, 500)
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
                    account: accountIdSchema.required()
                }),

                payload: Joi.object({
                    name: Joi.string().max(256).example('My Email Account').description('Display name for the account'),
                    email: Joi.string().empty('').email().example('user@example.com').description('Default email address of the account'),

                    expectedEmail: accountSchemas.expectedEmailUpdate,

                    path: accountPathSchema.example(['*']).label('AccountPath'),

                    subconnections: accountSchemas.subconnections,

                    webhooks: Joi.string()
                        .uri({
                            scheme: ['http', 'https'],
                            allowRelative: false
                        })
                        .allow('')
                        .example('https://myservice.com/imap/webhooks')
                        .description('Account-specific webhook URL'),

                    copy: Joi.boolean()
                        .allow(null)
                        .example(null)
                        .description('Copy submitted messages to Sent folder. Set to `null` to unset and use provider specific default.'),

                    logs: Joi.boolean().example(false).description('Store recent logs'),

                    notifyFrom: accountSchemas.notifyFrom,
                    syncFrom: accountSchemas.syncFrom,

                    proxy: accountProxySchema,
                    smtpEhloName: settingsSchema.smtpEhloName,

                    imap: Joi.object(imapUpdateSchema)
                        .allow(false)
                        .description('IMAP configuration. Set to `false` to remove the stored IMAP configuration from the account.')
                        .label('IMAPUpdate'),
                    smtp: Joi.object(smtpUpdateSchema)
                        .allow(false)
                        .description('SMTP configuration. Set to `false` to remove the stored SMTP configuration from the account.')
                        .label('SMTPUpdate'),
                    oauth2: Joi.object(oauth2UpdateSchema)
                        .allow(false)
                        .description('OAuth2 configuration. Set to `false` to remove the stored OAuth2 configuration from the account.')
                        .label('OAuth2Update'),

                    webhooksCustomHeaders: settingsSchema.webhooksCustomHeaders.label('AccountWebhooksCustomHeaders'),

                    ...pimAccountFields,

                    locale: Joi.string()
                        .empty('')
                        .max(100)
                        .example('fr')
                        .description(
                            'Language of the text EmailEngine adds to messages sent from this account, such as the "On ... wrote:" line of an inline reply. A language tag like "sv"; a submit request can override it with its own `locale`'
                        ),
                    tz: Joi.string()
                        .empty('')
                        .max(100)
                        .example('Europe/Tallinn')
                        .description(
                            'Time zone of the dates EmailEngine writes into messages sent from this account. A submit request can override it with its own `tz`'
                        )
                })
                    .label('UpdateAccount')
                    .example({
                        name: 'Nyan Cat',
                        email: 'nyan.cat@example.com',
                        imap: {
                            partial: true,
                            disabled: true
                        },
                        smtp: {
                            partial: true,
                            host: 'mail.example.com'
                        }
                    })
            },

            response: {
                schema: Joi.object({
                    account: accountIdSchema.required()
                }).label('UpdateAccountResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerAccountReconnect(server, args) {
    const { call, CORS_CONFIG } = args;

    // PUT /v1/account/{account}/reconnect - Request reconnect
    server.route({
        method: 'PUT',
        path: '/v1/account/{account}/reconnect',

        async handler(request) {
            let accountObject = new Account({
                redis,
                account: request.params.account,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout']
            });

            try {
                return { reconnect: await accountObject.requestReconnect(request.payload) };
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Request reconnect',
            notes: ['Requests connection to be reconnected', BEHAVIOR.SCHEDULED_ON_WORKER],
            tags: ['api', 'Account'],

            plugins: {
                mcp: {
                    name: 'reconnect_account',
                    title: 'Reconnect account',
                    description:
                        "Ask the account's worker to close and re-open its connection. Use after fixing credentials or server settings, or when an account is stuck connecting.",
                    omit: ['reconnect'],
                    force: { reconnect: true }
                },
                openapi: {
                    'x-ee-behavior': [BEHAVIOR.SCHEDULED_ON_WORKER],
                    responses: apiResponses(
                        'Returns an acknowledgement. The reconnect is requested, not completed - watch the account state for the result.',
                        400,
                        401,
                        403,
                        404,
                        429,
                        500
                    )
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
                    account: accountIdSchema.required()
                }),

                payload: Joi.object({
                    reconnect: apiBoolean().default(false).description('Only reconnect if true')
                }).label('RequestReconnect')
            },

            response: {
                schema: Joi.object({
                    reconnect: apiBoolean().default(false).description('Reconnection status')
                }).label('RequestReconnectResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerAccountResume(server, args) {
    const { call, CORS_CONFIG } = args;

    // PUT /v1/account/{account}/resume - Resume an account switched off after authentication failures
    server.route({
        method: 'PUT',
        path: '/v1/account/{account}/resume',

        async handler(request) {
            let accountObject = new Account({
                redis,
                account: request.params.account,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout']
            });

            try {
                // 404 for an unknown account rather than the 409 below, which would read as "this
                // account exists and is running"
                await accountObject.loadAccountData(request.params.account, false);

                if (!(await accountObject.resumeAfterAuthFailure())) {
                    // The same answer the admin UI gives, as a state refusal: an account that was
                    // never parked, or that an operator already re-enabled, has nothing to resume,
                    // and an operator's own send-only switch is not lifted from here
                    let err = new Error('This account was not switched off by EmailEngine after authentication failures, so there is nothing to resume');
                    err.code = 'NotSwitchedOff';
                    err.statusCode = 409;
                    throw err;
                }

                return { resumed: true };
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Resume syncing',
            notes: [
                'Turns an account back on after EmailEngine switched it off following repeated authentication failures (`authFailureDisabledAt` on the account), and requests a reconnect. The same action as "Resume syncing" in the admin UI. Only lifts that automatic switch: an account that was not switched off by EmailEngine, including one an operator set to send-only, answers 409 with `code` NotSwitchedOff. If the stored credentials are still refused, the account is switched off again after the next run of failures, so fix the credentials first.',
                BEHAVIOR.SCHEDULED_ON_WORKER
            ],
            tags: ['api', 'Account'],

            plugins: {
                mcp: {
                    name: 'resume_account',
                    title: 'Resume account',
                    description:
                        'Turn an account back on after EmailEngine switched it off following repeated authentication failures, and reconnect it. list_accounts and get_account show such an account with authFailureDisabledAt set. ' +
                        'Use once the cause is fixed (a changed password, a revoked or expired authorization): with the same credentials still refused, the account is switched off again after the next run of failures. ' +
                        'An account that EmailEngine did not switch off has nothing to resume, and the call fails saying so.'
                },
                openapi: {
                    'x-ee-behavior': [BEHAVIOR.SCHEDULED_ON_WORKER],
                    responses: apiResponses(
                        'Returns an acknowledgement. The account is switched back on and a reconnect is requested, not completed - watch the account state for the result.',
                        400,
                        401,
                        403,
                        404,
                        409,
                        429,
                        500
                    )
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
                    account: accountIdSchema.required()
                })
            },

            response: {
                schema: Joi.object({
                    resumed: Joi.boolean().example(true).description('The account was switched back on and a reconnect was requested')
                }).label('AccountResumeResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerAccountSync(server, args) {
    const { call, CORS_CONFIG } = args;

    // PUT /v1/account/{account}/sync - Request syncing
    server.route({
        method: 'PUT',
        path: '/v1/account/{account}/sync',

        async handler(request) {
            let accountObject = new Account({
                redis,
                account: request.params.account,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout']
            });

            try {
                return { sync: await accountObject.requestSync(request.payload) };
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Request syncing',
            notes: ['Immediately trigger account syncing for IMAP accounts', BEHAVIOR.SCHEDULED_ON_WORKER],
            tags: ['api', 'Account'],

            plugins: {
                mcp: {
                    name: 'sync_account',
                    title: 'Sync account now',
                    description: "Ask the account's worker to run a sync now instead of waiting for the next scheduled one.",
                    // `since` can announce weeks of mail again, an operator decision rather than an agent's
                    omit: ['sync', 'since'],
                    force: { sync: true }
                },
                openapi: {
                    'x-ee-behavior': [BEHAVIOR.SCHEDULED_ON_WORKER],
                    responses: apiResponses(
                        'Returns an acknowledgement. A full mailbox sync is scheduled and runs in the background.',
                        400,
                        401,
                        403,
                        404,
                        429,
                        500
                    )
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
                    account: accountIdSchema.required()
                }),

                payload: Joi.object({
                    sync: apiBoolean().default(false).description('Only sync if true'),
                    since: Joi.date()
                        .iso()
                        .max('now')
                        .custom((value, helpers) => (value.getTime() < Date.now() - OUTLOOK_SYNC_MAX_LOOKBACK ? helpers.error('date.lookback') : value))
                        .messages({ 'date.lookback': '{{#label}} must be within the last 30 days' })
                        .example('2026-10-02T13:00:00.000Z')
                        .description(
                            'Outlook (MS Graph) accounts only, ignored for other account types. Look for messages received since this time that were never announced, instead of the usual recovery window of the last few hours. Messages announced before EmailEngine stopped remembering them (about six hours) are announced again with a new messageNew webhook. At most 30 days back.'
                        )
                }).label('RequestSync')
            },

            response: {
                schema: Joi.object({
                    sync: apiBoolean().default(false).description('Sync status')
                }).label('RequestSyncResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerDeleteAccount(server, args) {
    const { call, CORS_CONFIG } = args;

    // DELETE /v1/account/{account} - Remove account
    server.route({
        method: 'DELETE',
        path: '/v1/account/{account}',

        async handler(request) {
            let accountObject = new Account({
                redis,
                account: request.params.account,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout'],
                // The revocation outcome is logged with this request's id and token
                logger: request.logger
            });

            try {
                return await accountObject.delete({ revoke: request.query.revoke });
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Remove account',
            notes: [
                "Stop processing and clear the account's cache. Pass revoke=true to also attempt revocation of the upstream OAuth2 grant at the provider before the account is removed; the response then reports the outcome under `revocation`. Pass revoke=required to delete the account only when the grant is gone: when the provider does not confirm the revocation the request fails with code RevocationNotConfirmed (502 when the provider was asked, 409 when it could not be) and the account and its credentials are kept, so the request can be retried.",
                BEHAVIOR.DELETION_SCOPE
            ],

            tags: ['api', 'Account'],

            plugins: {
                mcp: {
                    name: 'delete_account',
                    title: 'Delete account',
                    description:
                        'Remove an account from this instance, with its synced index and the tokens bound to it. The mailbox at the provider is untouched. Set revoke to true to also revoke the OAuth2 grant at the provider, or to "required" to keep the account unless the provider confirms the revocation. Confirm with the user before calling this.'
                },
                openapi: {
                    'x-ee-impact': IMPACT.DESTRUCTIVE,
                    'x-ee-behavior': [BEHAVIOR.DELETION_SCOPE],
                    responses: apiResponses(
                        'Returns a deletion marker. The account stops syncing immediately; stored data is removed in the background.',
                        400,
                        401,
                        403,
                        404,
                        429,
                        500
                    )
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
                    account: accountIdSchema.required()
                }),

                query: Joi.object({
                    revoke: Joi.alternatives()
                        .try(apiBoolean(), Joi.string().valid('required'))
                        .default(false)
                        .description(
                            'Revoke the upstream OAuth2 grant at the provider before deleting the account. `true` deletes the account whatever the outcome, `required` keeps it unless the grant is gone'
                        )
                        .meta({ usage: FIELD_USAGE.revokeGrant })
                })
            },

            response: {
                schema: Joi.object({
                    account: accountIdSchema.required(),
                    deleted: apiBoolean().default(true).description('Was the account deleted'),
                    revocation: accountRevocationSchema
                }).label('DeleteAccountResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerAccountFlush(server, args) {
    const { call, CORS_CONFIG } = args;

    // PUT /v1/account/{account}/flush - Request account flush
    server.route({
        method: 'PUT',
        path: '/v1/account/{account}/flush',

        async handler(request) {
            let accountObject = new Account({
                redis,
                account: request.params.account,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout']
            });

            try {
                return { flush: await accountObject.flush(request.payload) };
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Request account flush',
            notes: [
                'Deletes all email indexes from Redis and re-creates the index for that account. You can only run a single flush operation at a time, so you must wait until the previous flush has finished before initiating a new one.',
                BEHAVIOR.SCHEDULED_ON_WORKER
            ],
            tags: ['api', 'Account'],

            plugins: {
                mcp: {
                    name: 'flush_account',
                    title: 'Flush and re-sync account',
                    description:
                        "Discard the account's local index and sync it again from scratch. Every existing message counts as new again, so webhooks fire for all of them; use only when the index is broken or the sync settings changed. Confirm with the user before calling this.",
                    omit: ['flush'],
                    force: { flush: true }
                },
                openapi: {
                    'x-ee-impact': IMPACT.DESTRUCTIVE,
                    'x-ee-behavior': [BEHAVIOR.SCHEDULED_ON_WORKER],
                    responses: apiResponses(
                        'Returns an acknowledgement. Cached message indexes are cleared and rebuilt in the background.',
                        400,
                        401,
                        403,
                        404,
                        429,
                        500
                    )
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
                    account: accountIdSchema.required()
                }),

                payload: Joi.object({
                    flush: apiBoolean().default(false).description('Only flush the account if true'),
                    notifyFrom: accountSchemas.notifyFrom.default('now'),
                    imapIndexer: accountSchemas.imapIndexer,
                    syncFrom: accountSchemas.syncFrom
                }).label('RequestFlush')
            },

            response: {
                schema: Joi.object({
                    flush: apiBoolean().default(false).description('Flush status')
                }).label('RequestFlushResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerListAccounts(server, args) {
    const { call, CORS_CONFIG, AccountTypeSchema } = args;

    // GET /v1/accounts - List accounts
    server.route({
        method: 'GET',
        path: '/v1/accounts',

        async handler(request) {
            try {
                let accountObject = new Account({
                    redis,
                    account: request.params.account,
                    call,
                    secret: await getSecret(),
                    timeout: request.headers['x-ee-timeout']
                });

                const listing = await accountObject.listAccounts(request.query.state, request.query.query, request.query.page, request.query.pageSize, {
                    domain: request.query.domain,
                    type: request.query.type
                });

                // The proxy and webhook URLs can carry inline credentials, and the listing returns
                // one of each per account
                for (const entry of listing.accounts || []) {
                    maskSecrets(entry);
                }

                return listing;
            } catch (err) {
                handleError(request, err);
            }
        },

        options: {
            description: 'List accounts',
            notes: 'Lists the email accounts registered on this instance, one page at a time, with their connection state.',
            tags: ['api', 'Account'],

            plugins: {
                mcp: {
                    name: 'list_accounts',
                    title: 'List accounts',
                    description:
                        'List the email accounts on this instance, paged. Use the returned account id as the account argument of the other tools. Check the state field: only connected accounts can be read.',
                    bounds: { pageSize: MCP_MAX_PAGE_SIZE }
                },
                openapi: {
                    responses: apiResponses('Returns a page of accounts with their connection states.', 400, 401, 403, 429, 500)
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
                    state: Joi.array()
                        .items(
                            Joi.string()
                                .valid(...ACCOUNT_DISPLAY_STATES)
                                .example('connected')
                                .meta({ enumDescriptions: ENUM_DESCRIPTIONS.accountState })
                                .label('AccountState')
                        )
                        .single()
                        .description('Filter accounts by state. Repeat the parameter to list accounts in any of several states')
                        .label('AccountStates'),
                    query: Joi.string().example('user@example.com').description('Filter accounts by string match').label('AccountQuery'),
                    domain: accountListingSchemas.domain,
                    type: accountListingSchemas.type
                }).label('AccountsFilter')
            },

            response: {
                schema: Joi.object({
                    total: Joi.number().integer().example(120).description('How many matching entries').label('TotalNumber'),
                    page: Joi.number().integer().example(0).description('Current page (0-based index)').label('PageNumber'),
                    pages: Joi.number().integer().example(24).description('Total page count').label('PagesNumber'),

                    query: Joi.string()
                        .allow(false)
                        .example(false)
                        .description('Search term used for filtering, or false when no filter was applied')
                        .label('AccountsQueryFilter'),
                    state: Joi.string()
                        .example('*')
                        .description('Account state filter used for the listing, or "*" when no filter was applied')
                        .label('AccountsStateFilter'),

                    accounts: Joi.array()
                        .items(
                            Joi.object({
                                account: accountIdSchema.required(),
                                name: Joi.string().allow('').max(256).example('My Email Account').description('Display name for the account'),
                                email: Joi.string().empty('').email().example('user@example.com').description('Default email address of the account'),
                                type: AccountTypeSchema,
                                app: Joi.string().max(256).example('AAABhaBPHscAAAAH').description('OAuth2 application ID'),
                                state: Joi.string()
                                    .required()
                                    .valid(...ACCOUNT_DISPLAY_STATES)
                                    .example('connected')
                                    .description('Account state')
                                    .meta({ enumDescriptions: ENUM_DESCRIPTIONS.accountState })
                                    .label('AccountListState'),
                                webhooks: Joi.string()
                                    .uri({
                                        scheme: ['http', 'https'],
                                        allowRelative: false
                                    })
                                    .example('https://myservice.com/imap/webhooks')
                                    .description('Account-specific webhook URL'),
                                proxy: accountProxySchema,
                                smtpEhloName: settingsSchema.smtpEhloName,

                                counters: accountCountersSchema,

                                syncTime: Joi.date().iso().example('2021-02-17T13:43:18.860Z').description('Last sync time (IMAP accounts only)'),
                                authFailureDisabledAt: accountSchemas.authFailureDisabledAt,
                                lastError: lastErrorSchema.allow(null),
                                delegationError: Joi.string()
                                    .example('Delegated account was not found')
                                    .description('Error message if the delegated account could not be resolved')
                            }).label('AccountResponseItem')
                        )
                        .label('AccountEntries')
                }).label('AccountsFilterResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerGetAccount(server, args) {
    const { call, CORS_CONFIG, AccountTypeSchema } = args;

    // GET /v1/account/{account} - Get account info
    server.route({
        method: 'GET',
        path: '/v1/account/{account}',

        async handler(request) {
            let accountObject = new Account({
                redis,
                account: request.params.account,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout']
            });
            try {
                let accountData = await accountObject.loadAccountData();

                // remove secrets
                for (let type of ['imap', 'smtp', 'oauth2']) {
                    // the private key of a TLS client certificate is a credential like the password
                    for (let key of TLS_SECRETS) {
                        if (accountData[type]?.tls?.[key]) {
                            accountData[type].tls[key] = MASKED;
                        }
                    }

                    if (accountData[type] && accountData[type].auth) {
                        for (let key of ['pass', 'accessToken', 'refreshToken']) {
                            if (key in accountData[type].auth) {
                                accountData[type].auth[key] = MASKED;
                            }
                        }
                    }

                    if (accountData[type]) {
                        for (let key of ['accessToken', 'refreshToken']) {
                            if (key in accountData[type]) {
                                accountData[type][key] = MASKED;
                            }
                        }
                    }
                }

                // Credentials for systems other than the mail server, which the loop above does not
                // reach: the proxy and webhook URLs, the webhook headers, and the proxy recorded a
                // second time inside smtpStatus.networkRouting by a failed submission.
                maskSecrets(accountData);

                let result = {};

                for (let key of [
                    'account',
                    'name',
                    'email',
                    'expectedEmail',
                    'copy',
                    'logs',
                    'notifyFrom',
                    'path',
                    'subconnections',
                    'webhooks',
                    'proxy',
                    'smtpEhloName',
                    'imapIndexer',
                    'imap',
                    'smtp',
                    'oauth2',
                    'state',
                    'smtpStatus',
                    'syncError',
                    'connections',
                    'webhooksCustomHeaders',
                    'locale',
                    'tz',
                    'outlookSubscription'
                ]) {
                    if (key in accountData) {
                        result[key] = accountData[key];
                    }
                }

                if (result.outlookSubscription) {
                    try {
                        let parsed = typeof result.outlookSubscription === 'string' ? JSON.parse(result.outlookSubscription) : result.outlookSubscription;
                        delete parsed.clientState;
                        result.outlookSubscription = parsed;
                    } catch (err) {
                        result.outlookSubscription = {};
                    }
                }

                // default false
                for (let key of ['logs']) {
                    result[key] = !!result[key];
                }

                // of the account's own webhook URL; a cleared one is stored as an empty object
                result.webhookErrorFlag = accountData.webhookErrorFlag?.message ? accountData.webhookErrorFlag : null;

                Object.assign(result, pimAccountInfo(accountData, MASKED));

                // default null
                for (let key of ['notifyFrom', 'lastError', 'smtpStatus']) {
                    result[key] = result[key] || null;
                }

                let oauth2App;
                if (accountData.oauth2 && accountData.oauth2.provider) {
                    oauth2App = await oauth2Apps.get(accountData.oauth2.provider);

                    if (oauth2App) {
                        result.type = oauth2App.provider;
                        // Check if account is already marked as send-only
                        if (accountData.sendOnly) {
                            result.sendOnly = true;
                        }
                        if (oauth2App.id !== oauth2App.provider) {
                            result.app = oauth2App.id;
                        }
                        result.baseScopes = oauth2App.baseScopes || 'imap';
                    } else {
                        result.type = 'oauth2';
                    }
                } else if (accountData.oauth2 && accountData.oauth2.auth && accountData.oauth2.auth.delegatedAccount) {
                    result.type = 'delegated';
                } else if (accountData.imap && !isOperatorDisabled(accountData)) {
                    // A parked account is still an IMAP account, only switched off: imap.disabled is
                    // set by the send-only switch AND by the authentication-failure safety net, so
                    // reading it directly answered "sending", sendOnly true for an account whose mail
                    // a client was about to stop reading. The accounts listing and the admin UI have
                    // asked isOperatorDisabled() since the park shipped - send-only is a
                    // configuration, a park is a fault.
                    result.type = 'imap';
                } else {
                    result.type = 'sending';
                    // The same answer the listing gives: an account with neither IMAP nor SMTP is a
                    // broken configuration rather than a send-only one
                    result.sendOnly = accountObject.isSendOnlyAccount(accountData);
                }

                if ((accountData.imap || (oauth2App && (!oauth2App.baseScopes || oauth2App.baseScopes === 'imap'))) && !result.imapIndexer) {
                    result.imapIndexer = 'full';
                }

                if (accountData.sync) {
                    result.syncTime = accountData.sync;
                }

                if (accountData.state) {
                    result.lastError = accountData.state === 'connected' ? null : accountData.lastErrorState;
                }

                let gmailWatch = formatGmailWatch(accountData);
                if (gmailWatch) {
                    result.gmailWatch = gmailWatch;
                }

                // Stated rather than inferred; see the field's description in lib/schemas.js
                result.authFailureDisabledAt = authFailureDisabledAt(accountData);

                if (accountData.counters) {
                    result.counters = accountData.counters;
                }

                // The quota is the one field of this record that is read off the live connection, and
                // a connection is not something the stored record can predict: getQuota() loads the
                // account with requireValid, which refuses every state outside connected, connecting
                // and syncing, and the IMAP client then checks for a usable socket of its own. So an
                // account that is merely disconnected, backing off after a connect error, parked or
                // paused answered 503 for the WHOLE account rather than returning it without a quota,
                // and so did one carrying no IMAP, SMTP or OAuth2 configuration at all. An optional
                // field must not be able to fail the response that carries it, which is how the
                // sibling enrichments above are written too.
                //
                // The three skips are kept as a short-circuit: they cost nothing, and they keep a
                // request that could never answer from making a worker round trip and logging a
                // warning about it. They are not what makes this safe.
                if (request.query.quota && !result.sendOnly && result.type !== 'sending' && !isImapDisabled(accountData)) {
                    try {
                        result.quota = await accountObject.getQuota();
                    } catch (err) {
                        request.logger.warn({ msg: 'Failed to read account quota', account: request.params.account, err });
                    }
                }

                return result;
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Get account info',
            notes: [`Returns stored information about the account. ${MASK_NOTE}`, BEHAVIOR.NO_QUOTA_ON_API_ACCOUNTS],
            tags: ['api', 'Account'],

            plugins: {
                mcp: {
                    name: 'get_account',
                    title: 'Get account',
                    description: 'Get one account: its display name, email address, connection state and sync status. Credentials are masked.'
                },
                openapi: {
                    'x-ee-behavior': [BEHAVIOR.NO_QUOTA_ON_API_ACCOUNTS],
                    responses: apiResponses('Returns the account configuration, connection state and sync status.', 400, 401, 403, 404, 429, 500)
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
                    account: accountIdSchema.required()
                }),

                query: Joi.object({
                    quota: apiBoolean().default(false).description('If true, then include quota information in the response').label('AccountQuota')
                })
            },

            response: {
                schema: Joi.object({
                    account: accountIdSchema.required(),

                    name: Joi.string().allow('').max(256).example('My Email Account').description('Display name for the account'),
                    email: Joi.string().empty('').email().example('user@example.com').description('Default email address of the account'),

                    expectedEmail: accountSchemas.expectedEmail,

                    copy: Joi.boolean().example(true).description('Copy submitted messages to Sent folder'),
                    logs: Joi.boolean().example(false).description('Store recent logs'),

                    notifyFrom: accountSchemas.notifyFrom,
                    syncFrom: accountSchemas.syncFrom,

                    path: accountPathSchema.example(['*']).label('AccountPath'),

                    imapIndexer: accountSchemas.imapIndexer,

                    authFailureDisabledAt: accountSchemas.authFailureDisabledAt,

                    subconnections: accountSchemas.subconnections,

                    webhooks: Joi.string()
                        .allow('')
                        .uri({
                            scheme: ['http', 'https'],
                            allowRelative: false
                        })
                        .example('https://myservice.com/imap/webhooks')
                        .description('Account-specific webhook URL'),
                    proxy: accountProxySchema,
                    smtpEhloName: settingsSchema.smtpEhloName,

                    imap: Joi.object(imapSchema).description('IMAP configuration').label('IMAPResponse'),

                    smtp: Joi.object(smtpSchema).description('SMTP configuration').label('SMTPResponse'),

                    oauth2: Joi.object(oauth2Schema)
                        .keys({
                            scope: accountOauth2ScopesSchema,
                            tokenType: Joi.string().example('Bearer').description('OAuth2 token type'),
                            generated: Joi.date().iso().example('2021-03-22T13:13:31.000Z').description('When the current access token was generated'),
                            refreshTokenGenerated: Joi.date()
                                .iso()
                                .example('2021-03-22T13:13:31.000Z')
                                .description('When the current refresh token was generated'),
                            userFlag: Joi.object().unknown().description('Account-level OAuth2 error flag, if any').label('AccountOauth2UserFlag')
                        })
                        .description('OAuth2 configuration')
                        .label('Oauth2Response'),

                    state: Joi.string()
                        .valid(...ACCOUNT_DISPLAY_STATES)
                        .example('connected')
                        .description('Informational account state')
                        .meta({ enumDescriptions: ENUM_DESCRIPTIONS.accountState })
                        .label('AccountInfoState'),

                    smtpStatus: Joi.object({
                        created: Joi.date()
                            .iso()
                            .allow(null)
                            .example('2021-07-08T07:06:34.336Z')
                            .description('When was the status for SMTP connection last updated'),
                        status: Joi.string().valid('ok', 'error').description('Was the last SMTP attempt successful or not').label('SMTPStatusStatus'),
                        response: Joi.string().example('250 OK').description('SMTP response message for delivery attempt'),
                        description: Joi.string().example('Authentication failed').description('Error information'),
                        responseCode: Joi.number().integer().example(500).description('Error status code'),
                        code: Joi.string().example('EAUTH').description('Error type identifier'),
                        command: Joi.string().example('AUTH PLAIN').description('SMTP command that failed'),
                        networkRouting: Joi.object()
                            .unknown()
                            .allow(null)
                            .example({ localAddress: '198.51.100.24', name: 'relay.example.com' })
                            .description('Network routing information for the delivery attempt')
                            .label('SMTPStatusNetworkRouting')
                    })
                        .allow(null)
                        .description('Information about the last SMTP connection attempt. Null when no SMTP connection has been attempted')
                        .label('SMTPInfoStatus'),

                    gmailWatch: Joi.object({
                        state: Joi.string()
                            .valid('active', 'expired', 'error')
                            .example('active')
                            .description('Whether the Pub/Sub watch is armed, lapsed, or failed to renew')
                            .label('AccountGmailWatchState'),
                        lastCheck: Joi.date().iso().allow(null).example('2021-07-08T07:06:34.336Z').description('When the watch was last renewed or attempted'),
                        expires: Joi.date().iso().allow(null).example('2021-07-15T07:06:34.336Z').description('When the current watch lapses')
                    })
                        .description(
                            'State of the Gmail Pub/Sub watch (Gmail API accounts only). A watch that is not active does not stop the account syncing - the client falls back to polling, so new mail is delayed rather than lost. Why a renewal failed is shown on the account page rather than here, because that text is written by the provider'
                        )
                        .label('AccountGmailWatch'),

                    syncError: Joi.object({
                        path: Joi.string().example('INBOX').description('Mailbox folder path where the error occurred'),
                        time: Joi.date().iso().example('2021-07-08T07:06:34.336Z').description('When the error occurred'),
                        error: Joi.string().example('Failed to open mailbox').description('Error message')
                    })
                        .unknown()
                        .description('Information about the last mailbox sync error (IMAP accounts only)')
                        .label('AccountSyncError'),

                    connections: Joi.number().integer().example(2).description('Number of open IMAP connections for this account (IMAP accounts only)'),

                    sendOnly: Joi.boolean().example(false).description('Whether this is a send-only account that does not sync messages'),

                    webhooksCustomHeaders: settingsSchema.webhooksCustomHeaders.label('AccountWebhooksCustomHeaders'),

                    webhookErrorFlag: webhookErrorSchema
                        .description(
                            "The last failed delivery to the account's own webhook URL. Null when there is none, and cleared by the next successful one"
                        )
                        .label('AccountWebhookErrorFlag'),

                    ...pimAccountFields,

                    locale: Joi.string()
                        .empty('')
                        .max(100)
                        .example('fr')
                        .description(
                            'Language of the text EmailEngine adds to messages sent from this account, such as the "On ... wrote:" line of an inline reply. A language tag like "sv"; a submit request can override it with its own `locale`'
                        ),
                    tz: Joi.string()
                        .empty('')
                        .max(100)
                        .example('Europe/Tallinn')
                        .description(
                            'Time zone of the dates EmailEngine writes into messages sent from this account. A submit request can override it with its own `tz`'
                        ),

                    type: AccountTypeSchema,
                    app: Joi.string().max(256).example('AAABhaBPHscAAAAH').description('OAuth2 application ID'),
                    baseScopes: Joi.string()
                        .empty('')
                        .trim()
                        .valid(...['imap', 'api', 'pubsub'])
                        .example('imap')
                        .description('OAuth2 Base Scopes')
                        .label('AccountBaseScopes'),

                    counters: accountCountersSchema,

                    quota: Joi.object({
                        usage: Joi.number().integer().example(8547884032).description('How many bytes has the account stored in emails'),
                        limit: Joi.number().integer().example(16106127360).description('How many bytes can the account store emails'),
                        status: Joi.string().example('53%').description('Textual information about the usage')
                    })
                        .label('AccountQuota')
                        .allow(false)
                        .description(
                            'Account quota information if query argument quota=true. This value will be false if the server does not provide quota information.'
                        ),

                    syncTime: Joi.date().iso().example('2021-02-17T13:43:18.860Z').description('Last sync time (IMAP accounts only)'),

                    outlookSubscription: Joi.object({
                        id: Joi.string().example('0fc0f6bb-a3e1-4f7a-9d3a-8e2f1f8b9c11').description('Microsoft Graph subscription ID'),
                        expirationDateTime: Joi.date().iso().allow(null).example('2021-07-11T07:06:34.336Z').description('When the subscription expires'),
                        state: Joi.object({
                            state: Joi.string()
                                .valid('creating', 'created', 'renewing', 'error')
                                .description('Subscription state')
                                .meta({ enumDescriptions: ENUM_DESCRIPTIONS.pubsubState })
                                .label('OutlookSubscriptionStateName'),
                            time: Joi.number().example(1625727994336).description('Timestamp of last state change'),
                            error: Joi.string()
                                .allow(null)
                                .example('Subscription renewal was rejected')
                                .description('Error message if state is error, null after a successful renewal'),
                            retryCount: Joi.number().integer().example(0).description('How many times the subscription renewal has been retried'),
                            createRetryCount: Joi.number().integer().example(0).description('How many times the subscription creation has been retried')
                        })
                            .unknown()
                            .description('Current subscription state')
                            .label('OutlookSubscriptionState')
                    })
                        .unknown()
                        .description('Microsoft Graph subscription details (Outlook accounts only)')
                        .label('OutlookSubscription'),

                    lastError: lastErrorSchema.allow(null)
                }).label('AccountResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerGetAccountOAuthToken(server, args) {
    const { call, CORS_CONFIG, OAuth2ProviderSchema, metrics } = args;

    server.route({
        method: 'GET',
        path: '/v1/account/{account}/oauth-token',

        async handler(request) {
            let enableOAuthTokensApi = await settings.get('enableOAuthTokensApi');
            if (!enableOAuthTokensApi) {
                let error = Boom.boomify(new Error('Disabled API endpoint'), { statusCode: 403 });
                error.output.payload.code = 'ApiEndpointDisabled';
                throw error;
            }

            let accountObject = new Account({
                redis,
                account: request.params.account,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout']
            });

            try {
                // a paused account, or one above the account cap of a limited license, gets no live credential
                await accountObject.assertNotHeld();

                // Account data stores the OAuth2 app ID as the provider value; the app is looked
                // up once here, for the refusal below and the rename after the token is fetched
                let accountData = await accountObject.loadAccountData();
                let provider = accountData.oauth2 && accountData.oauth2.provider;
                let oauth2App = provider ? await oauth2Apps.get(provider) : null;

                // A client-credentials token is the whole tenant's, not this account's: with it
                // the caller reads every mailbox the application was granted. A credential
                // admitted to one account, or narrowed below the full API, is therefore refused
                // it, whatever the setting above says. The admin interface and an unrestricted,
                // unbound token still get it. Only Graph: a Gmail service account mints its token
                // per user, with the mailbox as the JWT's subject, so that token is the account's
                // own and SERVICE_ACCOUNT_PROVIDERS would be the wrong list here
                if (oauth2App && oauth2App.provider === 'outlookService' && (isBoundCredential(request) || isRestrictedCredential(request))) {
                    let error = Boom.forbidden(
                        'A token with restricted permissions can not read the access token of an account that authenticates with application credentials'
                    );
                    error.output.payload.code = 'ApplicationCredentialToken';
                    throw error;
                }

                const tokenData = await accountObject.getActiveAccessTokenData(accountData);

                // Resolve the app ID to the provider name and expose the app ID separately.
                // Migrated legacy app IDs equal their provider name, so the lookup is a no-op
                // rename for these.
                if (tokenData.provider && oauth2App) {
                    if (oauth2App.id !== oauth2App.provider) {
                        tokenData.app = oauth2App.id;
                    }
                    tokenData.provider = oauth2App.provider;
                }

                // Record metric if token was actually refreshed (not cached)
                if (!tokenData.cached) {
                    const provider = tokenData.provider || 'unknown';
                    metrics(request.logger, 'oauth2TokenRefresh', 'inc', { status: 'success', provider, statusCode: '200' });
                }

                return tokenData;
            } catch (err) {
                // Record failed token refresh
                const statusCode = String(err.statusCode || 0);
                metrics(request.logger, 'oauth2TokenRefresh', 'inc', { status: 'failure', provider: 'unknown', statusCode });

                handleError(request, err);
            }
        },

        options: {
            description: 'Get OAuth2 access token',
            notes: 'Get the active OAuth2 access token for an account. NB! This endpoint is disabled by default and needs activation on the Service configuration page.',
            tags: ['api', 'Account'],

            plugins: {
                openapi: {
                    responses: apiResponses(
                        'Returns a valid OAuth2 access token for the account, refreshing it first if it had expired.',
                        400,
                        401,
                        403,
                        404,
                        429,
                        500
                    )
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
                    account: accountIdSchema.required()
                })
            },

            response: {
                schema: Joi.object({
                    account: accountIdSchema.required(),
                    user: Joi.string().max(256).required().example('user@example.com').description('Username'),
                    accessToken: Joi.string()
                        .max(4 * 4096)
                        .example('aGVsbG8gd29ybGQ=')
                        .description('Access Token. Can be missing if the external authentication server provided password-based credentials')
                        .label('OAuthAccessToken'),
                    provider: OAuth2ProviderSchema,
                    app: Joi.string().max(256).example('AAABhaBPHscAAAAH').description('OAuth2 application ID'),
                    registeredScopes: accountOauth2ScopesSchema.description('OAuth2 scopes registered for this account').label('RegisteredScopes'),
                    expires: Joi.date().iso().example('2021-03-22T13:13:31.000Z').description('When the access token expires'),
                    cached: Joi.boolean().example(false).description('Whether the token was returned from cache or was freshly renewed')
                }).label('AccountTokenResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerGetServerSignatures(server, args) {
    const { call, CORS_CONFIG } = args;

    server.route({
        method: 'GET',
        path: '/v1/account/{account}/server-signatures',

        async handler(request) {
            let accountObject = new Account({
                redis,
                account: request.params.account,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout']
            });
            try {
                return await accountObject.listSignatures();
            } catch (err) {
                handleError(request, err);
            }
        },

        options: {
            description: 'List Account Signatures',
            notes: 'Returns signatures associated with the account. Currently only Gmail is supported, and only "new message" signatures from the "sendAs" list are returned.',
            tags: ['api', 'Account'],

            plugins: {
                mcp: {
                    name: 'get_server_signatures',
                    title: 'Get account signatures',
                    description:
                        'List the email signatures configured on the account at the provider, to append to a message composed for it. Only Gmail API accounts report signatures; for other accounts the list is empty.'
                },
                openapi: {
                    responses: apiResponses('Returns the signatures configured on the account, as reported by the provider.', 400, 401, 403, 404, 429, 500)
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
                    account: accountIdSchema.required()
                }),
                // The route takes no query arguments. Declared so that an unexpected one is
                // refused rather than silently reaching the handler (every /v1 GET route
                // declares its query, see test/api-routes-table-test.js)
                query: Joi.object({})
            },

            response: {
                schema: Joi.object({
                    signatures: Joi.array()
                        .items(
                            Joi.object({
                                address: mailboxAddressSchema.example('user@example.com').description('Email address associated with the signature').required(),
                                signature: Joi.string().example('<div>Best regards,</div>').description('Signature HTML code').required()
                            }).label('SignatureResponseItem')
                        )
                        .label('SignatureEntries'),
                    signaturesSupported: Joi.boolean()
                        .example(true)
                        .description('Whether the account type supports listing signatures (currently Gmail API accounts only)')
                }).label('AccountSignaturesResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerAuthenticationForm(server, args) {
    const { CORS_CONFIG } = args;

    server.route({
        method: 'POST',
        path: '/v1/authentication/form',

        async handler(request) {
            try {
                let type = request.payload.type;

                if (type && type !== 'imap') {
                    let oauth2app = await oauth2Apps.get(type);
                    if (!oauth2app || !oauth2app.enabled) {
                        // a link without the type would send the user to another sign-in than the caller asked for
                        let message = `"type" must be "imap" or the ID of an enabled OAuth2 application`;
                        let error = Boom.badRequest(message);
                        error.output.payload.fields = [{ message, key: 'type', path: 'type' }];
                        throw error;
                    }
                }

                let { data, signature } = await getSignedFormData({
                    account: request.payload.account,
                    name: request.payload.name,
                    email: request.payload.email,
                    expectedEmail: request.payload.expectedEmail,
                    notifyFrom: request.payload.notifyFrom,
                    subconnections: request.payload.subconnections,
                    redirectUrl: request.payload.redirectUrl,
                    delegated: request.payload.delegated,
                    skipServerSettings: request.payload.skipServerSettings,
                    path: request.payload.path && !request.payload.path.includes('*') ? request.payload.path : null,
                    // identify request
                    n: crypto.randomBytes(NONCE_BYTES).toString('base64url'),
                    t: Date.now()
                });

                let serviceUrl = await settings.get('serviceUrl');
                if (!serviceUrl) {
                    // a configuration the caller can fix (Configuration > General, or POST /v1/settings), not a
                    // server fault
                    let err = new Error('Service URL not set up: set serviceUrl before generating a form link');
                    err.code = 'MissingServiceURLSetup';
                    err.statusCode = 409;
                    throw err;
                }

                let url = new URL(`accounts/new`, serviceUrl);

                url.searchParams.append('data', data);
                if (signature) {
                    url.searchParams.append('sig', signature);
                }

                if (!type) {
                    let oauth2apps = (await oauth2Apps.list(0, 100)).apps.filter(app => app.includeInListing);
                    if (!oauth2apps.length) {
                        type = 'imap';
                    }
                }

                if (type) {
                    url.searchParams.append('type', type);
                }

                return {
                    url: url.href
                };
            } catch (err) {
                handleError(request, err);
            }
        },

        options: {
            description: 'Generate authentication link',
            notes: [
                'Generates a redirect link to the hosted authentication form',
                'An IMAP setup completes without asking the user for mail server settings whenever EmailEngine can discover and verify them from the address and password alone. Set `skipServerSettings` to false to always show that step.',
                'If `expectedEmail` is set and the user completes the form as a different identity, the setup is rejected before any credentials are stored. The user stays on EmailEngine, which names both addresses and offers to restart the setup, so the browser is never redirected to `redirectUrl`.'
            ],
            tags: ['api', 'Account'],

            plugins: {
                mcp: {
                    name: 'create_account_setup_link',
                    title: 'Create account setup link',
                    description:
                        'Create a one-time link to the hosted setup form, where the user signs in to their mailbox themselves, so no password passes through this conversation. Give the link to the user. Set redirectUrl to where they should land afterwards; optionally account (the id to assign), name, email, expectedEmail (the setup is refused if they sign in as someone else) and type (an OAuth2 application id, or imap).',
                    keep: ['account', 'name', 'email', 'expectedEmail', 'redirectUrl', 'type']
                },
                openapi: {
                    responses: apiResponses('Returns a single-use URL for the hosted authentication form.', 400, 401, 403, 404, 429, 500)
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

                payload: Joi.object({
                    account: Joi.string()
                        .empty('')
                        .trim()
                        .max(256)
                        .allow(null)
                        .example('example')
                        .default(null)
                        .description('Account ID. If set to `null`, a unique ID will be generated automatically')
                        .meta({ usage: FIELD_USAGE.accountId }),

                    name: Joi.string().empty('').max(256).example('My Email Account').description('Display name for the account'),

                    email: Joi.string()
                        .empty('')
                        .email()
                        .example('user@example.com')
                        .description('Specifies the default email address for this account. Users can change it if needed.'),

                    expectedEmail: accountSchemas.expectedEmail,

                    delegated: Joi.boolean()
                        .empty('')
                        .truthy('Y', 'true', '1')
                        .falsy('N', 'false', '0', 0)
                        .default(false)
                        .description('If true, configures this account as a shared mailbox. Currently supported by MS365 OAuth2 accounts'),

                    skipServerSettings: Joi.boolean()
                        .empty('')
                        .truthy('Y', 'true', '1')
                        .falsy('N', 'false', '0', 0)
                        .default(true)
                        .description(
                            'If true, the mail server settings step is skipped whenever the IMAP and SMTP settings for the address can both be discovered and verified with the password the user enters. The step is still shown if discovery or verification does not fully succeed. Set to false to always ask the user for the server settings. Applies to the IMAP setup path only.'
                        ),

                    notifyFrom: accountSchemas.notifyFrom,
                    syncFrom: accountSchemas.syncFrom,

                    subconnections: accountSchemas.subconnections,

                    path: accountPathSchema.example(['*']).label('AccountFormPath'),
                    redirectUrl: Joi.string()
                        .empty('')
                        .uri({ scheme: ['http', 'https'], allowRelative: false })
                        .required()
                        .example('https://myapp/account/settings.php')
                        .description('After the authentication process is completed, the user is redirected to this URL'),

                    type: defaultAccountTypeSchema
                }).label('RequestAuthForm')
            },

            response: {
                schema: Joi.object({
                    url: Joi.string()
                        .empty('')
                        .uri({ scheme: ['http', 'https'], allowRelative: false })
                        .required()
                        .example('https://ee.example.com/accounts/new?data=eyJhY2NvdW50IjoiZXhh...L0W_BkFH5HW6Krwmr7c&type=imap')
                        .description('Generated URL to the hosted authentication form')
                }).label('RequestAuthFormResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerGetLogs(server, args) {
    const { CORS_CONFIG } = args;

    server.route({
        method: 'GET',
        path: '/v1/logs/{account}',

        async handler(request) {
            try {
                // Existence probe, so an unknown account is a 404 rather than an empty download.
                // The same error loadAccountData() throws for a missing record, without the
                // record load and decrypts that only the existence answer is wanted from
                if (!(await accountExists(redis, request.params.account))) {
                    throw Boom.notFound('Account record was not found for requested ID');
                }

                return await getLogs(redis, request.params.account);
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Return stored logs for an account',
            notes: [
                'Output is a downloadable text file with one JSON log entry per line, or a plain-text notice when nothing is stored',
                BEHAVIOR.ACCOUNT_LOG_SCOPE
            ],
            tags: ['api', 'Logs'],

            auth: {
                strategy: 'api-token',
                mode: 'required'
            },
            cors: CORS_CONFIG,

            plugins: {
                mcp: {
                    name: 'get_account_logs',
                    title: 'Get account connection log',
                    description:
                        'Read the stored connection log of an account: the raw IMAP or provider API trace, which names folders, message ids and subjects. Use it to find out why an account fails to connect or sync. Only kept while logging is enabled for the account or for the whole instance. A long log is cut to its most recent entries.',
                    // One JSON entry per line, oldest first, so a log over the result cap has to keep
                    // its END - the first 128KB of a connection log says nothing about why the
                    // account is failing now
                    tail: true
                },
                openapi: {
                    'x-ee-behavior': [BEHAVIOR.ACCOUNT_LOG_SCOPE],
                    produces: ['text/plain'],
                    responses: apiResponses('Returns the account log as a plain text stream.', 400, 401, 403, 404, 429, 500)
                }
            },

            validate: {
                options: {
                    stripUnknown: false,
                    abortEarly: false,
                    convert: true
                },
                failAction,

                params: Joi.object({
                    account: accountIdSchema.required()
                })
            }
        }
    });
}

function registerDeleteLogs(server, args) {
    const { CORS_CONFIG } = args;

    server.route({
        method: 'DELETE',
        path: '/v1/logs/{account}',

        async handler(request) {
            try {
                if (!(await accountExists(redis, request.params.account))) {
                    throw Boom.notFound('Account record was not found for requested ID');
                }

                const accountObject = new Account({ redis, account: request.params.account });
                const deleted = await redis.del(accountObject.getLogKey());
                request.logger.info({ msg: 'Cleared account logs', account: request.params.account });

                return { deleted: !!deleted };
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Clear stored logs for an account',
            notes: 'Removes every stored log entry of the account. Logging continues if it is enabled for the account or the instance.',
            tags: ['api', 'Logs'],

            auth: {
                strategy: 'api-token',
                mode: 'required'
            },
            cors: CORS_CONFIG,

            plugins: {
                openapi: {
                    'x-ee-impact': IMPACT.DESTRUCTIVE,
                    responses: apiResponses('Returns a deletion marker.', 400, 401, 403, 404, 429, 500)
                }
            },

            validate: {
                options: {
                    stripUnknown: false,
                    abortEarly: false,
                    convert: true
                },
                failAction,

                params: Joi.object({
                    account: accountIdSchema.required()
                }).label('DeleteLogsRequest')
            },

            response: {
                schema: Joi.object({
                    deleted: apiBoolean().default(true).description('False when there were no stored log entries to remove')
                }).label('DeleteLogsResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerVerifyAccount(server, args) {
    const { CORS_CONFIG } = args;

    server.route({
        method: 'POST',
        path: '/v1/verifyAccount',

        async handler(request) {
            try {
                assertNoNetworkOverride(request);
                assertNoMaskedKeys(request.payload);
                return await verifyAccountInfo(redis, request.payload, request.logger.child({ action: 'verify-account' }));
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Verify IMAP and SMTP settings',
            notes: 'Checks if can connect and authenticate using provided account info',
            tags: ['api', 'Account'],

            plugins: {
                mcp: {
                    name: 'verify_account_settings',
                    title: 'Verify account settings',
                    description:
                        'Test IMAP and SMTP settings without saving them: connects and authenticates with the supplied host, port and credentials and reports what failed. Set mailboxes to true to also list the folders. Useful before create_account or update_account.',
                    omit: ['proxy', 'smtpEhloName'],
                    openWorld: true
                },
                openapi: {
                    'x-ee-impact': IMPACT.READONLY,
                    responses: apiResponses(
                        'Returns the outcome of the IMAP and SMTP connection tests, including per-protocol errors when a test failed.',
                        400,
                        401,
                        403,
                        429,
                        500
                    )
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

                payload: Joi.object({
                    mailboxes: Joi.boolean().example(false).description('Include mailbox listing in response').default(false).label('IncludeMailboxes'),
                    imap: Joi.object(imapSchema)
                        .allow(false)
                        .description('IMAP configuration. Set to `false` when there is no IMAP access to configure.')
                        .label('ImapConfiguration'),
                    smtp: Joi.object(smtpSchema)
                        .allow(false)
                        .description('SMTP configuration. Set to `false` when there is no SMTP access to configure.')
                        .label('SmtpConfiguration'),
                    proxy: settingsSchema.proxyUrl,
                    smtpEhloName: settingsSchema.smtpEhloName
                }).label('VerifyAccount')
            },
            response: {
                schema: Joi.object({
                    imap: verifyResultSchema('Imap', 'NO [AUTHENTICATIONFAILED] Invalid credentials'),
                    smtp: verifyResultSchema('Smtp', '535 Authentication failed'),
                    mailboxes: shortMailboxesSchema
                }).label('VerifyAccountResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerGetAutoconfig(server, args) {
    const { CORS_CONFIG } = args;

    server.route({
        method: 'GET',
        path: '/v1/autoconfig',

        async handler(request) {
            return await runAutoconfig(request, request.query.email);
        },

        options: {
            description: 'Discover Email settings',
            notes: 'Try to discover IMAP and SMTP settings for an email account',
            tags: ['api', 'Settings'],

            plugins: {
                mcp: {
                    name: 'autodiscover_settings',
                    title: 'Discover mail server settings',
                    description:
                        "Discover the IMAP and SMTP server settings for an email address from DNS and the provider's autoconfiguration. The natural first step before create_account or verify_account_settings for a mailbox that does not use an OAuth2 application.",
                    openWorld: true
                },
                openapi: {
                    responses: AUTOCONFIG_RESPONSES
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
                    email: autodiscoverEmailSchema
                }).label('AutodiscoverQuery')
            },

            response: {
                schema: discoveredEmailSettingsSchema,
                failAction: 'log'
            }
        }
    });
}

function registerPostAutoconfig(server, args) {
    const { CORS_CONFIG } = args;

    server.route({
        method: 'POST',
        path: '/v1/autoconfig',

        async handler(request) {
            // The credentials are offered to the autodiscovery host only after that host has refused
            // an anonymous request with a Basic challenge over https, and only to the origin that
            // issued it (lib/autodetect-imap-settings.js runAutodiscovery). Every other resolver
            // stays anonymous, so an address that resolves without a password answers the same here
            // as it does on the GET.
            return await runAutoconfig(request, request.payload.email, request.payload.auth);
        },

        options: {
            description: 'Discover Email settings with credentials',
            notes: [
                'Try to discover IMAP and SMTP settings for an email account, optionally authenticating against an autodiscovery server that refuses to answer anonymously',
                "Hosted Exchange answers autodiscovery only for an authenticated request, which is why this endpoint exists alongside `GET /v1/autoconfig`. The password is sent to the autodiscovery host named by the address domain's own DNS records, and only after that host has asked for it with a Basic challenge over HTTPS."
            ],
            tags: ['api', 'Settings'],

            // Deliberately not exposed as an MCP tool. `autodiscover_settings` (the GET) covers
            // discovery for an agent; this one takes a mailbox password as an argument, which is not
            // something to put in a tool manifest for a model to fill in.
            plugins: {
                openapi: {
                    'x-ee-impact': IMPACT.READONLY,
                    responses: AUTOCONFIG_RESPONSES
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

                payload: Joi.object({
                    email: autodiscoverEmailSchema,
                    auth: Joi.object({
                        user: Joi.string()
                            .empty('')
                            .trim()
                            .max(1024)
                            .example('myuser@gmail.com')
                            .description('Username for the autodiscovery request. Defaults to the email address.'),
                        pass: Joi.string().max(1024).required().example('verysecret').description('Password for the mailbox')
                    })
                        .description('Credentials to offer if the autodiscovery server refuses to answer anonymously')
                        .label('AutodiscoverCredentials')
                }).label('AutodiscoverRequest')
            },

            response: {
                schema: discoveredEmailSettingsSchema,
                failAction: 'log'
            }
        }
    });
}

async function init(args) {
    const { server } = args;

    registerCreateAccount(server, args);
    registerUpdateAccount(server, args);
    registerAccountReconnect(server, args);
    registerAccountResume(server, args);
    registerAccountSync(server, args);
    registerDeleteAccount(server, args);
    registerAccountFlush(server, args);
    registerListAccounts(server, args);
    registerGetAccount(server, args);
    registerGetAccountOAuthToken(server, args);
    registerGetServerSignatures(server, args);
    registerAuthenticationForm(server, args);
    registerGetLogs(server, args);
    registerDeleteLogs(server, args);
    registerVerifyAccount(server, args);
    registerGetAutoconfig(server, args);
    registerPostAutoconfig(server, args);
}

module.exports = init;
