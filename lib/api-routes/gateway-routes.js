'use strict';

const Joi = require('joi');
const { redis } = require('../db');
const { Gateway, gatewaySmtpConfig } = require('../gateway');
const getSecret = require('../get-secret');
const { failAction, verifyAccountInfo } = require('../tools');
const { handleError, maskSecrets, MASKED, MASK_NOTE } = require('./route-helpers');
const { apiResponses, apiBoolean, formBoolean, requireTlsSchema, verifyResultSchema, listQuerySchema } = require('../schemas');
const { ENUM_DESCRIPTIONS } = require('../enum-descriptions');
const { IMPACT } = require('./operation-impact');
const { MCP_MAX_PAGE_SIZE } = require('../consts');

// Gateways store SMTP delivery errors, not OAuth2 errors, so the error shape differs from the
// account-level lastErrorSchema
// the account schemas' STARTTLS rule, on the form boolean the gateway payloads use
const gatewayRequireTlsSchema = requireTlsSchema('GatewayRequireTLS', formBoolean());

const gatewayLastErrorSchema = Joi.object({
    created: Joi.number().integer().example(1623868624153).description('Timestamp of the error as milliseconds from epoch'),
    status: Joi.string().valid('error').example('error').description('Status of the last delivery attempt').label('GatewayErrorStatus'),
    response: Joi.string().example('535 Authentication failed').description('SMTP server response for the failed delivery'),
    responseCode: Joi.number().integer().example(535).description('SMTP response code'),
    code: Joi.string().example('EAUTH').description('Error type identifier'),
    command: Joi.string().example('AUTH PLAIN').description('SMTP command that failed'),
    description: Joi.string().example('Authentication failed').description('Error description'),
    networkRouting: Joi.object()
        .unknown()
        .allow(null)
        .example({ localAddress: '198.51.100.24', name: 'relay.example.com' })
        .description('Network routing information for the delivery attempt')
        .label('GatewayErrorNetworkRouting')
})
    .unknown()
    .description('Information about the last failed delivery attempt using this gateway')
    .label('GatewayErrorEntry');

function registerListGateways(server, args) {
    const { call, CORS_CONFIG } = args;

    server.route({
        method: 'GET',
        path: '/v1/gateways',

        async handler(request) {
            try {
                let gatewayObject = new Gateway({ redis, gateway: request.params.gateway, call, secret: await getSecret() });

                const listing = await gatewayObject.listGateways(request.query.page, request.query.pageSize, request.query.query);

                for (const entry of listing.gateways || []) {
                    maskSecrets(entry);
                }

                return listing;
            } catch (err) {
                handleError(request, err);
            }
        },

        options: {
            description: 'List gateways',
            notes: 'Lists the stored SMTP gateways, one page at a time, with their delivery counters and last error. Passwords are not included.',
            tags: ['api', 'SMTP Gateway'],

            plugins: {
                mcp: {
                    name: 'list_gateways',
                    title: 'List SMTP gateways',
                    description:
                        "List the SMTP gateways (relay servers messages can be sent through instead of the account's own SMTP server), paged. Passwords are masked.",
                    bounds: { pageSize: MCP_MAX_PAGE_SIZE }
                },
                openapi: {
                    responses: apiResponses('Returns a page of configured SMTP gateways.', 400, 401, 403, 429, 500)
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
                    query: listQuerySchema('gateway ID, name, host or username', 'GatewaysListQuery')
                }).label('GatewaysFilter')
            },

            response: {
                schema: Joi.object({
                    total: Joi.number().integer().example(120).description('How many matching entries').label('TotalNumber'),
                    page: Joi.number().integer().example(0).description('Current page (0-based index)').label('PageNumber'),
                    pages: Joi.number().integer().example(24).description('Total page count').label('PagesNumber'),

                    gateways: Joi.array()
                        .items(
                            Joi.object({
                                gateway: Joi.string().max(256).required().example('example').description('Gateway ID'),
                                name: Joi.string().max(256).example('My Email Gateway').description('Display name for the gateway'),
                                deliveries: Joi.number().integer().empty('').example(100).description('Count of email deliveries using this gateway'),
                                lastUse: Joi.date()
                                    .iso()
                                    .allow(null)
                                    .example('2021-02-17T13:43:18.860Z')
                                    .description('Last delivery time. Null for gateways that have not been used yet'),
                                lastError: gatewayLastErrorSchema.allow(null)
                            }).label('GatewayResponseItem')
                        )
                        .label('GatewayEntries')
                }).label('GatewaysFilterResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerGetGateway(server, args) {
    const { call, CORS_CONFIG } = args;

    server.route({
        method: 'GET',
        path: '/v1/gateway/{gateway}',

        async handler(request) {
            let gatewayObject = new Gateway({ redis, gateway: request.params.gateway, call, secret: await getSecret() });
            try {
                let gatewayData = await gatewayObject.loadGatewayData();

                // remove secrets
                if (gatewayData.pass) {
                    gatewayData.pass = MASKED;
                }

                // A failed delivery records the proxy it used under lastError.networkRouting, which
                // is projected below - the password beside it was already masked
                maskSecrets(gatewayData);

                let result = {};

                for (let key of ['gateway', 'name', 'host', 'port', 'user', 'pass', 'secure', 'deliveries', 'lastUse', 'lastError']) {
                    if (key in gatewayData) {
                        result[key] = gatewayData[key];
                    }
                }

                return result;
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Get gateway info',
            notes: `Returns stored information about the gateway. ${MASK_NOTE}`,
            tags: ['api', 'SMTP Gateway'],

            plugins: {
                mcp: {
                    name: 'get_gateway',
                    title: 'Get SMTP gateway',
                    description: 'Get one SMTP gateway: host, port, TLS mode, username and the last delivery error. The password is masked.'
                },
                openapi: {
                    responses: apiResponses('Returns the gateway configuration. The password is masked.', 400, 401, 403, 404, 429, 500)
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
                    gateway: Joi.string().max(256).required().example('example').description('Gateway ID')
                })
            },

            response: {
                schema: Joi.object({
                    gateway: Joi.string().max(256).required().example('example').description('Gateway ID'),

                    name: Joi.string().max(256).required().example('My Email Gateway').description('Display name for the gateway'),
                    deliveries: Joi.number().integer().empty('').example(100).description('Count of email deliveries using this gateway'),
                    lastUse: Joi.date()
                        .iso()
                        .allow(null)
                        .example('2021-02-17T13:43:18.860Z')
                        .description('Last delivery time. Null for gateways that have not been used yet'),

                    user: Joi.string()
                        .empty('')
                        .trim()
                        .allow(null)
                        .max(1024)
                        .example('smtp-user')
                        .description('SMTP authentication username')
                        .label('UserName'),
                    pass: Joi.string()
                        .empty('')
                        .max(1024)
                        .example('******')
                        .description('SMTP authentication password. Always returned as the masked value "******" when a password is set')
                        .label('Password'),

                    host: Joi.string().hostname().example('smtp.gmail.com').description('Hostname to connect to').label('Hostname'),
                    port: Joi.number()
                        .integer()
                        .min(1)
                        .max(64 * 1024)
                        .example(465)
                        .description('Service port number')
                        .label('Port'),

                    secure: formBoolean()
                        .allow(null)
                        .default(false)
                        .example(true)
                        .description('Should connection use TLS. Usually true for port 465')
                        .label('GatewayTlsOptions'),
                    requireTLS: gatewayRequireTlsSchema.allow(null),

                    lastError: gatewayLastErrorSchema.allow(null)
                }).label('GatewayResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerCreateGateway(server, args) {
    const { call, CORS_CONFIG } = args;

    server.route({
        method: 'POST',
        path: '/v1/gateway',

        async handler(request) {
            let gatewayObject = new Gateway({ redis, call, secret: await getSecret() });

            try {
                let result = await gatewayObject.create(request.payload);
                return result;
            } catch (err) {
                handleError(request, err);
            }
        },

        options: {
            description: 'Register new gateway',
            notes: "Stores an SMTP relay that messages can be sent through instead of the account's own SMTP server, by naming it as `gateway` when submitting.",
            tags: ['api', 'SMTP Gateway'],

            plugins: {
                mcp: {
                    name: 'create_gateway',
                    title: 'Create SMTP gateway',
                    description:
                        'Register an SMTP gateway, a relay server messages can be sent through. Needs an id (or null to have one generated), a name, the host and the port; a password can be written but never read back.'
                },
                openapi: {
                    responses: apiResponses('Returns the registered gateway.', 400, 401, 403, 429, 500)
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
                    gateway: Joi.string()
                        .empty('')
                        .trim()
                        .max(256)
                        .allow(null)
                        .example('sendgun')
                        .description('Gateway ID. If set to `null`, a unique ID will be generated automatically')
                        .label('Gateway ID')
                        .required(),

                    name: Joi.string().empty('').max(256).example('John Smith').description('Account Name').label('Gateway Name').required(),

                    user: Joi.string()
                        .empty('')
                        .trim()
                        .default(null)
                        .max(1024)
                        .example('smtp-user')
                        .description('SMTP authentication username')
                        .label('UserName'),
                    pass: Joi.string().empty('').max(1024).default(null).example('verysecret').description('SMTP authentication password').label('Password'),

                    host: Joi.string().hostname().example('smtp.gmail.com').description('Hostname to connect to').label('Hostname').required(),
                    port: Joi.number()
                        .integer()
                        .min(1)
                        .max(64 * 1024)
                        .example(465)
                        .description('Service port number')
                        .label('Port')
                        .required(),

                    secure: formBoolean()
                        .default(false)
                        .example(true)
                        .description('Should connection use TLS. Usually true for port 465')
                        .label('GatewayCreateTlsOptions'),
                    requireTLS: gatewayRequireTlsSchema
                }).label('CreateGateway')
            },

            response: {
                schema: Joi.object({
                    gateway: Joi.string().max(256).required().example('example').description('Gateway ID'),
                    state: Joi.string()
                        .required()
                        .valid('existing', 'new')
                        .example('new')
                        .description('Whether the gateway was created or updated')
                        .meta({ enumDescriptions: ENUM_DESCRIPTIONS.entityState })
                        .label('CreateGatewayState')
                }).label('CreateGatewayResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerUpdateGateway(server, args) {
    const { call, CORS_CONFIG } = args;

    server.route({
        method: 'PUT',
        path: '/v1/gateway/edit/{gateway}',

        async handler(request) {
            let gatewayObject = new Gateway({ redis, gateway: request.params.gateway, call, secret: await getSecret() });

            try {
                return await gatewayObject.update(request.payload);
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Update gateway info',
            notes: 'Changes the stored settings of an SMTP gateway. Fields left out of the request keep their stored values, the password included.',
            tags: ['api', 'SMTP Gateway'],

            plugins: {
                mcp: {
                    name: 'update_gateway',
                    title: 'Update SMTP gateway',
                    description:
                        'Update an SMTP gateway. Send only the fields to change. Changing the host makes the next delivery authenticate to the new host with the stored password, so confirm host changes with the user.'
                },
                openapi: {
                    responses: apiResponses('Returns the updated gateway.', 400, 401, 403, 404, 429, 500)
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
                    gateway: Joi.string().max(256).required().example('example').description('Gateway ID')
                }),

                payload: Joi.object({
                    name: Joi.string().empty('').max(256).example('John Smith').description('Account Name').label('Gateway Name'),

                    user: Joi.string()
                        .empty('')
                        .trim()
                        .max(1024)
                        .allow(null)
                        .example('smtp-user')
                        .description('SMTP authentication username')
                        .label('UserName'),
                    pass: Joi.string().empty('').max(1024).allow(null).example('verysecret').description('SMTP authentication password').label('Password'),

                    host: Joi.string().hostname().empty('').example('smtp.gmail.com').description('Hostname to connect to').label('Hostname'),
                    port: Joi.number()
                        .integer()
                        .min(1)
                        .empty('')
                        .max(64 * 1024)
                        .example(465)
                        .description('Service port number')
                        .label('Port'),

                    secure: formBoolean().example(true).description('Should connection use TLS. Usually true for port 465').label('GatewayUpdateTlsOptions'),
                    requireTLS: gatewayRequireTlsSchema
                }).label('UpdateGateway')
            },

            response: {
                schema: Joi.object({
                    gateway: Joi.string().max(256).required().example('example').description('Gateway ID')
                }).label('UpdateGatewayResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerDeleteGateway(server, args) {
    const { CORS_CONFIG } = args;

    server.route({
        method: 'DELETE',
        path: '/v1/gateway/{gateway}',

        async handler(request) {
            let gatewayObject = new Gateway({
                redis,
                gateway: request.params.gateway,
                secret: await getSecret()
            });

            try {
                return await gatewayObject.delete();
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Remove SMTP gateway',
            notes: 'Deletes a stored SMTP gateway. Messages queued for it fail to deliver.',
            tags: ['api', 'SMTP Gateway'],

            plugins: {
                mcp: {
                    name: 'delete_gateway',
                    title: 'Delete SMTP gateway',
                    description: 'Remove an SMTP gateway. Messages queued through it fail to deliver. Confirm with the user before calling this.'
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
                    gateway: Joi.string().max(256).required().example('example').description('Gateway ID')
                }).label('DeleteRequest')
            },

            response: {
                schema: Joi.object({
                    gateway: Joi.string().max(256).required().example('example').description('Gateway ID'),
                    deleted: apiBoolean().default(true).description('Was the gateway deleted')
                }).label('DeleteGatewayResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerVerifyGateway(server, args) {
    const { CORS_CONFIG } = args;

    server.route({
        method: 'POST',
        path: '/v1/gateway/{gateway}/verify',

        async handler(request) {
            try {
                let gatewayObject = new Gateway({ redis, gateway: request.params.gateway, secret: await getSecret() });
                let gatewayData = await gatewayObject.loadGatewayData();

                // Only ever with the stored settings: the stored password goes to the host it was
                // stored for, and nowhere a request could name
                let verifyResult = await verifyAccountInfo(
                    redis,
                    { smtp: gatewaySmtpConfig(gatewayData) },
                    request.logger.child({ gateway: request.params.gateway, action: 'verify-gateway' })
                );

                return verifyResult.smtp;
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Verify SMTP gateway',
            notes: 'Connects to the SMTP server of a stored gateway with its stored settings and credentials, and reports whether the connection and the authentication succeeded. Nothing is sent and nothing is stored.',
            tags: ['api', 'SMTP Gateway'],

            plugins: {
                mcp: {
                    name: 'verify_gateway',
                    title: 'Check SMTP gateway',
                    description:
                        'Check that a stored SMTP gateway still connects and authenticates, with its stored settings and credentials. Nothing is sent or changed. Use it when deliveries through the gateway fail.',
                    openWorld: true
                },
                openapi: {
                    'x-ee-impact': IMPACT.READONLY,
                    responses: apiResponses('Returns the result of the connection check.', 400, 401, 403, 404, 429, 500)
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
                    gateway: Joi.string().max(256).required().example('example').description('Gateway ID')
                }).label('VerifyGatewayRequest')
            },

            response: {
                schema: verifyResultSchema('Smtp', '535 Authentication failed'),
                failAction: 'log'
            }
        }
    });
}

async function init(args) {
    const { server } = args;

    registerListGateways(server, args);
    registerGetGateway(server, args);
    registerCreateGateway(server, args);
    registerUpdateGateway(server, args);
    registerDeleteGateway(server, args);
    registerVerifyGateway(server, args);
}

module.exports = init;
