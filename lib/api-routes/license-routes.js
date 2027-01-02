'use strict';

const Joi = require('joi');
const settings = require('../settings');
const { failAction } = require('../tools');
const { activateTrial } = require('../license-trial');
const { handleError } = require('./route-helpers');
const { licenseSchema, apiResponses } = require('../schemas');
const { IMPACT } = require('./operation-impact');

async function init(args) {
    const { server, call, CORS_CONFIG } = args;

    server.route({
        method: 'GET',
        path: '/v1/license',

        async handler(request) {
            try {
                const licenseInfo = await call({ cmd: 'license', timeout: request.headers['x-ee-timeout'] });
                if (!licenseInfo) {
                    let err = new Error('Failed to load license info');
                    err.statusCode = 403;
                    throw err;
                }
                return licenseInfo;
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Request license info',
            notes: 'Returns the license this instance runs with: whether one is active, who it was issued to and when it expires.',
            tags: ['api', 'License'],

            plugins: {
                // open while the license is missing or suspended (workers/api.js preResponse), so an
                // instance can still report its state and register a key
                licensePrecheck: false,
                mcp: {
                    name: 'get_license',
                    title: 'Get license',
                    description: 'Get the active license: who it is issued to and when it expires, or an empty object when the instance runs unlicensed.'
                },
                openapi: {
                    responses: apiResponses('Returns the active license and its expiry, or an empty object when unlicensed.', 401, 403, 429, 500)
                }
            },

            auth: {
                strategy: 'api-token',
                mode: 'required'
            },
            cors: CORS_CONFIG,

            response: {
                schema: licenseSchema.label('LicenseResponse'),
                failAction: 'log'
            }
        }
    });

    server.route({
        method: 'DELETE',
        path: '/v1/license',

        async handler(request) {
            try {
                const licenseInfo = await call({ cmd: 'removeLicense', timeout: request.headers['x-ee-timeout'] });
                if (!licenseInfo) {
                    let err = new Error('Failed to clear license info');
                    err.statusCode = 403;
                    throw err;
                }
                return licenseInfo;
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Remove license',
            notes: 'Removes the active license. The instance continues without one.',
            tags: ['api', 'License'],

            plugins: {
                // open while the license is missing or suspended (workers/api.js preResponse), so an
                // instance can still report its state and register a key
                licensePrecheck: false,
                openapi: {
                    'x-ee-impact': IMPACT.DESTRUCTIVE,
                    responses: apiResponses('Returns an empty license object. EmailEngine drops to limited mode.', 401, 403, 429, 500)
                }
            },

            auth: {
                strategy: 'api-token',
                mode: 'required'
            },
            cors: CORS_CONFIG,

            response: {
                schema: Joi.object({
                    active: Joi.boolean().example(false),
                    details: Joi.boolean().example(false),
                    type: Joi.string().example('LICENSE_EMAILENGINE')
                }).label('EmptyLicenseResponse'),
                failAction: 'log'
            }
        }
    });

    server.route({
        method: 'POST',
        path: '/v1/license',

        async handler(request) {
            try {
                const licenseInfo = await call({ cmd: 'updateLicense', license: request.payload.license, timeout: request.headers['x-ee-timeout'] });
                if (!licenseInfo) {
                    let err = new Error('Failed to update license. Check license file contents.');
                    err.statusCode = 403;
                    throw err;
                }
                return licenseInfo;
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Register a license',
            notes: 'Set up a license for EmailEngine to unlock all features',
            tags: ['api', 'License'],

            plugins: {
                // open while the license is missing or suspended (workers/api.js preResponse), so an
                // instance can still report its state and register a key
                licensePrecheck: false,
                mcp: {
                    name: 'set_license',
                    title: 'Apply license',
                    description: 'Apply a license key to this instance. Takes the full license text as issued, including its BEGIN and END lines.'
                },
                openapi: {
                    responses: apiResponses('Returns the registered license.', 400, 401, 403, 429, 500)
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
                    license: Joi.string()
                        .max(10 * 1024)
                        .required()
                        .example('-----BEGIN LICENSE-----\r\n...')
                        .description('License file')
                }).label('RegisterLicense')
            },

            response: {
                schema: licenseSchema.label('LicenseResponse'),
                failAction: 'log'
            }
        }
    });

    server.route({
        method: 'POST',
        path: '/v1/license/trial',

        async handler(request) {
            const timeout = request.headers['x-ee-timeout'];
            try {
                // Refused before the license server is asked: a trial would take the place of a paid
                // license, and one the instance can not register would be issued for nothing
                const [licenseInfo, { tract, serviceUrl }] = await Promise.all([call({ cmd: 'license', timeout }), settings.getMulti('tract', 'serviceUrl')]);
                if (licenseInfo && licenseInfo.active) {
                    throw Object.assign(new Error('This instance has an active license already'), { code: 'LicenseActive', statusCode: 409 });
                }
                if (tract) {
                    throw Object.assign(
                        new Error('This instance has had a license or a trial before, and a trial is for new instances. Register a license key instead'),
                        { code: 'TrialNotAvailable', statusCode: 409 }
                    );
                }

                // The settings API is closed without a license, so an instance without a Service URL
                // could not be given one first
                return await activateTrial({ call, serviceUrl: serviceUrl || request.url.origin, timeout });
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Start a trial',
            notes: 'Requests a 14-day trial license from postalsys.com and registers it. No account is needed. Each instance can run one trial, and only before it has had another license.',
            tags: ['api', 'License'],

            plugins: {
                // open while the license is missing, which is when a trial is started
                licensePrecheck: false,
                openapi: {
                    responses: apiResponses('Returns the registered trial license.', 400, 401, 403, 409, 429, 500, 503)
                }
            },

            auth: {
                strategy: 'api-token',
                mode: 'required'
            },
            cors: CORS_CONFIG,

            response: {
                schema: licenseSchema.label('LicenseResponse'),
                failAction: 'log'
            }
        }
    });
}

module.exports = init;
