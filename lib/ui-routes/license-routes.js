'use strict';

// The admin UI's license page (/admin/config/license): showing the license and the subscription
// behind it, registering and removing a key, requesting a trial, and "Check subscription now"
// (lib/license-subscription.js decides what an answer of the license server does).

const Joi = require('joi');
const os = require('os');
const packageData = require('../../package.json');
const { fetch: fetchCmd } = require('undici');
const settings = require('../settings');
const { failAction, httpAgent } = require('../tools');
const { isSuspended } = require('../license-subscription');
const { licensePageContext, licensePageExtras, offersAnswer, recheckFlash } = require('../license-page');

const { licenseServerUrl } = require('../external-endpoints');

function registerGetConfigLicense(server, args) {
    const { call } = args;

    server.route({
        method: 'GET',
        path: '/admin/config/license',
        async handler(request, h) {
            // the answer reflects the check, which can have changed the state the request started with
            let licenseInfo = (await call({ cmd: 'checkLicense' })) || request.app.licenseInfo;
            request.app.licenseInfo = licenseInfo;

            return h.view('config/license', licensePageContext(licenseInfo, await licensePageExtras(licenseInfo, request.logger)), {
                layout: 'app'
            });
        }
    });
}

// What the missing-license card shows beside "Start a 14-day trial": the page itself never waits for
// the license server, the card asks here once it is drawn (static/js/license-offers.js)
function registerGetConfigLicenseOffers(server) {
    server.route({
        method: 'GET',
        path: '/admin/config/license/offers',
        async handler(request) {
            return await offersAnswer(request.app.licenseInfo, request.logger);
        }
    });
}

function registerPostConfigLicense(server, args) {
    const { call } = args;

    server.route({
        method: 'POST',
        path: '/admin/config/license',
        async handler(request, h) {
            try {
                // update license
                const licenseInfo = await call({ cmd: 'updateLicense', license: request.payload.license });
                if (!licenseInfo) {
                    let err = new Error('Failed to update license. Check license file contents.');
                    err.statusCode = 403;
                    err.details = { license: err.message };
                    throw err;
                }

                if (licenseInfo.active) {
                    await request.flash({ type: 'info', message: `License activated` });
                }

                return h.redirect('/admin/config/license');
            } catch (err) {
                await request.flash({ type: 'danger', message: `Couldn't register license. Check the key and try again.` });
                request.logger.warn({ msg: 'Failed to register license key', err });

                let context = licensePageContext(
                    request.app.licenseInfo,
                    Object.assign({ errors: err.details }, await licensePageExtras(request.app.licenseInfo, request.logger))
                );
                context.showLicenseText = context.showLicenseText || !!(err.details && err.details.license);
                return h.view('config/license', context, {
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

                    await request.flash({ type: 'danger', message: `Couldn't register license. Check the key and try again.` });
                    request.logger.warn({ msg: 'Failed to register license key', err });

                    let context = licensePageContext(
                        request.app.licenseInfo,
                        Object.assign({ errors }, await licensePageExtras(request.app.licenseInfo, request.logger))
                    );
                    context.showLicenseText = context.showLicenseText || !!errors.license;
                    return h
                        .view('config/license', context, {
                            layout: 'app'
                        })
                        .takeover();
                },

                payload: Joi.object({
                    license: Joi.string()
                        .max(10 * 1024)
                        .required()
                        .example('-----BEGIN LICENSE-----\r\n...')
                        .description('License file')
                }).label('RegisterLicense')
            }
        }
    });
}

function registerPostConfigLicenseDelete(server, args) {
    const { call } = args;

    server.route({
        method: 'POST',
        path: '/admin/config/license/delete',
        async handler(request, h) {
            try {
                const licenseInfo = await call({ cmd: 'removeLicense' });
                if (!licenseInfo) {
                    let err = new Error('Failed to clear license info');
                    err.statusCode = 403;
                    throw err;
                } else {
                    await request.flash({ type: 'info', message: `License removed` });
                }

                return h.redirect('/admin/config/license');
            } catch (err) {
                await request.flash({ type: 'danger', message: `Couldn't remove license. Try again.` });
                request.logger.error({ msg: 'Failed to unregister license key', err, remoteAddress: request.app.ip });
                return h.redirect('/admin/config/license');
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
                    await request.flash({ type: 'danger', message: `Couldn't remove license. Try again.` });
                    request.logger.error({ msg: 'Failed to unregister license key', err });

                    return h.redirect('/admin/config/license').takeover();
                },

                payload: Joi.object({})
            }
        }
    });
}

function registerPostConfigLicenseRecheck(server, args) {
    const { call } = args;

    server.route({
        method: 'POST',
        path: '/admin/config/license/recheck',
        async handler(request, h) {
            try {
                let wasPaused = isSuspended(request.app.licenseInfo);
                let result = await call({ cmd: 'checkLicense', force: true });
                await request.flash(recheckFlash(result, wasPaused));
            } catch (err) {
                await request.flash({ type: 'danger', message: `Couldn't check the subscription. Try again.` });
                request.logger.error({ msg: 'Failed to check the subscription', err });
            }
            return h.redirect('/admin/config/license');
        },
        options: {
            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                async failAction(request, h, err) {
                    await request.flash({ type: 'danger', message: `Couldn't check the subscription. Try again.` });
                    request.logger.error({ msg: 'Failed to check the subscription', err });

                    return h.redirect('/admin/config/license').takeover();
                },

                payload: Joi.object({})
            }
        }
    });
}

function registerPostConfigLicenseTrial(server, args) {
    const { call } = args;

    server.route({
        method: 'POST',
        path: '/admin/config/license/trial',
        async handler(request) {
            try {
                // provision new trial license

                let headers = {
                    'Content-Type': 'application/json',
                    'User-Agent': `${packageData.name}/${packageData.version} (+${packageData.homepage})`
                };

                let res = await fetchCmd(`${licenseServerUrl()}/licenses/trial`, {
                    method: 'post',
                    body: JSON.stringify({
                        version: packageData.version,
                        app: '@postalsys/emailengine-app',
                        hostname: os.hostname() || 'localhost',
                        url: (await settings.get('serviceUrl')) || ''
                    }),
                    headers,
                    dispatcher: httpAgent.retry
                });

                if (!res.ok) {
                    let err = new Error(res.statusText || `Invalid response: ${res.status} ${res.statusText}`);
                    err.statusCode = res.status;

                    try {
                        err.response = await res.json();
                    } catch (err) {
                        // ignore
                    }

                    throw err;
                }

                const data = await res.json();

                let licenseFile = `-----BEGIN LICENSE-----
${Buffer.from(data.content, 'base64url').toString('base64')}
-----END LICENSE-----`;

                const licenseInfo = await call({ cmd: 'updateLicense', license: licenseFile });
                if (!licenseInfo) {
                    let err = new Error('Failed to update license. Check license file contents.');
                    err.statusCode = 403;
                    err.details = { license: err.message };
                    throw err;
                }

                if (licenseInfo.active) {
                    await request.flash({ type: 'info', message: `Trial activated` });
                    return { success: true, message: `Trial activated` };
                }

                throw new Error('Failed to activate provisioned trial license');
            } catch (err) {
                request.logger.error({ msg: 'Failed to provision a trial license key', err, remoteAddress: request.app.ip });
                return { success: false, error: (err.response && err.response.error) || err.message };
            }
        },
        options: {
            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                failAction
            }
        }
    });
}

module.exports = (server, args) => {
    registerGetConfigLicense(server, args);
    registerGetConfigLicenseOffers(server, args);
    registerPostConfigLicense(server, args);
    registerPostConfigLicenseDelete(server, args);
    registerPostConfigLicenseRecheck(server, args);
    registerPostConfigLicenseTrial(server, args);
};
