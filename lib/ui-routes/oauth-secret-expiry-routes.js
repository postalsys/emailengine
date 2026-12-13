'use strict';

// The client secret expiry of a Microsoft OAuth2 app on its admin page: the view context of the
// "Client secret expires" row and of the warning above the page, "Check now", and the date an
// operator enters by hand while EmailEngine cannot read it (lib/oauth/secret-expiry.js).

const Joi = require('joi');
const Boom = require('@hapi/boom');
const { oauth2Apps } = require('../oauth2-apps');
const { secretExpiryState, secretExpiryWording, checkSecretExpiry, appliesTo } = require('../oauth/secret-expiry');
const { withTimeout } = require('../utils/with-timeout');
const { clientSecretExpiresAtSchema } = require('../schemas');
const { adminUrl } = require('./route-helpers');

// "Check now" waits for the answer, but not for ever
const CHECK_TIMEOUT = 30 * 1000;

/**
 * The view context of an app's client secret expiry
 * @param {Object} app - app record with meta
 * @param {number} [now]
 * @returns {Object|null} null for an app the expiry does not apply to
 */
function secretExpiryContext(app, now) {
    let state = secretExpiryState(app, now);
    if (!state) {
        return null;
    }
    let wording = secretExpiryWording(state);

    let context = Object.assign({}, state, {
        sourceGraph: state.source === 'graph',
        sourceManual: state.source === 'manual',
        notListed: state.status === 'notListed',
        // the date an operator may enter: only while the check cannot read it
        unavailable: state.status === 'unavailable',
        manualDate: app.clientSecretExpiresAt ? new Date(app.clientSecretExpiresAt).toISOString().slice(0, 10) : '',
        wording
    });

    if (wording) {
        context.badge = { variant: state.level === 'warning' || !state.expiresAt ? 'warning' : 'error', label: wording.badge };
        context.notice = { warning: state.level === 'warning', message: `The client secret ${wording.predicate}.` };
    } else if (state.expiresAt) {
        context.badge = { variant: 'success', label: 'Valid' };
    } else {
        context.badge = { variant: 'neutral', label: state.status === 'unchecked' ? 'Not checked yet' : 'Expiry unknown' };
    }

    return context;
}

/**
 * The badge of the apps list, only for a secret that needs attention. Short, since the list's
 * cells do not wrap; the sentence is its tooltip
 * @param {Object|null} context - secretExpiryContext()
 * @returns {{variant: string, label: string, title: string}|null}
 */
function secretListBadge(context) {
    if (!context || !context.wording) {
        return null;
    }
    return { variant: context.badge.variant, label: context.wording.short, title: `Client secret ${context.wording.predicate}` };
}

async function loadMicrosoftApp(appId) {
    let app = await oauth2Apps.get(appId);
    if (!app || !appliesTo(app)) {
        throw Boom.notFound('Application was not found.');
    }
    return app;
}

const paramsSchema = Joi.object({
    app: Joi.string().empty('').max(255).example('AAABhaBPHscAAAAH').label('OAuth2AppId').required()
});

function registerPostCheck(server, deps) {
    server.route({
        method: 'POST',
        path: '/admin/config/oauth/app/{app}/secret-expiry/check',
        async handler(request, h) {
            const appId = request.params.app;
            try {
                await loadMicrosoftApp(appId);
                let outcome = await withTimeout(deps.check(appId), CHECK_TIMEOUT, 'The request to Microsoft Entra');

                let message = 'Checked the client secret with Microsoft Entra';
                let type = 'info';
                if (outcome && outcome.status === 'notListed') {
                    message = 'Microsoft Entra does not list the client secret this app holds';
                    type = 'warning';
                } else if (outcome && outcome.status === 'unavailable') {
                    message = 'EmailEngine could not read the client secret expiry from Microsoft Entra';
                    type = 'warning';
                }
                await request.flash({ type, message });
            } catch (err) {
                if (err.isBoom && err.output.statusCode === 404) {
                    throw err;
                }
                request.logger.error({ msg: 'Failed to check the client secret expiry', err, app: appId });
                await request.flash({ type: 'danger', message: `Failed to check the client secret${err.message ? `: ${err.message}` : ''}` });
            }
            return h.redirect(adminUrl`/admin/config/oauth/app/${appId}`);
        },
        options: {
            validate: {
                options: { stripUnknown: true, abortEarly: false, convert: true },
                async failAction(request, h) {
                    return h.redirect('/admin/config/oauth').takeover();
                },
                params: paramsSchema
            }
        }
    });
}

function registerPostManual(server) {
    server.route({
        method: 'POST',
        path: '/admin/config/oauth/app/{app}/secret-expiry',
        async handler(request, h) {
            const appId = request.params.app;
            await loadMicrosoftApp(appId);
            // a partial update: a date alone changes nothing about the app's authentication
            await oauth2Apps.update(appId, { clientSecretExpiresAt: request.payload.clientSecretExpiresAt || null }, { partial: true });
            await request.flash({
                type: 'info',
                message: request.payload.clientSecretExpiresAt ? 'Client secret expiry saved' : 'Client secret expiry cleared'
            });
            return h.redirect(adminUrl`/admin/config/oauth/app/${appId}`);
        },
        options: {
            validate: {
                options: { stripUnknown: true, abortEarly: false, convert: true },
                async failAction(request, h) {
                    await request.flash({ type: 'danger', message: 'Enter the expiry as a date' });
                    return h.redirect(adminUrl`/admin/config/oauth/app/${request.params.app}`).takeover();
                },
                params: paramsSchema,
                payload: Joi.object({
                    clientSecretExpiresAt: clientSecretExpiresAtSchema
                })
            }
        }
    });
}

/**
 * @param {Object} server - hapi server
 * @param {Object} [deps] - { check } for tests
 */
function registerSecretExpiryRoutes(server, deps) {
    deps = Object.assign({ check: appId => checkSecretExpiry(appId) }, deps || {});
    registerPostCheck(server, deps);
    registerPostManual(server);
}

module.exports = { registerSecretExpiryRoutes, secretExpiryContext, secretListBadge };
