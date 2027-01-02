'use strict';

const Boom = require('@hapi/boom');

/**
 * Whether the license precondition of the API worker applies to a route: every API route, except
 * those marked `plugins.licensePrecheck: false` (the license routes, so an instance without a
 * working license can still report its state and register a key).
 * @param {Object} [routeSettings] - request.route.settings
 * @returns {boolean}
 */
function licensePreconditionApplies(routeSettings) {
    const settings = routeSettings || {};
    return (settings.tags || []).includes('api') && !(settings.plugins && settings.plugins.licensePrecheck === false);
}

const LICENSE_REQUIRED_MESSAGE =
    'EmailEngine needs a valid license key to serve the API. Register one under License in the admin interface, or with POST /v1/license. ' +
    'A new instance can start a 14-day trial, without an account, from the admin interface or with POST /v1/license/trial.';

/**
 * The answer to an API request the license precondition refuses: a 403 a client can act on, built
 * fresh per request so nothing one response adds (rate limit headers) reaches the next. A
 * suspended subscription keeps its own message and code; a missing or invalid license is
 * LicenseRequired. The check's own error text is not passed on.
 * @param {Error} err - What the license prechecks threw
 * @returns {Object} Boom error
 */
function licenseRefusal(err) {
    const suspended = err && err.statusCode === 403;
    const refusal = Boom.forbidden(suspended ? err.message : LICENSE_REQUIRED_MESSAGE);
    refusal.output.payload.code = suspended && err.code ? err.code : 'LicenseRequired';
    return refusal;
}

module.exports = { licensePreconditionApplies, licenseRefusal, LICENSE_REQUIRED_MESSAGE };
