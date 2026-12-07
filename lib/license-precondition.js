'use strict';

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

module.exports = { licensePreconditionApplies };
