'use strict';

// CSRF protection of the browser surfaces: @hapi/crumb's double-submit check, a `crumb` cookie
// that every form posts back.
//
// One thing is added to the plugin. With its default autoGenerate it sets a crumb on every
// response whose request it read none from, and on a route that opts out of the check
// (`plugins: { crumb: false }`) it never reads the cookie, so every request to such a route was
// answered with a new crumb in place of the one the browser held. Any form already on screen
// then failed with a 403 when it was submitted. The device-bound session refresh
// (POST /admin/dbsc/refresh) is such a route and the browser calls it on its own every ten
// minutes, so an admin who had a page open across a refresh lost the next submit: the MCP
// consent page refused an approval that way. keepCrumb() hands the plugin the crumb the request
// already carries on those routes, so it has nothing to replace.

const Crumb = require('@hapi/crumb');
const { isMachineRoute, acceptsSession } = require('./security-headers');

const CRUMB_KEY = 'crumb';

/**
 * onPostAuth extension, registered ahead of the plugin's own: on a route that opts out of the
 * check, the crumb the browser already holds stays the crumb
 * @param {Object} request Hapi request
 * @param {Object} h Hapi response toolkit
 * @returns {symbol} h.continue
 */
function keepCrumb(request, h) {
    const plugins = (request.route && request.route.settings && request.route.settings.plugins) || {};
    const optedOut = Object.hasOwn(plugins, 'crumb') && !plugins.crumb;
    const held = request.state && request.state[CRUMB_KEY];
    if (optedOut && typeof held === 'string' && held) {
        request.plugins.crumb = held;
    }
    return h.continue;
}

/**
 * A machine client holds no crumb, but a route that also takes the session cookie is reachable
 * from a browser and keeps the check whatever its tags say
 * @param {Object} request Hapi request
 * @returns {boolean} True when the request is not checked
 */
function skipsCrumb(request) {
    const settings = (request.route && request.route.settings) || {};
    return isMachineRoute(settings.tags || []) && !acceptsSession(settings.auth);
}

/**
 * @param {Object} server Hapi server
 * @param {boolean} secureCookie Mark the cookie Secure
 */
async function registerCsrfProtection(server, secureCookie) {
    server.ext('onPostAuth', keepCrumb);

    await server.register({
        plugin: Crumb,
        options: {
            key: CRUMB_KEY,
            cookieOptions: {
                isSecure: secureCookie
            },
            skip: skipsCrumb
        }
    });
}

module.exports = { registerCsrfProtection, keepCrumb, skipsCrumb };
