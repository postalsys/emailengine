'use strict';

// Helper (not named *-test.js, so the Node test runner ignores it): the bare mock Hapi server the
// route-table captures register routes against (capture-api-routes.js, capture-ui-routes.js,
// capture-core-routes.js). Route registration never runs a handler, so a server that only records
// route configs and plugin registrations is enough; every other server method is a no-op.

/**
 * @returns {Object} { server, configs, registeredPlugins } - the mock server, the route configs in
 *   registration order (arrays flattened), and the names of the plugins registered through it.
 *   Routes a plugin registers never reach server.route() here, so a capture that cares about
 *   completeness asserts registeredPlugins stays empty.
 */
function createMockHapiServer() {
    const configs = [];
    const registeredPlugins = [];

    const route = cfg => {
        if (Array.isArray(cfg)) {
            cfg.forEach(route);
            return;
        }
        configs.push(cfg);
    };

    const register = registration => {
        for (const entry of [].concat(registration || [])) {
            const plugin = (entry && entry.plugin) || entry;
            registeredPlugins.push((plugin && (plugin.name || (plugin.pkg && plugin.pkg.name))) || 'unnamed plugin');
        }
    };

    const server = new Proxy(
        { route, register, auth: { settings: { default: null }, default() {} } },
        {
            get(target, prop) {
                if (prop in target) {
                    return target[prop];
                }
                return () => {};
            }
        }
    );

    return { server, configs, registeredPlugins };
}

/**
 * What a route wrote for `auth`: 'false' is deliberately public, 'inherited' takes
 * server.auth.default() (the admin session, installed only once an admin password is set),
 * otherwise "strategy/mode"
 * @param {*} auth - the route's `options.auth`
 * @returns {string}
 */
function describeAuth(auth) {
    if (auth === false) {
        return 'false';
    }
    if (auth === undefined) {
        return 'inherited';
    }
    if (typeof auth === 'string') {
        return auth;
    }
    return [auth.strategy || (auth.strategies || []).join('|'), auth.mode].filter(Boolean).join('/');
}

/**
 * Route configs reduced to one entry per method
 * @param {Object[]} configs - Hapi route configs
 * @returns {Array<{method: string, path: string, auth: string}>}
 */
function describeRoutes(configs) {
    return configs.flatMap(cfg => {
        const options = cfg.options || cfg.config || {};
        return [].concat(cfg.method).map(method => ({ method: String(method).toUpperCase(), path: cfg.path, auth: describeAuth(options.auth) }));
    });
}

module.exports = { createMockHapiServer, describeAuth, describeRoutes };
