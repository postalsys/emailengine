'use strict';

// Helper (not named *-test.js, so the Node test runner ignores it): captures the routes that
// lib/core-routes.js registers, the routes outside /v1 and the admin UI, plus /swagger.json from
// lib/openapi, by calling the same functions workers/api.js calls against the mock Hapi server.
// Route registration never runs a handler, so the stand-ins for what the worker passes in are
// never called.

const { registerCoreRoutes, registerLateCoreRoutes } = require('../../lib/core-routes');
const { registerOpenApiRoute } = require('../../lib/openapi');
const { createMockHapiServer } = require('./mock-hapi-server');

/**
 * The route configs, in registration order
 * @returns {Object[]} Hapi route configs
 * @throws when route setup registers a plugin, whose routes this capture could not see
 */
function captureCoreRouteConfigs() {
    const { server, configs, registeredPlugins } = createMockHapiServer();
    const unused = async () => {
        throw new Error('not called during route registration');
    };

    registerCoreRoutes({ server, call: unused, sendWebhook: unused, healthChecks: {}, handleOAuthCallback: unused });
    registerLateCoreRoutes({ server, call: unused });
    registerOpenApiRoute(server, {});

    if (registeredPlugins.length) {
        throw new Error(`core route setup registered plugins (${registeredPlugins.join(', ')}); register routes with server.route() so the table sees them`);
    }

    return configs;
}

module.exports = { captureCoreRouteConfigs };
