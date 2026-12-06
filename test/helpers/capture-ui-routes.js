'use strict';

// Helper (not named *-test.js, so the Node test runner ignores it): captures the list of
// "METHOD path" pairs that lib/routes-ui.js registers, in registration order and WITHOUT
// de-duplication (so callers can detect duplicate registrations), using a bare mock Hapi
// server. Route registration is synchronous and never touches Redis or the `call` RPC, so
// the mock is sufficient.

// Registration runs once per process: routes-ui.js is required and invoked a single time, and
// both accessors below read the same capture.
const { createMockHapiServer, describeRoutes } = require('./mock-hapi-server');

let capture = null;

function captureAll() {
    if (capture) {
        return capture;
    }

    const { server: mockServer, configs } = createMockHapiServer();

    const mockCall = async () => ({});

    const routesUi = require('../../lib/routes-ui');
    routesUi(mockServer, mockCall);

    capture = configs;
    return capture;
}

// "METHOD path" pairs in registration order, without de-duplication, so callers can detect a
// route registered twice
function captureRoutes() {
    return describeRoutes(captureAll()).map(route => `${route.method} ${route.path}`);
}

// The full route configurations, for guardrails that look past method and path (e.g. which
// routes opt into header-based crumb validation)
function captureRouteConfigs() {
    return captureAll();
}

module.exports = { captureRoutes, captureRouteConfigs };
