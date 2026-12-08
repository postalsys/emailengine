'use strict';

// Route-table snapshot and authentication guardrail for the routes outside /v1 and the admin UI
// (lib/core-routes.js, plus /swagger.json from lib/openapi). Until these moved out of
// workers/api.js no test could see them, so a route could be added there, or lose its `auth`
// key, without anything noticing.
//
// Every route here is reachable from wherever the API port is, and most of them on purpose with
// no credential: tracking pixels, unsubscribe links and the Graph notification callbacks are
// opened by mail clients and by Microsoft, not by an operator. So the golden table records the
// auth each route declares, and a change to it has to be made here as well, in the same diff.
//
// 'inherited' means the route takes server.auth.default(): the admin session once an admin
// password is set, and nothing before that (see .claude/rules/workers.md). Only the change stream
// page and the catch-all 404 may do that.

const test = require('node:test');
const assert = require('node:assert').strict;

const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const { captureCoreRouteConfigs } = require('./helpers/capture-core-routes');
const { describeRoutes } = require('./helpers/mock-hapi-server');
const { buildDefault } = require('./helpers/default-build');

// The calendar and contacts push routes (lib/pim/notification-routes.js), registered only while that
// feature is switched on. GOLDEN_ROUTES describes a default build, where it is off
const PIM_ROUTES = {
    'POST /pim/notify/graph': 'false',
    'POST /pim/notify/google': 'false'
};

// METHOD path -> declared auth. No /v1 route belongs here: those are lib/api-routes and its own
// guardrail (test/api-routes-table-test.js)
const GOLDEN_ROUTES = {
    'GET /': 'false',
    'GET /favicon.ico': 'false',
    'GET /licenses.html': 'false',
    'GET /LICENSE.txt': 'false',
    'GET /LICENSE_EMAILENGINE.txt': 'false',
    'GET /sbom.json': 'api-token/required',
    'GET /license.html': 'false',
    'GET /robots.txt': 'false',
    'GET /static/{file*}': 'false',
    'GET /health': 'false',
    'GET /health/ready': 'false',
    'GET /health/live': 'false',
    'GET /redirect': 'false',
    'GET /open.gif': 'false',
    'POST /unsubscribe': 'false',
    'POST /oauth/msg/notification': 'false',
    'POST /oauth/msg/lifecycle': 'false',
    'GET /oauth': 'false',
    'GET /admin/changes': 'inherited',
    'GET /metrics': 'api-token/required',
    '* /v1/{any*}': 'inherited',
    '* /{any*}': 'inherited',
    'GET /swagger.json': 'false'
};

// Requiring lib/core-routes opens the Redis and BullMQ handles of lib/db
registerRedisTeardown(redis);

test('core route table', async t => {
    const routes = describeRoutes(captureCoreRouteConfigs());
    const keys = routes.map(route => `${route.method} ${route.path}`);

    await t.test('every route is registered once', () => {
        assert.deepEqual(
            keys.filter((key, i) => keys.indexOf(key) !== i),
            []
        );
    });

    await t.test('the routes and the auth each declares match the golden table', async () => {
        // as a default build registers them: calendar and contacts support switched off
        assert.deepEqual(await buildDefault('coreRoutes'), GOLDEN_ROUTES);
    });

    await t.test('the calendar and contacts switch adds exactly its own routes', () => {
        const captured = Object.fromEntries(routes.map(route => [`${route.method} ${route.path}`, route.auth]));
        assert.deepEqual(captured, Object.assign({}, GOLDEN_ROUTES, PIM_ROUTES));
    });
});
