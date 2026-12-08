'use strict';

// Run by test/pim-switch-off-test.js in a child process whose environment turns calendar and
// contacts support off: builds the API route table, the MCP tool registry and the OpenAPI
// document the way an instance with the default configuration does, and prints what it found.

const { captureApiRoutes } = require('./capture-api-routes');
const { captureCoreRouteConfigs } = require('./capture-core-routes');
const { buildOpenApiSpec } = require('./build-openapi-spec');
const { getToolRegistry } = require('../../lib/mcp/tools');
const { GROUP } = require('../../lib/api-routes/permission-map');
const { pimFeatureEnabled } = require('../../lib/pim/feature');

(async () => {
    const { routes } = await captureApiRoutes();
    const { tools } = getToolRegistry({ table: () => routes });
    const spec = await buildOpenApiSpec();
    process.stdout.write(
        JSON.stringify({
            enabled: pimFeatureEnabled,
            paths: routes.map(route => route.path),
            corePaths: captureCoreRouteConfigs().map(route => route.path),
            tools: tools.map(tool => tool.name),
            groups: Object.values(GROUP),
            tags: (spec.tags || []).map(tag => tag.name),
            schemas: Object.keys(spec.components.schemas)
        })
    );
    process.exit(0);
})().catch(err => {
    process.stderr.write(err.stack);
    process.exit(1);
});
