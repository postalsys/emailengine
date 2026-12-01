'use strict';

// The MCP tool catalog the configuration page lists, grouped the way the access sections split it.

const { getToolRegistry } = require('../mcp/tools');
const { MCP_SECTIONS } = require('../token-permission-view');
const { ACTION } = require('../api-routes/permission-map');

// How the MCP config page badges a tool: by the action it dispatches under, read off the grant
// rather than the annotation hints - openWorldHint does not imply sending, the lookups and
// connection tests declare it too
const TOOL_BADGES = {
    [ACTION.SEND]: { label: 'sends email', variant: 'warning' },
    [ACTION.DESTRUCTIVE]: { label: 'destructive', variant: 'error' },
    [ACTION.READ]: { label: 'read-only', variant: 'success' },
    [ACTION.WRITE]: { label: 'write', variant: 'info' }
};

/**
 * The catalog, split the way the scopes split it: one bucket per access section in section order,
 * each tool filed under the first section whose scope covers it (so the account reads both scopes
 * share sit under management, marked as shared), the builtin tools every credential gets in a
 * bucket of their own, and anything no scope covers in `unreached` - a guardrail keeps that one
 * empty, and the page says so rather than filing such a tool under a scope it did not check.
 *
 * The catalog and the endpoint read one registry (lib/mcp/tools.js), so this list is exactly what
 * an agent receives from tools/list.
 *
 * @param {Object} server - the Hapi server
 * @param {Array} mcpTools - mcpToolGrants() output
 * @param {Object} logger - where a failure is reported; it costs the list, not the page
 * @returns {{sections: Array, unreached: Array, total: Number}}
 */
function mcpToolCatalog(server, mcpTools, logger) {
    const toolCatalog = { sections: [], unreached: [] };
    try {
        const grantsByName = new Map(mcpTools.map(entry => [entry.name, entry]));
        const buckets = new Map(Object.values(MCP_SECTIONS).map(section => [section.scope, { label: section.label, scope: section.scope, tools: [] }]));
        const everyone = { label: 'Every credential', scope: null, tools: [] };
        for (const tool of getToolRegistry(server).tools) {
            const grant = grantsByName.get(tool.name);
            const surfaces = (grant && grant.surfaces) || [];
            const entry = {
                name: tool.name,
                description: tool.description,
                badge: (grant && TOOL_BADGES[grant.builtin ? ACTION.READ : grant.action]) || TOOL_BADGES[ACTION.WRITE],
                shared: surfaces.length > 1
            };
            if (grant && grant.builtin) {
                everyone.tools.push(entry);
                continue;
            }
            const bucket = [...buckets.keys()].find(scope => surfaces.includes(scope));
            (bucket ? buckets.get(bucket).tools : toolCatalog.unreached).push(entry);
        }
        toolCatalog.sections = [...buckets.values()].concat(everyone.tools.length ? everyone : []);
    } catch (err) {
        logger.error({ msg: 'Failed to derive the MCP tool catalog', err });
    }
    toolCatalog.total = toolCatalog.sections.reduce((sum, section) => sum + section.tools.length, toolCatalog.unreached.length);
    return toolCatalog;
}

module.exports = { mcpToolCatalog, TOOL_BADGES };
