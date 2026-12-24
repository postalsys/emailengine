'use strict';

// Who reaches the webhook route writes: the `webhook-routes` group is grantable but never implicit,
// the MCP management scope offers it at the Administer level only, and the mail scope never does.

const test = require('node:test');
const assert = require('node:assert').strict;

const { check } = require('../lib/token-permissions');
const {
    ACTION,
    GROUP,
    GRANTABLE_GROUPS,
    IMPLICIT_GROUPS,
    ROUTE_GROUPS,
    RECORD_ONLY_SURFACE_GRANTS,
    perRequestSurfaceAdmits,
    surfaceBoundAdmits
} = require('../lib/api-routes/permission-map');
const { boundRouteBinding } = require('../lib/api-routes/account-binding');
const { MCP_SECTIONS, mcpGrantsFor } = require('../lib/token-permission-view');

const WRITE = { action: ACTION.WRITE, group: GROUP.WEBHOOK_ROUTES };
const DELETE = { action: ACTION.DESTRUCTIVE, group: GROUP.WEBHOOK_ROUTES };
const READ_ROUTES = { action: ACTION.READ, group: GROUP.WEBHOOK };

const allowed = (tokenData, operation) => check({ tokenData, operation }).allowed;

// What an MCP-minted token can reach: its scopes admit the operation and its record grants it
const mcpReaches = (choice, operation) => {
    const minted = mcpGrantsFor(choice);
    return (
        perRequestSurfaceAdmits(minted.scopes, operation, { hasRecord: true }) && allowed({ scopes: minted.scopes, permissions: minted.permissions }, operation)
    );
};

test('webhook route write permissions', async t => {
    await t.test('the group holds the four write routes and is grantable, never implicit', () => {
        assert.ok(GRANTABLE_GROUPS.includes(GROUP.WEBHOOK_ROUTES));
        assert.ok(!IMPLICIT_GROUPS.includes(GROUP.WEBHOOK_ROUTES));
        assert.deepEqual(
            [...ROUTE_GROUPS].filter(([, group]) => group === GROUP.WEBHOOK_ROUTES).map(([route]) => route),
            [
                'POST /v1/webhookRoutes',
                'PUT /v1/webhookRoutes/webhookRoute/{webhookRoute}',
                'DELETE /v1/webhookRoutes/webhookRoute/{webhookRoute}',
                'POST /v1/webhookRoutes/webhookRoute/{webhookRoute}/test'
            ]
        );
        // the reads stay where they were
        assert.equal(ROUTE_GROUPS.get('GET /v1/webhookRoutes'), GROUP.WEBHOOK);
        assert.equal(ROUTE_GROUPS.get('GET /v1/webhookRoutes/webhookRoute/{webhookRoute}'), GROUP.WEBHOOK);
    });

    await t.test('an unrestricted token reaches the writes', () => {
        assert.ok(allowed({ scopes: ['api'] }, WRITE));
        assert.ok(allowed({ scopes: ['api'] }, DELETE));
    });

    await t.test('a narrowed REST token reaches them only when its record names the group', () => {
        assert.ok(allowed({ permissions: { actions: ['read', 'write'], groups: ['webhook', 'webhook-routes'] } }, WRITE));
        assert.ok(!allowed({ permissions: { actions: ['read', 'write'], groups: ['webhook', 'webhook-routes'] } }, DELETE));
        assert.ok(!allowed({ permissions: { actions: ['read', 'write', 'destructive'], groups: ['webhook'] } }, WRITE));
        // a record from before the group existed, with no groups axis, does not gain it
        assert.ok(!allowed({ permissions: { actions: ['read', 'write', 'destructive'] } }, WRITE));
        assert.ok(allowed({ permissions: { actions: ['read'] } }, READ_ROUTES));
    });

    await t.test('an account-bound token is held to its own routes by the binding table', () => {
        assert.equal(boundRouteBinding('POST', '/v1/webhookRoutes'), 'token');
        assert.equal(boundRouteBinding('GET', '/v1/webhookRoutes'), 'token');
        for (const method of ['GET', 'PUT', 'DELETE']) {
            assert.equal(boundRouteBinding(method, '/v1/webhookRoutes/webhookRoute/{webhookRoute}'), 'record');
        }
        assert.equal(boundRouteBinding('POST', '/v1/webhookRoutes/webhookRoute/{webhookRoute}/test'), 'record');
        // the instance-wide test endpoint stays out of a bound token's reach
        assert.equal(boundRouteBinding('POST', '/v1/webhooks/test'), null);
    });

    await t.test('MCP management: Administer only, never Observe or Operate', () => {
        for (const level of ['observe', 'operate']) {
            assert.ok(!mcpReaches({ manage: level, mail: 'none' }, WRITE), level);
            assert.ok(!mcpReaches({ manage: level, mail: 'none' }, DELETE), level);
        }
        assert.ok(mcpReaches({ manage: 'administer', mail: 'none' }, WRITE));
        assert.ok(mcpReaches({ manage: 'administer', mail: 'none' }, DELETE));
        assert.ok(mcpReaches({ manage: 'observe', mail: 'none' }, READ_ROUTES), 'reading routes is still Observe');
    });

    await t.test('a record-less mcp-manage token is refused the writes the table gained', () => {
        assert.ok(!perRequestSurfaceAdmits(['mcp-manage'], WRITE));
        assert.ok(!perRequestSurfaceAdmits(['mcp-manage'], DELETE));
        assert.ok(perRequestSurfaceAdmits(['mcp-manage'], WRITE, { hasRecord: true }));
        assert.ok(perRequestSurfaceAdmits(['mcp-manage'], READ_ROUTES), 'the reads it always had stay');
        assert.ok(!surfaceBoundAdmits({ scopes: ['mcp-manage'] }, WRITE));
        assert.ok(surfaceBoundAdmits({ scopes: ['mcp-manage'] }, WRITE, { hasRecord: true }));
        // the mail table never had them, record or not
        assert.ok(!perRequestSurfaceAdmits(['mcp'], WRITE, { hasRecord: true }));
        // every record-only pair is on its surface's table, or it would be dead weight
        for (const [scope, grants] of Object.entries(RECORD_ONLY_SURFACE_GRANTS)) {
            for (const grant of grants) {
                assert.ok(perRequestSurfaceAdmits([scope], grant, { hasRecord: true }), `${scope} ${grant.action}:${grant.group}`);
            }
        }
    });

    await t.test('testing the global target starts at Operate, and never reaches a token minted before it', () => {
        const TEST_TARGET = { action: ACTION.WRITE, group: GROUP.WEBHOOK };
        assert.ok(!mcpReaches({ manage: 'observe', mail: 'none' }, TEST_TARGET));
        assert.ok(mcpReaches({ manage: 'operate', mail: 'none' }, TEST_TARGET));
        assert.ok(mcpReaches({ manage: 'administer', mail: 'none' }, TEST_TARGET));
        // a record-less token, and an Operate token whose grant list predates the pair
        assert.ok(!perRequestSurfaceAdmits(['mcp-manage'], TEST_TARGET));
        const older = mcpGrantsFor({ manage: 'operate', mail: 'none' }).permissions.grants.filter(
            grant => !(grant.action === TEST_TARGET.action && grant.group === TEST_TARGET.group)
        );
        assert.ok(!allowed({ scopes: ['mcp-manage'], permissions: { grants: older } }, TEST_TARGET));
    });

    await t.test('MCP mail: no level reaches the writes', () => {
        for (const level of MCP_SECTIONS.mail.levels.map(entry => entry.value)) {
            assert.ok(!mcpReaches({ manage: 'none', mail: level }, WRITE), level);
            assert.ok(!mcpReaches({ manage: 'none', mail: level }, DELETE), level);
        }
    });

    await t.test('the Administer wording says so', () => {
        const administer = MCP_SECTIONS.manage.levels.find(level => level.value === 'administer');
        assert.match(administer.hint, /webhook routes/);
        assert.match(administer.groups, /webhook route setup/i);
        const operate = MCP_SECTIONS.manage.levels.find(level => level.value === 'operate');
        assert.doesNotMatch(operate.groups, /webhook route setup/i);
    });
});
