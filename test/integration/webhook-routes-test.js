'use strict';

// Webhook routes written over the live API and through the MCP endpoint with restricted
// credentials: the real api-token strategy, the permission group, the allowlist and the script
// refusal, end to end. The rules themselves are unit tested in test/webhook-route-*-test.js.

require('../../lib/load-env').loadEnvFile();

const config = require('@zone-eu/wild-config');
const supertest = require('supertest');
const test = require('node:test');
const assert = require('node:assert').strict;

const tokens = require('../../lib/tokens');
const { redis } = require('../../lib/db');
const { mcpGrantsFor } = require('../../lib/token-permission-view');
const registerRedisTeardown = require('../helpers/redis-teardown');

registerRedisTeardown(redis);

// Static access token provisioned via `preparedToken` in config/test.toml (scope "*")
const accessToken = '2aa97ad0456d6624a55d30780aa2ff61bfb7edc6fa00935b40814b271e718660';
const baseUrl = `http://127.0.0.1:${config.api.port}`;

const authed = supertest.agent(baseUrl).auth(accessToken, { type: 'bearer' });
const as = token => supertest.agent(baseUrl).auth(token, { type: 'bearer' });

let rpcId = 0;
const mcpCall = (token, method, params) =>
    supertest(baseUrl)
        .post('/mcp')
        .auth(token, { type: 'bearer' })
        .set('MCP-Protocol-Version', '2025-06-18')
        .send({ jsonrpc: '2.0', id: ++rpcId, method, params: params || {} });

test('webhook routes with restricted credentials', async t => {
    const created = [];
    const provisioned = [];
    let previous;

    t.before(async () => {
        const stored = await authed.get('/v1/settings?webhookRouteTargetHosts=true&mcpEnabled=true');
        previous = stored.body;
        const res = await authed.post('/v1/settings').send({ webhookRouteTargetHosts: ['hooks.example.com'], mcpEnabled: true });
        assert.equal(res.status, 200, JSON.stringify(res.body));
    });

    t.after(async () => {
        for (const id of created) {
            await authed.delete(`/v1/webhookRoutes/webhookRoute/${id}`);
        }
        for (const token of provisioned) {
            await tokens.delete(token).catch(() => false);
        }
        await authed.post('/v1/settings').send({
            webhookRouteTargetHosts: (previous && previous.webhookRouteTargetHosts) || [],
            mcpEnabled: !!(previous && previous.mcpEnabled)
        });
    });

    const provision = async opts => {
        const token = await tokens.provision(Object.assign({ nolog: true }, opts));
        provisioned.push(token);
        return token;
    };

    await t.test('REST: a narrowed token needs the webhook-routes group', async () => {
        const token = await provision({
            scopes: ['api'],
            description: 'routes without the group',
            permissions: { actions: ['read', 'write'], groups: ['webhook'] }
        });
        const res = await as(token)
            .post('/v1/webhookRoutes')
            .send({ name: 'x', targetUrl: 'https://hooks.example.com/x', filter: { events: ['messageNew'] } });
        assert.equal(res.status, 403);
        assert.deepEqual(res.body.requiredPermission, { action: 'write', group: 'webhook-routes' });
    });

    await t.test('REST: a narrowed token with the group writes the filter, to listed hosts only', async () => {
        const token = await provision({
            scopes: ['api'],
            description: 'route agent',
            permissions: { actions: ['read', 'write', 'destructive'], groups: ['webhook', 'webhook-routes'] }
        });
        const agent = as(token);

        const scripted = await agent.post('/v1/webhookRoutes').send({ name: 'x', targetUrl: 'https://hooks.example.com/x', content: { fn: 'return true;' } });
        assert.equal(scripted.status, 403);
        assert.equal(scripted.body.code, 'ScriptsNotAllowed');

        const elsewhere = await agent
            .post('/v1/webhookRoutes')
            .send({ name: 'x', targetUrl: 'https://other.example.com/x', filter: { events: ['messageNew'] } });
        assert.equal(elsewhere.status, 403);
        assert.equal(elsewhere.body.code, 'TargetHostNotAllowed');

        const ok = await agent.post('/v1/webhookRoutes').send({
            name: 'Integration agent route',
            targetUrl: 'https://hooks.example.com/in',
            customHeaders: [{ key: 'Authorization', value: 'Bearer integration' }],
            filter: { events: ['messageNew'], paths: ['INBOX'] }
        });
        assert.equal(ok.status, 200, JSON.stringify(ok.body));
        created.push(ok.body.id);

        const read = await authed.get(`/v1/webhookRoutes/webhookRoute/${ok.body.id}`);
        assert.equal(read.status, 200);
        assert.deepEqual(read.body.filter, { events: ['messageNew'], paths: ['INBOX'] });
        assert.equal(read.body.createdBy, tokens.tokenId(token));
        assert.equal(read.body.customHeaders[0].value, '******');

        // retargeting without resending the headers drops them
        await authed.post('/v1/settings').send({ webhookRouteTargetHosts: ['hooks.example.com', 'other.example.com'] });
        const moved = await agent.put(`/v1/webhookRoutes/webhookRoute/${ok.body.id}`).send({ targetUrl: 'https://other.example.com/in' });
        assert.equal(moved.status, 200, JSON.stringify(moved.body));
        assert.deepEqual((await authed.get(`/v1/webhookRoutes/webhookRoute/${ok.body.id}`)).body.customHeaders, []);
    });

    await t.test('REST: an unrestricted token still writes scripts, and a restricted one can not change that route', async () => {
        const res = await authed
            .post('/v1/webhookRoutes')
            .send({ name: 'Integration scripted route', targetUrl: 'http://127.0.0.1:1/x', enabled: false, content: { fn: 'return false;' } });
        assert.equal(res.status, 200, JSON.stringify(res.body));
        created.push(res.body.id);

        const token = await provision({
            scopes: ['api'],
            description: 'route agent 2',
            permissions: { actions: ['read', 'write'], groups: ['webhook', 'webhook-routes'] }
        });
        const locked = await as(token).put(`/v1/webhookRoutes/webhookRoute/${res.body.id}`).send({ enabled: true });
        assert.equal(locked.status, 403);
        assert.equal(locked.body.code, 'ScriptedRouteLocked');
    });

    await t.test('MCP: Administer creates a route with the filter, Operate does not see the tool', async () => {
        const administer = await provision({ ...mcpGrantsFor({ manage: 'administer', mail: 'none' }), description: 'MCP route administer' });
        const operate = await provision({ ...mcpGrantsFor({ manage: 'operate', mail: 'none' }), description: 'MCP route operate' });

        const listed = await mcpCall(administer, 'tools/list');
        assert.equal(listed.status, 200);
        const createTool = listed.body.result.tools.find(tool => tool.name === 'create_webhook_route');
        assert.ok(createTool, 'Administer lists create_webhook_route');
        assert.ok(!('content' in createTool.inputSchema.properties), 'the scripts are not in the tool schema');

        const operateList = await mcpCall(operate, 'tools/list');
        assert.ok(!operateList.body.result.tools.some(tool => tool.name === 'create_webhook_route'));

        const call = await mcpCall(administer, 'tools/call', {
            name: 'create_webhook_route',
            arguments: { name: 'Integration MCP route', targetUrl: 'https://hooks.example.com/mcp', filter: { events: ['messageBounce'] } }
        });
        assert.equal(call.status, 200);
        assert.ok(!call.body.result.isError, JSON.stringify(call.body.result).slice(0, 512));
        const id = call.body.result.structuredContent.id;
        created.push(id);
        assert.equal((await authed.get(`/v1/webhookRoutes/webhookRoute/${id}`)).body.createdBy, tokens.tokenId(administer));

        // a script passed anyway is not an argument of the tool
        const sneaky = await mcpCall(administer, 'tools/call', {
            name: 'create_webhook_route',
            arguments: { name: 'x', targetUrl: 'https://hooks.example.com/x', filter: { events: ['*'] }, content: { fn: 'return true;' } }
        });
        assert.ok(sneaky.body.error || sneaky.body.result.isError);

        // and Operate is refused if it calls the tool by name
        const refused = await mcpCall(operate, 'tools/call', {
            name: 'create_webhook_route',
            arguments: { name: 'x', targetUrl: 'https://hooks.example.com/x', filter: { events: ['*'] } }
        });
        assert.ok(refused.body.error || refused.body.result.isError);
    });
});
