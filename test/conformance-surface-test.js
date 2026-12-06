'use strict';

// The route and webhook event list of this build, for the EmailEngine conformance suite
// (github.com/postalsys/emailengine-conformance).
//
// The suite is black-box: it runs against the Node build and the Rust build alike and never
// reads either one's source. Most of what it checks is visible over a protocol, but two lists
// are not: every route the API port serves (/swagger.json documents only /v1), and every webhook
// event a build can send. They are recorded here in test/fixtures/conformance-surface.json, built
// from the real registration code (the same captures the route-table guardrails use) and from
// lib/consts.js, and the suite carries a copy per EmailEngine version it pins. Its coverage
// manifest is keyed on these entries, so a route or event that appears here without a scenario
// there shows up as uncovered.
//
// A change to the route table or the event list fails this test until the fixture is re-recorded
// with UPDATE_CONFORMANCE_SURFACE=true npm run test:unit, and the diff is part of the change.
//
// Routes that exist only in some configurations carry `conditional`: `sso` for the admin SSO
// login routes (OKTA_OAUTH2_* or OIDC_* set), `mcp` for the MCP endpoint (registered unless
// EENGINE_MCP_ENABLED=false). The `test` event is sent only by the "Test webhook" actions.

// lib/sso.js reads the OIDC provider from the environment when it loads, so set one before any
// require can load it; nothing else in this file uses it
process.env.OIDC_ISSUER = 'https://idp.example.com';
process.env.OIDC_CLIENT_ID = 'emailengine';
process.env.OIDC_CLIENT_SECRET = 'oidc-secret';

const test = require('node:test');
const assert = require('node:assert').strict;
const fs = require('fs');
const path = require('path');
const Hapi = require('@hapi/hapi');
const Bell = require('@hapi/bell');

const { redis } = require('../lib/db');
const consts = require('../lib/consts');
const sso = require('../lib/sso');
const { registerOktaAuth, registerOidcAuth } = require('../lib/sso-routes');
const registerRedisTeardown = require('./helpers/redis-teardown');
const { captureApiRoutes } = require('./helpers/capture-api-routes');
const { captureRouteConfigs } = require('./helpers/capture-ui-routes');
const { captureCoreRouteConfigs } = require('./helpers/capture-core-routes');
const { describeRoutes, describeAuth } = require('./helpers/mock-hapi-server');
const { createMockLogger } = require('./helpers/mock-logger');
const { settingsSchema, isHiddenSetting } = require('../lib/schemas');
const { documentedEnvNames } = require('./helpers/env-var-scan');
const { PRIVILEGED_SETTINGS_KEYS } = require('../lib/privileged-settings');
const { COMMANDS, INTERNAL_COMMANDS } = require('../lib/cli-commands');

const FIXTURE_PATH = path.join(__dirname, 'fixtures', 'conformance-surface.json');
const UPDATE_ENV = 'UPDATE_CONFORMANCE_SURFACE';

registerRedisTeardown(redis);

// "New email - A new email is found in a folder": the label, then what the event means
function splitDescription(text) {
    const [name, ...rest] = String(text || '').split(' - ');
    return { name: name.trim(), description: rest.join(' - ').trim() };
}

function webhookEvents() {
    const events = consts.listWebhookEvents().map(entry => Object.assign({ event: entry.name }, splitDescription(entry.description)));
    events.push({
        event: consts.TEST_WEBHOOK_EVENT,
        name: 'Test webhook',
        description: 'Sent to a webhook target by the "Test webhook" actions only, never queued',
        conditional: 'test-action'
    });
    return events.sort((a, b) => a.event.localeCompare(b.event));
}

// The SSO login routes, registered on a real server the way workers/api.js does once the
// environment configures a provider (the discovery request is answered locally)
async function ssoRoutes() {
    const server = Hapi.server();
    await server.register(Bell);
    const ctx = {
        secureCookie: false,
        getCookiePassword: async () => 'a-cookie-password-of-at-least-32-characters',
        getServiceRedirectUrl: async () => new URL('https://ee.example.com'),
        sessionPasswordVersion: async () => 1,
        logger: createMockLogger()
    };
    await registerOktaAuth(server, ctx, { baseUrl: 'https://okta.example.com', clientId: 'id', clientSecret: 'secret' });
    await registerOidcAuth(server, ctx, {
        allowList: sso.parseAllowList(null),
        allowGroups: sso.parseGroupList(null),
        fetchDiscovery: async () => ({
            issuer: 'https://idp.example.com',
            authorization_endpoint: 'https://idp.example.com/auth',
            token_endpoint: 'https://idp.example.com/token',
            userinfo_endpoint: 'https://idp.example.com/userinfo'
        })
    });
    return server.table().map(route => ({ method: route.method.toUpperCase(), path: route.path, auth: describeAuth(route.settings.auth) }));
}

// Every settings key the API takes, with what the contract says about it: privileged keys are
// refused to restricted credentials, hidden ones are deprecated and left out of the API document
function settingKeys() {
    return Object.keys(settingsSchema)
        .sort()
        .map(key => {
            const entry = { key };
            if (PRIVILEGED_SETTINGS_KEYS.includes(key)) {
                entry.privileged = true;
            }
            if (isHiddenSetting(key)) {
                entry.hidden = true;
            }
            return entry;
        });
}

// The environment variables ENVIRONMENT.md documents (test/env-docs-guardrail-test.js keeps it in
// step with the code)
const environmentVariables = () => [...documentedEnvNames()].sort();

// The CLI commands and subcommands `emailengine help` offers; the command without a name starts the
// server and is listed as "(server)"
function cliCommands() {
    return Object.entries(COMMANDS)
        .flatMap(([name, command]) => [name || '(server)', ...Object.keys(command.subcommands || {}).map(sub => `${name} ${sub}`)])
        .sort();
}

// The names a dispatch table of bin/emailengine.js maps (`const NAME = new Map([['cmd', runCmd], ...])`).
// The CLI runs when it is loaded, so its source is read instead
function dispatchedNames(table) {
    const source = fs.readFileSync(path.join(__dirname, '..', 'bin', 'emailengine.js'), 'utf-8');
    const body = (source.match(new RegExp(`const ${table} = new Map\\(\\[([\\s\\S]*?)\\]\\);`)) || [])[1] || '';
    return [...body.matchAll(/\['([a-z-]*)',\s*run[A-Za-z]+\]/g)].map(match => match[1]).sort();
}

async function buildSurface() {
    const { routes: apiRoutes } = await captureApiRoutes();
    // The routes that go away when the MCP endpoint is switched off at registration
    const { routes: withoutMcp } = await captureApiRoutes({ mcpFeatureEnabled: false });
    const alwaysThere = new Set(withoutMcp.map(route => route.route));

    const routes = [
        ...apiRoutes.map(route => ({
            method: route.method.toUpperCase(),
            path: route.path,
            auth: route.authDeclared,
            surface: 'api',
            ...(alwaysThere.has(route.route) ? {} : { conditional: 'mcp' })
        })),
        ...describeRoutes(captureRouteConfigs()).map(route => ({ ...route, surface: 'admin' })),
        ...describeRoutes(captureCoreRouteConfigs()).map(route => ({ ...route, surface: 'core' })),
        ...(await ssoRoutes()).map(route => ({ ...route, surface: 'admin', conditional: 'sso' }))
    ].sort((a, b) => a.path.localeCompare(b.path) || a.method.localeCompare(b.method));

    return {
        about: 'Generated by test/conformance-surface-test.js in postalsys/emailengine. Re-record with UPDATE_CONFORMANCE_SURFACE=true npm run test:unit.',
        routes,
        webhookEvents: webhookEvents(),
        settings: settingKeys(),
        environment: environmentVariables(),
        cli: cliCommands()
    };
}

test('conformance surface', async t => {
    const surface = await buildSurface();

    if (process.env[UPDATE_ENV] === 'true') {
        fs.writeFileSync(FIXTURE_PATH, JSON.stringify(surface, null, 4) + '\n');
        t.diagnostic(`re-recorded ${path.relative(process.cwd(), FIXTURE_PATH)}`);
        return;
    }

    await t.test('no route is listed twice', () => {
        const keys = surface.routes.map(route => `${route.method} ${route.path}`);
        assert.deepEqual(
            keys.filter((key, i) => keys.indexOf(key) !== i),
            []
        );
    });

    await t.test('the CLI dispatches exactly the commands it lists, and the internal ones', () => {
        assert.deepEqual(dispatchedNames('COMMAND_HANDLERS'), [...Object.keys(COMMANDS), ...INTERNAL_COMMANDS].sort());
        assert.deepEqual(dispatchedNames('TOKENS_COMMANDS'), Object.keys(COMMANDS.tokens.subcommands).sort());
    });

    await t.test('every event has a name and a description', () => {
        assert.deepEqual(
            surface.webhookEvents.filter(entry => !entry.name || !entry.description),
            []
        );
    });

    await t.test(`matches ${path.relative(process.cwd(), FIXTURE_PATH)} (re-record with ${UPDATE_ENV}=true)`, () => {
        const recorded = JSON.parse(fs.readFileSync(FIXTURE_PATH, 'utf8'));
        const key = route => `${route.method} ${route.path}`;
        const recordedRoutes = new Map(recorded.routes.map(route => [key(route), route]));
        const currentRoutes = new Map(surface.routes.map(route => [key(route), route]));

        // A readable difference first; the whole comparison below catches anything it misses
        assert.deepEqual(
            {
                added: [...currentRoutes.keys()].filter(k => !recordedRoutes.has(k)),
                removed: [...recordedRoutes.keys()].filter(k => !currentRoutes.has(k)),
                changed: [...currentRoutes.keys()].filter(
                    k => recordedRoutes.has(k) && JSON.stringify(recordedRoutes.get(k)) !== JSON.stringify(currentRoutes.get(k))
                )
            },
            { added: [], removed: [], changed: [] }
        );
        assert.deepEqual(surface, recorded);
    });
});
