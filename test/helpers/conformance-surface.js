'use strict';

// Helper (not named *-test.js): builds the conformance surface test/conformance-surface-test.js
// records, from the real registration code. Run in a child process by test/helpers/default-build.js
// so the surface is the one an instance with the default configuration serves.

// lib/sso.js reads the OIDC provider from the environment when it loads, so set one before any
// require can load it; nothing else in this file uses it
process.env.OIDC_ISSUER = 'https://idp.example.com';
process.env.OIDC_CLIENT_ID = 'emailengine';
process.env.OIDC_CLIENT_SECRET = 'oidc-secret';

const Hapi = require('@hapi/hapi');
const Bell = require('@hapi/bell');

const consts = require('../../lib/consts');
const sso = require('../../lib/sso');
const { registerOktaAuth, registerOidcAuth } = require('../../lib/sso-routes');
const { captureApiRoutes } = require('./capture-api-routes');
const { captureRouteConfigs } = require('./capture-ui-routes');
const { captureCoreRouteConfigs } = require('./capture-core-routes');
const { describeRoutes, describeAuth } = require('./mock-hapi-server');
const { createMockLogger } = require('./mock-logger');
const { settingsSchema, isHiddenSetting } = require('../../lib/schemas');
const { documentedEnvNames } = require('./env-var-scan');
const { PRIVILEGED_SETTINGS_KEYS } = require('../../lib/privileged-settings');
const { COMMANDS } = require('../../lib/cli-commands');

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

module.exports = { buildSurface };
