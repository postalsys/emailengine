'use strict';

// In-process route-table snapshot and authentication guardrail for the REST API routes.
//
// The admin UI routes already have this (test/ui-routes-table-test.js); the /v1 surface did
// not, even though it is the one reachable with a bearer token from the public internet. The
// integration smoke test (test/integration/api-routes-smoke-test.js) hand-lists a subset of
// routes, so a newly added route is not covered by it until somebody remembers to append it.
//
// What this guards:
//   1. Every /v1 route declares `auth: { strategy: 'api-token', mode: 'required' }`. A route
//      registered with no auth key inherits server.auth.default(), which is the ADMIN SESSION
//      strategy - and that default is applied conditionally on an admin password being set, so
//      the same route is unauthenticated on an instance with no password. Forgetting the auth
//      block is therefore an auth bypass, not a 401.
//   2. Every /v1 route carries the 'api' tag. Route tags drive both the Swagger grouping and
//      the Crumb CSRF skip list in workers/api.js - an untagged /v1 route starts demanding a
//      CSRF crumb that no API client sends.
//   3. The captured (METHOD, path) set matches a checked-in golden list, with no duplicate
//      registrations. A diff means a route was added, dropped, or renamed.
//
// workers/api.js can not be imported from a test (it boots a Hapi server on require), so the
// routes are captured by calling lib/api-routes/index.js - the same registration function the
// worker calls - against a mock Hapi server. Because that is the real wiring rather than a copy
// of it, a newly added route module is covered by checks 1-3 the moment it is registered.
// Requiring those modules transitively opens Redis/BullMQ handles, so the test force exits,
// mirroring the convention in test/ui-routes-table-test.js.

const test = require('node:test');
const assert = require('node:assert').strict;

const { redis } = require('../lib/db');
const { captureApiRoutes } = require('./helpers/capture-api-routes');
const { buildDefault } = require('./helpers/default-build');
const registerRedisTeardown = require('./helpers/redis-teardown');
const { ACTION, GROUP, GRANTABLE_GROUPS, NEVER_GRANTABLE, IMPACT_ACTIONS, ROUTE_GROUPS, routeGrant } = require('../lib/api-routes/permission-map');
const { mcpOptions } = require('../lib/api-routes/route-metadata');
const { ENUM_DESCRIPTIONS } = require('../lib/enum-descriptions');
const { IMPACT } = require('../lib/api-routes/operation-impact');

// The complete, sorted set of routes registered by lib/api-routes/index.js. Nothing registers
// /v1 routes outside index.js - the 'no plugins are registered during route setup' test below
// is what keeps that true.
const GOLDEN_ROUTES = [
    'DELETE /mcp',
    'DELETE /v1/account/{account}',
    'DELETE /v1/account/{account}/export/{exportId}',
    'DELETE /v1/account/{account}/mailbox',
    'DELETE /v1/account/{account}/message/{message}',
    'DELETE /v1/account/{account}/outbox/{queueId}',
    'DELETE /v1/account/{account}/webhooks/failed/{delivery}',
    'DELETE /v1/blocklist/{listId}',
    'DELETE /v1/blocklists/{listId}',
    'DELETE /v1/gateway/{gateway}',
    'DELETE /v1/license',
    'DELETE /v1/logs/{account}',
    'DELETE /v1/oauth2/{app}',
    'DELETE /v1/outbox/{queueId}',
    'DELETE /v1/templates/account/{account}',
    'DELETE /v1/templates/template/{template}',
    'DELETE /v1/token/{token}',
    'DELETE /v1/tokens/{token}',
    'DELETE /v1/webhookRoutes/webhookRoute/{webhookRoute}',
    'DELETE /v1/webhooks/failed/{delivery}',
    'GET /.well-known/oauth-authorization-server',
    'GET /.well-known/oauth-protected-resource/{suffix?}',
    'GET /mcp',
    'GET /v1/account/{account}',
    'GET /v1/account/{account}/attachment/{attachment}',
    'GET /v1/account/{account}/export/{exportId}',
    'GET /v1/account/{account}/export/{exportId}/download',
    'GET /v1/account/{account}/exports',
    'GET /v1/account/{account}/mailboxes',
    'GET /v1/account/{account}/message/{message}',
    'GET /v1/account/{account}/message/{message}/invitations',
    'GET /v1/account/{account}/message/{message}/source',
    'GET /v1/account/{account}/messages',
    'GET /v1/account/{account}/oauth-token',
    'GET /v1/account/{account}/outbox',
    'GET /v1/account/{account}/outbox/{queueId}',
    'GET /v1/account/{account}/server-signatures',
    'GET /v1/account/{account}/text/{text}',
    'GET /v1/account/{account}/thread/{thread}',
    'GET /v1/account/{account}/webhooks/failed',
    'GET /v1/account/{account}/webhooks/queued',
    'GET /v1/accounts',
    'GET /v1/autoconfig',
    'GET /v1/blocklist/{listId}',
    'GET /v1/blocklists',
    'GET /v1/changes',
    'GET /v1/delivery-test/check/{deliveryTest}',
    'GET /v1/gateway/{gateway}',
    'GET /v1/gateways',
    'GET /v1/instance/health',
    'GET /v1/license',
    'GET /v1/logs/{account}',
    'GET /v1/oauth2',
    'GET /v1/oauth2/{app}',
    'GET /v1/outbox',
    'GET /v1/outbox/{queueId}',
    'GET /v1/pubsub/status',
    'GET /v1/settings',
    'GET /v1/settings/queue/{queue}',
    'GET /v1/stats',
    'GET /v1/templates',
    'GET /v1/templates/template/{template}',
    'GET /v1/tokens',
    'GET /v1/tokens/account/{account}',
    'GET /v1/tokens/{token}',
    'GET /v1/tokens/{token}/log',
    'GET /v1/webhookRoutes',
    'GET /v1/webhookRoutes/webhookRoute/{webhookRoute}',
    'GET /v1/webhooks/failed',
    'GET /v1/webhooks/queued',
    'POST /mcp',
    'POST /mcp/oauth/register',
    'POST /mcp/oauth/token',
    'POST /v1/account',
    'POST /v1/account/{account}/export',
    'POST /v1/account/{account}/mailbox',
    'POST /v1/account/{account}/message',
    'POST /v1/account/{account}/message/{message}/rsvp',
    'POST /v1/account/{account}/message/{message}/submit',
    'POST /v1/account/{account}/outbox/{queueId}/promote',
    'POST /v1/account/{account}/outbox/{queueId}/retry',
    'POST /v1/account/{account}/search',
    'POST /v1/account/{account}/submit',
    'POST /v1/account/{account}/webhooks/failed/{delivery}/retry',
    'POST /v1/authentication/form',
    'POST /v1/autoconfig',
    'POST /v1/blocklist/{listId}',
    'POST /v1/delivery-test/account/{account}',
    'POST /v1/gateway',
    'POST /v1/gateway/{gateway}/verify',
    'POST /v1/license',
    'POST /v1/license/trial',
    'POST /v1/oauth2',
    'POST /v1/oauth2/{app}/verify',
    'POST /v1/outbox/{queueId}/promote',
    'POST /v1/outbox/{queueId}/retry',
    'POST /v1/settings',
    'POST /v1/settings/aiFilter/check',
    'POST /v1/templates/template',
    'POST /v1/token',
    'POST /v1/tokens',
    'POST /v1/verifyAccount',
    'POST /v1/webhookRoutes',
    'POST /v1/webhookRoutes/webhookRoute/{webhookRoute}/check',
    'POST /v1/webhookRoutes/webhookRoute/{webhookRoute}/test',
    'POST /v1/webhooks/failed/{delivery}/retry',
    'POST /v1/webhooks/test',
    'PUT /v1/account/{account}',
    'PUT /v1/account/{account}/flush',
    'PUT /v1/account/{account}/mailbox',
    'PUT /v1/account/{account}/message/{message}',
    'PUT /v1/account/{account}/message/{message}/move',
    'PUT /v1/account/{account}/messages',
    'PUT /v1/account/{account}/messages/delete',
    'PUT /v1/account/{account}/messages/move',
    'PUT /v1/account/{account}/reconnect',
    'PUT /v1/account/{account}/resume',
    'PUT /v1/account/{account}/sync',
    'PUT /v1/gateway/edit/{gateway}',
    'PUT /v1/oauth2/{app}',
    'PUT /v1/settings/queue/{queue}',
    'PUT /v1/templates/template/{template}',
    'PUT /v1/webhookRoutes/webhookRoute/{webhookRoute}',
    'PUT /v1/webhooks/target'
];

// The calendar, contacts and tasks routes (lib/api-routes/pim-routes.js), part of a default build.
// Listed apart because they are the routes EENGINE_CALENDAR_CONTACTS_ENABLED=false leaves out
// (test/pim-switch-off-test.js)
const PIM_ROUTES = [
    'DELETE /v1/account/{account}/addressbook/{addressBook}',
    'DELETE /v1/account/{account}/addressbook/{addressBook}/contact/{contact}',
    'DELETE /v1/account/{account}/addressbook/{addressBook}/contact/{contact}/photo',
    'DELETE /v1/account/{account}/calendar/{calendar}',
    'DELETE /v1/account/{account}/calendar/{calendar}/event/{event}',
    'DELETE /v1/account/{account}/calendar/{calendar}/event/{event}/attachment/{attachment}',
    'DELETE /v1/account/{account}/tasklist/{taskList}',
    'DELETE /v1/account/{account}/tasklist/{taskList}/task/{task}',
    'GET /v1/account/{account}/addressbook/{addressBook}',
    'GET /v1/account/{account}/addressbook/{addressBook}/contact/{contact}',
    'GET /v1/account/{account}/addressbook/{addressBook}/contact/{contact}/photo',
    'GET /v1/account/{account}/addressbook/{addressBook}/contact/{contact}/vcf',
    'GET /v1/account/{account}/addressbook/{addressBook}/contacts',
    'GET /v1/account/{account}/addressbooks',
    'GET /v1/account/{account}/calendar-contacts',
    'GET /v1/account/{account}/calendar/{calendar}',
    'GET /v1/account/{account}/calendar/{calendar}/event/{event}',
    'GET /v1/account/{account}/calendar/{calendar}/event/{event}/attachment/{attachment}',
    'GET /v1/account/{account}/calendar/{calendar}/event/{event}/attachments',
    'GET /v1/account/{account}/calendar/{calendar}/event/{event}/ics',
    'GET /v1/account/{account}/calendar/{calendar}/events',
    'GET /v1/account/{account}/calendars',
    'GET /v1/account/{account}/contacts/search',
    'GET /v1/account/{account}/events',
    'GET /v1/account/{account}/tasklist/{taskList}',
    'GET /v1/account/{account}/tasklist/{taskList}/task/{task}',
    'GET /v1/account/{account}/tasklist/{taskList}/tasks',
    'GET /v1/account/{account}/tasklists',
    'POST /v1/account/{account}/addressbook/{addressBook}/contact',
    'POST /v1/account/{account}/addressbook/{addressBook}/contacts/import',
    'POST /v1/account/{account}/addressbooks',
    'POST /v1/account/{account}/calendar/{calendar}/event',
    'POST /v1/account/{account}/calendar/{calendar}/event/import',
    'POST /v1/account/{account}/calendar/{calendar}/event/{event}/attachments',
    'POST /v1/account/{account}/calendar/{calendar}/event/{event}/rsvp',
    'POST /v1/account/{account}/calendars',
    'POST /v1/account/{account}/freebusy',
    'POST /v1/account/{account}/tasklist/{taskList}/task',
    'POST /v1/account/{account}/tasklists',
    'PUT /v1/account/{account}/addressbook/{addressBook}',
    'PUT /v1/account/{account}/addressbook/{addressBook}/contact/{contact}',
    'PUT /v1/account/{account}/addressbook/{addressBook}/contact/{contact}/photo',
    'PUT /v1/account/{account}/calendar/{calendar}',
    'PUT /v1/account/{account}/calendar/{calendar}/event/{event}',
    'PUT /v1/account/{account}/tasklist/{taskList}',
    'PUT /v1/account/{account}/tasklist/{taskList}/task/{task}'
];

// Force exit once the tests finish - requiring the route modules opens Redis/BullMQ handles.
registerRedisTeardown(redis);

test('API route table and authentication', async t => {
    const { routes: captured, registeredPlugins } = await captureApiRoutes();
    const v1Routes = captured.filter(route => route.path.startsWith('/v1/'));

    await t.test('no duplicate route registrations', () => {
        const seen = new Set();
        const duplicates = [];
        for (const route of captured) {
            if (seen.has(route.route)) {
                duplicates.push(route.route);
            }
            seen.add(route.route);
        }
        assert.deepEqual(duplicates, [], `duplicate (method, path) registrations: ${JSON.stringify(duplicates)}`);
    });

    await t.test('every /v1 route requires an API token', () => {
        const offenders = v1Routes
            .filter(route => route.authStrategy !== 'api-token' || route.authMode !== 'required')
            .map(route => `${route.route} (strategy: ${String(route.authStrategy)}, mode: ${String(route.authMode)})`);

        assert.deepEqual(
            offenders,
            [],
            'every /v1 route must declare auth: { strategy: "api-token", mode: "required" }. ' +
                'Without it the route falls back to server.auth.default(), which is the admin session strategy ' +
                'and is only installed when an admin password is set - so the route is open on a passwordless instance.\n' +
                `Offenders: ${JSON.stringify(offenders, null, 2)}`
        );
    });

    await t.test('non-/v1 routes declare their auth deliberately', () => {
        // The assertion above covers /v1 only, and the trap it describes is not confined to /v1: a
        // route with no `auth` key inherits server.auth.default(), which is the admin session
        // strategy and is installed only when an admin password is set. On a passwordless instance
        // such a route is simply open. `auth: false` says that on purpose; saying nothing says it
        // by accident, and the two are indistinguishable from the route table without this list.
        //
        // Every entry here is a deliberate decision, so adding a non-/v1 route means adding a line
        // and thinking about which of the three it is.
        const EXPECTED_NON_V1_AUTH = {
            // The MCP endpoint proper. Everything else under /mcp is protocol discovery that a
            // client reads before it holds a credential.
            'POST /mcp': 'api-token/required',
            'GET /mcp': 'false',
            'DELETE /mcp': 'false',
            'GET /.well-known/oauth-protected-resource/{suffix?}': 'false',
            'GET /.well-known/oauth-authorization-server': 'false',
            // Open client registration (RFC 7591) and the code-for-token exchange, which
            // authenticates with the PKCE verifier rather than with a credential
            'POST /mcp/oauth/register': 'false',
            'POST /mcp/oauth/token': 'false'
        };

        const declared = Object.fromEntries(captured.filter(route => !route.path.startsWith('/v1/')).map(route => [route.route, route.authDeclared]));

        assert.deepEqual(
            declared,
            EXPECTED_NON_V1_AUTH,
            'a non-/v1 route was added, removed or changed its auth. "inherited" means the route falls back to ' +
                'server.auth.default() - the admin session strategy, which is only installed when an admin password ' +
                'is set, so the route is open on a passwordless instance. Decide which of the three it should be, ' +
                'then update this table.'
        );
    });

    await t.test('every /v1 route is tagged "api"', () => {
        const untagged = v1Routes.filter(route => !route.tags.includes('api')).map(route => route.route);

        assert.deepEqual(
            untagged,
            [],
            'the "api" tag drives the Swagger grouping and the Crumb CSRF skip list in workers/api.js - ' +
                `an untagged /v1 route rejects every API client with a missing-crumb 403.\nUntagged: ${JSON.stringify(untagged)}`
        );
    });

    await t.test('registered routes match the golden snapshot exactly', async () => {
        // as a default build registers them
        const unique = await buildDefault('apiRoutes');
        const golden = [...GOLDEN_ROUTES, ...PIM_ROUTES].sort();

        const missing = golden.filter(r => !unique.includes(r));
        const added = unique.filter(r => !golden.includes(r));

        assert.deepEqual(
            unique,
            golden,
            `API route table changed.\n  Dropped (in golden, not registered): ${JSON.stringify(missing)}\n  New (registered, not in golden): ${JSON.stringify(added)}`
        );
    });

    // The permission grant a route requires is what a narrowed access token is checked against, so
    // a /v1 route the map does not describe would be either ungoverned or unreachable depending on
    // which way the check failed. These assertions are what lets lib/api-routes/permission-map.js
    // keep the mapping in one central table instead of declaring it on each route.

    await t.test('every /v1 route resolves to a permission action and group', () => {
        const unresolved = v1Routes
            .map(route => ({ route: route.route, grant: routeGrant(route) }))
            .filter(entry => !entry.grant.action || !entry.grant.group)
            .map(entry => `${entry.route} (action: ${String(entry.grant.action)}, group: ${String(entry.grant.group)})`);

        assert.deepEqual(
            unresolved,
            [],
            'every /v1 route must resolve to an action and a group in lib/api-routes/permission-map.js. ' +
                'A route with no group is denied to every token that carries `permissions`, which reads as a bug ' +
                'rather than as a policy. Add it to ROUTE_GROUPS, choosing the group by what a grant EXPOSES: ' +
                'anything handing out a credential or widening what the instance can do belongs in GROUP.ADMIN.\n' +
                `Unresolved: ${JSON.stringify(unresolved, null, 2)}`
        );
    });

    await t.test('the route map has no entries for routes that do not exist', () => {
        // The other direction. A stale key is not merely dead: renaming a route and leaving the old
        // key behind silently drops the new one out of every grant. The map keys are in the same
        // `METHOD /path` form as `route.route` and GOLDEN_ROUTES, so the two listings of these
        // routes can be diffed directly.
        // Routes that authenticate with an API token but are registered outside
        // lib/api-routes/index.js, so captureApiRoutes() cannot see them. Kept to a named list
        // rather than a pattern: each one is a route this guardrail genuinely does not cover, and
        // that should be an explicit decision rather than a wildcard.
        const UNGUARDED_ROUTES = new Set(['GET /metrics']);

        const registered = new Set(v1Routes.map(route => route.route));
        const stale = [...ROUTE_GROUPS.keys()].filter(key => !registered.has(key) && !UNGUARDED_ROUTES.has(key));

        assert.deepEqual(stale, [], `lib/api-routes/permission-map.js maps routes that are not registered: ${JSON.stringify(stale)}`);

        // Guards the inversion of GROUP_ROUTES: a route listed under two groups would collapse to
        // one Map entry, and last-write-wins would silently pick the group.
        assert.equal(ROUTE_GROUPS.size, v1Routes.length + UNGUARDED_ROUTES.size, 'the route map and the /v1 route table differ in size');
    });

    await t.test('the group vocabulary is frozen', () => {
        // These slugs become public API the moment they ship: they go into /swagger.json and into
        // customers' token records. Renaming one silently widens or voids a token that named it, so
        // the list is asserted against a literal rather than derived from the enum it describes.
        assert.deepEqual(Object.values(GROUP).sort(), [
            'account',
            'admin',
            'blocklist',
            'calendar',
            'contacts',
            'diagnostics',
            'events',
            'export',
            'gateway',
            'license',
            'logs',
            'mailbox',
            'message',
            'oauth2',
            'outbox',
            'provisioning',
            'settings',
            'submit',
            'tasks',
            'template',
            'token',
            'webhook',
            'webhook-deliveries',
            'webhook-routes',
            'webhook-target'
        ]);

        assert.deepEqual(Object.values(ACTION).sort(), ['destructive', 'read', 'send', 'write']);

        // admin is the whole safety property of the model. If it ever becomes grantable, a narrowed
        // token can mint itself a wider one and every other rule here is decorative.
        assert.ok(NEVER_GRANTABLE.has(GROUP.ADMIN), 'the admin group must never be grantable');

        // The published per-value documentation spells all 17 slugs a second time, and it is what a
        // customer reads when choosing a grant. Nothing else asserts the two lists agree, so a group
        // added here without a description ships an undocumented option.
        assert.deepEqual(Object.keys(ENUM_DESCRIPTIONS.tokenGroup).sort(), [...GRANTABLE_GROUPS].sort());
        assert.deepEqual(Object.keys(ENUM_DESCRIPTIONS.tokenAction).sort(), Object.values(ACTION).sort());

        // admin has no description on purpose: it can never be granted, so it is not an option when
        // issuing a token and documenting it as one would be misleading.
        assert.ok(!Object.hasOwn(ENUM_DESCRIPTIONS.tokenGroup, GROUP.ADMIN));

        // Every impact has to map to an action. One that does not resolves to undefined, which reads
        // as an unclassifiable route and denies - and would only surface if some route happened to
        // declare that impact.
        assert.deepEqual(Object.keys(IMPACT_ACTIONS).sort(), Object.values(IMPACT).sort());
    });

    await t.test('nothing that hands out a credential sits outside the admin group', () => {
        // Derived from the path rather than from a list of the routes that exist today, so a NEW
        // credential-handling route is covered too. Moving one of these into a grantable group has
        // to fail here rather than in a customer's threat model.
        //
        // The oauth-token route is the sharpest of them: it returns a live OAuth2 access token,
        // which is a mail credential that outlives any narrowing on the token that read it. The
        // token mint is the other: a token that can mint tokens can widen itself. Listing,
        // inspecting and revoking tokens share the path prefix and are grantable, so the mint is
        // matched by method as well as by path.
        const handsOutCredential = route => /oauth-token/.test(route.path) || (route.method === 'post' && /^\/v1\/tokens?$/.test(route.path));

        const misfiled = v1Routes
            .filter(handsOutCredential)
            .map(route => ({ route: route.route, group: routeGrant(route).group }))
            .filter(entry => entry.group !== GROUP.ADMIN)
            .map(entry => `${entry.route} -> ${String(entry.group)}`);

        assert.deepEqual(
            misfiled,
            [],
            `a route that hands out a credential must be in GROUP.ADMIN, which no permissions record can name: ${JSON.stringify(misfiled)}`
        );

        // The pattern has to actually match something, or the assertion above passes vacuously:
        // the two mints and the oauth-token read
        assert.equal(v1Routes.filter(handsOutCredential).length, 3);
    });

    await t.test('the management routes are grantable, and only in the groups made for them', () => {
        // The settings, OAuth2 application, license, token and provisioning routes were split out
        // of the admin group so an agent that manages the instance can hold them. Each has to
        // resolve to one of the five groups created for the split and never to a group that
        // existed before it: a record cannot name a group that did not exist when it was written,
        // so as long as this holds, no token issued before the split gained a route from it.
        const management = /\/v1\/(settings|oauth2|license|tokens?)\b|verifyAccount|authentication\/form/;
        const managementGroups = new Set([GROUP.SETTINGS, GROUP.OAUTH2, GROUP.LICENSE, GROUP.TOKEN, GROUP.PROVISIONING]);

        const misfiled = v1Routes
            .filter(route => management.test(route.path))
            .map(route => ({ route: route.route, group: routeGrant(route).group }))
            .filter(entry => entry.group !== GROUP.ADMIN && !managementGroups.has(entry.group))
            .map(entry => `${entry.route} -> ${String(entry.group)}`);

        assert.deepEqual(misfiled, [], `a management route landed in a pre-split group: ${JSON.stringify(misfiled)}`);
        assert.ok(v1Routes.filter(route => management.test(route.path)).length >= 20);
    });

    await t.test('the groups that predate the split still hold exactly the routes they held', () => {
        // The other half of the non-widening argument above, as a literal: what each grantable
        // group covered on the day the admin block was split (2.80.x). A route added to one of
        // these later is a deliberate widening of every token that names the group, and this is
        // where that decision is made visible rather than slipped in through the route table.
        const preSplit = {
            [GROUP.ACCOUNT]: [
                'GET /v1/accounts',
                'GET /v1/account/{account}',
                'DELETE /v1/account/{account}',
                'PUT /v1/account/{account}/flush',
                'PUT /v1/account/{account}/reconnect',
                // Added after the split, a deliberate widening of every token that holds write on
                // `account`: such a token could already reconnect an account, and resuming one
                // the safety net switched off is the same operation on the connection, with no
                // reach into credentials, hosts or the operator's own send-only switch
                'PUT /v1/account/{account}/resume',
                'PUT /v1/account/{account}/sync',
                'GET /v1/account/{account}/server-signatures'
            ],
            [GROUP.MAILBOX]: [
                'GET /v1/account/{account}/mailboxes',
                'POST /v1/account/{account}/mailbox',
                'PUT /v1/account/{account}/mailbox',
                'DELETE /v1/account/{account}/mailbox'
            ],
            [GROUP.MESSAGE]: [
                'GET /v1/account/{account}/messages',
                'POST /v1/account/{account}/search',
                'GET /v1/account/{account}/thread/{thread}',
                'GET /v1/account/{account}/message/{message}',
                'PUT /v1/account/{account}/message/{message}',
                'DELETE /v1/account/{account}/message/{message}',
                'PUT /v1/account/{account}/message/{message}/move',
                'GET /v1/account/{account}/message/{message}/source',
                // Added after the split, and no widening: it parses the calendar parts of a
                // message, which the attachment route above already hands to the same token
                'GET /v1/account/{account}/message/{message}/invitations',
                'POST /v1/account/{account}/message',
                'GET /v1/account/{account}/text/{text}',
                'GET /v1/account/{account}/attachment/{attachment}',
                'PUT /v1/account/{account}/messages',
                'PUT /v1/account/{account}/messages/move',
                'PUT /v1/account/{account}/messages/delete'
            ],
            [GROUP.SUBMIT]: [
                'POST /v1/account/{account}/submit',
                'POST /v1/account/{account}/message/{message}/submit',
                // Added after the split, and no widening: it sends one reply to the organizer of
                // an invitation the account received, which the submit route above can already
                // send to any address
                'POST /v1/account/{account}/message/{message}/rsvp',
                'POST /v1/delivery-test/account/{account}'
            ],
            [GROUP.OUTBOX]: [
                'GET /v1/outbox',
                'GET /v1/outbox/{queueId}',
                'POST /v1/outbox/{queueId}/retry',
                'POST /v1/outbox/{queueId}/promote',
                'DELETE /v1/outbox/{queueId}',
                // Added after the split, and no widening: the account form of the five above, each
                // queue ID held to the account in the path, so it reaches a subset of them
                'GET /v1/account/{account}/outbox',
                'GET /v1/account/{account}/outbox/{queueId}',
                'POST /v1/account/{account}/outbox/{queueId}/retry',
                'POST /v1/account/{account}/outbox/{queueId}/promote',
                'DELETE /v1/account/{account}/outbox/{queueId}'
            ],
            [GROUP.EXPORT]: [
                'POST /v1/account/{account}/export',
                'GET /v1/account/{account}/exports',
                'GET /v1/account/{account}/export/{exportId}',
                'GET /v1/account/{account}/export/{exportId}/download',
                'DELETE /v1/account/{account}/export/{exportId}'
            ],
            [GROUP.TEMPLATE]: [
                'GET /v1/templates',
                'POST /v1/templates/template',
                'GET /v1/templates/template/{template}',
                'PUT /v1/templates/template/{template}',
                'DELETE /v1/templates/template/{template}',
                'DELETE /v1/templates/account/{account}'
            ],
            [GROUP.BLOCKLIST]: [
                'GET /v1/blocklists',
                'GET /v1/blocklist/{listId}',
                'POST /v1/blocklist/{listId}',
                'DELETE /v1/blocklist/{listId}',
                // Added after the split, a deliberate widening of every token that holds destructive
                // on `blocklist`: deleting the list is removing every address on it, which such a
                // token could already do one address at a time
                'DELETE /v1/blocklists/{listId}'
            ],
            [GROUP.WEBHOOK]: [
                'GET /v1/webhookRoutes',
                'GET /v1/webhookRoutes/webhookRoute/{webhookRoute}',
                // Added after the split, a deliberate widening of every token that holds write on
                // `webhook`: it posts a test event to a target the instance already has, which it
                // neither takes from the request nor discloses
                'POST /v1/webhooks/test',
                // Added after the split, and no widening: it runs the filter the read above already
                // returns against an event the caller sends
                'POST /v1/webhookRoutes/webhookRoute/{webhookRoute}/check'
            ],
            [GROUP.GATEWAY]: [
                'GET /v1/gateways',
                'GET /v1/gateway/{gateway}',
                'DELETE /v1/gateway/{gateway}',
                // Added after the split, a deliberate widening of every token that holds read on
                // `gateway`: a connection check with the stored settings, which reports whether
                // they work and changes nothing
                'POST /v1/gateway/{gateway}/verify'
            ],
            [GROUP.EVENTS]: ['GET /v1/changes'],
            [GROUP.DIAGNOSTICS]: [
                // Added after the split: states and counts of the instance, with no hostname, URL,
                // key or app in them
                'GET /v1/instance/health',
                'GET /v1/stats',
                'GET /v1/delivery-test/check/{deliveryTest}',
                'GET /v1/pubsub/status',
                'GET /v1/autoconfig',
                'GET /metrics'
            ],
            [GROUP.LOGS]: [
                'GET /v1/logs/{account}',
                // Added after the split, a deliberate widening of every token that holds destructive
                // on `logs`: it removes the stored entries such a token could already read
                'DELETE /v1/logs/{account}'
            ]
        };

        for (const [group, routes] of Object.entries(preSplit)) {
            const now = [...ROUTE_GROUPS.entries()].filter(([, entry]) => entry === group).map(([route]) => route);
            assert.deepEqual(now.sort(), [...routes].sort(), `the ${group} group changed shape since the admin split`);
        }
    });

    await t.test('a write that can redirect where stored credentials are sent is only grantable as provisioning', () => {
        // None of these names a credential in its payload, which is what makes them easy to misfile.
        // Both records keep their stored password across a partial update - Account.persistUpdate()
        // merges the STORED imap/smtp/oauth2 object over the payload, and Gateway.update() hmsets
        // only the keys it was given - so a request that changes nothing but `host` is enough to make
        // the next connection authenticate to the new host with the old credentials. Reading those
        // credentials back is masked; sending them somewhere is not.
        //
        // They are grantable now, to an agent that provisions accounts - but only through the group
        // whose description says exactly this, never through `account` or `gateway`, whose holders
        // were promised no such thing.
        const credentialRedirects = ['POST /v1/account', 'PUT /v1/account/{account}', 'POST /v1/gateway', 'PUT /v1/gateway/edit/{gateway}'];

        for (const route of credentialRedirects) {
            assert.equal(ROUTE_GROUPS.get(route), GROUP.PROVISIONING, `${route} must be grantable only as provisioning`);
        }
    });

    await t.test('no grantable route takes a payload field that redirects a connection', () => {
        // `proxy` in a submit payload decides where a session carrying the account's SMTP
        // credentials connects, so assertNoNetworkOverride() in lib/api-routes/route-helpers.js
        // refuses it from a narrowed token. That guard is two hand-placed calls, which is the shape
        // that quietly stops covering the surface: POST /v1/delivery-test/account/{account} is in
        // the same grantable `submit` group and already takes a routing field, so a third route
        // growing `proxy` is not hypothetical. Derived from the registered schemas rather than from
        // a list, so the new route is what fails rather than the customer's threat model.
        const guarded = [
            'POST /v1/account/{account}/submit',
            'POST /v1/account/{account}/message/{message}/submit',
            // The provisioning routes, grantable since the admin split
            'POST /v1/account',
            'PUT /v1/account/{account}',
            'POST /v1/verifyAccount'
        ];

        const declaresProxy = route => {
            const payload = route.payload;
            if (!payload || typeof payload.describe !== 'function') {
                return false;
            }
            const described = payload.describe();
            return !!(described.keys && described.keys.proxy);
        };

        const unguarded = v1Routes
            .filter(declaresProxy)
            .filter(route => routeGrant(route).group !== GROUP.ADMIN && !guarded.includes(route.route))
            .map(route => route.route);

        assert.deepEqual(
            unguarded,
            [],
            'a grantable route accepts a caller-supplied proxy without calling assertNoNetworkOverride(): ' + JSON.stringify(unguarded)
        );

        // And the guarded list is not stale - a route that stopped taking the field would otherwise
        // leave an entry here that excuses a future one
        for (const route of guarded) {
            assert.ok(
                v1Routes.some(entry => entry.route === route && declaresProxy(entry)),
                `${route} no longer takes a proxy payload field, so its entry in this guard is stale`
            );
        }
    });

    await t.test('every /v1 route whose handler reads the query declares a query schema', () => {
        // A route with no query validator hands the handler whatever arrived. The one handler that
        // read it without a schema (server-signatures) merged the query over the internal RPC
        // message, so the caller could replace `cmd` and `account` and run any main-thread command
        // against any account. Routes that never read the query are left alone: declaring an empty
        // schema there would start refusing harmless extra arguments for no gain.
        const missing = v1Routes.filter(route => route.handlerReadsQuery && !route.query).map(route => route.route);
        assert.deepEqual(missing, [], `a /v1 handler reads request.query without a validate.query schema: ${JSON.stringify(missing)}`);
        assert.ok(v1Routes.filter(route => route.handlerReadsQuery).length >= 10, 'the handler scan has to actually find readers');
    });

    await t.test('every grantable route that takes delegation fields calls assertNoIdentityRetarget()', () => {
        // `oauth2.auth.delegatedAccount` makes an account authenticate with another account's
        // stored token, and `auth.user` on an application-credentials app selects the mailbox.
        // Same shape as the proxy guard above: derived from the schemas, so a new route taking the
        // field is what fails here, and the guarded list is checked for staleness.
        const guarded = ['POST /v1/account', 'PUT /v1/account/{account}'];

        const declaresDelegation = route => {
            const payload = route.payload;
            if (!payload || typeof payload.describe !== 'function') {
                return false;
            }
            const described = payload.describe();
            const auth = described.keys && described.keys.oauth2 && described.keys.oauth2.keys && described.keys.oauth2.keys.auth;
            return !!(auth && auth.keys && auth.keys.delegatedAccount);
        };

        const unguarded = v1Routes
            .filter(declaresDelegation)
            .filter(route => routeGrant(route).group !== GROUP.ADMIN && !guarded.includes(route.route))
            .map(route => route.route);
        assert.deepEqual(unguarded, [], 'a grantable route accepts delegation fields without calling assertNoIdentityRetarget(): ' + JSON.stringify(unguarded));

        for (const route of guarded) {
            assert.ok(
                v1Routes.some(entry => entry.route === route && declaresDelegation(entry)),
                `${route} no longer takes delegation fields, so its entry in this guard is stale`
            );
        }
    });

    await t.test('every /v1 DELETE requires the destructive action', () => {
        // The action axis exists so a token can be granted write but not destructive. That only
        // holds if no DELETE resolves to plain write, which used to be the method default and made
        // `destructive` opt-in: one forgotten x-ee-impact and the route became callable by a token
        // issued specifically without destructive rights.
        const notDestructive = v1Routes
            .filter(route => route.method === 'delete')
            .map(route => ({ route: route.route, action: routeGrant(route).action }))
            .filter(entry => entry.action !== ACTION.DESTRUCTIVE)
            .map(entry => `${entry.route} -> ${String(entry.action)}`);

        assert.deepEqual(notDestructive, [], `every DELETE must resolve to the destructive action: ${JSON.stringify(notDestructive)}`);
        assert.ok(v1Routes.filter(route => route.method === 'delete').length >= 12);
    });

    await t.test('no plugins are registered during route setup', () => {
        // Routes mounted through server.register() never reach server.route(), so they are
        // invisible to every check above - a /v1 route added that way would silently skip the
        // auth and tag assertions. If a plugin genuinely has to be registered here, decide
        // explicitly how its routes get covered before updating this list.
        assert.deepEqual(
            registeredPlugins,
            [],
            `lib/api-routes/index.js registered a Hapi plugin: ${JSON.stringify(registeredPlugins)}. ` +
                'Plugin-registered routes bypass this guardrail entirely.'
        );
    });

    await t.test('the MCP endpoint requires an API token and disappears when its gate is off', async () => {
        // /mcp is outside /v1, so the blanket auth assertion above does not cover it - and it is
        // the one non-/v1 route reachable with a bearer token, so its auth block gets the same
        // explicit guarantee. The GET/DELETE registration is the 405 method guard of the
        // Streamable HTTP transport and intentionally carries no auth (it reveals nothing).
        const door = captured.find(route => route.route === 'POST /mcp');
        assert.ok(door, 'POST /mcp must be registered when the gate is on');
        assert.equal(door.authStrategy, 'api-token');
        assert.equal(door.authMode, 'required');
        assert.ok(!door.tags.includes('api'), 'POST /mcp must not carry the api tag - it has no OpenAPI operation');
        assert.ok(door.tags.includes('external'), 'POST /mcp must skip the CSRF crumb via the external tag');
        assert.ok(mcpOptions(door).endpoint, 'POST /mcp must carry the plugins.mcp.endpoint marker the auth strategy keys on');

        // Matches the OAuth routes as well as the endpoint itself. A ` /mcp$` filter covered only
        // two of the six: the four that mint credentials without authentication - the OAuth
        // registration, token and discovery routes - could have escaped the gate entirely while
        // this assertion still passed, and those are the ones an operator most wants compiled out.
        const { routes: disabled } = await captureApiRoutes({ mcpFeatureEnabled: false });
        const mcpRoutes = disabled.map(route => route.route).filter(route => /\s\/(mcp\b|\.well-known\/oauth-)/.test(route));
        assert.deepEqual(mcpRoutes, [], `expected no MCP or MCP OAuth routes with the gate off, got ${JSON.stringify(mcpRoutes)}`);

        // and the filter is not vacuous - it has to match every one of them with the gate on:
        // POST/GET/DELETE /mcp, the two OAuth endpoints, and the two discovery documents
        const enabled = captured
            .map(route => route.route)
            .filter(route => /\s\/(mcp\b|\.well-known\/oauth-)/.test(route))
            .sort();
        assert.deepEqual(enabled, [
            'DELETE /mcp',
            'GET /.well-known/oauth-authorization-server',
            'GET /.well-known/oauth-protected-resource/{suffix?}',
            'GET /mcp',
            'POST /mcp',
            'POST /mcp/oauth/register',
            'POST /mcp/oauth/token'
        ]);
        assert.ok(disabled.map(route => route.route).includes('GET /v1/accounts'), 'unrelated routes must still be registered');
    });
});
