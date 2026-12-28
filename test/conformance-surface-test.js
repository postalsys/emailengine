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

const test = require('node:test');
const assert = require('node:assert').strict;
const fs = require('fs');
const path = require('path');

const { COMMANDS, INTERNAL_COMMANDS } = require('../lib/cli-commands');
const { buildDefault } = require('./helpers/default-build');

const FIXTURE_PATH = path.join(__dirname, 'fixtures', 'conformance-surface.json');
const UPDATE_ENV = 'UPDATE_CONFORMANCE_SURFACE';

// The names a dispatch table of bin/emailengine.js maps (`const NAME = new Map([['cmd', runCmd], ...])`).
// The CLI runs when it is loaded, so its source is read instead
function dispatchedNames(table) {
    const source = fs.readFileSync(path.join(__dirname, '..', 'bin', 'emailengine.js'), 'utf-8');
    const body = (source.match(new RegExp(`const ${table} = new Map\\(\\[([\\s\\S]*?)\\]\\);`)) || [])[1] || '';
    return [...body.matchAll(/\['([a-z-]*)',\s*run[A-Za-z]+\]/g)].map(match => match[1]).sort();
}

test('conformance surface', async t => {
    // as a default build serves it: calendar and contacts support switched off, see default-build.js
    const surface = await buildDefault('conformance');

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
        assert.deepEqual(dispatchedNames('ACCOUNTS_COMMANDS'), Object.keys(COMMANDS.accounts.subcommands).sort());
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
