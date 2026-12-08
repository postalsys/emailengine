'use strict';

// Size budget of the MCP tool catalog.
//
// A client sends the whole tools/list result to the model on every turn, so each byte of a tool
// definition is paid for on every request an agent makes, whether or not it calls the tool. The
// golden fixture in test/mcp-tools-test.js shows what changed; this file decides whether the
// change is affordable. It fails when one tool, the catalog of a mail-only credential (the usual
// agent setup) or the whole catalog grows past its ceiling.
//
// The ceilings carry headroom for the tools still planned, not for growth without review. When one
// fails, first make the new or grown definitions shorter (descriptions, `keep`/`omit` in the
// route's plugins.mcp block); raise a ceiling only as a deliberate decision.

const test = require('node:test');
const assert = require('node:assert').strict;

const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const exitWhenStandalone = require('./helpers/exit-standalone');
const { captureApiRoutes } = require('./helpers/capture-api-routes');
const { listToolsFor, getToolRegistry } = require('../lib/mcp/tools');
const { MCP_SECTIONS, mcpGrantsFor } = require('../lib/token-permission-view');

// Requiring lib/api-routes opens Redis and BullMQ handles that outlive the tests.
registerRedisTeardown(redis);
exitWhenStandalone();

// Serialized bytes. JSON is close to what reaches the model, and about four bytes make a token.
const MAX_TOOL_BYTES = 16 * 1024;
const MAX_MAIL_CATALOG_BYTES = 80 * 1024;
// 220: the six task tools (release 2 of calendar and contacts) were the planned headroom's last use
const MAX_FULL_CATALOG_BYTES = 220 * 1024;

const size = value => Buffer.byteLength(JSON.stringify(value));

test('MCP catalog size budget', async t => {
    const { routes } = await captureApiRoutes();
    // listToolsFor() reads the route table off a server; this one serves the captured table
    const server = { table: () => routes };
    const { tools } = getToolRegistry(server);

    const catalogFor = (choice, boundAccount = null) => listToolsFor(server, { tokenData: mcpGrantsFor(choice), boundAccount });
    const levelsOf = section => section.levels.map(level => level.value);

    await t.test('no single tool definition exceeds the per-tool ceiling', () => {
        for (const tool of tools) {
            const bytes = size(tool);
            assert.ok(bytes <= MAX_TOOL_BYTES, `${tool.name} is ${bytes} bytes, over the ${MAX_TOOL_BYTES} byte ceiling`);
        }
    });

    await t.test('every mail-only level stays within the agent catalog ceiling', () => {
        for (const mail of levelsOf(MCP_SECTIONS.mail)) {
            for (const boundAccount of [null, 'example']) {
                const bytes = size({ tools: catalogFor({ manage: 'none', mail }, boundAccount) });
                assert.ok(
                    bytes <= MAX_MAIL_CATALOG_BYTES,
                    `mail level ${mail}${boundAccount ? ' (account-bound)' : ''} lists ${bytes} bytes of tools, over the ${MAX_MAIL_CATALOG_BYTES} byte ceiling`
                );
            }
        }
    });

    await t.test('the whole catalog stays within the full catalog ceiling', () => {
        const bytes = size({ tools });
        assert.ok(bytes <= MAX_FULL_CATALOG_BYTES, `the full catalog is ${bytes} bytes, over the ${MAX_FULL_CATALOG_BYTES} byte ceiling`);
    });

    await t.test('a wider level never lists a smaller catalog than a narrower one', () => {
        // A sanity check on the measurement itself: if this fails, the levels no longer narrow the
        // catalog the way the ceilings above assume.
        for (const [key, section] of Object.entries(MCP_SECTIONS)) {
            const levels = levelsOf(section);
            const other = key === 'mail' ? 'manage' : 'mail';
            const counts = levels.map(level => catalogFor({ [key]: level, [other]: 'none' }).length);
            for (let i = 1; i < counts.length; i++) {
                assert.ok(counts[i] >= counts[i - 1], `${key} level ${levels[i]} lists fewer tools than ${levels[i - 1]}`);
            }
        }
    });
});
