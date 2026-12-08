'use strict';

// Every other test runs with calendar and contacts support registered (config/test.toml), so this
// one builds the route table, the MCP tool registry and the OpenAPI document with it switched off,
// as an instance with the default configuration does. A field, tool argument or permission group
// that only exists with the switch on, and is named by something that always exists, fails to
// start the API worker there - the MCP account tools once omitted the `dav` argument that the
// switch had not registered.

const test = require('node:test');
const assert = require('node:assert').strict;
const { execFile } = require('node:child_process');
const path = require('node:path');

function probe() {
    return new Promise((resolve, reject) => {
        execFile(
            process.execPath,
            [path.join(__dirname, 'helpers', 'pim-switch-off-probe.js')],
            {
                env: Object.assign({}, process.env, { NODE_ENV: 'test', EENGINE_CALENDAR_CONTACTS_ENABLED: 'false' }),
                maxBuffer: 64 * 1024 * 1024,
                timeout: 120000
            },
            (err, stdout, stderr) => (err ? reject(new Error(`${err.message}\n${stderr}`)) : resolve(JSON.parse(stdout)))
        );
    });
}

test('with calendar and contacts support switched off', async t => {
    const result = await probe();

    await t.test('the API and the MCP registry build', () => {
        assert.equal(result.enabled, false);
        assert.ok(result.tools.length > 0);
    });

    await t.test('nothing of the feature is registered', () => {
        assert.deepEqual(
            result.paths.filter(entry => /\/(calendars?|events|freebusy|addressbooks?|contacts|calendar-contacts)\b/.test(entry)),
            []
        );
        assert.deepEqual(
            result.corePaths.filter(entry => entry.startsWith('/pim/')),
            [],
            'no push notification routes'
        );
        assert.ok(result.corePaths.length > 0);
        assert.ok(!result.groups.includes('calendar') && !result.groups.includes('contacts'));
        assert.ok(!result.tags.includes('Calendar') && !result.tags.includes('Contacts'));
        assert.deepEqual(
            result.schemas.filter(name => /^(Calendar|CalendarEvent|Contact|AddressBook|DavSettings)$/.test(name)),
            []
        );
    });
});
