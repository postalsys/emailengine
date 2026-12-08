'use strict';

// Calendar, contacts and tasks support is on by default, so every other test runs with it
// registered; this one builds the route table, the MCP tool registry and the OpenAPI document
// with it switched off (EENGINE_CALENDAR_CONTACTS_ENABLED=false). A field, tool argument or permission group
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

test('with calendar, contacts and tasks support switched off', async t => {
    const result = await probe();

    await t.test('the API and the MCP registry build', () => {
        assert.equal(result.enabled, false);
        assert.ok(result.tools.length > 0);
    });

    await t.test('nothing of the feature is registered', () => {
        assert.deepEqual(
            result.paths.filter(entry => /\/(calendars?|events|freebusy|addressbooks?|contacts|calendar-contacts|tasklists?)\b/.test(entry)),
            []
        );
        assert.deepEqual(
            result.corePaths.filter(entry => entry.startsWith('/pim/')),
            [],
            'no push notification routes'
        );
        assert.ok(result.corePaths.length > 0);
        assert.ok(!['calendar', 'contacts', 'tasks'].some(group => result.groups.includes(group)));
        assert.ok(!['Calendar', 'Contacts', 'Tasks'].some(tag => result.tags.includes(tag)));
        assert.ok(result.events.includes('messageNew'));
        assert.deepEqual(
            result.events.filter(name => /^(calendar|contact|addressBook|task|pimSync|accountScopesMissing)/.test(name)),
            [],
            'no calendar, contacts or tasks webhook events'
        );
        assert.deepEqual(
            result.schemas.filter(name => /^(Calendar|CalendarEvent|Contact|AddressBook|DavSettings)$/.test(name)),
            []
        );
    });
});
