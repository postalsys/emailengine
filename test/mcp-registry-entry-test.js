'use strict';

const test = require('node:test');
const assert = require('node:assert').strict;

const packageData = require('../package.json');
const releaseConfig = require('../release-please-config.json');
const entry = require('../.github/mcp/emailengine.json');

// The listing of EmailEngine in the MCP registry (.github/mcp/README.md). A published version can not
// be edited, so what would be wrong in public has to fail here

test('the MCP registry entry names the version being released, in the field release-please updates', () => {
    assert.equal(entry.version, packageData.version);

    const file = releaseConfig.packages['.']['extra-files'].find(file => file.path === '.github/mcp/emailengine.json');
    assert.deepEqual(file, { type: 'json', path: '.github/mcp/emailengine.json', jsonpath: '$.version' });
});

test('the MCP registry entry is a link to the setup page and fits the limits of the registry', () => {
    // either one tells an MCP client that it can start or reach EmailEngine by itself, which it can not
    assert.ok(!('packages' in entry));
    assert.ok(!('remotes' in entry));

    assert.match(entry.name, /^app\.emailengine\//);
    assert.match(entry.websiteUrl, /^https:\/\/emailengine\.app\//);
    assert.ok(entry.description.length <= 100, `the description has ${entry.description.length} characters, the registry takes 100`);
});
