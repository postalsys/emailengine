'use strict';

// MCP graduated out of its quiet beta: the admin UI no longer labels it Beta anywhere it
// surfaces. The label used to be written by hand on every surface (side menu entry, config page
// header and intro alert, the two scope rows on the token form, the consent page title), so a
// copy-paste from an older template would bring it back without anyone noticing. Features that
// are still in beta (device-bound sessions) keep their own label; this only reads the MCP
// templates and the MCP parts of the shared ones.
//
// Pure: reads the templates, nothing else.

const test = require('node:test');
const assert = require('node:assert').strict;
const fs = require('fs');
const pathlib = require('path');

const { listFiles } = require('./helpers/list-files');
const { stripHandlebarsComments } = require('./helpers/hbs-comments');

const VIEWS_DIR = pathlib.join(__dirname, '..', 'views');

// A Beta badge through any of the partial params that render one, or the word as visible copy
const BETA = /\b(?:badgeLabel|badge|label)="Beta"|\bin beta\b|>\s*Beta\s*</i;

const read = rel => stripHandlebarsComments(fs.readFileSync(pathlib.join(VIEWS_DIR, rel), 'utf8'));

// Templates that only exist for MCP, read whole
function mcpTemplates() {
    let files = ['config/mcp.hbs'];
    for (let file of listFiles(pathlib.join(VIEWS_DIR, 'mcp'), '.hbs')) {
        files.push(pathlib.relative(VIEWS_DIR, file));
    }
    for (let name of fs.readdirSync(pathlib.join(VIEWS_DIR, 'partials'))) {
        if (/^mcp_.*\.hbs$/.test(name)) {
            files.push(pathlib.join('partials', name));
        }
    }
    return files.filter(file => file.endsWith('.hbs'));
}

test('MCP templates render no Beta label', () => {
    let files = mcpTemplates();
    // The consent page and the config page at least, or the scan has lost its targets
    assert.ok(files.includes('config/mcp.hbs'));
    assert.ok(files.some(file => file.startsWith('mcp' + pathlib.sep)));
    for (let file of files) {
        assert.doesNotMatch(read(file), BETA, `${file} carries a Beta label`);
    }
});

test('the MCP side menu entry carries no badge', () => {
    let lines = read('partials/side_menu.hbs')
        .split('\n')
        .filter(line => line.includes('/admin/config/mcp'));
    assert.equal(lines.length, 1);
    assert.doesNotMatch(lines[0], /\bbadge=/);
});

test('the MCP scope rows on the token form carry no Beta label', () => {
    let source = read('tokens/new.hbs');
    for (let id of ['scopesMcpManage', 'scopesMcp']) {
        let start = source.indexOf(`id="${id}"`);
        assert.ok(start >= 0, `${id} row not found`);
        let row = source.slice(start, source.indexOf('</li>', start));
        assert.doesNotMatch(row, BETA, `${id} row carries a Beta label`);
    }
});
