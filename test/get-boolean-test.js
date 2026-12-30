'use strict';

// lib/get-boolean.js: parseSwitch() is what decides EENGINE_REQUIRE_API_AUTH, where a word nobody
// foresaw used to switch API authentication off.

const test = require('node:test');
const assert = require('node:assert').strict;
const fs = require('node:fs');
const path = require('node:path');

const { parseSwitch } = require('../lib/get-boolean');

test('parseSwitch() tells yes, no, nothing and anything else apart', () => {
    for (const value of ['true', 'TRUE', 'yes', 'y', 'on', 'enabled', '1', ' true ', true]) {
        assert.equal(parseSwitch(value), true, JSON.stringify(value));
    }
    for (const value of ['false', 'False', 'no', 'n', 'off', 'disabled', '0', '00', false]) {
        assert.equal(parseSwitch(value), false, JSON.stringify(value));
    }
    for (const value of [undefined, null, '', '  ']) {
        assert.equal(parseSwitch(value), null, JSON.stringify(value));
    }
    for (const value of ['required', 'ture', '"true"', 'none', '-1']) {
        assert.equal(parseSwitch(value), undefined, JSON.stringify(value));
    }
});

// server.js can not be loaded by a test, it starts the instance
test('server.js keeps API authentication on for a value that is neither yes nor no', () => {
    const source = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf-8');
    assert.match(source, /const requireApiAuth = parseSwitch\(readEnvValue\('EENGINE_REQUIRE_API_AUTH'\)\);/);
    assert.match(source, /const REQUIRE_API_AUTH = requireApiAuth === undefined \? true : requireApiAuth;/);
});
