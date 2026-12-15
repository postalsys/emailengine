'use strict';

// A <legend> names its <fieldset> only as the fieldset's first child. Wrapped in a block with a
// hint under it, the group loses its accessible name without anything looking different: the
// Conditions groups of the webhook route form and the AI page shipped that way. A fieldset
// whose legend is not first has to name itself (aria-labelledby or aria-label).

const test = require('node:test');
const assert = require('node:assert').strict;
const fs = require('fs');
const pathlib = require('path');

const VIEWS = pathlib.join(__dirname, '..', 'views');

function viewFiles(dir) {
    return fs.readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
        const full = pathlib.join(dir, entry.name);
        return entry.isDirectory() ? viewFiles(full) : entry.name.endsWith('.hbs') ? [full] : [];
    });
}

test('every fieldset in views/ has an accessible name', () => {
    const unnamed = [];
    let seen = 0;
    for (const file of viewFiles(VIEWS)) {
        const source = fs.readFileSync(file, 'utf8').replace(/\{\{!--[\s\S]*?--\}\}/g, '');
        for (const match of source.matchAll(/<fieldset\b([^>]*)>\s*(?:\{\{[^}]*\}\}\s*)*(<[a-z]+)?/gi)) {
            seen++;
            const named = /\baria-label(ledby)?=/.test(match[1]) || (match[2] || '').toLowerCase() === '<legend';
            if (!named) {
                unnamed.push(`${pathlib.relative(VIEWS, file)}: <fieldset${match[1]}>`);
            }
        }
    }
    assert.ok(seen >= 5, 'the scan finds the fieldsets');
    assert.deepStrictEqual(unnamed, []);
});
