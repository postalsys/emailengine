'use strict';

// The code editor toolbar's actions act on the page and lead nowhere, so they are buttons: an
// <a href="#"> is announced as a link, and a reader expects a link to go somewhere.

const test = require('node:test');
const assert = require('node:assert').strict;
const fs = require('node:fs');
const pathlib = require('node:path');
const { compileView } = require('./helpers/admin-templates');

test('the toolbar actions are buttons that cannot submit a form', () => {
    const html = compileView('partials/ui/code-editor.hbs')({ id: 'editor-x', title: 'Body' });
    assert.doesNotMatch(html, /<a href="#"/);
    for (const action of ['copy-btn', 'toggle-fullscreen']) {
        assert.match(html, new RegExp(`<button type="button" class="${action}"`), action);
    }
});

test('the editor and its controls are named for its field, so two editors on a page are told apart', () => {
    const html = compileView('partials/ui/code-editor.hbs')({ id: 'editor-x', title: 'Head content' });
    assert.match(html, /<div id="editor-x" class="code-editor" data-label="Head content">/);
    assert.match(html, /aria-label="Copy Head content to clipboard"/);
    assert.match(html, /aria-label="Toggle fullscreen: Head content"/);
});

test('no editor toolbar in the views uses a link as an action', () => {
    const views = pathlib.join(__dirname, '..', 'views');
    const offenders = [];
    const walk = dir => {
        for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
            const full = pathlib.join(dir, entry.name);
            if (entry.isDirectory()) {
                walk(full);
            } else if (entry.name.endsWith('.hbs')) {
                const source = fs.readFileSync(full, 'utf-8');
                // an action link in a toolbar cell: the cell's markup up to its first tag
                for (const match of source.matchAll(/editor-embed-content[^"]*">\s*<a href="#"/g)) {
                    offenders.push(`${pathlib.relative(views, full)}: ${match[0].replace(/\s+/g, ' ')}`);
                }
            }
        }
    };
    walk(views);
    assert.deepStrictEqual(offenders, []);
});
