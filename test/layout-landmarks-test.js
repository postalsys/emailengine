'use strict';

// The admin layout's landmarks: assistive technology lists them to let a reader jump straight to
// the main navigation or the page content, so each one has to exist and carry a name where there
// is more than one of its kind. The sidebar's links once sat in an unlabelled list inside the
// drawer's aside, which no landmark list shows as navigation.

const test = require('node:test');
const assert = require('node:assert').strict;
const { compileView } = require('./helpers/admin-templates');

const html = compileView('layout/app.hbs')({ body: '<p>content</p>', userLocale: 'en', authData: { user: 'admin' } });

test('the sidebar links sit in a navigation landmark named Main', () => {
    const nav = /<nav [^>]*aria-label="Main"[^>]*>([\s\S]*?)<\/nav>/.exec(html);
    assert.ok(nav, 'a nav named Main');
    assert.match(nav[1], /href="\/admin\/accounts"/, 'holding the sidebar links');
});

test('every navigation landmark is named, and the content is the main landmark', () => {
    const navs = html.match(/<nav\b[^>]*>/g) || [];
    assert.ok(navs.length >= 3, `${navs.length} nav elements`);
    for (const nav of navs) {
        assert.match(nav, /aria-label="[^"]+"/, nav);
    }
    assert.strictEqual((html.match(/<main\b/g) || []).length, 1);
});
