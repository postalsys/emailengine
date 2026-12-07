'use strict';

// What the API reference pages tell assistive technology: each operation's anchor link is named
// for its operation (a links list shows dozens per page), a collapsed group's name keeps its count
// and its preview apart, a required Try it field says "required" rather than reading out an
// asterisk, and the missing-token banner is a polite status, not an alert on every page load.

const test = require('node:test');
const assert = require('node:assert').strict;
const { compileView, compileTemplate } = require('./helpers/admin-templates');

test('a required Try it field is marked required, and its asterisk is hidden from assistive technology', () => {
    const field = compileView('partials/reference/try-field.hbs');
    const required = field({ name: 'account', in: 'path', required: true, tryValue: 'example' });
    assert.match(required, /<span class="text-error" aria-hidden="true">\*<\/span>/);
    assert.match(required, /<input [^>]*aria-required="true"/);
    assert.match(field({ name: 'flag', in: 'query', required: true, isBoolean: true }), /<select [^>]*aria-required="true"/);
    assert.doesNotMatch(field({ name: 'page', in: 'query' }), /aria-required/);
});

test('a disclosure keeps its label and its preview apart in its accessible name', () => {
    const disclosure = compileTemplate('{{#> reference/disclosure label=label preview=preview}}body{{/reference/disclosure}}');
    const html = disclosure({ label: '4 properties', preview: 'key, color' });
    assert.match(html, /4 properties<span class="sr-only">: <\/span><span[^>]*>key, color<\/span>/);
    assert.doesNotMatch(disclosure({ label: 'Example response' }), /sr-only/);
});

test('the missing-token banner is a status, not an alert', () => {
    const html = compileView('partials/reference/token-alert.hbs')({});
    assert.match(html, /role="status"/);
    assert.doesNotMatch(html, /role="alert"/);
});
