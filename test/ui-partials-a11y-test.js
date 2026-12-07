'use strict';

// States the shared admin partials have to tell assistive technology, not only paint: the current
// page's menu entry, and whether a secret field's reveal toggle is showing the secret.

const test = require('node:test');
const assert = require('node:assert').strict;
const { compileView } = require('./helpers/admin-templates');

test('the active menu entry is the current page', () => {
    const item = compileView('partials/ui/menu-item.hbs');
    assert.match(item({ href: '/admin/config/webhooks', label: 'Webhooks', active: true }), /<a [^>]*aria-current="page"/);
    assert.doesNotMatch(item({ href: '/admin/config/webhooks', label: 'Webhooks' }), /aria-current/);
});

test('a reveal toggle starts as not pressed, for static/js/ui.js to keep in step with the field', () => {
    const html = compileView('partials/ui/secret-field.hbs')({ id: 'smtpServerPassword', label: 'Global password', toggleId: 'showPassword' });
    assert.match(html, /<button [^>]*data-toggle-password='\{"target": "#smtpServerPassword"\}' aria-pressed="false"/);
});
