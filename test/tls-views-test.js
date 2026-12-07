'use strict';

// Render tests for the accessible names on the TLS pages. Each listener row carries a select of
// its own and the upload form carries three file buttons with the same visible label, so without
// a name of their own a screen reader announces three unnamed selects and three alike buttons.

const test = require('node:test');
const assert = require('node:assert').strict;
const { compileView } = require('./helpers/admin-templates');

test('each default certificate select is named for its listener', () => {
    const html = compileView('config/tls.hbs')({
        listeners: [
            { key: 'api', name: 'Admin UI and API', settingKey: 'apiTLSCertificate', options: [{ id: 'auto', label: 'Automatic', selected: true }] },
            { key: 'smtp', name: 'SMTP server', settingKey: 'smtpServerTLSCertificate', options: [{ id: 'auto', label: 'Automatic', selected: true }] }
        ],
        userLocale: 'en'
    });
    const selects = html.match(/<select id="tlsDefault-[^>]*>/g) || [];
    assert.strictEqual(selects.length, 2);
    assert.match(selects[0], /aria-label="Default certificate for Admin UI and API"/);
    assert.match(selects[1], /aria-label="Default certificate for SMTP server"/);
});

test('each file button on the upload page names the field it fills, starting with its visible label', () => {
    const html = compileView('config/tls-upload.hbs')({ userLocale: 'en' });
    const buttons = html.match(/<button[^>]*file-picker-btn[^>]*>/g) || [];
    assert.deepStrictEqual(
        buttons.map(button => (/aria-label="([^"]*)"/.exec(button) || [])[1]),
        ['Choose file for the certificate', 'Choose file for the private key', 'Choose file for the chain']
    );
});

test('ui/btn sets aria-label only when asked to', () => {
    const plain = compileView('partials/ui/btn.hbs')({ label: 'Save' });
    assert.doesNotMatch(plain, /aria-label/);
    const named = compileView('partials/ui/btn.hbs')({ label: 'Choose file', ariaLabel: 'Choose file for the "key"' });
    assert.match(named, /aria-label="Choose file for the &quot;key&quot;"/, 'escaped');
    const link = compileView('partials/ui/btn.hbs')({ label: 'Open', href: '/x', ariaLabel: 'Open the report' });
    assert.match(link, /<a [^>]*aria-label="Open the report"/);
});
