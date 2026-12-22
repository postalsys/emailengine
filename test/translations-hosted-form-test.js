'use strict';

// Every string of the hosted setup form is translated in every catalog EmailEngine serves. The form
// is the one page a mailbox owner, not the operator, reads, and its app password step shipped with
// none of its strings translated: msgmerge leaves a new entry empty, msgfmt accepts it, and the
// page falls back to English without anyone noticing.

const test = require('node:test');
const assert = require('node:assert').strict;
const fs = require('node:fs');
const pathlib = require('node:path');
const { po } = require('gettext-parser');

const DIR = pathlib.join(__dirname, '..', 'translations');
// The form's own views, and what they render from elsewhere: shared partials, the layout, and the
// provider warnings that reach the page through the app password hint
const HOSTED_FORM = [
    'views/accounts/register/',
    'views/partials/app_password_label.hbs',
    'views/partials/provider_signin_button.hbs',
    'views/partials/public_',
    'views/layout/public.hbs',
    'lib/app-password-providers.js'
];

const formStrings = () => {
    const template = po.parse(fs.readFileSync(pathlib.join(DIR, 'messages.pot')));
    return Object.values(template.translations[''])
        .filter(entry => entry.msgid && HOSTED_FORM.some(source => ((entry.comments && entry.comments.reference) || '').includes(source)))
        .map(entry => entry.msgid);
};

test('the hosted setup form is translated in every served catalog', () => {
    const strings = formStrings();
    assert.ok(strings.length > 10, 'the template lists the hosted form strings');

    const locales = JSON.parse(fs.readFileSync(pathlib.join(DIR, 'locales.json'), 'utf-8'));
    for (const { locale, file } of locales) {
        if (locale === 'en') {
            continue; // the source language: an empty msgstr falls back to the msgid
        }
        const catalog = po.parse(fs.readFileSync(pathlib.join(DIR, (file || `${locale}.mo`).replace(/\.mo$/, '.po'))));
        const missing = strings.filter(msgid => {
            const entry = catalog.translations[''][msgid];
            return !entry || !entry.msgstr.some(value => value);
        });
        assert.deepEqual(missing, [], `${locale} leaves hosted form strings untranslated`);
    }
});
