'use strict';

// The password label of the hosted form's server settings page (views/partials/app_password_label.hbs):
// what a visitor is told about the password their provider wants, for each kind of provider.

const test = require('node:test');
const assert = require('node:assert').strict;

const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const exitWhenStandalone = require('./helpers/exit-standalone');
const { getAppPassword } = require('../lib/autodetect-imap-settings');
const { flattenObjectKeys } = require('../lib/tools');
const { compileView } = require('./helpers/admin-templates');

registerRedisTeardown(redis);
exitWhenStandalone();

const gt = { gettext: text => text };
const page = compileView('accounts/register/imap-server.hbs');

const render = (email, extra) => {
    const appPassword = getAppPassword(email, false, gt);
    const html = page(Object.assign({ values: Object.assign({ email }, appPassword ? flattenObjectKeys({ appPassword }) : {}) }, extra));
    return html.replace(/\s+/g, ' ');
};
const label = (html, id) => html.match(new RegExp(`<label class="ee-label" for="${id}">(.*?)</label>`))[1].trim();

test('the hosted form password label', async t => {
    await t.test('an unknown provider gets the plain label and no hint', () => {
        const html = render('ann@example.com');
        assert.equal(label(html, 'imap_auth_pass'), 'Password');
        assert.equal(label(html, 'smtp_auth_pass'), 'Password');
        assert.doesNotMatch(html, /Instructions/);
    });

    await t.test('a provider that requires an app password', () => {
        const html = render('ann@fastmail.com');
        assert.equal(label(html, 'imap_auth_pass'), 'App password');
        assert.match(html, /Your Fastmail account needs an app password for IMAP\./);
        assert.match(html, /Your Fastmail account needs an app password for SMTP\./);
    });

    await t.test('a provider with its own name for the password', () => {
        const html = render('ann@att.net');
        assert.equal(label(html, 'imap_auth_pass'), 'Secure mail key');
        assert.match(html, /Your AT&amp;T account needs a separate password for IMAP, called "Secure mail key"\./);
    });

    await t.test('a provider where only some accounts need one keeps the plain label', () => {
        const html = render('ann@web.de');
        assert.equal(label(html, 'imap_auth_pass'), 'Password');
        assert.match(html, /Your WEB\.DE account may need a separate app password for IMAP\./);
        assert.match(html, /href="https:\/\/hilfe\.web\.de\//);
    });

    await t.test('a provider no new password works for opens with the warning', () => {
        assert.match(render('ann@rogers.com'), /ee-alert-warning.*Rogers no longer lets you create app passwords/);
        // Microsoft has a notice of its own, so its warning stays in the tooltip
        const alerts = render('ann@outlook.com', { signInNotice: { noApp: true } }).match(/ee-alert-warning/g);
        assert.equal(alerts.length, 1);
    });
});
