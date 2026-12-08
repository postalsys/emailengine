'use strict';

// The Graph application-permission text appears on the new app form (views/partials/oauth_form.hbs)
// and on a registered app's page (views/partials/scope_info.hbs). Both have to tell an operator
// weighing the consent the same thing about the optional User.Read.All permission, list the two
// required permissions, and write the names the same way as the Verify setup dialog does: bare,
// without quotes. Rendered from the real templates for an Outlook application, so the text is
// checked in the branch that actually shows.

const test = require('node:test');
const assert = require('node:assert').strict;
const { compileView } = require('./helpers/admin-templates');
const { oauth2ProviderData } = require('../lib/oauth2-apps');
const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');

registerRedisTeardown(redis);

const formTemplate = compileView('partials/oauth_form.hbs');
const scopeInfoTemplate = compileView('partials/scope_info.hbs');

function context() {
    const providerData = oauth2ProviderData('outlookService');
    return {
        activeOutlookService: true,
        providerData,
        values: { provider: 'outlookService', baseScopes: 'api' },
        errors: {},
        disabledScopes: {},
        pubSubApps: [],
        baseScopesApi: true,
        azureClouds: [],
        mainServiceUrl: 'https://ee.example.com',
        actionCreate: true
    };
}

const text = html => html.replace(/\s+/g, ' ');

const OPTIONAL_PERMISSION =
    "Optionally add <code>User.Read.All</code>: EmailEngine uses it only to read each mailbox owner's language and detect the account locale. Accounts connect without it.";

test('an Outlook application app shows the same Graph permission text on the form and the app page', () => {
    for (const [name, template] of [
        ['form', formTemplate],
        ['app page', scopeInfoTemplate]
    ]) {
        const html = text(template(context()));
        assert.ok(html.includes(OPTIONAL_PERMISSION), `${name}: the optional permission`);
        assert.match(html, /<li><code>Mail\.ReadWrite<\/code><\/li> <li><code>Mail\.Send<\/code><\/li>/, `${name}: the required permissions as a list`);
        assert.doesNotMatch(html, /<code>"/, `${name}: names without quotes`);
    }
});
