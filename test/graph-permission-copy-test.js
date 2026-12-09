'use strict';

// The Graph application-permission text appears in the Access card (views/partials/oauth_access.hbs)
// on the new app form and on a registered app's page. Both have to tell an operator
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
const permissionsTemplate = compileView('partials/oauth_access.hbs');
const { appPermissions } = require('../lib/oauth/app-permissions');
const { accessCardContext } = require('../lib/ui-routes/oauth-form-context');

function context() {
    const providerData = oauth2ProviderData('outlookService');
    return {
        ...accessCardContext({ provider: 'outlookService', baseScopes: 'api', calendarAccess: 'write' }, providerData, { create: true }),
        activeOutlookService: true,
        providerData,
        values: { provider: 'outlookService', baseScopes: 'api' },
        errors: {},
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
    const app = { id: 'a', provider: 'outlookService', baseScopes: 'api', calendarAccess: 'write' };
    const pages = [
        ['form', formTemplate(context())],
        ['app page', permissionsTemplate({ app, permissions: appPermissions(app) })]
    ];
    for (const [name, raw] of pages) {
        const html = text(raw);
        assert.ok(html.includes(OPTIONAL_PERMISSION), `${name}: the optional permission`);
        assert.match(html, /<code[^>]*>Mail\.ReadWrite<\/code><\/li> <li><code[^>]*>Mail\.Send<\/code><\/li>/, `${name}: the required permissions as a list`);
        assert.doesNotMatch(html, /<code[^>]*>"/, `${name}: names without quotes`);
    }

    // the app page also lists the application permissions the calendar, contacts and tasks access needs,
    // which client credentials never name in a request
    const appPage = text(pages[1][1]);
    assert.match(appPage, /<tr data-permission="calendar">.*?<code[^>]*>Calendars\.ReadWrite<\/code>/);
    assert.match(appPage, /<tr data-permission="contacts">.*?Not requested/);
    assert.match(appPage, /grant admin consent/);
});
