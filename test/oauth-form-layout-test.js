'use strict';

// The layout rules of the OAuth2 app form, shared by every provider's new and edit pages. Rendered
// against the real templates and partials, because these are markup decisions: what is asked in which
// order, which fields a provider is given, and which of them the browser treats as required.

const test = require('node:test');
const assert = require('node:assert').strict;
const { compileView } = require('./helpers/admin-templates');
const { oauth2ProviderData } = require('../lib/oauth2-apps');
const { baseScopesContext, scopesPreviewContext, accessFormContext } = require('../lib/ui-routes/oauth-form-context');
const { authMethodContext } = require('../lib/ui-routes/gmail-service-auth');
const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');

registerRedisTeardown(redis);

const formTemplate = compileView('partials/oauth_form.hbs');

function render(provider, { baseScopes = 'imap', actionCreate = true, values = {}, extra = {} } = {}) {
    const providerData = oauth2ProviderData(provider);
    const formValues = Object.assign({ provider, baseScopes }, values);
    return formTemplate({
        [`active${providerData.caseName}`]: true,
        providerData,
        values: formValues,
        errors: {},
        pubSubApps: [],
        azureClouds: [{ id: 'global', name: 'Azure global service', selected: true }],
        mainServiceUrl: 'https://ee.example.com',
        defaultRedirectUrl: 'https://ee.example.com/oauth',
        actionCreate,
        ...baseScopesContext(baseScopes),
        ...scopesPreviewContext(formValues, providerData),
        ...accessFormContext(formValues, { create: actionCreate }),
        ...authMethodContext('serviceKey'),
        ...extra
    });
}

const openingTag = (html, id) => {
    const match = html.match(new RegExp(`<[a-z]+\\b[^>]*\\bid="${id}"[^>]*>`, 's'));
    return match && match[0];
};

const cardTitles = html => [...html.matchAll(/<h6 class="card-title[^"]*">([^<]+)<\/h6>/g)].map(match => match[1].trim());

test('the OAuth2 app form layout', async t => {
    await t.test('the connection is asked before the credentials on every provider that has a choice', () => {
        // the Access card follows the connection, which decides the mail scopes it lists; what the
        // connection needs besides credentials follows them, since the Pub/Sub app list is filtered by
        // the project ID entered there
        for (const provider of ['gmail', 'outlook']) {
            assert.deepEqual(cardTitles(render(provider)), ['Application', 'Connection', 'Access', 'Credentials', 'Change notifications', 'Sign-in'], provider);
        }
        assert.deepEqual(cardTitles(render('gmailService')), ['Application', 'Connection', 'Access', 'Credentials', 'Change notifications', 'Pub/Sub topic']);
        // Outlook application access has the one mode, so there is nothing to choose
        assert.deepEqual(cardTitles(render('outlookService', { baseScopes: 'api' })), ['Application', 'Access', 'Credentials', 'Change notifications']);
        assert.match(render('outlookService', { baseScopes: 'api' }), /<input type="hidden" name="baseScopes" value="api" \/>/);
        // Mail.ru has the one mode, so there is nothing to ask
        assert.deepEqual(cardTitles(render('mailRu')), ['Application', 'Credentials', 'Sign-in']);
    });

    await t.test('how users sign in is its own card, which a service account does not have', () => {
        const html = render('gmail', { values: { enabled: true, title: 'Work mail' } });
        const signIn = html.slice(html.indexOf('>Sign-in</h6>'));
        for (const id of ['enabled', 'title', 'googleWorkspaceAccounts']) {
            assert.ok(openingTag(signIn, id), id);
        }
        assert.doesNotMatch(openingTag(html, 'title-field'), /\bhidden\b/);
        // the title is only shown in the hosted form, so it is hidden, never disabled, while the app
        // is not listed there: a disabled field would drop the stored title on save
        const unlisted = render('outlook', { values: { title: 'Work mail' } });
        assert.match(openingTag(unlisted, 'title-field'), /\bhidden\b/);
        assert.doesNotMatch(openingTag(unlisted, 'title'), /\bdisabled\b/);
        assert.equal(openingTag(render('outlook'), 'googleWorkspaceAccounts'), null);
        for (const provider of ['gmailService', 'outlookService']) {
            assert.ok(!cardTitles(render(provider)).includes('Sign-in'), provider);
            assert.equal(openingTag(render(provider), 'enabled'), null, provider);
        }
    });

    await t.test('the redirect URL can be copied, and a custom one is told apart from the default', () => {
        const own = render('gmail', { values: { redirectUrl: 'https://ee.example.com/oauth' } });
        assert.match(own, /data-copy-target="#redirectUrl"/);
        assert.match(own, /Change it only if you run your own OAuth2\s+flow/);
        const custom = render('gmail', { values: { redirectUrl: 'https://app.example.com/cb' } });
        assert.match(custom, /EmailEngine's own is <code>https:\/\/ee\.example\.com\/oauth<\/code>/);
    });

    await t.test('each connection says what it trades off, and its own settings show with it', () => {
        const html = render('gmail');
        assert.match(html, /IDLE for new messages/);
        assert.match(html, /real time with a Cloud Pub\/Sub app/);
        // the change notification settings are the API mode's, hidden while IMAP is chosen
        assert.match(openingTag(html, 'change-notifications'), /\bhidden\b/);
        assert.doesNotMatch(openingTag(render('gmail', { baseScopes: 'api' }), 'change-notifications'), /\bhidden\b/);
        assert.match(openingTag(render('gmailService', { baseScopes: 'pubsub' }), 'change-notifications'), /\bhidden\b/);
        assert.doesNotMatch(openingTag(render('gmailService', { baseScopes: 'pubsub' }), 'pubsub-topic'), /\bhidden\b/);
        // the scope names are the Access card's alone
        assert.doesNotMatch(html, /Requires the/);
    });

    await t.test('the Access card offers a level per row and lists what each requests', () => {
        const levels = (html, name) =>
            [...html.matchAll(new RegExp(`id="${name}([A-Z][a-z]+)"`, 'g'))].map(match => match[1]).filter(level => level !== 'Toggle');
        const html = render('outlook', { values: { calendarAccess: 'read' } });
        for (const name of ['calendarAccess', 'contactsAccess', 'tasksAccess']) {
            assert.deepEqual(levels(html, name), ['None', 'Read', 'Write'], name);
        }
        assert.match(openingTag(html, 'calendarAccessRead'), /\bchecked\b/);
        assert.match(html, /<div data-live="scopes-calendar">\s*<ul[^>]*>\s*<li><code[^>]*>Calendars\.Read<\/code>/);
        // the create form switches between IMAP and API in the browser, so the mail levels are there
        // for API and a fixed level for IMAP
        assert.deepEqual(levels(html, 'mailAccess'), ['Full', 'Read', 'Readsend', 'Send']);
        assert.match(html, /<div data-base-scopes="api" class="hidden">/);
        // a stored IMAP app has no mail levels at all
        assert.deepEqual(levels(render('outlook', { actionCreate: false }), 'mailAccess'), []);

        // how the scopes are granted differs per provider
        assert.match(render('outlookService'), /admin consent/);
        assert.match(render('gmailService'), /domain-wide delegation/);
        // only a stored app has accounts that signed in before a scope was added
        assert.match(render('outlook', { actionCreate: false }), /sign in again/);
        assert.doesNotMatch(render('outlook'), /sign in again/);
    });

    await t.test("a stored app's scope lists open as a mail level, custom chips and left-out scopes", () => {
        const html = render('gmail', {
            baseScopes: 'api',
            actionCreate: false,
            values: {
                extraScopes: ['https://www.googleapis.com/auth/gmail.send', 'https://www.googleapis.com/auth/drive.readonly'],
                skipScopes: ['https://www.googleapis.com/auth/gmail.modify', 'openid']
            }
        });
        assert.match(openingTag(html, 'mailAccessSend'), /\bchecked\b/, 'the send-only level');
        const chips = (page, row) => {
            const cells = page.match(new RegExp(`<tr data-permission="${row}"[\\s\\S]*?</tr>`))[0];
            return [...cells.matchAll(/data-scope="([^"]+)"/g)].map(match => match[1]);
        };
        assert.deepEqual(chips(html, 'custom'), ['https://www.googleapis.com/auth/drive.readonly'], 'only the scopes no level accounts for are chips');
        assert.deepEqual(chips(html, 'skip'), ['openid']);
        assert.match(openingTag(html, 'extraScopes'), /value="https:\/\/www\.googleapis\.com\/auth\/drive\.readonly"/);
        assert.match(openingTag(html, 'skipScopes'), /value="openid"/);

        // lists matching no level keep every scope where it is and say so
        const custom = render('outlook', { baseScopes: 'api', actionCreate: false, values: { skipScopes: ['Mail.Send'] } });
        assert.match(openingTag(custom, 'mailAccessCustom'), /\bchecked\b/);
        assert.deepEqual(chips(custom, 'skip'), ['Mail.Send']);
        // every form offers the Left out row, also while nothing is left out
        assert.match(render('gmail', { baseScopes: 'api' }), /<tr data-permission="skip">/);
        assert.match(render('outlook'), /<tr data-permission="skip">/);
        // the Custom and Left out rows are typed in across both columns
        assert.match(custom, /<td colspan="2" data-label="Scopes">\s*<div class="space-y-1" data-tag-field>/);
    });

    await t.test('the connection is a choice on create and a fixed fact on edit', () => {
        const created = render('gmail');
        assert.match(openingTag(created, 'baseScopesImap'), /\bchecked\b/);
        assert.ok(openingTag(created, 'baseScopesAPI'));

        const edited = render('gmail', { baseScopes: 'api', actionCreate: false });
        assert.doesNotMatch(edited, /name="baseScopes"/, 'a stored scope cannot change');
        assert.match(edited, /id="connection-choices">\s*<label[^>]*>\s*<span[^>]*>\s*Gmail API/);
    });

    await t.test('the Outlook tenant ID is only offered for the single-tenant choice', () => {
        const multi = render('outlook', { extra: { authorityCommon: true } });
        assert.match(openingTag(multi, 'tenant-field'), /\bhidden\b/);
        assert.match(openingTag(multi, 'tenant'), /\bdisabled\b/, 'a hidden tenant ID is not submitted');

        const single = render('outlook', { extra: { authorityTenant: true }, values: { tenant: 'f8cdef31' } });
        assert.doesNotMatch(openingTag(single, 'tenant-field'), /\bhidden\b/);
        assert.doesNotMatch(openingTag(single, 'tenant'), /\bdisabled\b/);
        assert.match(single, /<option value="tenant" selected>/);
    });

    await t.test('the client secret is required until one is stored', () => {
        assert.match(openingTag(render('gmail'), 'clientSecret'), /\brequired\b/);
        assert.match(openingTag(render('gmail'), 'clientSecret'), /type="password"/, 'not shown while typed');

        const stored = openingTag(render('gmail', { actionCreate: false, extra: { hasClientSecret: true } }), 'clientSecret');
        assert.doesNotMatch(stored, /\brequired\b/, 'an edit can keep the stored secret');
        assert.match(stored, /placeholder="Set, not shown/);
    });

    await t.test('Mail.ru keeps its custom scope lists as one optional card', () => {
        const closed = render('mailRu');
        assert.doesNotMatch(openingTag(closed, 'setupScopes'), /\bopen\b/);
        assert.ok(openingTag(closed, 'extraScopes') && openingTag(closed, 'skipScopesList'));
        assert.match(openingTag(render('mailRu', { values: { skipScopes: 'userinfo' } }), 'setupScopes'), /\bopen\b/);
        assert.equal(openingTag(render('gmail'), 'setupScopes'), null, 'every other provider has the Access card');
    });

    await t.test('every provider links its setup guide with descriptive text', () => {
        for (const provider of ['gmail', 'gmailService', 'outlook', 'outlookService']) {
            const providerData = oauth2ProviderData(provider);
            if (providerData.tutorialUrl) {
                assert.match(render(provider), new RegExp(`Read the ${providerData.comment.replace(/[()]/g, '\\$&')} setup guide`), provider);
            }
        }
        assert.doesNotMatch(render('outlook'), />here<\/a>/);
    });
});
