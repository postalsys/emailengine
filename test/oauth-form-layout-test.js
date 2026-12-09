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
    await t.test('the base scope is asked before the credentials on every provider that has one', () => {
        // the Access card follows the base scope, which decides the mail scopes it lists
        for (const provider of ['gmail', 'gmailService', 'outlook', 'outlookService']) {
            assert.deepEqual(cardTitles(render(provider)), ['Application', 'Base scope', 'Access', 'Credentials'], provider);
        }
        // Mail.ru has the one mode, so there is nothing to ask
        assert.deepEqual(cardTitles(render('mailRu')), ['Application', 'Credentials']);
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
        assert.deepEqual(
            [...html.matchAll(/data-scope="([^"]+)"/g)].map(match => match[1]),
            ['https://www.googleapis.com/auth/drive.readonly'],
            'only the scopes no level accounts for are chips'
        );
        assert.match(openingTag(html, 'extraScopes'), /value="https:\/\/www\.googleapis\.com\/auth\/drive\.readonly"/);
        assert.match(openingTag(html, 'leaveOutScopes'), /\bopen\b/);
        assert.match(html, /<textarea[^>]*id="skipScopesList"[^>]*>openid<\/textarea>/);

        // lists matching no level keep every scope where it is and say so
        const custom = render('outlook', { baseScopes: 'api', actionCreate: false, values: { skipScopes: ['Mail.Send'] } });
        assert.match(openingTag(custom, 'mailAccessCustom'), /\bchecked\b/);
        assert.match(custom, /<textarea[^>]*id="skipScopesList"[^>]*>Mail\.Send<\/textarea>/);
        assert.doesNotMatch(openingTag(render('gmail'), 'leaveOutScopes'), /\bopen\b/);
    });

    await t.test('the base scope is a choice on create and a fixed fact on edit', () => {
        const created = render('gmail');
        assert.ok(openingTag(created, 'base-scope-tabs'), 'the strip is offered on create');
        assert.match(openingTag(created, 'baseScopesImap'), /\bchecked\b/);

        const edited = render('gmail', { baseScopes: 'api', actionCreate: false });
        assert.equal(openingTag(edited, 'base-scope-tabs'), null, 'a stored scope cannot change');
        assert.match(edited, /<strong>Gmail API<\/strong>/);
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
