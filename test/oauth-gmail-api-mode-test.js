'use strict';

// `baseScopes: 'api'` is what makes a Gmail OAuth2 app reach the Gmail HTTP API instead of IMAP
// XOAUTH2, and it is not a property of the provider: isApiBasedApp() keys on that field alone, so a
// SERVICE ACCOUNT delegated gmail.modify is as API-based as an interactive app. The schema accepted it,
// verifyGmailService() had a Gmail API probe branch for exactly that combination, and the account
// loader handed those accounts the Gmail API client - but the admin form offered the choice for the
// interactive `gmail` provider only, so the mode was reachable over POST /v1/oauth2 and nowhere else.
//
// The form is rendered here against the real templates and the real partials, because most of the
// defect was in the markup: a route test cannot see which radio rows a provider is given, nor which
// scopes its page tells the operator to enable.

const test = require('node:test');
const assert = require('node:assert').strict;
const { compileView } = require('./helpers/admin-templates');
const { oauth2ProviderData, isApiBasedApp } = require('../lib/oauth2-apps');
const { isSendOnlyGmailApp } = require('../lib/oauth/scope-checker');
const { appPermissions } = require('../lib/oauth/app-permissions');
const { accessCardContext } = require('../lib/ui-routes/oauth-form-context');
const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');

registerRedisTeardown(redis);

const formTemplate = compileView('partials/oauth_form.hbs');
const permissionsTemplate = compileView('partials/oauth_access.hbs');

// The view context the OAuth2 app routes build, reduced to what these templates read
function context(provider, baseScopes, extra = {}) {
    const providerData = oauth2ProviderData(provider);
    return {
        [`active${providerData.caseName}`]: true,
        providerData,
        values: { provider, baseScopes },
        errors: {},
        pubSubApps: [{ id: 'pubsub-app-1', name: 'PubSub SA', googleProjectId: 'proj-1' }],
        baseScopesApi: baseScopes === 'api',
        baseScopesImap: baseScopes === 'imap',
        baseScopesPubsub: baseScopes === 'pubsub',
        azureClouds: [],
        mainServiceUrl: 'https://ee.example.com',
        ...extra
    };
}

function render(provider, baseScopes, { actionCreate = true } = {}) {
    const values = { provider, baseScopes };
    return formTemplate(context(provider, baseScopes, { actionCreate, ...accessCardContext(values, oauth2ProviderData(provider), { create: actionCreate }) }));
}

// The scopes the stored app's page tells the operator to enable for mail, short-named for readability.
// Rendered from the app record itself: the page lists what appPermissions() derives from the same
// inputs the sign-in requests with, so a skipped scope cannot be listed as required again
function requiredScopes(app) {
    const permissions = appPermissions(app);
    const html = permissions ? permissionsTemplate({ app, permissions, isSendOnlyGmail: isSendOnlyGmailApp(app) }) : '';
    const mailRow = (html.match(/<tr data-permission="mail">([\s\S]*?)<\/tr>/) || [])[1] || '';
    return {
        scopes: [...mailRow.matchAll(/<code[^>]*>([^<\s]+)<\/code>/g)].map(match => match[1].replace('https://www.googleapis.com/auth/', '')),
        sendOnlyAlert: /Send-only account limitation/.test(html)
    };
}

// The cards a connection reveals declare the base scope they belong to (data-base-scopes); returns
// { 'change-notifications': 'shown'|'hidden', ... } by card id
function toggledSections(html) {
    const sections = {};
    for (const match of html.matchAll(/<div class="card ([^"]*)" id="([\w-]+)" data-base-scopes="\w+">/g)) {
        sections[match[2]] = /\bhidden\b/.test(match[1]) ? 'hidden' : 'shown';
    }
    return sections;
}

// The opening tag of the base scope radio for a value, from the choice-tab strip
const scopeRadio = (html, value) => {
    const match = html.match(new RegExp(`<input[^>]*name="baseScopes"[^>]*value="${value}"[^>]*>`, 's'));
    return match && match[0];
};

test('the Gmail API mode is offered to both Gmail providers', async t => {
    await t.test('the mode is a property of baseScopes, not of the provider', () => {
        assert.equal(isApiBasedApp({ provider: 'gmailService', baseScopes: 'api' }), true);
        assert.equal(isApiBasedApp({ provider: 'gmail', baseScopes: 'api' }), true);
        // The default stays IMAP XOAUTH2 for both
        assert.equal(isApiBasedApp({ provider: 'gmailService', baseScopes: 'imap' }), false);
        assert.equal(isApiBasedApp({ provider: 'gmail', baseScopes: 'imap' }), false);
    });

    await t.test('providerData says which providers can reach the API', () => {
        // The form guards the controls that only make sense in that mode on this, rather than on one
        // provider name, so a third Gmail provider would get them by joining GMAIL_PROVIDERS
        assert.equal(oauth2ProviderData('gmail').gmailApi, true);
        assert.equal(oauth2ProviderData('gmailService').gmailApi, true);
        for (const provider of ['outlook', 'outlookService', 'mailRu']) {
            assert.equal(oauth2ProviderData(provider).gmailApi, false, provider);
        }
    });

    await t.test('a send-only app is recognised for both providers', () => {
        // Gated on `provider === 'gmail'` before, so a service account delegated gmail.send alone was
        // presented as a full-access app. The scope presets write a skipScopes entry beside the extra
        // scope, which is what takes the api-mode default back out again.
        for (const provider of ['gmail', 'gmailService']) {
            assert.equal(isSendOnlyGmailApp({ provider, baseScopes: 'api', extraScopes: ['gmail.send'], skipScopes: ['gmail.modify'] }), true, provider);
            assert.equal(
                isSendOnlyGmailApp({
                    provider,
                    baseScopes: 'api',
                    extraScopes: ['https://www.googleapis.com/auth/gmail.send'],
                    skipScopes: ['https://www.googleapis.com/auth/gmail.modify']
                }),
                true,
                `${provider}, full URLs`
            );
            assert.equal(
                isSendOnlyGmailApp({ provider, baseScopes: 'api', extraScopes: ['gmail.send', 'gmail.readonly'], skipScopes: ['gmail.modify'] }),
                false,
                `${provider}, can read`
            );
            assert.equal(isSendOnlyGmailApp({ provider, baseScopes: 'api', extraScopes: [] }), false, `${provider}, default scopes`);
            // Only the API mode can be send-only; an IMAP app takes https://mail.google.com/
            assert.equal(isSendOnlyGmailApp({ provider, baseScopes: 'imap', extraScopes: ['gmail.send'] }), false, `${provider}, IMAP`);
        }

        assert.equal(isSendOnlyGmailApp({ provider: 'outlook', baseScopes: 'api', extraScopes: ['Mail.Send'] }), false, 'not a Gmail app');
        assert.equal(isSendOnlyGmailApp(null), false);
    });

    await t.test('a send scope alone is not send-only while the default is still requested', () => {
        // The app requests the api-mode default (gmail.modify) unless skipScopes takes it out, so
        // judging extraScopes alone reported an app that can read as send-only - and the page then
        // offered the operator a scope list the application does not use
        assert.equal(isSendOnlyGmailApp({ provider: 'gmailService', baseScopes: 'api', extraScopes: ['gmail.send'] }), false);
        assert.equal(isSendOnlyGmailApp({ provider: 'gmail', baseScopes: 'api', extraScopes: ['gmail.send'] }), false);
    });

    await t.test('the create form offers the Gmail API radio to a service account', () => {
        const html = render('gmailService', 'imap');

        assert.match(scopeRadio(html, 'api') || '', /id="baseScopesAPI"/, 'the API radio is offered');
        assert.match(scopeRadio(html, 'imap') || '', /id="baseScopesImap"/, 'IMAP is still offered');
        assert.match(scopeRadio(html, 'pubsub') || '', /id="baseScopesPubsub"/, 'Pub/Sub is still offered');
        assert.match(render('gmailService', 'api'), /data-live="scopes-mail">[\s\S]*?\/auth\/gmail\.modify/, 'the delegated scope it needs is named');
    });

    await t.test('a stored service-account app in API mode says so', () => {
        const html = render('gmailService', 'api', { actionCreate: false });
        assert.match(html, /id="connection-choices">\s*<label[^>]*>\s*<span[^>]*>\s*Gmail API/, 'the fixed connection names the mode');
    });

    await t.test('the service account gets the Pub/Sub app choice and the mail levels', () => {
        // Both belong to the API mode rather than to the interactive provider: the Pub/Sub app arms
        // watches, and the mail levels write the delegated scope list
        const html = render('gmailService', 'api');
        assert.match(html, /id="pubsub-notifications"/);
        assert.match(html, /name="pubSubApp" value="pubsub-app-1"/);
        assert.match(html, /id="mailAccessSend"/);
        // its project comes from Credentials, so the card only shows it
        assert.match(html, /id="pubSubProjectReadout"/);
        assert.equal((html.match(/id="googleProjectId"/g) || []).length, 1, 'one project field, under Credentials');
    });

    await t.test('the stored service accounts stay selectable in every mode', () => {
        // A page-level flag inside the {{#each}} resolved against the ITEM rather than the page, so
        // every option of the old select shipped disabled in every mode, and on a stored app's page that
        // was the only control for its Pub/Sub app. No card input carries a state of its own: which
        // cards show belongs to static/js/oauth-pubsub.js, and a hidden card's fields are disabled by
        // checkScopesRadio() as the whole card is
        for (const baseScopes of ['api', 'imap', 'pubsub']) {
            for (const actionCreate of [true, false]) {
                const inputs = render('gmailService', baseScopes, { actionCreate }).match(/<input[^>]*data-pubsub-input[^>]*>/g) || [];
                assert.ok(inputs.length, `cards are rendered for ${baseScopes}`);
                for (const input of inputs) {
                    assert.doesNotMatch(input, /\bdisabled\b/, `${baseScopes}, actionCreate=${actionCreate}`);
                }
            }
        }
    });

    await t.test('one section is revealed per base scope, and the selector follows it', () => {
        // The Pub/Sub service account is the API mode's change notifications, the topic and subscription
        // names the Pub/Sub mode's own card; IMAP has nothing besides the credentials
        assert.deepEqual(toggledSections(render('gmailService', 'api')), { 'change-notifications': 'shown', 'pubsub-topic': 'hidden' });
        assert.deepEqual(toggledSections(render('gmailService', 'pubsub')), { 'change-notifications': 'hidden', 'pubsub-topic': 'shown' });
        assert.deepEqual(toggledSections(render('gmailService', 'imap')), { 'change-notifications': 'hidden', 'pubsub-topic': 'hidden' });

        // the card opens on the stored choice: a linked Pub/Sub app means real time
        const linked = formTemplate(
            context('gmailService', 'api', { actionCreate: false, values: { provider: 'gmailService', baseScopes: 'api', pubSubApp: 'pubsub-app-1' } })
        );
        assert.match(linked, /<input[^>]*id="pubSubModeRealtime"[^>]*checked/);
        assert.match(render('gmailService', 'api'), /<input[^>]*id="pubSubModePoll"[^>]*checked/);
    });

    await t.test("the app page names the scopes a service account's delegation needs", () => {
        // The gmailService branch hardcoded gmail.modify, so an app deliberately holding gmail.send
        // alone was told to enable the scope it had skipped, and never got the limitation warning. Both
        // providers now answer from the app's own scope selection.
        for (const provider of ['gmail', 'gmailService']) {
            const app = (extra = {}) => Object.assign({ provider, baseScopes: 'api' }, extra);
            assert.deepEqual(requiredScopes(app()), { scopes: ['gmail.modify'], sendOnlyAlert: false }, provider);

            assert.deepEqual(
                requiredScopes(app({ skipScopes: ['gmail.modify'], extraScopes: ['https://www.googleapis.com/auth/gmail.send'] })),
                { scopes: ['gmail.send'], sendOnlyAlert: true },
                `${provider}, send-only`
            );

            assert.deepEqual(
                requiredScopes(
                    app({
                        skipScopes: ['gmail.modify'],
                        extraScopes: ['https://www.googleapis.com/auth/gmail.readonly', 'https://www.googleapis.com/auth/gmail.labels']
                    })
                ),
                { scopes: ['gmail.readonly', 'gmail.labels'], sendOnlyAlert: false },
                `${provider}, modify skipped but can read`
            );
        }

        // The other base scopes are untouched: IMAP needs the full mail scope, and a Pub/Sub app is
        // granted a role, which its page names instead of a scope table
        assert.deepEqual(requiredScopes({ provider: 'gmailService', baseScopes: 'imap' }).scopes, ['https://mail.google.com/']);
        assert.equal(appPermissions({ provider: 'gmailService', baseScopes: 'pubsub' }), null);
    });

    await t.test('the other providers are unchanged', () => {
        const gmail = render('gmail', 'api');
        assert.match(scopeRadio(gmail, 'api') || '', /id="baseScopesAPI"/);
        assert.match(gmail, /id="pubsub-notifications"/);
        // an interactive app's project is asked for here, where it is used
        assert.match(gmail.slice(gmail.indexOf('id="pubsub-notifications"')), /id="googleProjectId"/);
        assert.doesNotMatch(gmail, /id="baseScopesPubsub"/, 'an interactive app has no Pub/Sub base scope');
        assert.deepEqual(toggledSections(gmail), { 'change-notifications': 'shown' });

        // Microsoft keeps its own API row and gains no Gmail control
        const outlook = render('outlook', 'api');
        assert.match(scopeRadio(outlook, 'api') || '', /id="baseScopesAPI"/);
        assert.doesNotMatch(outlook, /id="pubsub-notifications"/);
        assert.match(outlook, /id="mailAccessSend"/, 'an Outlook API app has the same levels');

        // Application access has the one mode: its notifications are always shown, and there is no choice
        const outlookService = render('outlookService', 'api');
        assert.deepEqual(toggledSections(outlookService), { 'change-notifications': 'shown' });
        assert.doesNotMatch(outlookService, /class="base-scopes-radio/, 'nothing to choose');
    });
});

// The worker boots on load, so its provider switch is read rather than run
test('the IMAP worker has a client for every Google provider that can run over the Gmail API', () => {
    const source = require('node:fs').readFileSync(require('node:path').join(__dirname, '..', 'workers', 'imap.js'), 'utf-8');
    assert.match(source, /case 'gmailService':\s+case 'gmail':\s+accountObject\.connection = new GmailClient\(/);
});
