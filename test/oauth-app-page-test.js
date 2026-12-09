'use strict';

// The page of a registered OAuth2 application follows the form's cards: a summary, what the app
// requests, what it signs in with, what its connection needs besides, and how users reach it.
// Rendered against the real templates and partials, because these are markup decisions.

const test = require('node:test');
const assert = require('node:assert').strict;
const { compileView } = require('./helpers/admin-templates');
const { oauth2ProviderData } = require('../lib/oauth2-apps');
const { baseScopesContext } = require('../lib/ui-routes/oauth-form-context');
const { microsoftAuthorityContext } = require('../lib/oauth/microsoft-authority');
const { authMethodContext } = require('../lib/ui-routes/gmail-service-auth');
const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const exitWhenStandalone = require('./helpers/exit-standalone');

registerRedisTeardown(redis);

const appTemplate = compileView('config/oauth/app.hbs');

function render(app, extra = {}) {
    const providerData = oauth2ProviderData(app.provider);
    const stored = Object.assign({ id: 'AAAB', name: 'My app', accounts: 0, meta: {} }, app);
    return appTemplate({
        [`active${providerData.caseName}`]: true,
        app: stored,
        providerData,
        mainServiceUrl: 'https://ee.example.com',
        baseScopeLabel: 'Label',
        ...baseScopesContext(stored.baseScopes),
        authority: microsoftAuthorityContext(stored),
        appShowAuthMethod: stored.provider === 'gmailService',
        ...authMethodContext(stored.authMethod),
        ...extra
    });
}

const cardTitles = html => [...html.matchAll(/<h6 class="card-title[^"]*">([^<]+)<\/h6>/g)].map(match => match[1].trim());
const definition = (html, term) => {
    const match = html.match(new RegExp(`<dt>${term}</dt>\\s*<dd[^>]*>([\\s\\S]*?)</dd>`));
    return (
        match &&
        match[1]
            .replace(/<[^>]+>/g, ' ')
            .replace(/\s+/g, ' ')
            .trim()
    );
};

test('the OAuth2 app page', async t => {
    await t.test('says who may sign in to a Microsoft app', () => {
        assert.deepEqual(microsoftAuthorityContext({ provider: 'outlook', authority: 'consumers' }), { accountTypes: 'Personal Microsoft accounts only' });
        assert.deepEqual(microsoftAuthorityContext({ provider: 'outlook', authority: 'f8cdef31' }), {
            accountTypes: 'Work and school accounts from one organization',
            tenant: 'f8cdef31'
        });
        assert.deepEqual(microsoftAuthorityContext({ provider: 'outlookService', authority: 'f8cdef31' }), { tenant: 'f8cdef31' });
        assert.deepEqual(microsoftAuthorityContext({ provider: 'gmail' }), {});

        const html = render({ provider: 'outlook', baseScopes: 'api', clientId: 'cid', clientSecret: 's', authority: 'f8cdef31', cloud: 'global' });
        assert.equal(definition(html, 'Supported account types'), 'Work and school accounts from one organization');
        assert.equal(definition(html, 'Directory \\(tenant\\) ID'), 'f8cdef31');
    });

    await t.test('an interactive app has a Sign-in card, and its listing is no longer a status badge', () => {
        const unlisted = render({ provider: 'gmail', baseScopes: 'imap', clientId: 'cid', title: 'Work', enabled: false, includeInListing: false });
        assert.deepEqual(cardTitles(unlisted).slice(-1), ['Sign-in']);
        assert.match(definition(unlisted, 'Hosted form'), /^Not listed/);
        assert.equal(definition(unlisted, 'Title in the form'), null, 'the title only matters while listed');
        assert.equal(definition(unlisted, 'Accepted accounts'), 'Any Google account');
        assert.doesNotMatch(unlisted, />Disabled</);

        const listed = render({ provider: 'gmail', baseScopes: 'imap', title: 'Work', includeInListing: true, googleWorkspaceAccounts: true });
        assert.equal(definition(listed, 'Title in the form'), 'Work');
        assert.equal(definition(listed, 'Accepted accounts'), 'Google Workspace accounts only');
        assert.doesNotMatch(listed, />Enabled</);

        // a problem is the one thing the heading carries
        assert.match(render({ provider: 'gmail', baseScopes: 'imap', meta: { authFlag: { message: 'Bad' } } }), />Failing</);
    });

    await t.test('secrets are never shown, only whether one is stored', () => {
        const html = render({
            provider: 'gmail',
            baseScopes: 'imap',
            clientId: 'cid',
            clientSecret: 'very-secret',
            redirectUrl: 'https://ee.example.com/oauth'
        });
        assert.doesNotMatch(html, /very-secret/);
        assert.equal(definition(html, 'Client secret'), 'Stored, not shown');
        assert.match(
            html,
            /id="redirectUrlValue"[^>]*value="https:\/\/ee\.example\.com\/oauth"|value="https:\/\/ee\.example\.com\/oauth"[^>]*id="redirectUrlValue"/
        );
        assert.equal(definition(render({ provider: 'gmail', baseScopes: 'imap' }), 'Client secret'), 'Not set');
    });

    await t.test('a service account adds accounts through the API and has no sign-in', () => {
        const html = render({ provider: 'outlookService', baseScopes: 'api', clientId: 'cid', authority: 't1' }, { canAddServiceAccount: true });
        assert.ok(cardTitles(html).includes('Adding accounts'));
        assert.ok(!cardTitles(html).includes('Sign-in'));
        assert.match(html, /curl -XPOST "https:\/\/ee\.example\.com\/v1\/account"/);
        // Microsoft Graph posts its change notifications here, which the operator has to allow
        assert.match(html, /https:\/\/ee\.example\.com\/oauth\/msg\/notification/);
    });

    await t.test('a Cloud Pub/Sub app shows its topic and the apps it serves, and no accounts', () => {
        const html = render(
            { provider: 'gmailService', baseScopes: 'pubsub', googleProjectId: 'proj-1', serviceKey: 'k', pubSubTopic: 'projects/proj-1/topics/ee-pub' },
            { usedBy: [] }
        );
        assert.ok(cardTitles(html).includes('Pub/Sub topic'));
        assert.ok(cardTitles(html).includes('Used by'));
        assert.match(definition(html, 'Topic'), /Created ee-pub/);
        assert.match(definition(html, 'Subscription'), /Not created yet/);
        assert.equal(definition(html, 'Accounts'), null);
        assert.equal(definition(html, 'Private key'), 'Stored, not shown');
        assert.equal(definition(html, 'Google Cloud project ID'), 'proj-1');
    });
});

exitWhenStandalone();
