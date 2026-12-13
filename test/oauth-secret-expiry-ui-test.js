'use strict';

// The client secret expiry of a Microsoft OAuth2 app in the admin UI: the view context, the row and
// notice on the app page (rendered against the real templates), its two routes, and the banner on
// every admin page.

const test = require('node:test');
const assert = require('node:assert').strict;
const { compileView } = require('./helpers/admin-templates');
const { oauth2Apps, oauth2ProviderData } = require('../lib/oauth2-apps');
const { baseScopesContext } = require('../lib/ui-routes/oauth-form-context');
const { microsoftAuthorityContext } = require('../lib/oauth/microsoft-authority');
const { secretExpiryContext, secretListBadge, registerSecretExpiryRoutes } = require('../lib/ui-routes/oauth-secret-expiry-routes');
const { buildSystemAlerts } = require('../lib/ui-view-context');
const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const exitWhenStandalone = require('./helpers/exit-standalone');

registerRedisTeardown(redis);

const DAY = 24 * 3600 * 1000;
const inDays = days => new Date(Date.now() + days * DAY).toISOString();

const outlookApp = meta =>
    Object.assign(
        { id: 'AAAB', name: 'Contoso mail', provider: 'outlook', clientId: 'cid', clientSecret: 'stored', authority: 'common', accounts: 3 },
        { meta }
    );

const appTemplate = compileView('config/oauth/app.hbs');

function render(app) {
    const providerData = oauth2ProviderData(app.provider);
    return appTemplate({
        [`active${providerData.caseName}`]: true,
        app,
        providerData,
        crumb: 'CRUMB',
        baseScopeLabel: 'IMAP and SMTP',
        ...baseScopesContext(app.baseScopes),
        authority: microsoftAuthorityContext(app),
        secretExpiry: secretExpiryContext(app)
    });
}

const text = html =>
    html
        .replace(/<[^>]+>/g, ' ')
        .replace(/\s+/g, ' ')
        .trim();

test('secretExpiryContext', async t => {
    await t.test('none for a Google app', () => {
        assert.equal(secretExpiryContext({ provider: 'gmail', meta: {} }), null);
    });

    await t.test('a date read from Entra, far off', () => {
        const context = secretExpiryContext(outlookApp({ secretExpiry: { status: 'ok', expiresAt: inDays(400), checkedAt: inDays(-0.1) } }));
        assert.deepEqual(context.badge, { variant: 'success', label: 'Valid' });
        assert.equal(context.sourceGraph, true);
        assert.equal(context.notice, undefined);
        assert.equal(context.unavailable, false);
    });

    await t.test('the badge and notice from the warning level on', () => {
        let context = secretExpiryContext(outlookApp({ secretExpiry: { status: 'ok', expiresAt: inDays(20), checkedAt: inDays(-0.1) } }));
        assert.deepEqual(context.badge, { variant: 'warning', label: 'Expires in 20 days' });
        assert.deepEqual(context.notice, { warning: true, message: 'The client secret expires in 20 days.' });

        context = secretExpiryContext(outlookApp({ secretExpiry: { status: 'ok', expiresAt: inDays(0.5), checkedAt: inDays(-0.1) } }));
        assert.deepEqual(context.badge, { variant: 'error', label: 'Expires in 1 day' });
        assert.equal(context.notice.warning, false);

        context = secretExpiryContext(outlookApp({ secretExpiry: { status: 'ok', expiresAt: inDays(-1), checkedAt: inDays(-0.1) } }));
        assert.deepEqual(context.badge, { variant: 'error', label: 'Expired' });
        assert.equal(context.notice.message, 'The client secret has expired.');
    });

    await t.test('the manual date is offered only while the check cannot read one', () => {
        let context = secretExpiryContext(outlookApp({ secretExpiry: { status: 'unavailable', reason: 'tenantUnknown' } }));
        assert.equal(context.unavailable, true);
        assert.deepEqual(context.badge, { variant: 'neutral', label: 'Expiry unknown' });

        context = secretExpiryContext(outlookApp({}));
        assert.equal(context.unavailable, false);
        assert.deepEqual(context.badge, { variant: 'neutral', label: 'Not checked yet' });

        context = secretExpiryContext(outlookApp({ secretExpiry: { status: 'notListed' } }));
        assert.equal(context.unavailable, false);
        assert.deepEqual(context.badge, { variant: 'warning', label: 'Not listed' });
    });
});

test('the app page', async t => {
    await t.test('shows when the secret expires and where the date comes from', () => {
        const html = render(outlookApp({ secretExpiry: { status: 'ok', expiresAt: '2028-12-12T11:08:13.000Z', checkedAt: inDays(-0.1) } }));
        assert.match(html, /<dt>Client secret expires<\/dt>/);
        assert.match(html, /class="local-time" data-time="2028-12-12T11:08:13.000Z"/);
        assert.match(text(html), /Valid Read from Microsoft Entra, checked/);
        assert.match(html, /action="\/admin\/config\/oauth\/app\/AAAB\/secret-expiry\/check"/);
        assert.doesNotMatch(html, /id="secret-expiry-notice"/);
        assert.doesNotMatch(html, /id="secret-expiry-manual"/);
    });

    await t.test('warns above the page and offers to replace the secret', () => {
        const html = render(outlookApp({ secretExpiry: { status: 'ok', expiresAt: inDays(5), checkedAt: inDays(-0.1) } }));
        const notice = html.match(/<div class="alert alert-soft alert-error[^"]*"\s+id="secret-expiry-notice">([\s\S]*?)<\/div>/);
        assert.ok(notice, 'a danger notice');
        assert.match(text(notice[1]), /The client secret expires in 5 days\. Create a new client secret/);
        assert.match(notice[1], /href="\/admin\/config\/oauth\/edit\/AAAB"/);
    });

    await t.test('the failure alert takes the place of the notice once the secret is refused', () => {
        const app = outlookApp({ secretExpiry: { status: 'ok', expiresAt: inDays(-1) }, authFlag: { message: 'The secret expired' } });
        const html = render(app);
        assert.doesNotMatch(html, /id="secret-expiry-notice"/);
    });

    await t.test('offers the manual date with the reason the check could not read it', () => {
        const app = outlookApp({ secretExpiry: { status: 'unavailable', reason: 'conditionalAccess', checkedAt: inDays(-0.1) } });
        app.clientSecretExpiresAt = '2027-06-30T00:00:00.000Z';
        const html = render(app);
        const form = html.match(/<form method="post" action="\/admin\/config\/oauth\/app\/AAAB\/secret-expiry"[\s\S]*?<\/form>/);
        assert.ok(form, 'the manual date form');
        assert.match(form[0], /name="crumb" value="CRUMB"/);
        assert.match(form[0], /type="date"[^>]*name="clientSecretExpiresAt"[^>]*value="2027-06-30"/);
        assert.match(
            text(html),
            /A Conditional Access policy blocked the token request EmailEngine makes to read the date\. The date above was entered by hand\./
        );
    });

    await t.test('a Google app has no such row', () => {
        const html = render({ id: 'G', name: 'Gmail', provider: 'gmail', clientId: 'x', clientSecret: 'y', meta: {}, accounts: 0 });
        assert.doesNotMatch(html, /Client secret expires/);
    });
});

test('secretListBadge is short, with the sentence as its tooltip', () => {
    const badge = days =>
        secretListBadge(secretExpiryContext(outlookApp({ secretExpiry: { status: 'ok', expiresAt: inDays(days), checkedAt: inDays(-0.1) } })));
    assert.equal(badge(100), null);
    assert.deepEqual(badge(20), { variant: 'warning', label: '20 days', title: 'Client secret expires in 20 days' });
    assert.deepEqual(badge(-1), { variant: 'error', label: 'Expired', title: 'Client secret has expired' });
    assert.equal(secretListBadge(secretExpiryContext(outlookApp({ secretExpiry: { status: 'notListed' } }))).label, 'Not listed');
    assert.equal(secretListBadge(null), null);
});

test('the apps list marks an app whose secret needs attention', () => {
    const listTemplate = compileView('config/oauth/index.hbs');
    const row = secretBadge =>
        listTemplate({
            total: 1,
            apps: [{ id: 'AAAB', name: 'Contoso', enabled: true, providerData: { comment: 'Outlook' }, baseScopesText: 'API', meta: {}, secretBadge }]
        }).match(/data-label="Status">([\s\S]*?)<\/td>/)[1];

    assert.match(text(row({ variant: 'warning', label: 'Expires in 20 days' })), /Enabled Expires in 20 days/);
    assert.match(row({ variant: 'warning', label: 'Expires in 20 days' }), /class="badge badge-warning badge-soft"/);
    assert.equal(text(row(null)), 'Enabled');
});

test('the secret expiry routes', async t => {
    const routes = [];
    registerSecretExpiryRoutes({ route: cfg => routes.push(cfg) }, { check: async id => checks.push(id) && checkOutcome });
    const route = path => routes.find(cfg => cfg.path === path);
    let checks = [];
    let checkOutcome = { status: 'ok' };

    const request = (params, payload) => {
        const flashes = [];
        return {
            params,
            payload,
            flashes,
            logger: { error() {} },
            flash: async message => flashes.push(message)
        };
    };
    const h = { redirect: location => ({ location }) };

    const stubApps = (t, apps, updates) => {
        t.mock.method(oauth2Apps, 'get', async id => apps[id] || false);
        t.mock.method(oauth2Apps, 'update', async (id, data, opts) => updates.push([id, data, opts]));
    };

    await t.test('Check now runs the check and says what it found', async t => {
        stubApps(t, { AAAB: outlookApp({}) }, []);
        checks = [];
        checkOutcome = { status: 'unavailable', reason: 'tenantUnknown' };
        const req = request({ app: 'AAAB' });
        const res = await route('/admin/config/oauth/app/{app}/secret-expiry/check').handler(req, h);
        assert.deepEqual(checks, ['AAAB']);
        assert.equal(res.location, '/admin/config/oauth/app/AAAB');
        assert.deepEqual(req.flashes, [{ type: 'warning', message: 'EmailEngine could not read the client secret expiry from Microsoft Entra' }]);
    });

    await t.test('the manual date is saved as a partial update', async t => {
        const updates = [];
        stubApps(t, { AAAB: outlookApp({}) }, updates);
        const req = request({ app: 'AAAB' }, { clientSecretExpiresAt: new Date('2027-06-30') });
        await route('/admin/config/oauth/app/{app}/secret-expiry').handler(req, h);
        assert.deepEqual(updates, [['AAAB', { clientSecretExpiresAt: new Date('2027-06-30') }, { partial: true }]]);
        assert.equal(req.flashes[0].message, 'Client secret expiry saved');

        updates.length = 0;
        const clear = request({ app: 'AAAB' }, { clientSecretExpiresAt: '' });
        await route('/admin/config/oauth/app/{app}/secret-expiry').handler(clear, h);
        assert.deepEqual(updates, [['AAAB', { clientSecretExpiresAt: null }, { partial: true }]]);
        assert.equal(clear.flashes[0].message, 'Client secret expiry cleared');
    });

    await t.test('only for a Microsoft app', async t => {
        stubApps(t, { G: { id: 'G', provider: 'gmail' } }, []);
        await assert.rejects(route('/admin/config/oauth/app/{app}/secret-expiry').handler(request({ app: 'G' }, {}), h), err => err.output.statusCode === 404);
        await assert.rejects(
            route('/admin/config/oauth/app/{app}/secret-expiry/check').handler(request({ app: 'G' }), h),
            err => err.output.statusCode === 404
        );
    });
});

test('the banner on every admin page', async t => {
    const state = apps => ({ settingsValues: {}, licenseDetails: {}, oauthAuthFlags: [], oauthSecretApps: apps });
    const expiring = days => outlookApp({ secretExpiry: { status: 'ok', expiresAt: inDays(days) } });

    await t.test('a warning from 30 days and danger from 7', () => {
        const alerts = buildSystemAlerts(state([expiring(20), expiring(3), expiring(100)])).filter(alert => /client secret/.test(alert.message));
        assert.deepEqual(
            alerts.map(alert => [alert.level, alert.message, alert.url, alert.icon]),
            [
                ['warning', 'The client secret of OAuth2 app "Contoso mail" expires in 20 days', '/admin/config/oauth/app/AAAB', 'icon-[tabler--key]'],
                ['danger', 'The client secret of OAuth2 app "Contoso mail" expires in 3 days', '/admin/config/oauth/app/AAAB', 'icon-[tabler--key]']
            ]
        );
    });

    await t.test('the danger level stays when setup warnings are switched off', () => {
        const alerts = buildSystemAlerts(Object.assign(state([expiring(20), expiring(3)]), { disableSetupWarnings: true })).filter(alert =>
            /client secret/.test(alert.message)
        );
        assert.deepEqual(
            alerts.map(alert => alert.level),
            ['danger']
        );
    });
});

exitWhenStandalone();
