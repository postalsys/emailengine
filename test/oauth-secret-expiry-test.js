'use strict';

// lib/oauth/secret-expiry.js: reading when the client secret of a Microsoft OAuth2 app expires.
// Every provider call is injected, so these run without Microsoft Entra.

const test = require('node:test');
const assert = require('node:assert').strict;

const {
    expiryLevel,
    pickCredential,
    classifyError,
    secretExpiryState,
    tenantsOf,
    checkSecretExpiry,
    dueNotification,
    notificationPayload,
    secretExpiryAlert,
    REASONS
} = require('../lib/oauth/secret-expiry');
const exitWhenStandalone = require('./helpers/exit-standalone');

const DAY = 24 * 3600 * 1000;
const NOW = Date.parse('2026-12-13T10:00:00Z');
const inDays = days => new Date(NOW + days * DAY).toISOString();

// A JWT whose payload carries the tenant, as the access tokens of accounts do
const tokenFor = tid => ['x', Buffer.from(JSON.stringify({ tid })).toString('base64url'), 'y'].join('.');

const tokenError = (description, status) => {
    let err = new Error('Token request failed');
    err.statusCode = status || 400;
    err.tokenRequest = { response: { error: 'invalid_request', error_description: description } };
    return err;
};
const graphError = status => Object.assign(new Error('OAuth2 request failed'), { statusCode: status });

/**
 * Fake Entra: tenants maps a tenant id to the passwordCredentials its registration lists, or to an
 * Error the token request or Graph call fails with
 */
function makeDeps(app, opts) {
    opts = opts || {};
    const state = { meta: null, tenantsTried: [], ownerLookups: 0 };
    const deps = {
        now: () => NOW,
        getApp: async () => app,
        decrypt: async value => value,
        setMeta: async (id, meta) => {
            state.meta = meta;
        },
        accountTokens: async () => opts.tokens || [],
        getClient: async (id, clientOpts) => ({
            apiBase: 'https://graph.example',
            async getClientCredentialsToken() {
                state.tenantsTried.push(clientOpts.authority);
                let entry = (opts.tenants || {})[clientOpts.authority];
                if (entry === undefined) {
                    throw tokenError('AADSTS90002: Tenant not found');
                }
                if (entry instanceof Error && entry.tokenRequest) {
                    throw entry;
                }
                return { access_token: `cc-${clientOpts.authority}` };
            },
            async request(token, url) {
                if (/servicePrincipals/.test(url)) {
                    state.ownerLookups++;
                    if (!opts.owner) {
                        throw graphError(403);
                    }
                    return { appOwnerOrganizationId: opts.owner };
                }
                let entry = opts.tenants[clientOpts.authority];
                if (entry instanceof Error) {
                    throw entry;
                }
                return { passwordCredentials: entry };
            }
        })
    };
    return { deps, state };
}

const outlookApp = overrides =>
    Object.assign(
        { id: 'app1', name: 'Contoso mail', provider: 'outlook', clientId: 'cid', clientSecret: 'abcSECRET', authority: 'tenant-a', meta: {} },
        overrides
    );

test('expiryLevel', async t => {
    await t.test('ok, warning from 30 days, danger from 7, expired once the date has passed', () => {
        assert.deepEqual(expiryLevel(inDays(31), NOW), { level: 'ok', daysLeft: 31 });
        assert.deepEqual(expiryLevel(inDays(30), NOW), { level: 'warning', daysLeft: 30 });
        assert.deepEqual(expiryLevel(inDays(8), NOW), { level: 'warning', daysLeft: 8 });
        assert.deepEqual(expiryLevel(inDays(7), NOW), { level: 'danger', daysLeft: 7 });
        assert.deepEqual(expiryLevel(inDays(0.1), NOW), { level: 'danger', daysLeft: 1 });
        assert.deepEqual(expiryLevel(inDays(0), NOW), { level: 'expired', daysLeft: 0 });
        assert.deepEqual(expiryLevel(inDays(-3), NOW), { level: 'expired', daysLeft: 0 });
    });

    await t.test('no date, no level', () => {
        assert.equal(expiryLevel(null, NOW), null);
        assert.equal(expiryLevel('not a date', NOW), null);
    });
});

test('pickCredential', async t => {
    const creds = [
        { keyId: 'k1', hint: 'xyz', endDateTime: inDays(10) },
        { keyId: 'k2', hint: 'abc', endDateTime: inDays(400) },
        { keyId: 'k3', hint: 'abc', endDateTime: inDays(200) }
    ];

    await t.test('the secret whose hint is the first three characters of ours, the earlier of two', () => {
        assert.deepEqual(pickCredential(creds, 'abcSECRET'), { credential: creds[2], matched: 'hint' });
    });

    await t.test('none when hints are listed and none is ours', () => {
        assert.equal(pickCredential(creds, 'qqqSECRET'), null);
    });

    await t.test('the earliest to expire when Entra lists no hints at all', () => {
        const noHints = creds.map(({ keyId, endDateTime }) => ({ keyId, endDateTime }));
        assert.deepEqual(pickCredential(noHints, 'abcSECRET'), { credential: noHints[0], matched: 'earliest' });
    });

    await t.test('an app with no secrets listed', () => {
        assert.equal(pickCredential([], 'abcSECRET'), null);
        assert.equal(pickCredential(null, 'abcSECRET'), null);
    });
});

test('classifyError', () => {
    assert.deepEqual(classifyError(tokenError('AADSTS700016: Application not found in the directory')), { reason: 'tenantUnknown', nextTenant: true });
    assert.deepEqual(classifyError(tokenError('AADSTS90002: Tenant not found')), { reason: 'tenantUnknown', nextTenant: true });
    assert.deepEqual(classifyError(graphError(404)), { reason: 'tenantUnknown', nextTenant: true });
    assert.deepEqual(classifyError(tokenError('AADSTS53003: Access has been blocked by Conditional Access policies')), {
        reason: 'conditionalAccess',
        nextTenant: false
    });
    assert.deepEqual(classifyError(tokenError('AADSTS7000222: The provided client secret keys are expired', 401)), {
        reason: 'secretRejected',
        nextTenant: false
    });
    assert.deepEqual(classifyError(graphError(403)), { reason: 'forbidden', nextTenant: true });
    assert.deepEqual(classifyError(new Error('ECONNRESET')), { reason: 'network', nextTenant: false });
    assert.deepEqual(classifyError(graphError(503)), { reason: 'network', nextTenant: false });
    assert.deepEqual(classifyError(graphError(400)), { reason: 'failed', nextTenant: false });
});

test('secretExpiryState', async t => {
    await t.test('only Microsoft apps have one', () => {
        assert.equal(secretExpiryState({ provider: 'gmail' }, NOW), null);
        assert.equal(secretExpiryState(null, NOW), null);
    });

    await t.test('a date read from Entra wins over one entered by hand', () => {
        const app = outlookApp({
            clientSecretExpiresAt: inDays(5),
            meta: { secretExpiry: { status: 'ok', expiresAt: inDays(100), checkedAt: inDays(-1), matched: 'hint' } }
        });
        const state = secretExpiryState(app, NOW);
        assert.equal(state.source, 'graph');
        assert.equal(state.expiresAt, inDays(100));
        assert.equal(state.level, 'ok');
        assert.equal(state.daysLeft, 100);
    });

    await t.test('the manual date stands in while the check cannot read one, with the reason', () => {
        const app = outlookApp({
            clientSecretExpiresAt: inDays(20),
            meta: { secretExpiry: { status: 'unavailable', reason: 'conditionalAccess' } }
        });
        const state = secretExpiryState(app, NOW);
        assert.equal(state.source, 'manual');
        assert.equal(state.level, 'warning');
        assert.equal(state.reason, 'conditionalAccess');
        assert.equal(state.reasonMessage, REASONS.conditionalAccess);
    });

    await t.test('a secret Entra no longer lists is a warning without a date', () => {
        const state = secretExpiryState(outlookApp({ meta: { secretExpiry: { status: 'notListed' } } }), NOW);
        assert.equal(state.expiresAt, null);
        assert.equal(state.level, 'warning');
    });

    await t.test('an app never checked', () => {
        const state = secretExpiryState(outlookApp(), NOW);
        assert.equal(state.status, 'unchecked');
        assert.equal(state.level, null);
    });
});

test('tenantsOf', () => {
    const tokens = [tokenFor('t1'), tokenFor('9188040d-6c67-4c5b-b112-36a304b66dad'), tokenFor('t2'), tokenFor('t1'), 'opaque'];
    assert.deepEqual(tenantsOf(tokens), ['t1', 't2']);
});

test('checkSecretExpiry', async t => {
    await t.test('stores the end date of the secret the app holds', async () => {
        const app = outlookApp();
        const { deps, state } = makeDeps(app, {
            tenants: {
                'tenant-a': [
                    { keyId: 'k1', hint: 'zzz', endDateTime: inDays(10) },
                    { keyId: 'k2', hint: 'abc', endDateTime: inDays(300) }
                ]
            }
        });
        const outcome = await checkSecretExpiry('app1', deps);
        assert.equal(outcome.status, 'ok');
        assert.equal(outcome.expiresAt, inDays(300));
        assert.equal(outcome.keyId, 'k2');
        assert.equal(outcome.homeTenant, 'tenant-a');
        assert.equal(outcome.checkedAt, new Date(NOW).toISOString());
        assert.deepEqual(state.meta, { secretExpiry: outcome });
    });

    await t.test('not listed: Entra lists secrets, none of them ours', async () => {
        const { deps } = makeDeps(outlookApp(), { tenants: { 'tenant-a': [{ keyId: 'k1', hint: 'zzz', endDateTime: inDays(10) }] } });
        const outcome = await checkSecretExpiry('app1', deps);
        assert.equal(outcome.status, 'notListed');
        assert.equal(outcome.expiresAt, null);
    });

    await t.test('a multi-tenant app found in the tenant of one of its accounts', async () => {
        const app = outlookApp({ authority: 'organizations' });
        const { deps, state } = makeDeps(app, {
            tokens: [tokenFor('customer'), tokenFor('home')],
            tenants: { customer: graphError(404), home: [{ keyId: 'k', hint: 'abc', endDateTime: inDays(90) }] }
        });
        const outcome = await checkSecretExpiry('app1', deps);
        assert.equal(outcome.status, 'ok');
        assert.equal(outcome.homeTenant, 'home');
        assert.deepEqual(state.tenantsTried, ['customer', 'home']);
    });

    await t.test("a multi-tenant app found through its service principal's owner", async () => {
        const app = outlookApp({ authority: 'common' });
        const { deps, state } = makeDeps(app, {
            tokens: [tokenFor('customer')],
            owner: 'home',
            tenants: { customer: graphError(404), home: [{ keyId: 'k', hint: 'abc', endDateTime: inDays(90) }] }
        });
        const outcome = await checkSecretExpiry('app1', deps);
        assert.equal(outcome.homeTenant, 'home');
        assert.deepEqual(state.tenantsTried, ['customer', 'home']);
        assert.equal(state.ownerLookups, 1);
    });

    await t.test('a multi-tenant app: the home tenant found last time is tried before any account is read', async () => {
        const app = outlookApp({ authority: 'common', meta: { secretExpiry: { status: 'ok', homeTenant: 'home' } } });
        const { deps, state } = makeDeps(app, { tenants: { home: [{ keyId: 'k', hint: 'abc', endDateTime: inDays(90) }] } });
        deps.accountTokens = async () => assert.fail('no account is read');
        const outcome = await checkSecretExpiry('app1', deps);
        assert.equal(outcome.homeTenant, 'home');
        assert.deepEqual(state.tenantsTried, ['home']);
    });

    await t.test('a stale home tenant falls back to the tenants of the accounts', async () => {
        const app = outlookApp({ authority: 'common', meta: { secretExpiry: { status: 'ok', homeTenant: 'gone' } } });
        const { deps, state } = makeDeps(app, {
            tokens: [tokenFor('gone'), tokenFor('home')],
            tenants: { home: [{ keyId: 'k', hint: 'abc', endDateTime: inDays(90) }] }
        });
        const outcome = await checkSecretExpiry('app1', deps);
        assert.equal(outcome.homeTenant, 'home');
        assert.deepEqual(state.tenantsTried, ['gone', 'home'], 'each tenant once');
    });

    await t.test('a multi-tenant app without accounts cannot be found', async () => {
        const { deps } = makeDeps(outlookApp({ authority: 'common' }), {});
        const outcome = await checkSecretExpiry('app1', deps);
        assert.equal(outcome.status, 'unavailable');
        assert.equal(outcome.reason, 'tenantUnknown');
    });

    await t.test('Conditional Access stops the search with its reason', async () => {
        const { deps } = makeDeps(outlookApp(), { tenants: { 'tenant-a': tokenError('AADSTS53003: Access has been blocked') } });
        const outcome = await checkSecretExpiry('app1', deps);
        assert.equal(outcome.status, 'unavailable');
        assert.equal(outcome.reason, 'conditionalAccess');
    });

    await t.test('a network error keeps the date read before', async () => {
        const previous = { status: 'ok', expiresAt: inDays(50), keyId: 'k2', checkedAt: inDays(-2), homeTenant: 'tenant-a' };
        const { deps, state } = makeDeps(outlookApp({ meta: { secretExpiry: previous } }), { tenants: { 'tenant-a': graphError(503) } });
        const outcome = await checkSecretExpiry('app1', deps);
        assert.equal(outcome.status, 'ok');
        assert.equal(outcome.expiresAt, inDays(50));
        assert.equal(outcome.checkedAt, previous.checkedAt);
        assert.equal(outcome.lastAttemptAt, new Date(NOW).toISOString());
        assert.equal(state.meta.secretExpiry, outcome);
    });

    await t.test('the thresholds a webhook was sent for survive a new check', async () => {
        const notified = { key: 'key:k2', level: 'warning' };
        const { deps } = makeDeps(outlookApp({ meta: { secretExpiry: { status: 'ok', notified } } }), {
            tenants: { 'tenant-a': [{ keyId: 'k2', hint: 'abc', endDateTime: inDays(20) }] }
        });
        assert.deepEqual((await checkSecretExpiry('app1', deps)).notified, notified);
    });

    await t.test('nothing to do for other providers or an app without a secret', async () => {
        for (const app of [outlookApp({ provider: 'gmail' }), outlookApp({ clientSecret: null })]) {
            const { deps, state } = makeDeps(app, {});
            assert.equal(await checkSecretExpiry('app1', deps), null);
            assert.equal(state.meta, null);
        }
    });
});

test('dueNotification', async t => {
    const checked = (days, extra) => outlookApp({ meta: { secretExpiry: Object.assign({ status: 'ok', expiresAt: inDays(days), keyId: 'k2' }, extra) } });

    await t.test('nothing while more than 30 days are left', () => {
        assert.equal(dueNotification(checked(31), NOW), null);
    });

    await t.test('each threshold once per secret', () => {
        let due = dueNotification(checked(20), NOW);
        assert.equal(due.state.level, 'warning');
        assert.equal(due.key, 'key:k2');

        assert.equal(dueNotification(checked(20, { notified: { key: 'key:k2', level: 'warning' } }), NOW), null);
        assert.equal(dueNotification(checked(5, { notified: { key: 'key:k2', level: 'warning' } }), NOW).state.level, 'danger');
        assert.equal(dueNotification(checked(-1, { notified: { key: 'key:k2', level: 'danger' } }), NOW).state.level, 'expired');
        assert.equal(dueNotification(checked(-1, { notified: { key: 'key:k2', level: 'expired' } }), NOW), null);
    });

    await t.test('a new secret starts over', () => {
        assert.equal(dueNotification(checked(20, { keyId: 'k3', notified: { key: 'key:k2', level: 'danger' } }), NOW).key, 'key:k3');
    });

    await t.test('a manual date is keyed by the date', () => {
        const app = outlookApp({ clientSecretExpiresAt: inDays(3), meta: { secretExpiry: { status: 'unavailable', reason: 'conditionalAccess' } } });
        assert.equal(dueNotification(app, NOW).key, `date:${inDays(3)}`);
    });

    await t.test('no webhook for a secret that is only not listed', () => {
        assert.equal(dueNotification(outlookApp({ meta: { secretExpiry: { status: 'notListed' } } }), NOW), null);
    });
});

test('notificationPayload', () => {
    const app = outlookApp();
    const state = { expiresAt: inDays(5), daysLeft: 5, level: 'danger', source: 'graph' };
    assert.deepEqual(notificationPayload(app, state, 'https://ee.example.com', NOW), {
        serviceUrl: 'https://ee.example.com',
        account: null,
        date: new Date(NOW).toISOString(),
        event: 'oauthSecretExpiring',
        data: { app: 'app1', name: 'Contoso mail', provider: 'outlook', expiresAt: inDays(5), daysLeft: 5, level: 'danger', source: 'graph' }
    });
});

test('secretExpiryAlert', async t => {
    const withDate = (days, meta) => outlookApp({ meta: Object.assign({ secretExpiry: { status: 'ok', expiresAt: inDays(days) } }, meta) });

    await t.test('none while the secret is fine or the date unknown', () => {
        assert.equal(secretExpiryAlert(withDate(60), NOW), null);
        assert.equal(secretExpiryAlert(outlookApp(), NOW), null);
    });

    await t.test('a warning from 30 days, danger from 7, linking to the app', () => {
        assert.deepEqual(secretExpiryAlert(withDate(21), NOW), {
            level: 'warning',
            message: 'The client secret of OAuth2 app "Contoso mail" expires in 21 days',
            url: '/admin/config/oauth/app/app1'
        });
        assert.equal(secretExpiryAlert(withDate(1), NOW).message, 'The client secret of OAuth2 app "Contoso mail" expires in 1 day');
        assert.equal(secretExpiryAlert(withDate(1), NOW).level, 'danger');
    });

    await t.test('expired, unless the failure alert already says so', () => {
        assert.equal(secretExpiryAlert(withDate(-1), NOW).message, 'The client secret of OAuth2 app "Contoso mail" has expired');
        assert.equal(secretExpiryAlert(withDate(-1, { authFlag: { message: 'secret expired' } }), NOW), null);
    });

    await t.test('a secret Entra no longer lists', () => {
        const alert = secretExpiryAlert(outlookApp({ meta: { secretExpiry: { status: 'notListed' } } }), NOW);
        assert.equal(alert.level, 'warning');
        assert.equal(alert.message, 'The client secret of OAuth2 app "Contoso mail" is no longer listed in Microsoft Entra');
    });
});

exitWhenStandalone();
