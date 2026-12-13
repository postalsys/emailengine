'use strict';

// lib/oauth/secret-expiry-scheduler.js: the main thread round that keeps the client secret expiry
// of the Microsoft OAuth2 apps current, sends oauthSecretExpiring and fills the gauge.

const test = require('node:test');
const assert = require('node:assert').strict;

const { evaluate, checkDue, checkAfterSave, CHECK_INTERVAL } = require('../lib/oauth/secret-expiry-scheduler');
const exitWhenStandalone = require('./helpers/exit-standalone');

const DAY = 24 * 3600 * 1000;
const NOW = Date.parse('2026-12-13T10:00:00Z');
const inDays = days => new Date(NOW + days * DAY).toISOString();

function makeDeps(apps, opts) {
    opts = opts || {};
    const state = { checks: [], webhooks: [], metas: [], gauge: [], resets: 0 };
    const deps = {
        now: () => NOW,
        event: 'oauthSecretExpiring',
        oauth2Apps: {
            listSecretExpiryApps: async () => structuredClone(apps),
            setMeta: async (id, meta) => state.metas.push([id, meta])
        },
        webhooks: {
            enqueue: async (event, payload) => {
                if (opts.enqueueError) {
                    throw opts.enqueueError;
                }
                state.webhooks.push([event, payload]);
            }
        },
        settings: { get: async key => (key === 'serviceUrl' ? 'https://ee.example.com' : null) },
        gauge: {
            reset: () => state.resets++,
            set: (labels, value) => state.gauge.push([labels, value])
        },
        check: async appId => {
            state.checks.push(appId);
            return opts.outcomes ? opts.outcomes[appId] : null;
        }
    };
    return { deps, state };
}

const app = (id, secretExpiry, extra) => Object.assign({ id, name: `App ${id}`, provider: 'outlook', meta: secretExpiry ? { secretExpiry } : {} }, extra);

test('checkDue', () => {
    assert.equal(checkDue(app('a'), NOW), true, 'never checked');
    assert.equal(checkDue(app('a', { checkedAt: new Date(NOW - CHECK_INTERVAL + 1000).toISOString() }), NOW), false);
    assert.equal(checkDue(app('a', { checkedAt: new Date(NOW - CHECK_INTERVAL).toISOString() }), NOW), true);
    // a failed attempt counts as the last check, so a network outage is not retried every round
    assert.equal(checkDue(app('a', { checkedAt: inDays(-5), lastAttemptAt: new Date(NOW - 1000).toISOString() }), NOW), false);
});

test('evaluate', async t => {
    await t.test('checks only the apps that are due, and uses what the check found', async () => {
        const fresh = app('fresh', { status: 'ok', expiresAt: inDays(200), keyId: 'k', checkedAt: inDays(-0.5) });
        const stale = app('stale', { status: 'ok', expiresAt: inDays(200), keyId: 'k', checkedAt: inDays(-2) });
        const { deps, state } = makeDeps([fresh, stale], {
            outcomes: { stale: { status: 'ok', expiresAt: inDays(10), keyId: 'k2', checkedAt: new Date(NOW).toISOString() } }
        });
        const counts = await evaluate(deps);
        assert.deepEqual(state.checks, ['stale']);
        assert.deepEqual(counts, { checked: 1, notified: 1 });
        // the new date is 10 days out, so the warning goes out at once
        assert.equal(state.webhooks.length, 1);
        assert.equal(state.webhooks[0][1].data.app, 'stale');
    });

    await t.test('sends a threshold once and records it', async () => {
        const due = app('a', { status: 'ok', expiresAt: inDays(5), keyId: 'k', checkedAt: inDays(-0.1) });
        const { deps, state } = makeDeps([due]);
        await evaluate(deps);
        assert.equal(state.webhooks.length, 1);
        const [event, payload] = state.webhooks[0];
        assert.equal(event, 'oauthSecretExpiring');
        assert.equal(payload.account, null);
        assert.equal(payload.serviceUrl, 'https://ee.example.com');
        assert.equal(payload.data.level, 'danger');
        assert.equal(payload.data.daysLeft, 5);
        assert.deepEqual(state.metas[0], ['a', { secretExpiry: Object.assign({}, due.meta.secretExpiry, { notified: { key: 'key:k', level: 'danger' } }) }]);

        const recorded = app('a', state.metas[0][1].secretExpiry);
        const again = makeDeps([recorded]);
        await evaluate(again.deps);
        assert.equal(again.state.webhooks.length, 0);
    });

    await t.test('a webhook that cannot be queued is tried again next round', async () => {
        const due = app('a', { status: 'ok', expiresAt: inDays(5), keyId: 'k', checkedAt: inDays(-0.1) });
        const { deps, state } = makeDeps([due], { enqueueError: new Error('Redis gone') });
        assert.deepEqual(await evaluate(deps), { checked: 0, notified: 0 });
        assert.equal(state.metas.length, 0, 'nothing recorded as sent');
    });

    await t.test('a failing check does not stop the round', async () => {
        const { deps, state } = makeDeps([app('a'), app('b')]);
        deps.check = async id => {
            state.checks.push(id);
            if (id === 'a') {
                throw new Error('boom');
            }
            return null;
        };
        await evaluate(deps);
        assert.deepEqual(state.checks, ['a', 'b']);
    });

    await t.test('the gauge carries every known date as a Unix timestamp, rebuilt each round', async () => {
        const graph = app('g', { status: 'ok', expiresAt: '2028-12-12T11:08:13.000Z', checkedAt: inDays(-0.1) });
        const manual = app(
            'm',
            { status: 'unavailable', reason: 'conditionalAccess', checkedAt: inDays(-0.1) },
            { clientSecretExpiresAt: '2027-06-30T00:00:00.000Z' }
        );
        const unknown = app('u', { status: 'unavailable', reason: 'tenantUnknown', checkedAt: inDays(-0.1) });
        const { deps, state } = makeDeps([graph, manual, unknown]);
        await evaluate(deps);
        assert.equal(state.resets, 1);
        assert.deepEqual(state.gauge, [
            [{ app: 'g', provider: 'outlook', source: 'graph' }, Date.parse('2028-12-12T11:08:13.000Z') / 1000],
            [{ app: 'm', provider: 'outlook', source: 'manual' }, Date.parse('2027-06-30T00:00:00.000Z') / 1000]
        ]);
    });
});

test('checkAfterSave asks for a check and never throws', async () => {
    let calls = [];
    checkAfterSave('a1', async (id, opts) => {
        calls.push([id, opts]);
        throw new Error('Entra down');
    });
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(calls, [['a1', undefined]]);
});

exitWhenStandalone();
