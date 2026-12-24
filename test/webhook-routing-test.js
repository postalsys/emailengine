'use strict';

const test = require('node:test');
const assert = require('node:assert').strict;

const { resolveTargetUrl, isDeliverableRoute, eventAllowed, describeEffectiveRouting } = require('../lib/webhook-routing');

test('Webhook routing tests', async t => {
    await t.test('resolveTargetUrl() prefers the custom route target', async () => {
        assert.deepStrictEqual(resolveTargetUrl('https://route.example.com', 'https://account.example.com', 'https://global.example.com'), {
            url: 'https://route.example.com',
            source: 'route'
        });
    });

    await t.test('resolveTargetUrl() falls back to the account override', async () => {
        assert.deepStrictEqual(resolveTargetUrl(null, 'https://account.example.com', 'https://global.example.com'), {
            url: 'https://account.example.com',
            source: 'account'
        });
        assert.deepStrictEqual(resolveTargetUrl(false, 'https://account.example.com', null), {
            url: 'https://account.example.com',
            source: 'account'
        });
    });

    await t.test('resolveTargetUrl() falls back to the global setting', async () => {
        assert.deepStrictEqual(resolveTargetUrl(null, null, 'https://global.example.com'), {
            url: 'https://global.example.com',
            source: 'global'
        });
        // an empty account value must not shadow the global URL
        assert.deepStrictEqual(resolveTargetUrl(null, '', 'https://global.example.com'), {
            url: 'https://global.example.com',
            source: 'global'
        });
    });

    await t.test('resolveTargetUrl() returns nulls when nothing is configured', async () => {
        assert.deepStrictEqual(resolveTargetUrl(null, null, null), { url: null, source: null });
        assert.deepStrictEqual(resolveTargetUrl(undefined, '', undefined), { url: null, source: null });
    });

    await t.test('isDeliverableRoute() requires an enabled route with a target', async () => {
        assert.equal(isDeliverableRoute({ enabled: true, targetUrl: 'https://r.example.com' }), true);
        assert.equal(isDeliverableRoute({ enabled: false, targetUrl: 'https://r.example.com' }), false);
        assert.equal(isDeliverableRoute({ enabled: true }), false);
        assert.equal(isDeliverableRoute(null), false);
    });

    await t.test('eventAllowed() honors the wildcard and explicit entries', async () => {
        assert.equal(eventAllowed(['*'], 'messageNew'), true);
        assert.equal(eventAllowed(['messageNew'], 'messageNew'), true);
        assert.equal(eventAllowed(['messageNew'], 'messageBounce'), false);
        // no selection at all means nothing is delivered on the default route
        assert.equal(eventAllowed([], 'messageNew'), false);
        assert.equal(eventAllowed(null, 'messageNew'), false);
    });

    await t.test('account headers are not counted for a global target a restricted credential set', async () => {
        const opts = {
            globalWebhooks: 'https://global.example.com/',
            accountCustomHeaders: [{ key: 'X-A', value: '1' }]
        };
        assert.strictEqual(describeEffectiveRouting(opts).defaultRoute.customHeadersLabel, '1 account-specific');
        assert.strictEqual(describeEffectiveRouting({ ...opts, globalRestrictedTarget: true }).defaultRoute.customHeadersLabel, null);
        // the marker is about the global target only
        const own = { ...opts, accountWebhooks: 'https://account.example.com/', globalRestrictedTarget: true };
        assert.strictEqual(describeEffectiveRouting(own).defaultRoute.customHeadersLabel, '1 account-specific');
    });

    await t.test('describeEffectiveRouting() labels the target source', async () => {
        let described = describeEffectiveRouting({
            webhooksEnabled: true,
            globalWebhooks: 'https://global.example.com',
            accountWebhooks: 'https://account.example.com'
        });
        assert.strictEqual(described.enabled, true);
        assert.strictEqual(described.defaultRoute.url, 'https://account.example.com');
        assert.strictEqual(described.defaultRoute.source, 'account');

        described = describeEffectiveRouting({
            webhooksEnabled: true,
            globalWebhooks: 'https://global.example.com'
        });
        assert.strictEqual(described.defaultRoute.url, 'https://global.example.com');
        assert.strictEqual(described.defaultRoute.source, 'global');

        described = describeEffectiveRouting({ webhooksEnabled: false });
        assert.strictEqual(described.enabled, false);
        assert.strictEqual(described.defaultRoute.url, null);
        assert.strictEqual(described.defaultRoute.source, null);
    });

    await t.test('describeEffectiveRouting() reports the event allowlist', async () => {
        let described = describeEffectiveRouting({ webhookEvents: ['*'] });
        assert.strictEqual(described.defaultRoute.allEvents, true);
        assert.deepStrictEqual(described.defaultRoute.events, []);

        described = describeEffectiveRouting({ webhookEvents: ['messageNew', 'messageBounce'] });
        assert.strictEqual(described.defaultRoute.allEvents, false);
        assert.deepStrictEqual(described.defaultRoute.events, ['messageNew', 'messageBounce']);

        // no selection at all means the default route delivers nothing
        described = describeEffectiveRouting({});
        assert.strictEqual(described.defaultRoute.allEvents, false);
        assert.deepStrictEqual(described.defaultRoute.events, []);
        assert.strictEqual(described.defaultRoute.inboxNewOnly, false);
    });

    await t.test('describeEffectiveRouting() summarizes custom headers per level', async () => {
        const globalWebhooks = 'https://global.example.com/hook';

        let described = describeEffectiveRouting({
            globalWebhooks,
            globalCustomHeaders: [{ key: 'X-One', value: '1' }],
            accountCustomHeaders: [
                { key: 'X-Two', value: '2' },
                { key: 'X-Three', value: '3' }
            ]
        });
        assert.strictEqual(described.defaultRoute.customHeadersLabel, '1 global, 2 account-specific');

        described = describeEffectiveRouting({ globalWebhooks, globalCustomHeaders: [{ key: 'X-One', value: '1' }] });
        assert.strictEqual(described.defaultRoute.customHeadersLabel, '1 global');

        described = describeEffectiveRouting({ globalWebhooks, accountCustomHeaders: [{ key: 'X-Two', value: '2' }] });
        assert.strictEqual(described.defaultRoute.customHeadersLabel, '1 account-specific');

        described = describeEffectiveRouting({ globalWebhooks });
        assert.strictEqual(described.defaultRoute.customHeadersLabel, null);

        // nothing is delivered without a target, so no headers apply either
        described = describeEffectiveRouting({ globalCustomHeaders: [{ key: 'X-One', value: '1' }], accountCustomHeaders: [{ key: 'X-Two', value: '2' }] });
        assert.strictEqual(described.defaultRoute.source, null);
        assert.strictEqual(described.defaultRoute.customHeadersLabel, null);

        // the global headers stay with the global target, so an account that overrides the URL
        // is shown its own headers alone (and none at all when it has none)
        described = describeEffectiveRouting({
            globalWebhooks: 'https://global.example.com/hook',
            accountWebhooks: 'https://account.example.com/hook',
            globalCustomHeaders: [{ key: 'X-One', value: '1' }],
            accountCustomHeaders: [{ key: 'X-Two', value: '2' }]
        });
        assert.strictEqual(described.defaultRoute.source, 'account');
        assert.strictEqual(described.defaultRoute.customHeadersLabel, '1 account-specific');

        described = describeEffectiveRouting({
            globalWebhooks: 'https://global.example.com/hook',
            accountWebhooks: 'https://account.example.com/hook',
            globalCustomHeaders: [{ key: 'X-One', value: '1' }]
        });
        assert.strictEqual(described.defaultRoute.customHeadersLabel, null);

        described = describeEffectiveRouting({
            globalWebhooks: 'https://global.example.com/hook',
            globalCustomHeaders: [{ key: 'X-One', value: '1' }],
            accountCustomHeaders: [{ key: 'X-Two', value: '2' }]
        });
        assert.strictEqual(described.defaultRoute.source, 'global');
        assert.strictEqual(described.defaultRoute.customHeadersLabel, '1 global, 1 account-specific');
    });

    await t.test('describeEffectiveRouting() lists only usable custom routes', async () => {
        let described = describeEffectiveRouting({
            routes: [
                { id: 'r1', name: 'Enabled', targetUrl: 'https://r1.example.com', enabled: true, tcount: 7 },
                { id: 'r2', name: 'Disabled', targetUrl: 'https://r2.example.com', enabled: false },
                { id: 'r3', name: 'No target', enabled: true },
                null
            ]
        });
        assert.deepStrictEqual(described.customRoutes, [{ id: 'r1', name: 'Enabled', targetUrl: 'https://r1.example.com', missingFilter: false }]);
    });

    await t.test('describeEffectiveRouting() flags an enabled route that has no filter function', async () => {
        // The worker's delivery gate (lib/webhooks.js pushToQueue) also requires a compiled
        // filter function, so an enabled route without one never fires - the card must not
        // present it as delivering.
        let described = describeEffectiveRouting({
            routes: [
                { id: 'r1', name: 'With filter', targetUrl: 'https://r1.example.com', enabled: true, hasFilter: true },
                { id: 'r2', name: 'No filter', targetUrl: 'https://r2.example.com', enabled: true, hasFilter: false },
                // no marker at all (the caller did not probe this route) must not raise the flag
                { id: 'r3', name: 'Unknown', targetUrl: 'https://r3.example.com', enabled: true }
            ]
        });

        assert.deepStrictEqual(
            described.customRoutes.map(route => ({ id: route.id, missingFilter: route.missingFilter })),
            [
                { id: 'r1', missingFilter: false },
                { id: 'r2', missingFilter: true },
                { id: 'r3', missingFilter: false }
            ]
        );
    });
});

test('deliveryCustomHeaders sends each level its own headers', () => {
    const { deliveryCustomHeaders, headerLevels } = require('../lib/webhook-routing');
    const global = [
        { key: 'Authorization', value: 'Bearer operator-secret' },
        { key: 'X-Global', value: 'g' }
    ];
    const account = [
        { key: 'Authorization', value: 'Bearer account-secret' },
        { key: 'X-Account', value: 'a' }
    ];
    const route = [{ key: 'Authorization', value: 'Bearer route-token' }];

    // A custom route gets exactly its own headers
    assert.deepStrictEqual(headerLevels('route'), ['route']);
    assert.deepStrictEqual(deliveryCustomHeaders(headerLevels('route'), { route, global, account }), { Authorization: 'Bearer route-token' });
    assert.deepStrictEqual(deliveryCustomHeaders(headerLevels('route'), { route: null, global, account }), {});

    // The global target gets the global headers, then the account's on top
    assert.deepStrictEqual(headerLevels('global'), ['global', 'account']);
    assert.deepStrictEqual(deliveryCustomHeaders(headerLevels('global'), { route, global, account }), {
        Authorization: 'Bearer account-secret',
        'X-Global': 'g',
        'X-Account': 'a'
    });

    // An account's own target gets the account's headers only: the operator's credential must not
    // travel to a URL an account-scoped token can set
    // but not to one a restricted credential set
    assert.deepStrictEqual(headerLevels('global', true), ['global']);
    assert.deepStrictEqual(headerLevels('account', true), ['account']);
    assert.deepStrictEqual(headerLevels('account'), ['account']);
    assert.deepStrictEqual(deliveryCustomHeaders(headerLevels('account'), { route, global, account }), {
        Authorization: 'Bearer account-secret',
        'X-Account': 'a'
    });
    assert.deepStrictEqual(deliveryCustomHeaders(headerLevels('account'), { route, global, account: null }), {});

    assert.deepStrictEqual(deliveryCustomHeaders(headerLevels('global'), { route: null, global: null, account: null }), {});
    assert.deepStrictEqual(headerLevels(null), []);
    assert.deepStrictEqual(deliveryCustomHeaders(headerLevels(null), { route, global, account }), {});
});

test("deliveryCustomHeaders drops the headers that are not the list owner's to set", () => {
    const { deliveryCustomHeaders, headerLevels, isReservedDeliveryHeader } = require('../lib/webhook-routing');
    // The framing of the request, and the X-EE-Wh-* headers a receiver reads to recognise
    // EmailEngine's own deliveries: an account-scoped token could otherwise forge the job id the
    // receiver deduplicates on, or point the request at another virtual host
    const account = [
        { key: 'Host', value: 'other.example.com' },
        { key: 'X-EE-Wh-Id', value: 'forged' },
        { key: 'x-ee-wh-attempts-made', value: '99' },
        { key: 'Content-Length', value: '1' },
        { key: 'Authorization', value: 'Bearer account-secret' },
        { key: 'X-Account', value: 'a' }
    ];
    assert.deepStrictEqual(deliveryCustomHeaders(headerLevels('account'), { account }), { Authorization: 'Bearer account-secret', 'X-Account': 'a' });

    for (const key of ['Host', 'host', ' Host ', 'X-EE-Wh-Id', 'X-EE-WH-CUSTOM-ROUTE', 'Transfer-Encoding', 'Connection']) {
        assert.equal(isReservedDeliveryHeader(key), true, key);
    }
    for (const key of ['Authorization', 'X-Custom', 'Content-Type', 'X-EE-Account', 'User-Agent']) {
        assert.equal(isReservedDeliveryHeader(key), false, key);
    }
});

test('isRouteMappingMissing drops a legacy job queued with a failed mapping', () => {
    const { isRouteMappingMissing } = require('../lib/webhook-routing');

    // routes without a map script never carry a mapping
    assert.strictEqual(isRouteMappingMissing({ id: 'r' }), false);
    assert.strictEqual(isRouteMappingMissing(undefined), false);

    // a mapped route with its payload
    assert.strictEqual(isRouteMappingMissing({ id: 'r', mapping: { a: 1 } }), false);

    // the map failed: jobs queued before pushToQueue() skipped such a route carry null
    assert.strictEqual(isRouteMappingMissing({ id: 'r', mapping: null }), true);
});

test('defaultRouteTakes() applies the allowlist and inboxNewOnly', () => {
    const { defaultRouteTakes } = require('../lib/webhook-routing');

    assert.strictEqual(defaultRouteTakes('messageNew', {}, { webhookEvents: ['*'] }), true);
    assert.strictEqual(defaultRouteTakes('messageNew', {}, { webhookEvents: ['messageNew'] }), true);
    assert.strictEqual(defaultRouteTakes('messageNew', {}, { webhookEvents: ['messageDeleted'] }), false);
    assert.strictEqual(defaultRouteTakes('messageNew', {}, { webhookEvents: null }), false, 'an unset allowlist delivers nothing');

    const sent = { account: 'acc', path: 'Sent', specialUse: '\\Sent', data: {} };
    assert.strictEqual(defaultRouteTakes('messageNew', sent, { webhookEvents: ['*'], inboxNewOnly: true }), false);
    assert.strictEqual(defaultRouteTakes('messageNew', sent, { webhookEvents: ['*'], inboxNewOnly: false }), true);
    assert.strictEqual(defaultRouteTakes('messageDeleted', sent, { webhookEvents: ['*'], inboxNewOnly: true }), true, 'inboxNewOnly is about messageNew only');

    // every way the clients report the Inbox
    const takes = payload => defaultRouteTakes('messageNew', payload, { webhookEvents: ['*'], inboxNewOnly: true });
    assert.strictEqual(takes({ account: 'acc', path: 'INBOX' }), true);
    assert.strictEqual(takes({ specialUse: '\\Inbox' }), true);
    assert.strictEqual(takes({ data: { messageSpecialUse: '\\Inbox' } }), true);
    assert.strictEqual(takes({ data: { labels: ['\\Important', '\\Inbox'] } }), true);
    assert.strictEqual(takes({ account: 'acc', path: 'Archive', data: { labels: [] } }), false);
});
