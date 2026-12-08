'use strict';

// Push for calendar and contacts sync (lib/pim/push.js, lib/pim/notification-routes.js): push is
// only set up for a public https base URL; every synced collection gets a subscription, renewed
// before it lapses and removed when its collection goes away; a notification only counts when it
// names a stored subscription and carries its secret; and the Graph and Google backends send the
// provider requests their APIs expect.

const test = require('node:test');
const assert = require('node:assert').strict;

const { redis } = require('../lib/db');
const settings = require('../lib/settings');
const registerRedisTeardown = require('./helpers/redis-teardown');
const exitWhenStandalone = require('./helpers/exit-standalone');
const { PimIndex } = require('../lib/pim/index-store');
const { PushManager, publicBaseUrl, matchNotification, findSubscription, loadPushStates, RENEW_BEFORE } = require('../lib/pim/push');
const { GraphBackend } = require('../lib/pim/backends/graph');
const { GoogleBackend } = require('../lib/pim/backends/google');
const { registerPimNotificationRoutes } = require('../lib/pim/notification-routes');

registerRedisTeardown(redis);
exitWhenStandalone();

const silent = { info() {}, warn() {}, debug() {}, error() {} };

test('publicBaseUrl()', async t => {
    await t.test('takes the notification base URL over the Service URL', () => {
        assert.equal(
            publicBaseUrl({ notificationBaseUrl: 'https://hooks.example.com/ee/', serviceUrl: 'https://ee.example.com' }),
            'https://hooks.example.com/ee/'
        );
        assert.equal(publicBaseUrl({ serviceUrl: 'https://ee.example.com' }), 'https://ee.example.com');
    });

    await t.test('refuses what a provider can not deliver to', () => {
        for (const url of [
            null,
            'not a url',
            'http://ee.example.com',
            'https://localhost:3000',
            'https://127.0.0.1',
            'https://10.1.2.3',
            'https://192.168.1.10',
            'https://172.20.0.1',
            'https://ee.local',
            'https://[::1]'
        ]) {
            assert.equal(publicBaseUrl({ serviceUrl: url }), null, String(url));
        }
    });
});

test('notification matching', async t => {
    const states = [
        { feature: 'calendar', subs: { cal1: { id: 'sub-1', secret: 's1' } } },
        { feature: 'contacts', subs: { book1: { id: 'sub-2', secret: 's2' } } }
    ];

    await t.test('needs the subscription id and its secret', () => {
        assert.equal(matchNotification(states, 'sub-1', 's1'), 'calendar');
        assert.equal(matchNotification(states, 'sub-2', 's2'), 'contacts');
        assert.equal(matchNotification(states, 'sub-1', 's2'), null);
        assert.equal(matchNotification(states, 'sub-1', undefined), null);
        assert.equal(matchNotification(states, 'sub-9', 's1'), null);
        assert.equal(
            matchNotification([{ feature: 'calendar', subs: { x: { id: 'sub-3' } } }], 'sub-3', undefined),
            null,
            'a stored subscription without a secret matches nothing'
        );
    });

    await t.test('finds a subscription by its id', () => {
        assert.deepEqual(findSubscription(states, 'sub-2'), { feature: 'contacts', sub: { id: 'sub-2', secret: 's2' } });
        assert.equal(findSubscription(states, undefined), null);
    });
});

// A backend that records what it is asked to do
function fakeBackend(kind = 'graph') {
    const calls = [];
    let counter = 0;
    return {
        calls,
        pushFeatures: kind === 'google' ? ['calendar'] : ['calendar', 'contacts'],
        pushPath: `/pim/notify/${kind}`,
        async startPush(feature, collection, { address, secret }) {
            calls.push(['start', feature, collection, address, secret]);
            if (collection === 'broken') {
                throw new Error('refused');
            }
            return { id: `sub-${++counter}`, expires: new Date(Date.now() + 3 * 24 * 3600 * 1000).toISOString() };
        },
        async renewPush(sub) {
            calls.push(['renew', sub.id]);
            if (sub.id === 'gone') {
                throw new Error('404');
            }
            return { expires: new Date(Date.now() + 3 * 24 * 3600 * 1000).toISOString() };
        },
        async stopPush(sub) {
            calls.push(['stop', sub.id]);
            return true;
        }
    };
}

test('PushManager', async t => {
    const account = 'pim-push-test';
    const index = new PimIndex(redis, account);
    const push = new PushManager({ index, account, logger: silent });
    const previous = await settings.getMulti('serviceUrl', 'notificationBaseUrl');

    const reset = async () => {
        await redis.del(index.stateKey, index.collectionsKey('calendar'), index.collectionsKey('contacts'));
    };

    t.after(async () => {
        await reset();
        await settings.set('serviceUrl', previous.serviceUrl || null);
        await settings.set('notificationBaseUrl', previous.notificationBaseUrl || null);
    });

    await t.test('subscribes every collection, with the account in the notification URL', async () => {
        await reset();
        await settings.set('serviceUrl', 'https://ee.example.com/');
        await settings.set('notificationBaseUrl', null);
        await index.setCollections('calendar', [
            { id: 'cal1', name: 'One' },
            { id: 'cal2', name: 'Two' }
        ]);
        const backend = fakeBackend();
        assert.equal(await push.ensure('calendar', backend), true);
        const starts = backend.calls.filter(call => call[0] === 'start');
        assert.equal(starts.length, 2);
        assert.equal(starts[0][3], 'https://ee.example.com/pim/notify/graph?account=pim-push-test');
        assert.ok(starts[0][4].length >= 32, 'a random secret per subscription');
        assert.notEqual(starts[0][4], starts[1][4]);

        const [calendar] = await loadPushStates(index);
        assert.deepEqual(Object.keys(calendar.subs).sort(), ['cal1', 'cal2']);
        assert.equal(calendar.subs.cal1.base, 'https://ee.example.com');

        // nothing to do while the subscriptions are fresh
        const again = fakeBackend();
        assert.equal(await push.ensure('calendar', again), true);
        assert.deepEqual(again.calls, []);
    });

    await t.test('renews what is about to lapse, and recreates what can not be renewed', async () => {
        const state = await index.getState('push', 'calendar');
        state.subs.cal1.expires = new Date(Date.now() + RENEW_BEFORE / 2).toISOString();
        state.subs.cal2.id = 'gone';
        await index.setState('push', 'calendar', state);
        push.renewNext.add('calendar');

        const backend = fakeBackend();
        assert.equal(await push.ensure('calendar', backend), true);
        assert.deepEqual(
            backend.calls.map(call => call.slice(0, 2)),
            [
                ['renew', state.subs.cal1.id],
                ['renew', 'gone'],
                ['stop', 'gone'],
                ['start', 'calendar']
            ]
        );
        assert.equal(push.renewNext.size, 0);
    });

    await t.test('removes the subscription of a collection that went away', async () => {
        const before = (await index.getState('push', 'calendar')).subs;
        await index.setCollections('calendar', [{ id: 'cal1', name: 'One' }]);
        const backend = fakeBackend();
        assert.equal(await push.ensure('calendar', backend), true);
        assert.deepEqual(backend.calls, [['stop', before.cal2.id]]);
        assert.deepEqual(Object.keys((await index.getState('push', 'calendar')).subs), ['cal1']);
    });

    await t.test('falls back to polling a collection that refuses, and reports push as partial', async () => {
        await index.setCollections('calendar', [
            { id: 'cal1', name: 'One' },
            { id: 'broken', name: 'Broken' }
        ]);
        assert.equal(await push.ensure('calendar', fakeBackend()), false);
        assert.deepEqual(Object.keys((await index.getState('push', 'calendar')).subs), ['cal1']);
    });

    await t.test('does nothing for what the provider can not push', async () => {
        await index.setCollections('contacts', [{ id: 'book1', name: 'Book' }]);
        const google = fakeBackend('google');
        assert.equal(await push.ensure('contacts', google), false);
        assert.deepEqual(google.calls, []);
        assert.equal(await push.ensure('contacts', {}), false, 'CalDAV and CardDAV');
    });

    await t.test('removes everything once the base URL is not public', async () => {
        await settings.set('serviceUrl', 'http://127.0.0.1:3000');
        const backend = fakeBackend();
        assert.equal(await push.ensure('calendar', backend), false);
        assert.deepEqual(
            backend.calls.map(call => call[0]),
            ['stop']
        );
        assert.equal(await index.getState('push', 'calendar'), null);
        assert.equal(await push.stop('calendar', async () => backend), false, 'nothing left to remove');
    });
});

test('backend push requests', async t => {
    await t.test('Graph subscribes each calendar and contact folder, and renews and deletes by id', async () => {
        const requests = [];
        const backend = new GraphBackend({
            userPath: 'users/u1',
            request: async (path, method, payload) => {
                requests.push({ path, method, payload });
                if (method === 'delete') {
                    throw Object.assign(new Error('gone'), { statusCode: 404 });
                }
                return { id: 'graph-sub', expirationDateTime: '2027-01-03T00:00:00Z' };
            }
        });
        assert.deepEqual(backend.pushFeatures, ['calendar', 'contacts']);
        assert.equal(backend.pushPath, '/pim/notify/graph');
        const created = await backend.startPush('calendar', 'AAMk/1', { address: 'https://ee.example.com/pim/notify/graph?account=a', secret: 'sec' });
        assert.deepEqual(created, { id: 'graph-sub', expires: '2027-01-03T00:00:00Z' });
        assert.equal(requests[0].path, '/subscriptions');
        assert.equal(requests[0].payload.resource, '/users/u1/calendars/AAMk%2F1/events');
        assert.equal(requests[0].payload.clientState, 'sec');
        assert.equal(requests[0].payload.lifecycleNotificationUrl, requests[0].payload.notificationUrl);
        assert.ok(Date.parse(requests[0].payload.expirationDateTime) - Date.now() <= 4230 * 60 * 1000);
        assert.equal(backend.pushResource('contacts', 'f1'), '/users/u1/contactFolders/f1/contacts');

        await backend.renewPush({ id: 'graph-sub' });
        assert.deepEqual([requests[1].path, requests[1].method], ['/subscriptions/graph-sub', 'patch']);
        await backend.stopPush({ id: 'graph-sub' }); // a subscription already gone counts as removed
    });

    await t.test('Google watches calendars and stops channels by id and resource', async () => {
        const requests = [];
        const backend = new GoogleBackend({
            request: async (url, method, payload) => {
                requests.push({ url, method, payload });
                return { id: payload.id, resourceId: 'res-1', expiration: String(Date.parse('2027-01-08T00:00:00Z')) };
            }
        });
        assert.deepEqual(backend.pushFeatures, ['calendar']);
        const created = await backend.startPush('calendar', 'a@example.com', { address: 'https://ee.example.com/pim/notify/google?account=a', secret: 'tok' });
        assert.equal(requests[0].url, 'https://www.googleapis.com/calendar/v3/calendars/a%40example.com/events/watch');
        assert.equal(requests[0].payload.type, 'web_hook');
        assert.equal(requests[0].payload.token, 'tok');
        assert.deepEqual(created, { id: requests[0].payload.id, resourceId: 'res-1', expires: '2027-01-08T00:00:00.000Z' });

        await backend.stopPush(created);
        assert.deepEqual(requests[1], {
            url: 'https://www.googleapis.com/calendar/v3/channels/stop',
            method: 'post',
            payload: { id: created.id, resourceId: 'res-1' }
        });
    });
});

test('notification routes', async t => {
    const account = 'pim-push-routes';
    const index = new PimIndex(redis, account);
    const routes = new Map();
    const calls = [];
    registerPimNotificationRoutes({ route: def => routes.set(def.path, def) }, { call: async message => calls.push(message) });

    const reply = () => {
        const out = {};
        return {
            out,
            h: {
                response(body) {
                    out.body = body;
                    return {
                        header(name, value) {
                            out.headers = Object.assign(out.headers || {}, { [name]: value });
                            return this;
                        },
                        code(status) {
                            out.status = status;
                            return out;
                        }
                    };
                }
            }
        };
    };
    const request = (query, payload, headers = {}) => ({ query, payload, headers, logger: silent });

    t.after(() => redis.del(index.stateKey));
    await index.setState('push', 'calendar', { subs: { cal1: { id: 'sub-g', secret: 'graph-secret' }, cal2: { id: 'chan-1', secret: 'goog-secret' } } });

    await t.test('are both unauthenticated and validate the account', () => {
        for (const path of ['/pim/notify/graph', '/pim/notify/google']) {
            const def = routes.get(path);
            assert.equal(def.method, 'POST');
            assert.equal(def.options.auth, false);
            assert.ok(def.options.validate.query.validate({ account: 'a' }).error === undefined);
        }
    });

    await t.test('Graph: echoes the handshake and passes on what matches', async () => {
        const handler = routes.get('/pim/notify/graph').handler;
        let { out, h } = reply();
        await handler(request({ account, validationToken: 'hello' }), h);
        assert.deepEqual(out, { body: 'hello', headers: { 'Content-Type': 'text/plain' }, status: 200 });

        ({ out, h } = reply());
        await handler(
            request(
                { account },
                {
                    value: [
                        { subscriptionId: 'sub-g', clientState: 'graph-secret', lifecycleEvent: 'subscriptionRemoved' },
                        { subscriptionId: 'sub-g', clientState: 'x' }
                    ]
                }
            ),
            h
        );
        assert.equal(out.status, 202);
        assert.deepEqual(calls.splice(0), [{ cmd: 'pimCall', account, op: 'notify', args: { feature: 'calendar', renew: true }, timeout: 10000 }]);

        ({ out, h } = reply());
        await handler(request({ account: 'someone-else' }, { value: [{ subscriptionId: 'sub-g', clientState: 'graph-secret' }] }), h);
        assert.equal(out.status, 202);
        assert.deepEqual(calls, [], "another account's subscription does not count");
    });

    await t.test('Google: confirms a new channel and passes on a change with the channel token', async () => {
        const handler = routes.get('/pim/notify/google').handler;
        let { out, h } = reply();
        await handler(request({ account }, null, { 'x-goog-resource-state': 'sync', 'x-goog-channel-id': 'chan-1' }), h);
        assert.equal(out.status, 200);
        assert.deepEqual(calls, []);

        ({ out, h } = reply());
        await handler(
            request({ account }, null, { 'x-goog-resource-state': 'exists', 'x-goog-channel-id': 'chan-1', 'x-goog-channel-token': 'goog-secret' }),
            h
        );
        assert.equal(out.status, 200);
        assert.deepEqual(
            calls.splice(0).map(call => call.args),
            [{ feature: 'calendar' }]
        );

        ({ out, h } = reply());
        await handler(request({ account }, null, { 'x-goog-resource-state': 'exists', 'x-goog-channel-id': 'chan-1', 'x-goog-channel-token': 'wrong' }), h);
        assert.equal(out.status, 202);
        assert.deepEqual(calls, []);
    });
});

test('PimService notify operation', async t => {
    const { PimService, OPS } = require('../lib/pim/service');
    const service = new PimService({ account: 'pim-push-notify', logger: silent, redis });
    t.after(() => service.close());

    assert.ok(OPS.notify, 'reachable over the pimCall command');
    assert.throws(
        () => service.notify({ feature: 'mail' }),
        err => err.statusCode === 400
    );

    const triggered = [];
    service.trigger = feature => triggered.push(feature);
    assert.deepEqual(service.notify({ feature: 'contacts', renew: true }), { queued: true });
    assert.deepEqual(triggered, ['contacts']);
    assert.ok(service.push.renewNext.has('contacts'));
    service.notify({ feature: 'calendar' });
    assert.ok(!service.push.renewNext.has('calendar'));
});
