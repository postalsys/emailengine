'use strict';

// A Gmail API application can only use a Cloud Pub/Sub app of its own Google Cloud project: Gmail
// refuses a watch on a topic from another project. Saving such a pair used to succeed and fail later
// on every account; the store now refuses it, for the admin form and the API alike. Pub/Sub stays
// optional.

const test = require('node:test');
const assert = require('node:assert').strict;
const msgpack = require('../lib/msgpack');
const { oauth2Apps } = require('../lib/oauth2-apps');
const { assertPubSubLink, takesPubSubApp } = require('../lib/oauth/pubsub-link');
const { applyNotificationChoice, pubSubFieldErrors } = require('../lib/ui-routes/pubsub-choices');
const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const exitWhenStandalone = require('./helpers/exit-standalone');

const createdIds = [];
registerRedisTeardown(redis, async () => {
    for (const id of createdIds) {
        await oauth2Apps.del(id).catch(() => false);
    }
});

// A Pub/Sub app written straight to the store, so no test reaches Google to set up its topic
async function pubSubApp(id, googleProjectId) {
    await redis.hset(oauth2Apps.getDataKey(), `${id}:data`, msgpack.encode({ id, provider: 'gmailService', name: id, baseScopes: 'pubsub', googleProjectId }));
    await redis.sadd(oauth2Apps.getIndexKey(), id);
    createdIds.push(id);
    return id;
}

const gmailApp = extra => Object.assign({ provider: 'gmail', name: 'Gmail API', baseScopes: 'api', clientId: 'cid', clientSecret: 'secret' }, extra);

test('the rule', async t => {
    await t.test('only a Gmail API app takes a Pub/Sub app', () => {
        assert.equal(takesPubSubApp({ provider: 'gmail', baseScopes: 'api' }), true);
        assert.equal(takesPubSubApp({ provider: 'gmailService', baseScopes: 'api' }), true);
        assert.equal(takesPubSubApp({ provider: 'gmail', baseScopes: 'imap' }), false);
        assert.equal(takesPubSubApp({ provider: 'outlook', baseScopes: 'api' }), false);
    });

    await t.test('a Pub/Sub app of the same project passes, any other is refused with its own code', () => {
        const ps = { baseScopes: 'pubsub', googleProjectId: 'proj-1' };
        assert.doesNotThrow(() => assertPubSubLink({ provider: 'gmail', baseScopes: 'api', googleProjectId: 'proj-1', pubSubApp: 'p' }, ps));
        const code = (app, linked) => {
            try {
                assertPubSubLink(app, linked);
            } catch (err) {
                assert.equal(err.statusCode, 400);
                return err.code;
            }
            return null;
        };
        assert.equal(code({ provider: 'gmail', baseScopes: 'api', googleProjectId: 'proj-2', pubSubApp: 'p' }, ps), 'PubSubProjectMismatch');
        assert.equal(code({ provider: 'gmail', baseScopes: 'api', pubSubApp: 'p' }, ps), 'PubSubProjectMissing');
        assert.equal(code({ provider: 'gmail', baseScopes: 'api', googleProjectId: 'proj-1', pubSubApp: 'p' }, false), 'PubSubAppNotFound');
        assert.equal(
            code({ provider: 'gmail', baseScopes: 'api', googleProjectId: 'proj-1', pubSubApp: 'p' }, { baseScopes: 'api', googleProjectId: 'proj-1' }),
            'PubSubAppNotFound'
        );
        // Pub/Sub is optional
        assert.equal(code({ provider: 'gmail', baseScopes: 'api', googleProjectId: 'proj-2' }, ps), null);
    });
});

test('the store enforces it', async t => {
    const ps1 = await pubSubApp('ps-link-test-1', 'proj-1');

    await t.test('creating a mismatched pair is refused', async () => {
        await assert.rejects(oauth2Apps.create(gmailApp({ googleProjectId: 'proj-2', pubSubApp: ps1 })), { code: 'PubSubProjectMismatch' });
        await assert.rejects(oauth2Apps.create(gmailApp({ pubSubApp: ps1 })), { code: 'PubSubProjectMissing' });
    });

    await t.test('a matching pair and an app without Pub/Sub are stored', async () => {
        const matched = await oauth2Apps.create(gmailApp({ googleProjectId: 'proj-1', pubSubApp: ps1 }));
        createdIds.push(matched.id);
        assert.equal((await oauth2Apps.get(matched.id)).pubSubApp, ps1);
        const polled = await oauth2Apps.create(gmailApp({ googleProjectId: 'proj-2' }));
        createdIds.push(polled.id);

        // changing the project away from the Pub/Sub app's is refused as well
        await assert.rejects(oauth2Apps.update(matched.id, { googleProjectId: 'proj-2' }), { code: 'PubSubProjectMismatch' });
        // clearing the link always works
        await oauth2Apps.update(matched.id, { pubSubApp: '', googleProjectId: 'proj-2' });
        assert.equal((await oauth2Apps.get(matched.id)).pubSubApp, '');
    });

    await t.test('a pair stored before the check keeps working until one of them changes', async () => {
        const legacy = await oauth2Apps.create(gmailApp({ googleProjectId: 'proj-1', pubSubApp: ps1 }));
        createdIds.push(legacy.id);
        const stored = await oauth2Apps.get(legacy.id);
        await redis.hset(oauth2Apps.getDataKey(), `${legacy.id}:data`, msgpack.encode(Object.assign(stored, { googleProjectId: 'proj-9' })));
        await oauth2Apps.update(legacy.id, { name: 'Renamed' });
        assert.equal((await oauth2Apps.get(legacy.id)).name, 'Renamed');
    });
});

test('the form choice', async t => {
    await t.test('No Pub/Sub clears the link, real time keeps it', () => {
        const poll = { pubSubMode: 'poll', pubSubApp: 'p' };
        assert.deepEqual(applyNotificationChoice(poll), { autoCreate: false });
        assert.deepEqual(poll, { pubSubApp: '' }, 'the form-only fields are not stored');
        const realtime = { pubSubMode: 'pubsub', pubSubApp: 'p' };
        applyNotificationChoice(realtime);
        assert.deepEqual(realtime, { pubSubApp: 'p' });
    });

    await t.test('real time needs a Pub/Sub app, or one to set up', () => {
        assert.throws(() => applyNotificationChoice({ pubSubMode: 'pubsub' }), { code: 'PubSubAppMissing' });
        assert.deepEqual(applyNotificationChoice({ pubSubMode: 'pubsub', pubSubAutoCreate: true }), { autoCreate: true });
        // asking for one while picking one sets up nothing
        assert.deepEqual(applyNotificationChoice({ pubSubMode: 'pubsub', pubSubApp: 'p', pubSubAutoCreate: true }), { autoCreate: false });
    });

    await t.test('a refused link is a field error of the Pub/Sub choice', () => {
        assert.deepEqual(pubSubFieldErrors({ code: 'PubSubProjectMismatch', message: 'm' }), { pubSubApp: 'm' });
        assert.equal(pubSubFieldErrors({ code: 'Other' }), null);
    });
});

exitWhenStandalone();
