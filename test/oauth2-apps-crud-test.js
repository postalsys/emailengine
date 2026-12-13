'use strict';

// Unit tests for the OAuth2AppsHandler stateful core (lib/oauth2-apps.js):
// create/get/update/list/del and, crucially, credential encryption at rest.
// Provider client secrets (clientSecret, serviceKey, accessToken,
// externalAccount) must be stored encrypted and only decrypted when building a
// client. Previously only the pure helpers (formatExtraScopes, scope detection)
// were covered, not the handler that persists credentials.

const test = require('node:test');
const assert = require('node:assert').strict;

const { oauth2Apps } = require('../lib/oauth2-apps');
const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const { REDIS_PREFIX } = require('../lib/consts');

const msgpack = require('../lib/msgpack');

const createdIds = [];

async function createApp(overrides) {
    const data = Object.assign(
        {
            provider: 'gmail',
            name: 'CRUD Test App',
            enabled: true,
            clientId: 'client-id-123',
            clientSecret: 'super-secret-value',
            redirectUrl: 'https://example.test/oauth/redirect',
            baseScopes: 'imap'
        },
        overrides || {}
    );
    const res = await oauth2Apps.create(data);
    createdIds.push(res.id);
    return res.id;
}

// Read the raw stored entry straight out of Redis (bypassing get()).
async function rawEntry(id) {
    const buf = await redis.hgetBuffer(`${REDIS_PREFIX}oapp:c`, `${id}:data`);
    return buf ? msgpack.decode(buf) : null;
}

registerRedisTeardown(redis, async () => {
    for (const id of createdIds) {
        try {
            await oauth2Apps.del(id);
        } catch (err) {
            // ignore
        }
    }
});

test('OAuth2AppsHandler CRUD and encryption', async t => {
    await t.test('create then get round-trips non-secret fields', async () => {
        const id = await createApp();
        const app = await oauth2Apps.get(id);
        assert.ok(app, 'created app must be retrievable');
        assert.strictEqual(app.id, id);
        assert.strictEqual(app.provider, 'gmail');
        assert.strictEqual(app.clientId, 'client-id-123');
        assert.ok(app.created, 'app records a creation timestamp');
    });

    await t.test('clientSecret is stored encrypted, not in cleartext', async () => {
        const id = await createApp({ clientSecret: 'plaintext-secret-xyz' });

        const stored = await rawEntry(id);
        assert.ok(stored.clientSecret, 'clientSecret must be persisted');
        assert.notStrictEqual(stored.clientSecret, 'plaintext-secret-xyz', 'clientSecret must not be stored as cleartext');
        assert.ok(!stored.clientSecret.toString().includes('plaintext-secret-xyz'), 'cleartext secret must not appear in the stored value');

        // The handler can decrypt it back to the original.
        const decrypted = await oauth2Apps.decrypt(stored.clientSecret);
        assert.strictEqual(decrypted, 'plaintext-secret-xyz');
    });

    await t.test('get() returns the data unchanged for missing app', async () => {
        assert.strictEqual(await oauth2Apps.get('does-not-exist-id'), false);
    });

    await t.test('update re-encrypts a changed secret', async () => {
        const id = await createApp({ clientSecret: 'original-secret' });

        await oauth2Apps.update(id, { clientSecret: 'rotated-secret' });

        const stored = await rawEntry(id);
        assert.notStrictEqual(stored.clientSecret, 'rotated-secret', 'rotated secret must be encrypted at rest');
        assert.strictEqual(await oauth2Apps.decrypt(stored.clientSecret), 'rotated-secret');
    });

    await t.test('update of a missing app throws NotFound', async () => {
        await assert.rejects(
            () => oauth2Apps.update('does-not-exist-id', { name: 'x' }),
            err => err.statusCode === 404 || err.code === 'NotFound'
        );
    });

    await t.test('list includes a created app', async () => {
        const id = await createApp({ name: 'Listed App' });
        const listing = await oauth2Apps.list(0, 1000);
        const apps = listing.apps || listing.entries || [];
        assert.ok(
            apps.some(app => app.id === id),
            'the created app should appear in the listing'
        );
    });

    await t.test('listAuthFlags reports apps whose meta carries an auth failure', async () => {
        const flaggedId = await createApp({ name: 'Flagged app' });
        const healthyId = await createApp({ name: 'Healthy app' });

        // what setFlag() writes when a token request is refused
        await oauth2Apps.setMeta(flaggedId, { authFlag: { message: 'Failed to renew the access token' } });
        // a cleared flag (successful auth) must not alert
        await oauth2Apps.setMeta(healthyId, { authFlag: false });

        const flags = await oauth2Apps.listAuthFlags();
        const flagged = flags.find(entry => entry.app === flaggedId);

        assert.ok(flagged, 'the flagged app is reported');
        assert.strictEqual(flagged.authFlag.message, 'Failed to renew the access token');
        assert.ok(!flags.some(entry => entry.app === healthyId), 'an app without an active flag is not reported');
    });

    // A token renewal builds a new client every time, and the clear check used to live in the
    // client's closure, so every renewal's first successful request read the meta blob again
    await t.test('the auth flag clear check is throttled per app, across clients', async () => {
        const id = await createApp();
        let reads = 0;
        const realReadMeta = oauth2Apps.readMeta;
        oauth2Apps.readMeta = async function (...args) {
            reads++;
            return realReadMeta.apply(this, args);
        };
        try {
            const first = oauth2Apps.createFlagSetter(id, 'gmail');
            const second = oauth2Apps.createFlagSetter(id, 'gmail');

            await first();
            await second();
            await first();
            assert.strictEqual(reads, 1, 'one read serves every client of the app inside the interval');

            // setting a flag resets the throttle and takes one read for the write
            await second({ message: 'refused' });
            assert.strictEqual(reads, 2);
            assert.strictEqual((await oauth2Apps.get(id)).meta?.authFlag?.message, 'refused');

            // clearing reads the meta once and hands it to the write instead of reading it again
            await first();
            assert.strictEqual(reads, 3);
            assert.ok(!(await oauth2Apps.get(id)).meta?.authFlag, 'the flag is cleared');

            await second();
            assert.strictEqual(reads, 3, 'the clear check is not repeated inside the interval');
        } finally {
            oauth2Apps.readMeta = realReadMeta;
        }
    });

    await t.test('client secret expiry: a manual date is stored as an ISO string, an empty one as null', async () => {
        const id = await createApp({ provider: 'outlook', authority: 'common', clientSecretExpiresAt: new Date('2027-06-30') });
        assert.strictEqual((await oauth2Apps.get(id)).clientSecretExpiresAt, '2027-06-30T00:00:00.000Z');
        await oauth2Apps.update(id, { clientSecretExpiresAt: '' }, { partial: true });
        assert.strictEqual((await oauth2Apps.get(id)).clientSecretExpiresAt, null);
    });

    // create() and a save with a new secret check the app in the background (checkAfterSave()):
    // with authority common and no accounts that ends at once, as unavailable, with no request
    const checkSettled = async id => {
        for (let i = 0; i < 100; i++) {
            const app = await oauth2Apps.get(id);
            if (app.meta && app.meta.secretExpiry && app.meta.secretExpiry.checkedAt) {
                return app.meta.secretExpiry;
            }
            await new Promise(resolve => setTimeout(resolve, 20));
        }
        assert.fail('the background check did not finish');
    };

    await t.test('client secret expiry: a new app is checked right away', async () => {
        const id = await createApp({ provider: 'outlook', authority: 'common' });
        const checked = await checkSettled(id);
        assert.strictEqual(checked.status, 'unavailable');
        assert.strictEqual(checked.reason, 'tenantUnknown');
    });

    await t.test('client secret expiry: kept on an unrelated save, forgotten with a new secret or registration', async () => {
        const id = await createApp({ provider: 'outlook', authority: 'common', clientSecretExpiresAt: '2027-06-30' });
        await checkSettled(id);
        const checked = { status: 'ok', expiresAt: '2028-01-01T00:00:00.000Z', keyId: 'k' };

        await oauth2Apps.setMeta(id, { secretExpiry: checked });
        await oauth2Apps.update(id, { name: 'Renamed', clientSecret: 'super-secret-value' });
        let app = await oauth2Apps.get(id);
        assert.deepEqual(app.meta.secretExpiry, checked, 'the same secret sent again changes nothing');
        assert.strictEqual(app.clientSecretExpiresAt, '2027-06-30T00:00:00.000Z');

        await oauth2Apps.update(id, { clientSecret: 'a-new-secret' });
        app = await oauth2Apps.get(id);
        assert.notDeepStrictEqual(app.meta.secretExpiry, checked, 'the date read for the old secret is gone');
        assert.strictEqual(app.clientSecretExpiresAt, null, 'a date entered for the old secret goes with it');
        await checkSettled(id);

        await oauth2Apps.update(id, { clientSecret: 'third-secret', clientSecretExpiresAt: '2027-08-01' });
        assert.strictEqual((await oauth2Apps.get(id)).clientSecretExpiresAt, '2027-08-01T00:00:00.000Z', 'unless a new date comes with it');

        await checkSettled(id);
        await oauth2Apps.setMeta(id, { secretExpiry: checked });
        await oauth2Apps.update(id, { authority: 'organizations' });
        assert.notDeepStrictEqual((await oauth2Apps.get(id)).meta.secretExpiry, checked, 'another authority is another registration');
        await checkSettled(id);
    });

    await t.test('listSecretExpiryApps lists the Microsoft apps with their meta', async () => {
        const outlookId = await createApp({ provider: 'outlook', authority: 'common' });
        await checkSettled(outlookId);
        const gmailId = await createApp();
        await oauth2Apps.setMeta(outlookId, { secretExpiry: { status: 'notListed' } });
        const apps = await oauth2Apps.listSecretExpiryApps();
        const listed = apps.find(app => app.id === outlookId);
        assert.ok(listed);
        assert.deepEqual(listed.meta.secretExpiry, { status: 'notListed' });
        assert.ok(!apps.some(app => app.id === gmailId));
    });

    await t.test('del removes the app and its index entry', async () => {
        const id = await createApp();
        // sanity: present before delete
        assert.ok(await oauth2Apps.get(id));

        await oauth2Apps.del(id);

        assert.strictEqual(await oauth2Apps.get(id), false, 'app must be gone after delete');
        assert.strictEqual(await redis.sismember(`${REDIS_PREFIX}oapp:i`, id), 0, 'index set must no longer reference the app');

        // Remove from cleanup list (already deleted).
        const idx = createdIds.indexOf(id);
        if (idx >= 0) {
            createdIds.splice(idx, 1);
        }
    });
});
