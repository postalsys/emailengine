'use strict';

// The calendar and contacts fields of an account: the DAV password never leaves through the
// account API, a client echoing the masked value keeps the stored password, and moving the DAV
// servers requires the password again so the stored one can not be sent to a host of the caller's
// choosing. IDs that are dot segments are refused, since a provider URL path would resolve them.

const test = require('node:test');
const assert = require('node:assert').strict;

const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const exitWhenStandalone = require('./helpers/exit-standalone');
const { keepStoredDavPassword } = require('../lib/account');
const { pimAccountInfo } = require('../lib/pim/account-fields');
const { calendarIdSchema, contactIdSchema } = require('../lib/pim/schemas');

registerRedisTeardown(redis);
exitWhenStandalone();

const stored = () => ({ dav: { caldavUrl: 'https://dav.example.com/', auth: { user: 'ann', pass: 'secret' } } });

test('DAV settings of an account', async t => {
    await t.test('the account API masks the password and defaults the switches', () => {
        const info = pimAccountInfo(stored(), '******');
        assert.deepEqual(info, {
            calendarSync: false,
            contactSync: false,
            taskSync: false,
            dav: { caldavUrl: 'https://dav.example.com/', auth: { user: 'ann', pass: '******' } }
        });
    });

    await t.test('an echoed mask or a missing password keeps the stored one', () => {
        for (const pass of ['******', undefined]) {
            const update = { dav: { caldavUrl: 'https://dav.example.com/', auth: { user: 'ann', pass } } };
            keepStoredDavPassword(update, stored());
            assert.equal(update.dav.auth.pass, 'secret');
        }
    });

    await t.test('a new password, another user or a moved server does not keep it', () => {
        const fresh = { dav: { auth: { user: 'ann', pass: 'new' } } };
        keepStoredDavPassword(fresh, stored());
        assert.equal(fresh.dav.auth.pass, 'new');

        const otherUser = { dav: { auth: { user: 'bob', pass: '******' } } };
        keepStoredDavPassword(otherUser, stored());
        assert.equal(otherUser.dav.auth.pass, '******');

        for (const key of ['caldavUrl', 'carddavUrl']) {
            const moved = { dav: { [key]: 'https://attacker.example/', auth: { user: 'ann', pass: '******' } } };
            keepStoredDavPassword(moved, stored());
            assert.equal(moved.dav.auth.pass, '******', `moving ${key} keeps nothing`);
        }
    });
});

test('IDs that are dot segments are refused', () => {
    for (const schema of [calendarIdSchema, contactIdSchema]) {
        assert.ok(schema.validate('..').error);
        assert.ok(schema.validate('.').error);
        assert.ok(!schema.validate('AAMk..AAA=').error, 'dots inside an id are fine');
    }
});

test('a changed IMAP login restarts calendar and contacts sync, as a changed DAV setting does', async () => {
    const { Account } = require('../lib/account');
    const calls = [];
    const accountObject = Object.assign(Object.create(Account.prototype), {
        account: 'acc',
        timeout: 1000,
        logger: { warn() {} },
        call: async message => calls.push(message)
    });
    const imap = pass => ({ calendarSync: true, imap: { host: 'imap.example.com', auth: { user: 'ann', pass } } });

    await accountObject.restartPimAfterChange(imap('new'), imap('old'));
    await accountObject.restartPimAfterChange({ dav: { caldavUrl: 'https://b.example.com/' } }, { dav: { caldavUrl: 'https://a.example.com/' } });
    assert.deepEqual(
        calls.map(call => call.op),
        ['restart', 'restart']
    );

    await accountObject.restartPimAfterChange(imap('same'), imap('same'));
    await accountObject.restartPimAfterChange({ name: 'Ann' }, { name: 'Anne' });
    assert.equal(calls.length, 2, 'nothing calendar related changed');

    // an account that uses neither calendars nor contacts is left alone
    await accountObject.restartPimAfterChange({ imap: { auth: { pass: 'new' } } }, { imap: { auth: { pass: 'old' } } });
    assert.equal(calls.length, 2);
});

test('a new account that does not set its sync switches takes the instance defaults', async () => {
    const { applyPimSyncDefaults } = require('../lib/pim/account-fields');
    const settings = values => ({ getMulti: async () => values });

    const plain = {};
    await applyPimSyncDefaults(plain, settings({ calendarSyncDefault: true, contactSyncDefault: false }));
    assert.deepEqual(plain, { calendarSync: true });

    const explicit = { calendarSync: false };
    await applyPimSyncDefaults(explicit, settings({ calendarSyncDefault: true, contactSyncDefault: true, taskSyncDefault: false }));
    assert.deepEqual(explicit, { calendarSync: false, contactSync: true }, 'what the account says wins');

    const none = {};
    await applyPimSyncDefaults(none, settings({}));
    assert.deepEqual(none, {});
});
