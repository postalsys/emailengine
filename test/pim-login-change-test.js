'use strict';

const test = require('node:test');
const assert = require('node:assert').strict;
const { redis } = require('../lib/db');
const { PimService } = require('../lib/pim/service');
const { oauth2Apps } = require('../lib/oauth2-apps');
const registerRedisTeardown = require('./helpers/redis-teardown');

registerRedisTeardown(redis);

// The login is compared on every call, so an account given to somebody else never answers from the
// calendar of the person before, and a shared mailbox is addressed before the mail client has started.

const service = first => {
    const state = { data: first };
    const accountObject = { account: 'login-change', loadAccountData: async () => state.data, getHttpRoute: async () => null };
    state.pim = new PimService({ account: 'login-change', redis, logger: { warn() {}, info() {} }, accountObject });
    return state;
};

test('a CalDAV account signed in as another user does not keep the previous login', async () => {
    const login = user => ({ email: `${user}@example.com`, imap: { host: 'imap.example.com', auth: { user, pass: 'x' } } });
    const state = service(login('ann'));
    const current = async () => state.pim.backend(await state.pim.accountData());
    const first = await current();
    assert.equal(first.auth.user, 'ann');
    assert.equal(await current(), first, 'the same login keeps the backend');
    state.data = login('bob');
    assert.equal((await current()).auth.user, 'bob');
});

test('a Microsoft account read over IMAP signed in as another user mints a new Graph token', async t => {
    t.mock.method(oauth2Apps, 'get', async () => ({ provider: 'outlook', calendarAccess: 'write' }));
    let mints = 0;
    t.mock.method(oauth2Apps, 'getClient', async () => ({
        apiBase: 'https://graph.microsoft.com',
        refreshToken: async ({ refreshToken }) => ++mints && { access_token: refreshToken, expires_in: 3600 },
        request: async token => ({ value: [{ id: 'c', name: token, isDefaultCalendar: true }] })
    }));
    const login = (user, refreshToken = user) => ({ email: user, oauth2: { provider: 'app', refreshToken, scope: ['Calendars.ReadWrite'], auth: { user } } });
    const state = service(login('ann'));
    const names = async () => (await state.pim.call('listCalendars')).map(c => c.name);
    assert.deepEqual(await names(), ['ann']);
    state.data = login('ann', 'ann-rotated');
    assert.deepEqual(await names(), ['ann'], 'a renewed token is no change of user');
    assert.equal(mints, 1);
    state.data = login('bob');
    assert.deepEqual(await names(), ['bob']);
});

test('a Graph account addresses the mailbox its record names, whatever the client knows so far', async t => {
    let provider = 'outlook';
    t.mock.method(oauth2Apps, 'get', async () => ({ provider, calendarAccess: 'write' }));
    const listed = async (auth, native) => {
        const paths = [];
        const accountData = { email: 'x@corp.example', oauth2: { provider: 'app', refreshToken: 'r', scope: ['Calendars.ReadWrite'], auth } };
        const accountObject = { account: 'graph-path', loadAccountData: async () => accountData, getHttpRoute: async () => null };
        const request = async path => paths.push(path) && { value: [] };
        t.mock.method(oauth2Apps, 'getClient', async () => ({
            apiBase: 'https://graph.microsoft.com',
            refreshToken: async () => ({ access_token: 'a', expires_in: 3600 }),
            request: async (token, url) => request(url)
        }));
        const client = { account: 'graph-path', redis, logger: { warn() {}, info() {} }, accountObject };
        // init() has not resolved the delegation yet
        const nativeClient = { pimBackendKind: () => 'graph', oauth2UserPath: 'me', request };
        await new PimService(native ? Object.assign(client, nativeClient) : client).call('listCalendars');
        return paths[0].replace(/^.*\/v1\.0/, '').replace(/\?.*$/, '');
    };
    for (const native of [true, false]) {
        assert.equal(await listed({ user: 'ann@corp.example', delegatedUser: 'support@corp.example' }, native), '/users/support%40corp.example/calendars');
        assert.equal(await listed({ user: 'ann@corp.example' }, native), '/me/calendars');
    }
    provider = 'outlookService';
    assert.equal(await listed({ user: 'ann@corp.example' }, true), '/users/ann%40corp.example/calendars');
});

test('the index starts over when the account comes to read another mailbox', async () => {
    const { PimIndex } = require('../lib/pim/index-store');
    const index = new PimIndex(redis, `claim-${process.pid}`);
    const seed = () => index.setCollections('calendar', [{ id: 'c1', name: 'Private' }]);
    const size = async () => (await index.getCollections('calendar')).size;
    try {
        await seed();
        await index.claim('ann');
        assert.equal(await size(), 1, 'an index from before owners were recorded is kept');
        await index.claim('ann');
        assert.equal(await size(), 1);
        await index.claim('bob');
        assert.equal(await size(), 0);

        await index.clear();
        await seed();
        await index.claim('shared', true);
        assert.equal(await size(), 0, 'unless it can be from another mailbox');
    } finally {
        await index.clear();
    }
});
