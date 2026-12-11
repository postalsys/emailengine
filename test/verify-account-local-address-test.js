'use strict';

// The IMAP check of verifyAccountInfo() (POST /v1/verifyAccount, the hosted form's test) connects
// from the local address an account connection would use, like the SMTP check does. A host whose
// firewall only lets the configured local addresses reach mail ports used to time the IMAP check
// out, because it connected from the host's default address.

const test = require('node:test');
const assert = require('node:assert').strict;

// tools.js picks createImapClient off this module when it loads, so the stand-in goes in first
const createImapClientModule = require('../lib/create-imap-client');
const configs = [];
createImapClientModule.createImapClient = config => {
    configs.push(config);
    const { EventEmitter } = require('node:events');
    const client = new EventEmitter();
    client.close = () => {};
    client.connect = async () => {
        const err = new Error('stand-in connection refused');
        err.code = 'ECONNREFUSED';
        throw err;
    };
    return client;
};

// The same for the address selection: stubbed rather than driven through the localAddresses
// setting, which other files of the parallel unit tier change in the same Redis database
const network = require('../lib/utils/network');
let selected = null;
const asked = [];
network.getLocalAddress = async (redisClient, protocol, account) => {
    asked.push({ protocol, account });
    return selected
        ? { localAddress: selected, name: 'localhost', addressSelector: 'single' }
        : { address: false, name: 'localhost', addressSelector: 'default' };
};

const { redis } = require('../lib/db');
const { verifyAccountInfo } = require('../lib/tools');
const registerRedisTeardown = require('./helpers/redis-teardown');

registerRedisTeardown(redis);

const logger = {
    trace() {},
    debug() {},
    info() {},
    warn() {},
    error() {},
    child() {
        return logger;
    }
};

const imap = extra => ({ host: '127.0.0.1', port: 1, secure: false, auth: { user: 'user', pass: 'pass' }, ...extra });

test('verifyAccountInfo IMAP check local address', async t => {
    t.beforeEach(() => {
        configs.length = 0;
        asked.length = 0;
    });

    await t.test('connects from the default address when none is configured', async () => {
        selected = null;
        const result = await verifyAccountInfo(redis, { imap: imap() }, logger);
        assert.equal(result.imap.success, false);
        assert.equal(configs.length, 1);
        assert.equal(configs[0].tls.localAddress, undefined);
    });

    await t.test('connects from the address the IMAP strategy selects', async () => {
        selected = '127.0.0.1';
        const result = await verifyAccountInfo(redis, { imap: imap() }, logger);
        assert.equal(result.imap.code, 'ECONNREFUSED');
        assert.equal(configs[0].tls.localAddress, '127.0.0.1');
        assert.deepEqual(asked, [{ protocol: 'imap', account: 'test' }]);
    });

    await t.test('a local address given in the request wins', async () => {
        selected = '127.0.0.1';
        const tls = { localAddress: '127.0.0.9' };
        await verifyAccountInfo(redis, { imap: imap({ tls }) }, logger);
        assert.equal(configs[0].tls.localAddress, '127.0.0.9');
        assert.deepEqual(asked, []);
    });
});
