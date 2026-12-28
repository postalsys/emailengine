'use strict';

// Helper (not named *-test.js): an instance of its own for the console tests. They work on whole
// databases, and the unit tier shares one between files that run in parallel, so each of these files
// gets a key prefix. It has to be set before anything loads lib/consts.js, hence isolate() first.

const crypto = require('node:crypto');

/**
 * Gives this test process its own key prefix and secret
 * @param {string} name
 * @param {string} [secret]
 */
function isolate(name, secret = 'console test secret') {
    process.env.EENGINE_REDIS_PREFIX = `t-${name}-${process.pid}`;
    process.env.EENGINE_SECRET = secret;
}

async function scanAll(redis) {
    const { REDIS_PREFIX } = require('../../lib/consts');
    const keys = new Set();
    let cursor = '0';
    do {
        const [next, batch] = await redis.scan(cursor, 'MATCH', `${REDIS_PREFIX}*`, 'COUNT', 1000);
        batch.forEach(key => keys.add(key));
        cursor = next;
    } while (cursor !== '0');
    return [...keys].sort();
}

/**
 * Removes everything under the prefix. The metadata keys of the queues stay: BullMQ writes them on
 * its own when it connects, which can be later than this
 */
async function flush(redis) {
    const keys = (await scanAll(redis)).filter(key => !key.includes(':bull:'));
    if (keys.length) {
        await redis.unlink(...keys);
    }
}

/**
 * Every key with its serialized value, to compare the database before and after
 * @returns {Promise<Object>}
 */
async function dump(redis) {
    const result = {};
    for (const key of (await scanAll(redis)).filter(name => !name.includes(':bull:'))) {
        const type = await redis.type(key);
        if (type === 'hash') {
            const fields = await redis.hgetallBuffer(key);
            result[key] = Object.fromEntries(
                Object.keys(fields)
                    .sort()
                    .map(field => [field, fields[field].toString('base64')])
            );
        } else if (type === 'set') {
            result[key] = (await redis.smembers(key)).sort();
        } else if (type === 'zset') {
            result[key] = await redis.zrange(key, 0, -1, 'WITHSCORES');
        } else {
            result[key] = (await redis.dumpBuffer(key)).toString('base64');
        }
    }
    return result;
}

/**
 * The names of the keys and hash fields that differ between two dumps
 */
function changedKeys(before, after) {
    return [...new Set([...Object.keys(before), ...Object.keys(after)])].filter(key => JSON.stringify(before[key]) !== JSON.stringify(after[key])).sort();
}

const call = async message => (message.cmd === 'runIndex' ? 1 : message.cmd === 'license' ? {} : true);

/**
 * Fills the instance through the code that writes it in production: an IMAP, a Gmail API, a Graph and
 * a shared mailbox account, one with a colon in its id, apps, a gateway, routes, templates, tokens,
 * settings and an admin account, plus the runtime state none of the tools may export
 */
async function seed() {
    const { redis } = require('../../lib/db');
    const { REDIS_PREFIX } = require('../../lib/consts');
    const { Account } = require('../../lib/account');
    const { oauth2Apps } = require('../../lib/oauth2-apps');
    const { Gateway } = require('../../lib/gateway');
    const { webhooks } = require('../../lib/webhooks');
    const { templates } = require('../../lib/templates');
    const { encrypt } = require('../../lib/encrypt');
    const { TLS_KEY } = require('../../lib/tls/store');
    const { CERTS_KEY } = require('../../lib/console/secrets');
    const pbkdf2 = require('../../lib/pbkdf2-phc');
    const settings = require('../../lib/settings');
    const tokens = require('../../lib/tokens');
    const msgpack = require('../../lib/msgpack');
    const secret = process.env.EENGINE_SECRET;

    const app = async data => (await oauth2Apps.create(Object.assign({ enabled: true, baseScopes: 'api', redirectUrl: 'http://127.0.0.1/oauth' }, data))).id;
    const gmail = await app({ provider: 'gmail', name: 'Gmail', clientId: 'gmail-client', clientSecret: 'gmail-secret' });
    // Mail.ru rather than Outlook for the second one: saving an Outlook app asks Microsoft about its secret
    const other = await app({ provider: 'mailRu', name: 'Mail.ru', clientId: 'other-client', clientSecret: 'other-secret', baseScopes: 'imap' });

    const add = async data => await new Account({ redis, account: data.account, secret, call }).create(data);
    const server = (user, pass) => ({ auth: { user, pass }, host: '127.0.0.1', port: 9, secure: false });
    await add({
        account: 'imap1',
        name: 'Imap One',
        email: 'one@example.com',
        path: ['INBOX', 'Sent'],
        imap: server('one', 'imap-pass'),
        smtp: server('one', 'smtp-pass'),
        webhooks: 'https://u:p@hooks.example.com/x',
        webhooksCustomHeaders: [{ key: 'Authorization', value: 'Bearer abc' }],
        proxy: 'socks5://pu:pp@10.0.0.1:1080',
        notifyFrom: new Date('2024-01-01T00:00:00Z'),
        copy: true,
        logs: true
    });
    await add({ account: 'tenant:x', name: 'Colon', email: 'colon@example.com', imap: server('colon', 'colon-pass'), smtp: false });
    await add({
        account: 'gmail1',
        name: 'G One',
        email: 'g1@example.com',
        oauth2: { provider: gmail, auth: { user: 'G1@example.com' }, accessToken: 'g-access', refreshToken: 'g-refresh', expires: new Date(Date.now() + 1e7) }
    });
    await add({
        account: 'other1',
        name: 'M One',
        email: 'm1@example.com',
        oauth2: { provider: other, auth: { user: 'm1@example.com' }, accessToken: 'm-access', refreshToken: 'm-refresh', expires: new Date(Date.now() + 1e7) }
    });
    await add({
        account: 'shared1',
        name: 'Shared',
        email: 'shared@example.com',
        oauth2: { auth: { delegatedUser: 'shared@example.com', delegatedAccount: 'gmail1' } }
    });

    // runtime state
    await redis.hset(`${REDIS_PREFIX}iad:imap1`, 'stats:count:events:messageNew', '5', 'listRegistry', '3', 'lastErrorState', '{"description":"boom"}');
    await redis.hset(`${REDIS_PREFIX}ial:imap1`, 'INBOX', msgpack.encode({ path: 'INBOX' }));
    await redis.zadd(`${REDIS_PREFIX}iam:imap1:l:abc`, 1, 'x');
    await redis.rpush(`${REDIS_PREFIX}iam:tenant:x:g`, msgpack.encode({ msg: 'hello', t: 1 }));

    await new Gateway({ redis, secret }).create({
        gateway: 'gw1',
        name: 'Relay',
        host: 'smtp.example.com',
        port: 587,
        secure: false,
        user: 'gw',
        pass: 'gw-pass'
    });
    await redis.hset(`${REDIS_PREFIX}gateway:gw1`, 'deliveries', '7');

    const route = await webhooks.create(
        { name: 'Route', enabled: true, targetUrl: 'https://a:b@route.example.com/', customHeaders: [{ key: 'X-Key', value: 'k' }] },
        { fn: 'return true;', map: 'return payload;' }
    );
    const boundRoute = await webhooks.create({ name: 'Bound', enabled: true, account: 'imap1', targetUrl: 'https://bound.example.com/' }, {});
    const template = await templates.create(null, { name: 'Global', format: 'html' }, { subject: 'S', html: '<b>x</b>' });
    const ownTemplate = await templates.create('imap1', { name: 'Own' }, { subject: 'O', text: 't' });
    const token = await tokens.provision({ description: 'root', scopes: ['*'], nolog: true });
    const boundToken = await tokens.provision({ account: 'imap1', description: 'bound', scopes: ['api'], expires: Date.now() + 1e9, nolog: true });

    await settings.setMulti({
        serviceUrl: 'https://old.example.com',
        webhooks: 'https://w:w@global.example.com/',
        webhooksEnabled: true,
        webhookEvents: ['*'],
        smtpServerPassword: 'smtp-secret',
        serviceSecret: 'service-secret',
        cookiePassword: 'a cookie password of enough length',
        serviceId: 'the-service-id',
        subexp: '1',
        totpEnabled: true,
        totpSeed: 'JBSWY3DPEHPK3PXP',
        authData: { user: 'admin', password: await pbkdf2.hash('admin password'), passwordVersion: 1 }
    });
    await redis.hset(CERTS_KEY, {
        'account:emailengine': msgpack.encode({ privateKey: encrypt('acme-key', secret) }),
        'domain:example.com:privateKey': msgpack.encode(encrypt('domain-key', secret)),
        'domain:example.com:data': msgpack.encode({ a: 1 })
    });
    await redis.hset(TLS_KEY, 'manual', JSON.stringify({ cert: 'C', privateKey: encrypt('tls-key', secret) }));

    return {
        redis,
        secret,
        prefix: REDIS_PREFIX,
        apps: { gmail, other },
        routes: { route: route.id, bound: boundRoute.id },
        templates: { global: template.id, own: ownTemplate.id },
        tokens: { root: token, bound: boundToken }
    };
}

/**
 * A value in the format releases before wd02 wrote
 */
function encryptWd01(value, secret) {
    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', crypto.scryptSync(secret, salt, 32), iv);
    const data = Buffer.concat([cipher.update(value), cipher.final()]);
    return ['', 'wd01', 'aes-256-gcm', ...[cipher.getAuthTag(), iv, salt, data].map(part => part.toString('hex'))].join('$');
}

module.exports = { isolate, flush, dump, changedKeys, seed, call, encryptWd01 };
