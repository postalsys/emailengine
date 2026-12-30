'use strict';

// The built-in SMTP server and the outcome of queueing (workers/smtp.js): a call that times out keeps
// the unit of the send limit, because the account's worker may still queue the message, and a definite
// refusal gives it back and is answered as permanent.

process.env.EENGINE_REDIS_PREFIX = 'test_smtp_queueing_outcome';
process.env.EENGINE_TIMEOUT = '400';
const test = require('node:test');
const assert = require('node:assert').strict;
const path = require('node:path');
const net = require('node:net');
const { Worker, SHARE_ENV } = require('node:worker_threads');
const nodemailer = require('nodemailer');
const { redis } = require('../lib/db');
const { REDIS_PREFIX } = require('../lib/consts');
const settings = require('../lib/settings');
const tokens = require('../lib/tokens');
const registerRedisTeardown = require('./helpers/redis-teardown');

// Below the ports the system gives to outgoing connections, one of which may be this one
const PORT = 20000 + (process.pid % 12000);

registerRedisTeardown(redis, async () => {
    const keys = await redis.keys(`${REDIS_PREFIX}*`);
    if (keys.length) {
        await redis.del(keys);
    }
});

let answer; // (reply) => void, plays the account worker
let calls = 0;

test('SMTP send limit and the outcome of queueMessage', async t => {
    await settings.setMulti({ smtpServerPort: PORT, smtpServerHost: '127.0.0.1', smtpServerAuthEnabled: true, smtpServerTLSEnabled: false });
    await redis.hset(`${REDIS_PREFIX}iad:acct`, 'account', 'acct');
    const w = new Worker(path.join(__dirname, '..', 'workers', 'smtp.js'), { env: SHARE_ENV, argv: [] });
    await new Promise((resolve, reject) => {
        w.on('error', reject);
        w.on('message', m => {
            if (m && m.cmd === 'ready') return resolve();
            if (!m || m.cmd !== 'call') return;
            const reply = r => w.postMessage(Object.assign({ cmd: 'resp', mid: m.mid }, r));
            if (m.message.cmd !== 'queueMessage') return reply({ response: null });
            calls++;
            answer(reply);
        });
    });
    t.after(() => w.terminate());
    // ready is posted before the listener is up
    for (let up = false, i = 0; !up && i < 100; i++) {
        up = await new Promise(r => {
            const c = net.connect(PORT, '127.0.0.1');
            c.once('connect', () => {
                c.destroy();
                r(true);
            });
            c.once('error', () => setTimeout(r, 50, false));
        });
    }
    const run = async handler => {
        answer = handler;
        const token = await tokens.provision({
            account: 'acct',
            scopes: ['smtp'],
            restrictions: { sendRateLimit: { maxMessages: 1, timeWindow: 86400 } },
            description: 'test',
            nolog: true
        });
        const tr = nodemailer.createTransport({ host: '127.0.0.1', port: PORT, secure: false, ignoreTLS: true, auth: { user: 'acct', pass: token } });
        const send = () =>
            tr.sendMail({ envelope: { from: 'a@example.com', to: ['b@example.com'] }, raw: 'Subject: x\r\n\r\nhi' }).then(
                () => 250,
                err => err.responseCode
            );
        const first = await send();
        const before = calls;
        const keys = await redis.keys(`${REDIS_PREFIX}rl:*send:${tokens.tokenId(token)}*`);
        const used = keys.length ? Number(await redis.get(keys[0])) : 0;
        const second = await send();
        return { first, used, second, secondReachedWorker: calls > before };
    };
    const ok = { response: { queueId: 'q', messageId: '<m@x>', sendAt: new Date().toISOString() } };
    await t.test('queued in time: counted', async () =>
        assert.deepEqual(await run(reply => reply(ok)), { first: 250, used: 1, second: 451, secondReachedWorker: false })
    );
    await t.test('definite refusal: given back', async () =>
        assert.deepEqual(await run(reply => reply({ error: 'Gateway not found', code: 'GatewayNotFound', statusCode: 404 })), {
            first: 554,
            used: 0,
            second: 554,
            secondReachedWorker: true
        })
    );
    await t.test('no answer in time (T4): unit stays spent', async () =>
        assert.deepEqual(await run(reply => setTimeout(() => reply(ok), 700)), { first: 450, used: 1, second: 451, secondReachedWorker: false })
    );
    await t.test('main thread timeout relayed with code Timeout: unit stays spent', async () =>
        assert.deepEqual(await run(reply => reply({ error: 'Request timed out', code: 'Timeout', statusCode: 504 })), {
            first: 450,
            used: 1,
            second: 451,
            secondReachedWorker: false
        })
    );
});
