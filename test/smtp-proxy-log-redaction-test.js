'use strict';

// A failed SMTP send through a SOCKS proxy must not write the proxy login into the account log or the application log

const test = require('node:test');
const assert = require('node:assert').strict;
const net = require('node:net');
const pino = require('pino');

const { redis } = require('../lib/db');
const { REDACTED_LOG_KEYS } = require('../lib/logger-consts');
const { BaseClient } = require('../lib/email-client/base-client');
const { sendWithDeadline } = require('../lib/email-client/smtp-pool-manager');
const registerRedisTeardown = require('./helpers/redis-teardown');

registerRedisTeardown(redis);

test('a failed send through a SOCKS proxy logs no proxy password', async t => {
    const proxy = net.createServer(socket => {
        let step = 0;
        socket.on('error', () => {});
        socket.on('data', () =>
            socket.write(
                Buffer.from(
                    [
                        [5, 2],
                        [1, 0],
                        [5, 5, 0, 1, 0, 0, 0, 0, 0, 0]
                    ][step++] || []
                )
            )
        );
    });
    await new Promise(resolve => proxy.listen(0, '127.0.0.1', resolve));
    t.after(() => proxy.close());

    const appLines = [];
    const entries = [];
    const client = new BaseClient('proxylog', {
        redis,
        logger: pino({ level: 'trace', redact: REDACTED_LOG_KEYS }, { write: line => appLines.push(line) }),
        accountLogger: { enabled: true, log: entry => entries.push(JSON.stringify(entry)) }
    });
    const { smtpSettings } = await client.buildSmtpContext(
        {
            account: 'proxylog',
            proxy: `socks5://proxyuser:proxy-s3cret@127.0.0.1:${proxy.address().port}`,
            smtp: { host: 'smtp.example.test', port: 587, auth: { user: 'u', pass: 'p' } }
        },
        {}
    );

    await assert.rejects(sendWithDeadline(smtpSettings, { envelope: { from: 'a@example.test', to: ['b@example.test'] }, raw: 'Subject: x\r\n\r\nx' }, 10000));

    for (const [name, lines] of Object.entries({ account: entries, application: appLines })) {
        const log = lines.join('\n');
        assert.ok(log.includes('Socks5 proxy rejected connection'), `the ${name} log keeps the failure`);
        assert.ok(!log.includes('proxy-s3cret'), `the ${name} log must not carry the proxy password`);
    }
});
