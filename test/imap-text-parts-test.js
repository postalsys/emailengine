'use strict';

// How many commands reading one message takes. Gmail counts the commands of an account and cuts it
// off past a limit, and a message with its text used to take a FETCH of the message, another of its
// structure and one for each text part. The text has to be the same whichever way it was read, so
// every message goes through both, over a real ImapFlow session against an in-process ImapKit server.

const test = require('node:test');
const assert = require('node:assert').strict;

require('./helpers/mock-db').installDbMock();

const imapkit = require('imapkit');
const { createImapClient } = require('../lib/create-imap-client');
const { IMAPClient } = require('../lib/email-client/imap-client');
const { Mailbox } = require('../lib/email-client/imap/mailbox');
const { noopLogger } = require('./helpers/auth-failure');

require('./helpers/redis-teardown')();

const HEADERS = 'From: a@example.com\r\nSubject: text\r\nMIME-Version: 1.0\r\n';
const multipart = (type, parts) =>
    Buffer.concat([
        Buffer.from(`${HEADERS}Content-Type: multipart/${type}; boundary="b"\r\n\r\n`),
        ...parts.flatMap(([headers, content]) => [Buffer.from(`--b\r\n${headers}\r\n\r\n`), Buffer.from(content), Buffer.from('\r\n')]),
        Buffer.from('--b--\r\n')
    ]);

const LONG = 'line of text\r\n'.repeat(6000);

const MESSAGES = {
    alternative: multipart('alternative', [
        ['Content-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable', 'caf=E9'],
        ['Content-Type: text/html; charset=utf-8', '<p>caf\u00e9</p>']
    ]),
    // a raw 8-bit byte in spite of the encoding, and flowed text
    broken: multipart('mixed', [
        [
            'Content-Type: text/plain; charset=iso-8859-1; format=flowed\r\nContent-Transfer-Encoding: quoted-printable',
            Buffer.from('one=20\r\ncaf\u00e9', 'latin1')
        ],
        ['Content-Type: text/plain; charset=windows-1251\r\nContent-Transfer-Encoding: base64', Buffer.from([0xcf, 0xf0, 0xe8]).toString('base64')],
        ['Content-Type: text/plain\r\nContent-Disposition: attachment; filename=a.txt', 'a file']
    ]),
    long: multipart('alternative', [
        ['Content-Type: text/plain; charset=utf-8', LONG],
        ['Content-Type: text/html; charset=utf-8', `<p>${LONG}</p>`]
    ]),
    huge: multipart('mixed', [
        ['Content-Type: text/plain; charset=utf-8', LONG.repeat(14)],
        ['Content-Type: application/octet-stream', 'x']
    ]),
    // small text next to HTML over the size read at once
    lopsided: multipart('alternative', [
        ['Content-Type: text/plain; charset=utf-8', 'short'],
        ['Content-Type: text/html; charset=utf-8', LONG.repeat(14)]
    ]),
    longsingle: Buffer.from(`${HEADERS}Content-Type: text/plain; charset=utf-8\r\n\r\n${LONG.repeat(4)}`),
    attached: multipart('mixed', [
        ['Content-Type: text/plain; charset=utf-8', 'see the file'],
        ['Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=a.bin', LONG.repeat(4)]
    ]),
    single: Buffer.from(`${HEADERS}Content-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\ncaf=E9\r\n`),
    nested: multipart('mixed', [['Content-Type: multipart/alternative; boundary="c"', '--c\r\nContent-Type: text/html\r\n\r\n<b>x</b>\r\n--c--']])
};

test('reading the text of a message', async t => {
    const names = Object.keys(MESSAGES);
    const server = imapkit({ plugins: ['UIDPLUS'], storage: { INBOX: { messages: names.map(name => ({ raw: MESSAGES[name] })) } } });
    await server.start(0, '127.0.0.1');
    const client = createImapClient({
        host: '127.0.0.1',
        port: server.address().port,
        secure: false,
        requireTLS: false,
        auth: { user: 'testuser', pass: 'testpass' },
        logger: false,
        emitLogs: true,
        disableAutoIdle: true
    });
    let fetches = 0;
    client.on('log', entry => {
        if (entry.src === 'c' && /^\S+ (UID )?FETCH /.test(entry.msg)) {
            fetches++;
        }
    });
    await client.connect();
    await client.mailboxOpen('INBOX');
    t.after(async () => {
        client.close();
        await server.stop();
    });

    const mailbox = Object.assign(Object.create(Mailbox.prototype), {
        path: 'INBOX',
        listingEntry: { path: 'INBOX' },
        logger: noopLogger,
        connection: {
            account: 'test-account',
            getImapConnection: async () => client,
            packUid: async (box, uid) => Buffer.from([0, 0, 0, 1, 0, 0, 0, uid]).toString('base64url'),
            unpackUid: async buf => ({ path: 'INBOX', uid: buf[7] }),
            getMessageTextPaths: IMAPClient.prototype.getMessageTextPaths,
            isAutoreply: () => false
        },
        requireImapClient: () => client
    });

    // the text as it was read before: part by part, knowing nothing of the message
    const textPartByPart = async (id, options) => {
        const { message, textParts } = await mailbox.connection.getMessageTextPaths(id);
        return await mailbox.getText(message, textParts.flat(), { ...options, skipLock: true }, {});
    };

    const read = async (name, options) => {
        fetches = 0;
        const { text } = await mailbox.getMessage({ uid: names.indexOf(name) + 1 }, { textType: '*', skipLock: true, ...options }, {});
        const commands = fetches;
        const { id, encodedSize, ...content } = text;
        assert.ok(id && encodedSize);
        assert.deepEqual(content, await textPartByPart(id, options), `${name} reads the same part by part`);
        return { content, commands };
    };

    await t.test('several parts take one command after the message itself', async () => {
        const alternative = await read('alternative');
        assert.deepEqual(alternative.content, { plain: 'caf\u00e9', html: '<p>caf\u00e9</p>', hasMore: false });
        assert.equal(alternative.commands, 2);

        const broken = await read('broken');
        assert.equal(broken.content.plain, 'one caf\u00e9\n\u041f\u0440\u0438');
        assert.equal(broken.commands, 2);

        assert.equal((await read('long')).commands, 2);
        assert.equal((await read('nested')).commands, 2);
    });

    await t.test('the only part of a message is read without looking its structure up again', async () => {
        const { content, commands } = await read('single');
        assert.equal(content.plain, 'caf\u00e9\n');
        assert.equal(commands, 2);
    });

    await t.test('a large text is still read in chunks', async () => {
        const { content, commands } = await read('huge');
        assert.equal(content.plain.length, LONG.replace(/\r/g, '').length * 14);
        // the message, the structure as part 1 is asked for, and two chunks of 1 MB
        assert.equal(commands, 4);
    });

    await t.test('only the type asked for counts as the size of the text', async () => {
        fetches = 0;
        const uid = names.indexOf('lopsided') + 1;
        const { text } = await mailbox.getMessage({ uid }, { textType: 'plain', skipLock: true }, {});
        assert.equal(text.plain, 'short');
        assert.equal(text.html, undefined);
        assert.equal(fetches, 2);
    });

    await t.test('a download asks for the configured chunk size', async () => {
        assert.equal((await read('longsingle')).commands, 2);

        const info = await mailbox.getMessage({ uid: names.indexOf('attached') + 1 }, { skipLock: true }, {});
        const [attachment] = info.attachments;
        fetches = 0;
        await mailbox.loadAttachmentContent(info, attachment);
        assert.equal(Buffer.from(attachment.content, 'base64').toString(), LONG.repeat(4));
        assert.equal(fetches, 1);
    });

    await t.test('a limited text is cut the same way', async () => {
        for (const maxBytes of [1, 4, 5, 1000]) {
            for (const name of names) {
                await read(name, { maxBytes });
            }
        }
        // a limit above the size of the text costs no command
        assert.equal((await read('long', { maxBytes: 5 * 1024 * 1024 })).commands, 2);
        // no more than the limit asks for: a part by part read stops after the first chunks
        const { content } = await read('long', { maxBytes: 1000 });
        assert.equal(content.hasMore, true);
        assert.equal(Buffer.byteLength(content.plain) <= 1000, true);
    });
});
