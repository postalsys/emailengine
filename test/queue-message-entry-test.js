'use strict';

// BaseClient.queueMessageEntry(), the step that turns a submit request into a queued message:
// default sender, template rendering, list unsubscribe headers, the referenced message of a reply
// or forward, referenced attachments, dry runs and tracking. It had no direct test; only the
// applyReferenceRecipients() helper pulled out of it did. The provider round trips and the queue
// write are stubbed on a BaseClient stand-in, the MIME build is real.

const test = require('node:test');
const assert = require('node:assert').strict;

let unsubscribed = {};
require('./helpers/mock-db').installDbMock({
    redis: {
        hget: async (key, field) => (unsubscribed[`${key}:${field}`] ? JSON.stringify(unsubscribed[`${key}:${field}`]) : null),
        // no gateway is stored
        hgetallBuffer: async () => ({})
    }
});

const settingsValues = {};
const settings = require('../lib/settings');
settings.get = async key => settingsValues[key];
settings.getMulti = async (...keys) => Object.fromEntries(await Promise.all(keys.map(async key => [key, await settings.get(key)])));

const { BaseClient, buildReferenceResponse, listBaseDomain, senderDomain } = require('../lib/email-client/base-client');
const { REDIS_PREFIX } = require('../lib/consts');
const { noopLogger } = require('./helpers/auth-failure');
const { simpleParser } = require('mailparser');
const os = require('os');

require('./helpers/redis-teardown')();

const SERVICE_URL = 'https://ee.example.com';

const ACCOUNT_DATA = {
    account: 'acc1',
    name: 'Andris Sender',
    email: 'sender@example.com',
    smtp: { host: 'smtp.example.com', port: 587 }
};

const REFERENCED = {
    id: 'MSG1',
    uid: 12,
    messageId: '<original@example.com>',
    subject: 'Quarterly numbers',
    flags: [],
    threadId: 'T1',
    from: { name: 'Original Author', address: 'author@example.com' },
    to: [{ address: 'sender@example.com' }],
    date: '2026-10-01T10:00:00.000Z',
    headers: { references: ['<older@example.com>'] },
    attachments: [{ id: 'ATT1', filename: 'report.pdf', contentType: 'application/pdf', content: Buffer.from('pdf-bytes').toString('base64') }]
};

function reset() {
    unsubscribed = {};
    for (const key of Object.keys(settingsValues)) {
        delete settingsValues[key];
    }
    Object.assign(settingsValues, { serviceSecret: 'a'.repeat(32), serviceUrl: SERVICE_URL });
}

function createClient(opts) {
    opts = opts || {};
    const queued = [];
    const fetched = [];
    const downloads = [];
    const client = Object.assign(Object.create(BaseClient.prototype), {
        account: 'acc1',
        logger: noopLogger,
        redis: require('../lib/db').redis,
        accountObject: { loadAccountData: async () => Object.assign({}, ACCOUNT_DATA, opts.accountData) },
        checkIMAPConnection: () => true,
        getMessage: async (id, options) => {
            fetched.push({ id, options });
            if (opts.getMessage) {
                return opts.getMessage(id, options);
            }
            return JSON.parse(JSON.stringify(REFERENCED));
        },
        getAttachmentContent: async id => {
            downloads.push(id);
            return opts.attachments && id in opts.attachments ? opts.attachments[id] : Buffer.from(`content-of-${id}`);
        },
        pushMessageToQueue: async params => {
            queued.push(params);
            return { response: 'Queued for delivery', messageId: params.messageId, queueId: 'Q1' };
        }
    });
    return { client, queued, fetched, downloads, run: data => client.queueMessageEntry(data, { source: 'test' }, {}, {}) };
}

// unfolded, so a long header matches on one line
const rawOf = queued => queued[0].raw.toString().replace(/\r\n[ \t]+/g, ' ');

test('queueMessageEntry', async t => {
    t.beforeEach(reset);

    await t.test('sends from the account address, renders the template and derives a text part', async () => {
        const { queued, run } = createClient();
        const result = await run({
            to: [{ address: 'rcpt@example.com' }],
            subject: 'Hello {{params.name}}',
            html: '<p>Welcome, {{params.name}} from {{account.name}}</p>',
            render: { params: { name: 'Juta' } }
        });

        assert.deepStrictEqual(result, { response: 'Queued for delivery', messageId: queued[0].messageId, queueId: 'Q1' });
        assert.strictEqual(queued.length, 1);
        assert.deepStrictEqual(queued[0].meta, { source: 'test' });
        assert.strictEqual(queued[0].subject, 'Hello Juta');

        const raw = rawOf(queued);
        assert.match(raw, /^From: Andris Sender <sender@example\.com>$/m);
        assert.match(raw, /^Subject: Hello Juta$/m);
        assert.match(raw, /Content-Type: text\/plain/);
        assert.match(raw, /Content-Type: text\/plain[\s\S]*Welcome, Juta from Andris Sender[\s\S]*Content-Type: text\/html/);
        assert.deepStrictEqual(queued[0].envelope, { from: 'sender@example.com', to: ['rcpt@example.com'] });
    });

    await t.test('a reference replaces the threading headers of the request, whatever their letter case', async () => {
        const { queued, run } = createClient();
        await run({
            text: 'x',
            reference: { message: 'MSG1', action: 'reply' },
            headers: { References: '<mine@example.com>', 'In-reply-to': '<mine@example.com>', 'X-Other': 'kept' }
        });
        const raw = rawOf(queued);
        assert.deepStrictEqual(raw.match(/^References:.*$/gim), ['References: <older@example.com> <original@example.com>']);
        assert.deepStrictEqual(raw.match(/^In-Reply-To:.*$/gim), ['In-Reply-To: <original@example.com>']);
        assert.match(raw, /^X-Other: kept$/m);
    });

    await t.test('the generated list headers replace the ones of the request, whatever their letter case', async () => {
        const { queued, run } = createClient();
        await run({
            to: [{ address: 'rcpt@example.com' }],
            text: 'x',
            listId: 'news',
            headers: { 'list-id': '<mine>', 'list-unsubscribe': '<mailto:mine@example.com>', 'LIST-UNSUBSCRIBE-POST': 'x' }
        });
        const listHeaders = rawOf(queued).match(/^List-.*$/gim);
        assert.strictEqual(listHeaders.length, 3);
        assert.ok(!listHeaders.some(line => /mine|: x$/.test(line)), listHeaders.join());
    });

    await t.test('refuses a message nobody would receive', async () => {
        const noRecipients = err => err.code === 'NoRecipients' && err.statusCode === 400;
        const { queued, run } = createClient();
        await assert.rejects(run({ subject: 'x', text: 'y' }), noRecipients);
        await assert.rejects(run({ text: 'x', reference: { message: 'MSG1', action: 'forward' } }), noRecipients);
        await assert.rejects(run({ raw: Buffer.from('Subject: x\r\n\r\ny').toString('base64') }), noRecipients);
        assert.strictEqual(queued.length, 0);

        // any one of these is enough
        await run({ text: 'x', bcc: [{ address: 'hidden@example.com' }] });
        await run({ text: 'x', envelope: { from: 'sender@example.com', to: ['rcpt@example.com'] } });
        await run({ text: 'x', reference: { message: 'MSG1', action: 'reply' } });
        assert.strictEqual(queued.length, 3);

        // a dry run only renders the message
        assert.ok((await run({ text: 'x', dryRun: true })).preview);
    });

    await t.test('refuses an account that has no way to send', async () => {
        const { queued, run } = createClient({ accountData: { smtp: null } });
        await assert.rejects(
            run({ to: [{ address: 'rcpt@example.com' }], subject: 'x', text: 'x' }),
            err => err.code === 'SMTPUnavailable' && err.statusCode === 404
        );
        assert.strictEqual(queued.length, 0);
    });

    await t.test('a dry run returns the message instead of queueing it', async () => {
        const { queued, run } = createClient();
        const result = await run({ to: [{ address: 'rcpt@example.com' }], subject: 'Dry', text: 'body', dryRun: true });
        assert.strictEqual(queued.length, 0);
        assert.strictEqual(result.response, 'Dry run');
        assert.match(Buffer.from(result.preview, 'base64').toString(), /^Subject: Dry$/m);
    });

    await t.test('a gateway that does not exist fails the submission instead of using the account server', async () => {
        const { queued, run } = createClient();
        await assert.rejects(
            run({ to: [{ address: 'rcpt@example.com' }], subject: 'x', text: 'x', gateway: 'missing-gw' }),
            err => err.code === 'GatewayNotFound' && err.statusCode === 404
        );
        assert.strictEqual(queued.length, 0);
    });

    await t.test('renders the preview text into the html like the other template fields', async () => {
        const { queued, run } = createClient();
        await run({
            to: [{ address: 'rcpt@example.com' }],
            subject: 'x',
            html: '<html><body><p>Body</p></body></html>',
            previewText: 'Hello {{params.name}}',
            render: { params: { name: 'Juta' } }
        });
        const raw = rawOf(queued).replace(/[=]\r\n/g, '');
        assert.match(raw, /Hello Juta/);
        assert.doesNotMatch(raw, /\{\{params\.name\}\}/);
    });

    await t.test('list messages', async t => {
        await t.test('skip a recipient who unsubscribed from the list', async () => {
            const { queued, run } = createClient();
            unsubscribed[`${REDIS_PREFIX}lists:unsub:entries:news:rcpt@example.com`] = { reason: 'unsubscribe' };
            const result = await run({ to: [{ address: 'Rcpt@Example.com ' }], listId: 'news', subject: 'x', text: 'x' });
            assert.deepStrictEqual(result, { responseValue: { skipped: { reason: 'unsubscribe', listId: 'news' } } });
            assert.strictEqual(queued.length, 0);
        });

        await t.test('carry List-ID and one-click unsubscribe headers, and a Message-ID on the sender domain', async () => {
            const { queued, run } = createClient();
            await run({ to: [{ address: 'rcpt@example.com' }], listId: 'news', subject: 'News', text: 'Unsubscribe: {{rcpt.unsubscribeUrl}}' });
            const raw = rawOf(queued);
            assert.match(raw, /^List-ID: <news\.ee\.example\.com>$/m);
            assert.match(raw, /^List-Unsubscribe: <https:\/\/ee\.example\.com\/unsubscribe\?/m);
            assert.match(raw, /^List-Unsubscribe-Post: List-Unsubscribe=One-Click$/m);
            assert.match(queued[0].messageId, /@example\.com>$/);
            assert.match(raw, /Unsubscribe: https:\/\/ee\.example\.com\/unsubscribe\?/);
        });

        await t.test('take the List-ID domain from the host name when the base URL names no host', async () => {
            const { queued, run } = createClient();
            await run({ to: [{ address: 'rcpt@example.com' }], listId: 'news', subject: 'x', text: 'x', baseUrl: 'file:///srv/ee' });
            const hostDomain = (os.hostname() || '').toLowerCase().trim() || 'localhost';
            assert.ok(rawOf(queued).includes(`List-ID: <news.${hostDomain}>`));
        });

        await t.test('generate the Message-ID on the punycode form of an IDN sender domain', async () => {
            const { queued, run } = createClient();
            await run({ from: { address: 'news@\u00f5nne.ee' }, to: [{ address: 'rcpt@example.com' }], listId: 'news', subject: 'x', text: 'x' });
            assert.match(queued[0].messageId, /^<[0-9a-f-]+@xn--nne-nna\.ee>$/);
        });

        await t.test('are not list messages for more than one recipient', async () => {
            const { queued, run } = createClient();
            await run({ to: [{ address: 'a@example.com' }, { address: 'b@example.com' }], listId: 'news', subject: 'x', text: 'x' });
            assert.doesNotMatch(rawOf(queued), /List-ID/);
        });
    });

    await t.test('replies', async t => {
        await t.test('thread to the referenced message and address its author', async () => {
            const { queued, fetched, run } = createClient();
            const result = await run({ text: 'Thanks', reference: { message: 'MSG1', action: 'reply' } });

            // only the headers are needed for a plain reply
            assert.strictEqual(fetched[0].id, 'MSG1');
            assert.strictEqual(fetched[0].options.textType, false);
            assert.ok(fetched[0].options.fields.envelope);

            const raw = rawOf(queued);
            assert.match(raw, /^Subject: Re: Quarterly numbers$/m);
            assert.match(raw, /^In-Reply-To: <original@example\.com>$/m);
            assert.match(raw, /^References: <older@example\.com> <original@example\.com>$/m);
            assert.deepStrictEqual(queued[0].envelope.to, ['author@example.com']);

            // no \Answered flag yet, so the delivery sets it; the thread id is carried along
            assert.strictEqual(queued[0].data.reference.update, true);
            assert.strictEqual(queued[0].data.reference.threadId, 'T1');
            assert.deepStrictEqual(result.reference, { message: 'MSG1', success: true, threadId: 'T1' });
        });

        await t.test('do not prefix a subject that already has Re:, and keep a caller-supplied thread id', async () => {
            const { queued, run } = createClient({ getMessage: () => Object.assign({}, REFERENCED, { subject: 'RE: Quarterly', flags: ['\\Answered'] }) });
            await run({ text: 'x', reference: { message: 'MSG1', action: 'reply', threadId: 'MINE' } });
            assert.match(rawOf(queued), /^Subject: RE: Quarterly$/m);
            assert.strictEqual(queued[0].data.reference.update, undefined);
            assert.strictEqual(queued[0].data.reference.threadId, 'MINE');
        });

        await t.test('fail when the referenced message is gone', async () => {
            const notFound = () => {
                throw Object.assign(new Error('Not found'), { statusCode: 404 });
            };
            const { queued, run } = createClient({ getMessage: notFound });
            await assert.rejects(
                run({ text: 'x', to: [{ address: 'r@example.com' }], reference: { message: 'MSG1', action: 'reply' } }),
                err => err.code === 'ReferenceNotFound'
            );
            assert.strictEqual(queued.length, 0);
        });

        await t.test('go out unthreaded with ignoreMissing, and say so', async () => {
            const { queued, run } = createClient({ getMessage: () => null });
            const result = await run({
                text: 'x',
                subject: 'Own',
                to: [{ address: 'r@example.com' }],
                reference: { message: 'MSG1', action: 'reply', ignoreMissing: true }
            });
            assert.doesNotMatch(rawOf(queued), /In-Reply-To/);
            assert.deepStrictEqual(result.reference, { message: 'MSG1', success: false, error: 'Referenced message was not found' });
        });

        await t.test('check the connection before fetching the referenced message', async () => {
            const order = [];
            const { client } = createClient({
                getMessage: () => {
                    order.push('getMessage');
                    return JSON.parse(JSON.stringify(REFERENCED));
                }
            });
            client.checkIMAPConnection = connectionOptions => {
                order.push(['checkIMAPConnection', connectionOptions]);
                return true;
            };
            const connectionOptions = { marker: 1 };
            await client.queueMessageEntry({ text: 'x', reference: { message: 'MSG1', action: 'reply' } }, {}, {}, connectionOptions);
            assert.deepStrictEqual(order, [['checkIMAPConnection', connectionOptions], 'getMessage']);
        });

        await t.test('mark the referenced message for a flag update only when it lacks the flag', async t => {
            const update = async (flags, action) => {
                const { queued, run } = createClient({ getMessage: () => Object.assign({}, REFERENCED, { flags }) });
                await run({ text: 'x', to: [{ address: 'r@example.com' }], reference: { message: 'MSG1', action } });
                return queued[0].data.reference.update;
            };
            assert.strictEqual(await update(undefined, 'reply'), true);
            assert.strictEqual(await update(['\\Seen'], 'reply'), true);
            assert.strictEqual(await update(['\\Answered'], 'reply'), undefined);
            // a forward only looks at $Forwarded, so an answered message still gets marked forwarded
            assert.strictEqual(await update(['$Forwarded'], 'forward'), undefined);
            assert.strictEqual(await update(['\\Answered'], 'forward'), true);
            assert.strictEqual(await update(['$Forwarded'], 'reply'), true);
        });

        await t.test('do not carry a thread id the referenced message does not have', async () => {
            const { queued, run } = createClient({ getMessage: () => Object.assign({}, REFERENCED, { threadId: undefined }) });
            await run({ text: 'x', reference: { message: 'MSG1', action: 'reply' } });
            assert.strictEqual('threadId' in queued[0].data.reference, false);
        });

        await t.test('retry a transient failure to fetch the referenced message', async t => {
            // the retry waits 1s and then 2s between attempts; run those waits on mocked timers
            const withMockedTimers = async promiseFn => {
                t.mock.timers.enable({ apis: ['setTimeout'] });
                try {
                    const promise = promiseFn();
                    let settled = false;
                    promise.then(
                        () => (settled = true),
                        () => (settled = true)
                    );
                    while (!settled) {
                        await new Promise(resolve => setImmediate(resolve));
                        t.mock.timers.tick(5000);
                    }
                    return await promise;
                } finally {
                    t.mock.timers.reset();
                }
            };
            const failing = failures => {
                let attempts = 0;
                return {
                    attempts: () => attempts,
                    getMessage: () => {
                        attempts++;
                        if (attempts <= failures) {
                            throw Object.assign(new Error('Service Unavailable'), { statusCode: 503 });
                        }
                        return JSON.parse(JSON.stringify(REFERENCED));
                    }
                };
            };

            await t.test('and thread to it once it answers', async () => {
                const source = failing(2);
                const { queued, run } = createClient({ getMessage: source.getMessage });
                const result = await withMockedTimers(() => run({ text: 'x', reference: { message: 'MSG1', action: 'reply' } }));
                assert.strictEqual(source.attempts(), 3);
                assert.match(rawOf(queued), /^In-Reply-To: <original@example\.com>$/m);
                assert.strictEqual(result.reference.success, true);
            });

            await t.test('and throw the last failure when it never answers', async () => {
                const source = failing(5);
                const { queued, run } = createClient({ getMessage: source.getMessage });
                await assert.rejects(
                    withMockedTimers(() => run({ text: 'x', to: [{ address: 'r@example.com' }], reference: { message: 'MSG1', action: 'reply' } })),
                    err => err.message === 'Service Unavailable' && err.statusCode === 503 && !err.code
                );
                assert.strictEqual(source.attempts(), 3);
                assert.strictEqual(queued.length, 0);
            });

            await t.test('and send unthreaded with ignoreMissing when it never answers', async () => {
                const source = failing(5);
                const { queued, run } = createClient({ getMessage: source.getMessage });
                const result = await withMockedTimers(() =>
                    run({ text: 'x', subject: 'Own', to: [{ address: 'r@example.com' }], reference: { message: 'MSG1', action: 'reply', ignoreMissing: true } })
                );
                assert.strictEqual(source.attempts(), 3);
                assert.doesNotMatch(rawOf(queued), /In-Reply-To/);
                assert.deepStrictEqual(result.reference, { message: 'MSG1', success: false, error: 'Referenced message was not found' });
            });

            await t.test('but not a permanent one', async () => {
                const source = {
                    attempts: 0,
                    getMessage: () => {
                        source.attempts++;
                        throw Object.assign(new Error('Forbidden'), { statusCode: 403 });
                    }
                };
                const { run } = createClient({ getMessage: source.getMessage });
                await assert.rejects(
                    run({ text: 'x', to: [{ address: 'r@example.com' }], reference: { message: 'MSG1', action: 'reply', ignoreMissing: true } }),
                    err => err.message === 'Forbidden' && err.statusCode === 403
                );
                assert.strictEqual(source.attempts, 1);
            });
        });

        await t.test('fail when the referenced message has another Message-ID than expected', async () => {
            const { run } = createClient();
            await assert.rejects(
                run({ text: 'x', reference: { message: 'MSG1', action: 'reply', messageId: '<other@example.com>' } }),
                err => err.code === 'MessageNotFound'
            );
        });

        await t.test('quote the original inline when asked to', async () => {
            const { queued, fetched, run } = createClient({
                getMessage: () => Object.assign({}, REFERENCED, { text: { plain: 'Original text', html: '<p>Original html</p>' } })
            });
            await run({ text: 'My answer', html: '<p>My answer</p>', reference: { message: 'MSG1', action: 'reply', inline: true } });
            assert.strictEqual(fetched[0].options.textType, '*');
            const raw = rawOf(queued);
            assert.match(raw, /Original html/);
            assert.match(raw, /Original text/);
        });

        await t.test('write the line above the quote in the language of the locale', async t => {
            const quoted = { getMessage: () => Object.assign({}, REFERENCED, { text: { plain: 'Original text', html: '<p>Original html</p>' } }) };
            const send = async (data, opts) => {
                const { queued, run } = createClient(Object.assign({}, quoted, opts));
                await run(
                    Object.assign(
                        { text: 'My answer', html: '<p>My answer</p>', tz: 'UTC', reference: { message: 'MSG1', action: 'reply', inline: true } },
                        data
                    )
                );
                const parsed = await simpleParser(queued[0].raw);
                return { text: parsed.text, html: parsed.html };
            };

            await t.test('English when nothing names one', async () => {
                const { text, html } = await send({});
                assert.match(text, /^> On Thu, Oct 1, 2026, 10:00 AM, Original Author <author@example\.com> wrote:$/m);
                assert.match(
                    html,
                    /On Thu, Oct 1, 2026, 10:00 AM, Original Author &lt;<a href="mailto:author@example\.com">author@example\.com<\/a>&gt; wrote:/
                );
            });

            await t.test('the locale of the request', async () => {
                const { text, html } = await send({ locale: 'sv' });
                assert.match(text, /^> Den tors 1 okt\. 2026 kl\. 10:00 skrev Original Author <author@example\.com>:$/m);
                assert.match(html, /Den tors 1 okt\. 2026 kl\. 10:00 skrev Original Author/);
                assert.doesNotMatch(text, /wrote:/);
            });

            await t.test('a regional tag, and the time zone of the request', async () => {
                const { text } = await send({ locale: 'fi-FI', tz: 'Europe/Helsinki' });
                assert.match(text, /^> Original Author <author@example\.com> kirjoitti to 1\.10\.2026 klo 13\.00:$/m);
            });

            await t.test('reply-all like reply', async () => {
                const { text } = await send({ locale: 'de', reference: { message: 'MSG1', action: 'reply-all', inline: true } });
                assert.match(text, /^> Am Do\., 1\. Okt\. 2026 um 10:00 schrieb Original Author <author@example\.com>:$/m);
            });

            await t.test('the headers of a forward', async () => {
                const { text } = await send({
                    locale: 'nl',
                    to: [{ address: 'fwd@example.com' }],
                    reference: { message: 'MSG1', action: 'forward', inline: true }
                });
                assert.match(text, /^> Doorgestuurd bericht:$/m);
                assert.match(text, /^> Van: Original Author <author@example\.com>$/m);
                assert.match(text, /^> Onderwerp: Quarterly numbers$/m);
                assert.match(text, /^> Datum: do 1 okt 2026, 10:00$/m);
            });

            await t.test('the locale of the account when the request has none', async () => {
                const { text } = await send({}, { accountData: { locale: 'da' } });
                assert.match(text, /^> Den tors\. 1\. okt\. 2026 kl\. 10\.00 skrev Original Author <author@example\.com>:$/m);
            });

            await t.test('the locale setting of the instance after that', async () => {
                settingsValues.locale = 'et';
                const { text } = await send({});
                assert.match(text, /^> N, 1\. oktoober 2026 kell 10:00 kirjutas Original Author <author@example\.com>:$/m);
                // the request still wins over the account, and the account over the setting
                const request = await send({ locale: 'sv' }, { accountData: { locale: 'da' } });
                assert.match(request.text, / skrev Original Author /);
                assert.match(request.text, /^> Den tors 1 okt\. /m);
                delete settingsValues.locale;
            });

            await t.test('English for a language without a translation', async () => {
                const { text } = await send({ locale: 'mt' });
                assert.match(text, /^> On Thu, Oct 1, 2026, 10:00 AM, Original Author <author@example\.com> wrote:$/m);
            });
        });
    });

    await t.test('forwards', async t => {
        await t.test('prefix the subject and carry the original attachments', async () => {
            const { queued, downloads, run } = createClient();
            await run({ to: [{ address: 'fwd@example.com' }], text: 'FYI', reference: { message: 'MSG1', action: 'forward', forwardAttachments: true } });
            const raw = rawOf(queued);
            assert.match(raw, /^Subject: Fwd: Quarterly numbers$/m);
            assert.match(raw, /filename=report\.pdf/);
            assert.match(raw, new RegExp(Buffer.from('pdf-bytes').toString('base64')));
            // the cached attachment content was used, nothing downloaded
            assert.deepStrictEqual(downloads, []);
            // a forward is marked $Forwarded as well as \Answered
            assert.strictEqual(queued[0].data.reference.update, true);
        });

        await t.test('download an attachment that has no cached content', async () => {
            const { queued, downloads, run } = createClient({
                getMessage: () => Object.assign({}, REFERENCED, { attachments: [{ id: 'ATT2', filename: 'big.bin', contentType: 'application/octet-stream' }] })
            });
            await run({ to: [{ address: 'fwd@example.com' }], text: 'FYI', reference: { message: 'MSG1', action: 'forward', forwardAttachments: true } });
            assert.deepStrictEqual(downloads, ['ATT2']);
            assert.match(rawOf(queued), /filename=big\.bin/);
        });
    });

    await t.test('attachments referenced by id', async t => {
        await t.test('are downloaded into the message', async () => {
            const { queued, downloads, run } = createClient();
            await run({ to: [{ address: 'r@example.com' }], text: 'x', attachments: [{ filename: 'a.txt', reference: 'ATT9' }] });
            assert.deepStrictEqual(downloads, ['ATT9']);
            assert.match(rawOf(queued), new RegExp(Buffer.from('content-of-ATT9').toString('base64')));
        });

        await t.test('fail the submission when they are gone', async () => {
            const { queued, run } = createClient({ attachments: { ATT9: null } });
            await assert.rejects(
                run({ to: [{ address: 'r@example.com' }], text: 'x', attachments: [{ filename: 'a.txt', reference: 'ATT9' }] }),
                err => err.code === 'ReferenceNotFound'
            );
            assert.strictEqual(queued.length, 0);
        });
    });

    await t.test('tracking', async t => {
        const html = '<p>Read <a href="https://example.org/page">this</a></p>';

        await t.test('is off unless enabled', async () => {
            const { queued, run } = createClient();
            await run({ to: [{ address: 'r@example.com' }], subject: 'x', html });
            assert.doesNotMatch(rawOf(queued), /ee\.example\.com/);
        });

        await t.test('follows trackSentMessages for both opens and clicks', async () => {
            settingsValues.trackSentMessages = true;
            const { queued, run } = createClient();
            await run({ to: [{ address: 'r@example.com' }], subject: 'x', html });
            const raw = rawOf(queued).replace(/[=]\r\n/g, '');
            assert.match(raw, /ee\.example\.com\/open\.gif/);
            assert.match(raw, /ee\.example\.com\/redirect/);
        });

        await t.test('the per-kind settings override trackSentMessages', async () => {
            Object.assign(settingsValues, { trackSentMessages: true, trackClicks: false });
            const { queued, run } = createClient();
            await run({ to: [{ address: 'r@example.com' }], subject: 'x', html });
            const raw = rawOf(queued).replace(/[=]\r\n/g, '');
            assert.match(raw, /open\.gif/);
            assert.doesNotMatch(raw, /ee\.example\.com\/redirect/);
        });

        await t.test('needs a service URL to point at', async () => {
            Object.assign(settingsValues, { trackSentMessages: true, serviceUrl: null });
            const { queued, run } = createClient();
            await run({ to: [{ address: 'r@example.com' }], subject: 'x', html });
            assert.doesNotMatch(rawOf(queued), /open\.gif/);
        });
    });
});

test('pushMessageToQueue', async t => {
    // the outbox hash, the only Redis structure this step writes
    function fakeRedis() {
        const hashes = new Map();
        const hash = key => hashes.get(key) || hashes.set(key, new Map()).get(key);
        return {
            hashes,
            hsetBuffer: async (key, field, value) => hash(key).set(field, value),
            hdel: async (key, field) => (hash(key).delete(field) ? 1 : 0),
            has: (key, field) => hash(key).has(field)
        };
    }

    function pushClient(add) {
        const redis = fakeRedis();
        const client = Object.assign(Object.create(BaseClient.prototype), {
            account: 'acc1',
            logger: noopLogger,
            redis,
            submitQueue: { add: (...args) => add(redis, ...args) }
        });
        return { client, redis, outboxKey: `${REDIS_PREFIX}iaq:acc1` };
    }

    const params = {
        data: {},
        meta: {},
        raw: Buffer.from('Subject: hi\r\n\r\nbody'),
        envelope: { from: 'a@example.com', to: ['b@example.com'] },
        messageId: '<m@example.com>',
        subject: 'hi'
    };

    await t.test('stores the content and queues a job pointing to it', async () => {
        reset();
        const added = [];
        const { client, redis, outboxKey } = pushClient(async (r, name, data, opts) => {
            added.push(opts.jobId);
            return { id: opts.jobId, updateProgress: async () => {} };
        });
        const result = await client.pushMessageToQueue(params);
        assert.deepStrictEqual(added, [result.queueId]);
        assert.ok(redis.has(outboxKey, result.queueId));
    });

    await t.test('removes the stored content again when the job cannot be added (regression)', async () => {
        reset();
        let queueId;
        const { client, redis, outboxKey } = pushClient(async (r, name, data, opts) => {
            queueId = opts.jobId;
            assert.ok(r.has(outboxKey, queueId), 'content is stored before the add');
            throw new Error('OOM command not allowed when used memory > maxmemory');
        });
        await assert.rejects(client.pushMessageToQueue(params), /OOM/);
        assert.strictEqual(redis.has(outboxKey, queueId), false);
    });
});

test('queueMessageEntry helpers', async t => {
    await t.test('buildReferenceResponse() reports a referenced message and a thread id', () => {
        assert.strictEqual(buildReferenceResponse(undefined, null), undefined);
        assert.strictEqual(buildReferenceResponse({ action: 'reply' }, null), undefined);
        assert.deepStrictEqual(buildReferenceResponse({ message: 'M1' }, { id: 'M1' }), { message: 'M1', success: true });
        assert.deepStrictEqual(buildReferenceResponse({ message: 'M1', threadId: 'T1' }, undefined), {
            message: 'M1',
            success: false,
            error: 'Referenced message was not found',
            threadId: 'T1'
        });
        assert.deepStrictEqual(buildReferenceResponse({ threadId: 'T1' }, undefined), { threadId: 'T1' });
    });

    await t.test('listBaseDomain() takes the URL host, else the host name of the machine', () => {
        assert.strictEqual(listBaseDomain('https://EE.Example.com:3000/path'), 'ee.example.com');
        const hostDomain = (os.hostname() || '').toLowerCase().trim() || 'localhost';
        assert.strictEqual(listBaseDomain('file:///srv'), hostDomain);
        assert.strictEqual(listBaseDomain('not a url'), hostDomain);
    });

    await t.test('senderDomain() is the ASCII sender domain, else the fallback', () => {
        assert.strictEqual(senderDomain('a@Õnne.EE', 'fallback.test'), 'xn--nne-nna.ee');
        assert.strictEqual(senderDomain('', 'fallback.test'), 'fallback.test');
        assert.strictEqual(senderDomain(undefined, 'fallback.test'), 'fallback.test');
    });
});

test('templates written by the caller', async t => {
    const merge = (client, data) => {
        client.call = async () => ({ active: true });
        return client.queueMessageHandler(data, { source: 'test' }, {});
    };
    // each level repeats the next one ten times, and Handlebars has no limit of its own
    const nested = depth => '{{#each params.l}}'.repeat(depth) + 'x' + '{{/each}}'.repeat(depth);
    const params = {
        l: Array(10)
            .fill(1)
            .map(() => ({ l: 1 }))
    };
    const loop = depth => nested(depth).replaceAll('params.l', '@root.params.l');

    await t.test('one that runs for long is refused, and a mail merge shares one budget', async () => {
        reset();
        const { client, queued } = createClient();
        let start = Date.now();
        await assert.rejects(client.queueMessageEntry({ to: [{ address: 'a@example.com' }], text: loop(12), render: { params } }, { source: 'test' }, {}, {}), {
            statusCode: 422
        });
        assert.ok(Date.now() - start < 3000, `${Date.now() - start} ms`);

        start = Date.now();
        const entry = { to: { address: 'a@example.com' }, params };
        const { mailMerge } = await merge(client, { text: loop(12), mailMerge: Array(8).fill(entry) });
        assert.ok(mailMerge.every(result => !result.success));
        assert.ok(Date.now() - start < 3000, `${Date.now() - start} ms for eight entries`);
        assert.equal(queued.length, 0);
    });

    await t.test('one that renders to a huge text is refused', async () => {
        reset();
        const { client } = createClient();
        const data = { to: [{ address: 'a@example.com' }], html: '{{{params.x}}}'.repeat(100), render: { params: { x: 'y'.repeat(100000) } } };
        await assert.rejects(client.queueMessageEntry(data, { source: 'test' }, {}, {}), { statusCode: 422, code: 'TemplateTooLarge' });
    });

    await t.test('a large merge with an ordinary template goes through', async () => {
        reset();
        const { client, queued } = createClient();
        const mailMerge = Array.from({ length: 200 }, (_, i) => ({ to: { address: `r${i}@example.com` }, params: { name: `N${i}` } }));
        await merge(client, { subject: 'Hi {{params.name}}', html: `<p>{{params.name}}</p>${'<p>text</p>'.repeat(2000)}`, mailMerge });
        assert.equal(queued.length, 200);
        assert.equal(queued[199].subject.startsWith('Hi N'), true);
    });

    await t.test('a merge dry run keeps no copy of the messages', async () => {
        reset();
        const { client } = createClient();
        const kept = [];
        const entry = client.queueMessageEntry;
        client.queueMessageEntry = async function (...args) {
            const value = await entry.apply(this, args);
            assert.ok(value.preview, 'an entry has a preview');
            kept.push(value);
            return value;
        };
        const mailMerge = ['a', 'b'].map(name => ({ to: { address: `${name}@example.com` } }));
        const res = await merge(client, { text: 'x', dryRun: true, mailMerge });
        assert.equal(res.mailMerge.length, 2);
        assert.deepEqual(
            kept.map(value => 'preview' in value),
            [false, false]
        );
    });
});

test('attachments carried over by reference have a total size limit', async () => {
    const { MAX_REFERENCED_CONTENT_SIZE } = require('../lib/consts');
    reset();
    const big = Buffer.alloc(Math.floor(MAX_REFERENCED_CONTENT_SIZE / 2) + 1);
    const { client, downloads, run } = createClient({ attachments: { BIG: big, SMALL: Buffer.from('x') } });
    const limits = [];
    const { getAttachmentContent } = client;
    client.getAttachmentContent = (id, options) => {
        limits.push(options.maxBytes);
        return getAttachmentContent(id);
    };
    const refs = (...ids) => ({ to: [{ address: 'a@example.com' }], text: 'x', attachments: ids.map(reference => ({ reference })) });
    await assert.rejects(run(refs('BIG', 'BIG', 'BIG', 'BIG')), { statusCode: 400, code: 'ReferencedContentTooLarge' });
    assert.equal(downloads.length, 2, 'nothing is downloaded past the limit');
    assert.deepEqual(limits, [MAX_REFERENCED_CONTENT_SIZE + 1, MAX_REFERENCED_CONTENT_SIZE - big.length + 1]);

    downloads.length = 0;
    await run(refs('SMALL', 'SMALL'));
    assert.equal(downloads.length, 2);
});

test('useStructuredFormat reaches the entry the delivery reads', async () => {
    const msgpack = require('../lib/msgpack');
    const outbox = require('../lib/outbox');
    const { enqueue } = outbox;
    const stored = [];
    outbox.enqueue = async ({ content }) => stored.push(msgpack.decode(content)) && { id: '1', updateProgress: async () => {} };
    try {
        for (const useStructuredFormat of [true, undefined]) {
            const client = Object.assign(Object.create(BaseClient.prototype), { account: 'acc1', logger: noopLogger });
            await client.pushMessageToQueue({ data: {}, meta: { useStructuredFormat }, raw: Buffer.from('x'), envelope: {}, messageId: '<m@x>' });
        }
        assert.deepEqual(
            stored.map(entry => entry.useStructuredFormat),
            [true, false]
        );
    } finally {
        outbox.enqueue = enqueue;
    }
});
