'use strict';

// The short listing form and the conversation read built on the search.

const test = require('node:test');
const assert = require('node:assert').strict;
const Boom = require('@hapi/boom');

const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const exitWhenStandalone = require('./helpers/exit-standalone');
const { compactMessage, presentListing, agentListing, MAX_AGENT_RECIPIENTS } = require('../lib/message-compact');
const { Account } = require('../lib/account');

registerRedisTeardown(redis);
exitWhenStandalone();

const FULL_ENTRY = {
    id: 'AAAAAQAAAeE',
    uid: 481,
    emailId: '1743',
    threadId: '1694',
    path: 'INBOX',
    date: '2026-11-30T10:00:00.000Z',
    size: 18213,
    subject: 'Quarterly numbers',
    from: { name: 'Ann', address: 'ann@example.com' },
    replyTo: [{ address: 'noreply@example.com' }],
    to: Array.from({ length: 8 }, (v, i) => ({ address: `r${i}@example.com` })),
    cc: [{ address: 'cc@example.com' }],
    messageId: '<x@example.com>',
    inReplyTo: '<y@example.com>',
    flags: ['\\Seen'],
    labels: ['\\Important'],
    unseen: false,
    flagged: true,
    answered: false,
    draft: false,
    attachments: [{ id: 'att1', filename: 'q3.pdf', contentType: 'application/pdf', encodedSize: 1000, embedded: false, inline: false }],
    text: { id: 'txt1', encodedSize: { plain: 10, html: 20 } },
    preview: 'Revenue grew 12 percent'
};

test('message listings', async t => {
    await t.test('a compact entry keeps what identifies and describes it, and drops the rest', () => {
        const compact = compactMessage(FULL_ENTRY);
        assert.deepEqual(Object.keys(compact).sort(), [
            'answered',
            'cc',
            'date',
            'draft',
            'emailId',
            'flagged',
            'flags',
            'from',
            'hasAttachments',
            'id',
            'labels',
            'path',
            'preview',
            'subject',
            'threadId',
            'to',
            'unseen'
        ]);
        assert.equal(compact.to.length, 8);
        assert.equal(compact.hasAttachments, true);
    });

    await t.test('absent fields stay absent and empty lists are left out', () => {
        assert.deepEqual(compactMessage({ id: 'a', to: [], attachments: [] }), { id: 'a', hasAttachments: false });
    });

    await t.test('hasAttachments leaves out the images the text shows and what is not known', () => {
        const flag = entry => presentListing({ messages: [entry] }).messages[0].hasAttachments;
        assert.equal(flag({ id: 'a' }), false);
        assert.equal(flag({ id: 'a', attachments: [{ id: 'b', embedded: true }] }), false);
        assert.equal(
            flag({
                id: 'a',
                attachments: [
                    { id: 'b', embedded: true },
                    { id: 'c', inline: true }
                ]
            }),
            true
        );
        // what the worker says goes first
        assert.equal(flag({ id: 'a', hasAttachments: true }), true);
        for (const unknown of [
            { id: 'a', hasAttachments: null },
            { uid: 1, status: 'failed', error: 'Failed to process message entry' }
        ]) {
            for (const compact of [true, false]) {
                assert.ok(!('hasAttachments' in presentListing({ messages: [unknown] }, compact).messages[0]));
            }
        }
    });

    await t.test('a listing keeps its paging, and whole entries gain only the flag', () => {
        const listing = { total: 1, page: 0, pages: 1, nextPageCursor: null, messages: [FULL_ENTRY] };
        const compact = presentListing(listing, true);
        assert.equal(compact.total, 1);
        assert.equal(compact.nextPageCursor, null);
        assert.ok(!('attachments' in compact.messages[0]));

        assert.deepEqual(presentListing(listing).messages[0], Object.assign({ hasAttachments: true }, FULL_ENTRY));
        assert.ok(!('hasAttachments' in FULL_ENTRY), 'the source entry is not changed');
        assert.equal(presentListing(false, true), false);
    });

    await t.test('an agent gets the first recipients and no raw flags', () => {
        const source = presentListing({ total: 1, messages: [FULL_ENTRY] }, true);
        const [entry] = agentListing(source).messages;
        assert.equal(entry.to.length, MAX_AGENT_RECIPIENTS);
        assert.equal(entry.cc.length, 1);
        assert.ok(!('flags' in entry));
        assert.equal(entry.hasAttachments, true);
        assert.equal(source.messages[0].to.length, 8, 'the source listing is not changed');
    });
});

test('reading a conversation', async t => {
    // An Account whose search answers from a table of folders, recording which were asked
    const accountWith = folders => {
        const account = Object.create(Account.prototype);
        account.searched = [];
        account.searchMessages = async query => {
            account.searched.push(query.path);
            assert.deepEqual(query.search, { threadId: 'T1' });
            const folder = folders[query.path];
            if (folder instanceof Error) {
                throw folder;
            }
            return { messages: folder || [] };
        };
        return account;
    };

    // As the IMAP client throws it through the worker
    const noAllMail = () => Object.assign(new Error('no All Mail'), { code: 'AllMailNotAvailable', statusCode: 404 });

    await t.test('the whole account is searched and the messages come back oldest first', async () => {
        const account = accountWith({
            '\\All': [
                { id: 'b', emailId: '2', date: '2026-11-02T00:00:00Z' },
                { id: 'a', emailId: '1', date: '2026-11-01T00:00:00Z' }
            ]
        });
        const thread = await account.getThread('T1');
        assert.deepEqual(account.searched, ['\\All']);
        assert.deepEqual(
            thread.messages.map(message => message.id),
            ['a', 'b']
        );
        assert.equal(thread.total, 2);
        assert.equal(thread.threadId, 'T1');
    });

    await t.test('an IMAP account without All Mail is searched in Inbox and Sent, without duplicates', async () => {
        const account = accountWith({
            '\\All': noAllMail(),
            '\\Inbox': [{ id: '1', messageId: '<a@x>', path: 'INBOX', date: '2026-11-01T00:00:00Z' }],
            '\\Sent': [
                { id: '5', messageId: '<b@x>', path: 'Sent', date: '2026-11-02T00:00:00Z' },
                { id: '9', messageId: '<a@x>', path: 'Sent', date: '2026-11-01T00:00:00Z' }
            ]
        });
        const thread = await account.getThread('T1');
        assert.deepEqual(account.searched, ['\\All', '\\Inbox', '\\Sent']);
        assert.deepEqual(
            thread.messages.map(message => message.messageId),
            ['<a@x>', '<b@x>']
        );
    });

    await t.test('a named folder is the only one searched, and other failures are not swallowed', async () => {
        const account = accountWith({ Archive: [{ id: 'x', date: '2026-11-01T00:00:00Z' }] });
        assert.equal((await account.getThread('T1', { path: 'Archive' })).total, 1);
        assert.deepEqual(account.searched, ['Archive']);

        await assert.rejects(accountWith({ '\\All': Boom.badImplementation('boom') }).getThread('T1'), /boom/);
    });

    await t.test('the limit caps the result', async () => {
        const many = Array.from({ length: 10 }, (v, i) => ({ id: String(i), emailId: String(i), date: new Date(2026, 0, i + 1).toISOString() }));
        const thread = await accountWith({ '\\All': many }).getThread('T1', { limit: 3 });
        assert.equal(thread.messages.length, 3);
        assert.equal(thread.messages[0].id, '0');
    });
});
