'use strict';

// The code-free filter as a replacement for webhook route scripts. Every filter and map script
// the documentation shows (docs: webhooks/webhook-routing) runs through the real SubScript
// runtime beside its code-free equivalent, over the example payloads of every event type and a
// set of mutations of them, and the two must decide (and, for maps, render) the same way. The
// differences that are deliberate are spelled out where they are tested.

const test = require('node:test');
const assert = require('node:assert').strict;

const { SubScript } = require('../lib/sub-script');
const { compileFilter, filterSchema } = require('../lib/webhook-filter');
const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const examples = require('../lib/payload-examples-webhooks.json');

registerRedisTeardown(redis);

// The corpus: each example payload as shipped, then messageNew in the shapes routing cares about
function corpus() {
    // an event about the instance carries no account, and the documented scripts read it as a string
    const payloads = examples.map(entry => entry.content).filter(content => content.account);
    const base = examples.find(entry => entry.key === 'messageNew').content;

    const senders = ['boss@important-domain.com', 'Boss@Important-Domain.com', 'boss@important-domain.com.evil.test', 'friend@example.org'];
    const subjects = ['URGENT: server down', 'critical disk alert', 'Weekly digest', '', null];
    const accounts = ['acme-corp', 'customer-a-17', 'customer-b-17', 'testaccount'];
    const folders = [
        { path: 'INBOX', specialUse: '\\Inbox', labels: undefined },
        // Gmail lists from All Mail and reports the Inbox through a label
        { path: '[Gmail]/All Mail', specialUse: '\\All', labels: ['\\Inbox', '\\Important'] },
        { path: '[Gmail]/All Mail', specialUse: '\\All', labels: ['\\Sent'] },
        { path: 'Archive', specialUse: null, labels: undefined }
    ];

    for (const sender of senders) {
        for (const subject of subjects) {
            for (const account of accounts) {
                for (const folder of folders) {
                    const payload = structuredClone(base);
                    payload.account = account;
                    payload.path = folder.path;
                    payload.specialUse = folder.specialUse;
                    payload.data.path = folder.path;
                    payload.data.specialUse = folder.specialUse;
                    payload.data.from = { name: sender.startsWith('friend') ? '' : 'The Boss', address: sender };
                    if (subject === null) {
                        delete payload.data.subject;
                    } else {
                        payload.data.subject = subject;
                    }
                    if (folder.labels) {
                        payload.data.labels = folder.labels;
                    } else {
                        delete payload.data.labels;
                    }
                    delete payload.data.messageSpecialUse;
                    payloads.push(payload);
                }
            }
        }
    }
    return payloads;
}

// Filter scripts from the documentation, each with its code-free equivalent
const FILTERS = [
    {
        name: 'one account',
        script: "if (payload.account === 'acme-corp') { return true; }",
        filter: { events: ['*'], accounts: ['acme-corp'] }
    },
    {
        name: 'one event type',
        script: "if (payload.event === 'messageBounce') { return true; }",
        filter: { events: ['messageBounce'] }
    },
    {
        name: 'bounces and complaints',
        script: "if (payload.event === 'messageBounce' || payload.event === 'messageComplaint') { return true; }",
        filter: { events: ['messageBounce', 'messageComplaint'] }
    },
    {
        name: 'new mail in the Inbox, Gmail labels included',
        script: "const isInbox = payload.path === 'INBOX' || payload.data?.labels?.includes('\\\\Inbox');\nif (payload.event === 'messageNew' && isInbox) { return true; }",
        filter: { events: ['messageNew'], paths: ['INBOX', '\\Inbox'] }
    },
    {
        name: 'sender domain (the script compares case, so the filter does too)',
        script: "if (payload.event === 'messageNew' && payload.data?.from?.address?.endsWith('@important-domain.com')) { return true; }",
        filter: { events: ['messageNew'], conditions: [{ field: 'data.from.address', op: 'endsWith', values: ['@important-domain.com'], caseSensitive: true }] }
    },
    {
        name: 'subject keywords, any case',
        script: "if (payload.event === 'messageNew' && /urgent|critical/i.test(payload.data?.subject || '')) { return true; }",
        filter: { events: ['messageNew'], conditions: [{ field: 'data.subject', op: 'contains', values: ['urgent', 'critical'] }] }
    },
    {
        name: 'account prefix for a tenant',
        script: "if (payload.account.startsWith('customer-a-')) { return true; }",
        filter: { events: ['*'], conditions: [{ field: 'account', op: 'startsWith', values: ['customer-a-'], caseSensitive: true }] }
    },
    {
        name: 'everything combined',
        script: [
            "const isInbox = payload.path === 'INBOX' || payload.data?.labels?.includes('\\\\Inbox');",
            "if (payload.event !== 'messageNew' || !isInbox) return false;",
            "if (!payload.account.startsWith('customer-a-')) return false;",
            "if (!(payload.data?.from?.address || '').toLowerCase().endsWith('@important-domain.com')) return false;",
            "return /urgent|critical/i.test(payload.data?.subject || '');"
        ].join('\n'),
        filter: {
            events: ['messageNew'],
            paths: ['INBOX', '\\Inbox'],
            conditions: [
                { field: 'account', op: 'startsWith', values: ['customer-a-'], caseSensitive: true },
                { field: 'data.from.address', op: 'endsWith', values: ['@important-domain.com'] },
                { field: 'data.subject', op: 'contains', values: ['urgent', 'critical'] }
            ]
        }
    }
];

// Map scripts from the documentation, each with its code-free equivalent
const MAPS = [
    {
        name: 'flat object for a custom API',
        script: 'return { event: payload.event, account: payload.account, messageId: payload.data?.id, from: payload.data?.from?.address, subject: payload.data?.subject, receivedAt: payload.date };',
        template: {
            event: '{{event}}',
            account: '{{account}}',
            messageId: '{{data.id}}',
            from: '{{data.from.address}}',
            subject: '{{data.subject}}',
            receivedAt: '{{date}}'
        }
    },
    {
        name: 'Slack text',
        script: 'return { text: `New email from ${payload.data?.from?.address}`, blocks: [{ type: "section", text: { type: "mrkdwn", text: `*Subject:* ${payload.data?.subject}` } }] };',
        template: {
            text: 'New email from {{data.from.address}}',
            blocks: [{ type: 'section', text: { type: 'mrkdwn', text: '*Subject:* {{data.subject}}' } }]
        }
    },
    {
        name: 'Discord with a name or address',
        script: 'return { content: `New email from ${payload.data?.from?.name || payload.data?.from?.address}`, embeds: [{ title: payload.data?.subject }] };',
        template: {
            content: 'New email from {{data.from.name|data.from.address}}',
            embeds: [{ title: '{{data.subject}}' }]
        }
    }
];

// The body a receiver gets: what JSON serialization of the result leaves
const delivered = value => JSON.parse(JSON.stringify(value === undefined ? null : value));

// A missing field: a script yields undefined, which JSON drops, or the text "undefined" inside a
// template literal; a template yields null, or nothing inside text. Both mean "no value"; the
// template's form is the one a receiver can rely on, so the comparison treats them as the same
function withoutMissing(value) {
    if (Array.isArray(value)) {
        return value.map(withoutMissing);
    }
    if (value && typeof value === 'object') {
        return Object.fromEntries(
            Object.entries(value)
                .filter(([, entry]) => entry !== null && entry !== undefined)
                .map(([key, entry]) => [key, withoutMissing(entry)])
        );
    }
    if (typeof value === 'string') {
        return value.replace(/undefined/g, '');
    }
    return value;
}

test('code-free filter parity with the documented scripts', async t => {
    const payloads = corpus();

    await t.test('the corpus covers every example event and both sides of every filter', () => {
        assert.ok(payloads.length > 300, `${payloads.length} payloads`);
        for (const entry of FILTERS) {
            const { matches } = compileFilter(entry.filter);
            const selected = payloads.filter(matches).length;
            assert.ok(selected > 0 && selected < payloads.length, `${entry.name} selects some payloads and skips others (${selected})`);
        }
    });

    for (const entry of FILTERS) {
        await t.test(`filter: ${entry.name}`, async () => {
            assert.ok(!filterSchema.validate(entry.filter).error, 'the equivalent is a valid stored filter');
            const script = SubScript.create(`parity:${entry.name}`, entry.script);
            const { matches } = compileFilter(entry.filter);
            for (const payload of payloads) {
                const expected = !!(await script.exec(payload));
                assert.equal(
                    matches(payload),
                    expected,
                    `${entry.name}: ${JSON.stringify({ event: payload.event, account: payload.account, path: payload.path, labels: payload.data && payload.data.labels, from: payload.data && payload.data.from, subject: payload.data && payload.data.subject })}`
                );
            }
        });
    }

    for (const entry of MAPS) {
        await t.test(`map: ${entry.name}`, async () => {
            const filter = { events: ['*'], template: entry.template };
            assert.ok(!filterSchema.validate(filter).error, 'the equivalent is a valid stored filter');
            const script = SubScript.create(`parity-map:${entry.name}`, entry.script);
            const { project } = compileFilter(filter);
            for (const payload of payloads) {
                const expected = withoutMissing(delivered(await script.exec(payload)));
                const actual = withoutMissing(delivered(project(payload)));
                assert.deepEqual(actual, expected, `${entry.name} for ${payload.event}`);
            }
        });
    }

    await t.test('a missing field renders as null or nothing, never as the text "undefined"', async () => {
        const payload = { event: 'messageNew', account: 'a', data: {} };
        const script = SubScript.create('parity:missing', MAPS[1].script);
        assert.equal((await script.exec(payload)).text, 'New email from undefined', 'what the script sends');
        assert.equal(compileFilter({ events: ['*'], template: MAPS[1].template }).project(payload).text, 'New email from ', 'what the template sends');
    });
});
