'use strict';

// The code-free webhook route filter (lib/webhook-filter.js): a pure module, no Redis

const test = require('node:test');
const assert = require('node:assert').strict;

const {
    filterSchema,
    normalizeFilter,
    compileFilter,
    compileCondition,
    templateProblem,
    truncateText,
    hasScripts,
    FIELD_PATH,
    CONDITION_OPS
} = require('../lib/webhook-filter');

const messageNew = (overrides = {}) =>
    Object.assign(
        {
            serviceUrl: 'https://ee.example.com',
            account: 'acc1',
            date: '2026-12-02T10:00:00.000Z',
            path: 'INBOX',
            specialUse: '\\Inbox',
            event: 'messageNew',
            data: {
                id: 'AAAA',
                path: 'INBOX',
                subject: 'Quarterly report',
                from: { name: 'Ana', address: 'ana@example.com' },
                text: { id: 'T1', plain: 'Hello', html: '<p>Hello</p>' },
                labels: ['\\Inbox'],
                messageSpecialUse: '\\Inbox'
            },
            _route: { id: 'r1' }
        },
        overrides
    );

test('webhook route filter', async t => {
    await t.test('events: listed names match, others do not, "*" matches all', () => {
        const { matches } = compileFilter({ events: ['messageNew', 'messageBounce'] });
        assert.equal(matches(messageNew()), true);
        assert.equal(matches(messageNew({ event: 'messageBounce' })), true);
        assert.equal(matches(messageNew({ event: 'messageDeleted' })), false);
        assert.equal(compileFilter({ events: ['*'] }).matches(messageNew({ event: 'anything' })), true);
    });

    await t.test('an empty or missing event list matches nothing', () => {
        assert.equal(compileFilter({ events: [] }).matches(messageNew()), false);
        assert.equal(compileFilter(null).matches(messageNew()), false);
        assert.equal(compileFilter({ events: ['*'] }).matches(null), false);
    });

    await t.test('accounts narrow the events', () => {
        const { matches } = compileFilter({ events: ['*'], accounts: ['acc1', 'acc2'] });
        assert.equal(matches(messageNew()), true);
        assert.equal(matches(messageNew({ account: 'acc3' })), false);
        assert.equal(matches(messageNew({ account: undefined })), false);
    });

    await t.test('paths match the INBOX in any case, and other folders exactly', () => {
        const { matches } = compileFilter({ events: ['*'], paths: ['inbox', 'Archive/2026'] });
        assert.equal(matches(messageNew()), true);
        assert.equal(matches(messageNew({ path: 'Archive/2026', data: { path: 'Archive/2026' } })), true);
        assert.equal(matches(messageNew({ path: 'archive/2026', data: { path: 'archive/2026' } })), false);
        assert.equal(matches(messageNew({ path: 'Sent', specialUse: '\\Sent', data: { path: 'Sent' } })), false);
    });

    await t.test('a special-use entry matches the folder flag, the message flag or a Gmail label', () => {
        const { matches } = compileFilter({ events: ['*'], paths: ['\\Inbox'] });
        assert.equal(matches(messageNew()), true);
        // Gmail lists from All Mail, the label says Inbox
        assert.equal(matches(messageNew({ path: '[Gmail]/All Mail', specialUse: '\\All', data: { labels: ['\\Inbox'] } })), true);
        assert.equal(matches(messageNew({ path: '[Gmail]/All Mail', specialUse: '\\All', data: { labels: ['\\Sent'] } })), false);
        assert.equal(matches(messageNew({ path: 'X', specialUse: null, data: { messageSpecialUse: '\\Inbox' } })), true);
    });

    await t.test('an event with no folder never matches a route that lists paths', () => {
        const { matches } = compileFilter({ events: ['*'], paths: ['INBOX'] });
        assert.equal(matches({ account: 'acc1', event: 'accountAdded', data: {} }), false);
    });

    await t.test('no fields: no projection, the whole payload goes', () => {
        assert.equal(compileFilter({ events: ['*'] }).project, null);
    });

    await t.test('fields: only the listed paths, event always, missing ones left out', () => {
        const { project } = compileFilter({
            events: ['*'],
            fields: ['account', 'data.subject', 'data.from.address', 'data.text.plain', 'data.nope', 'missing']
        });
        assert.deepEqual(project(messageNew()), {
            event: 'messageNew',
            account: 'acc1',
            data: { subject: 'Quarterly report', from: { address: 'ana@example.com' }, text: { plain: 'Hello' } }
        });
    });

    await t.test('a projection copies values, so the source payload is not shared', () => {
        const payload = messageNew();
        const result = compileFilter({ events: ['*'], fields: ['data.from'] }).project(payload);
        result.data.from.address = 'changed';
        assert.equal(payload.data.from.address, 'ana@example.com');
    });

    await t.test('a projection never reads inherited properties', () => {
        const { project } = compileFilter({ events: ['*'], fields: ['constructor', 'data.constructor', 'toString'] });
        assert.deepEqual(project(messageNew()), { event: 'messageNew' });
        // a stored field path that is not one is skipped at run time too
        assert.deepEqual(compileFilter({ events: ['*'], fields: ['__proto__.polluted', 'data..x'] }).project(messageNew()), { event: 'messageNew' });
        assert.equal({}.polluted, undefined);
    });

    await t.test('field paths: top-level names and data paths up to three keys', () => {
        // `data` on its own is a top-level name: the whole data object
        for (const ok of ['account', 'event', 'data', 'data.id', 'data.text.plain', 'data.a.b.c']) {
            assert.ok(FIELD_PATH.test(ok), ok);
        }
        // a data key may hold a hyphen, as header names do (data.headers.x-mailer)
        assert.ok(FIELD_PATH.test('data.headers.x-mailer'));
        for (const bad of ['', 'data.', 'data.a.b.c.d', 'other.x', '__proto__', '1abc', 'a-b', 'data.__proto__', 'data.$x', 'data.-x', 'data..x']) {
            assert.ok(!FIELD_PATH.test(bad), bad);
        }
    });

    await t.test('schema: events required, limits on every list, unknown keys refused', () => {
        assert.ok(filterSchema.validate({}).error);
        assert.ok(filterSchema.validate({ events: [] }).error);
        assert.ok(!filterSchema.validate({ events: ['messageNew'] }).error);
        assert.ok(filterSchema.validate({ events: ['messageNew'], regex: '.*' }).error);
        assert.ok(filterSchema.validate({ events: new Array(65).fill(0).map((x, i) => `e${i}`) }).error);
        assert.ok(filterSchema.validate({ events: ['a'], accounts: new Array(101).fill(0).map((x, i) => `a${i}`) }).error);
        assert.ok(filterSchema.validate({ events: ['a'], fields: ['data.a.b.c.d'] }).error);
        assert.ok(filterSchema.validate({ events: ['a', 'a'] }).error, 'duplicates are refused');
    });

    await t.test('normalize: "*" swallows the other events, empty lists are dropped', () => {
        assert.deepEqual(normalizeFilter({ events: ['messageNew', '*'], accounts: [], paths: ['INBOX'] }), { events: ['*'], paths: ['INBOX'] });
    });

    await t.test('hasScripts: a non-blank fn or map', () => {
        assert.equal(hasScripts({ fn: 'return true;' }), true);
        assert.equal(hasScripts({ map: 'return payload;' }), true);
        assert.equal(hasScripts({ fn: '  ', map: null }), false);
        assert.equal(hasScripts({ filter: { events: ['*'] } }), false);
        assert.equal(hasScripts(null), false);
    });

    await t.test('schema: conditions and template', () => {
        const ok = (filter, why) => assert.ok(!filterSchema.validate(filter).error, why);
        const bad = (filter, why) => assert.ok(filterSchema.validate(filter).error, why);
        ok({ events: ['*'], conditions: [{ field: 'data.subject', op: 'contains', values: ['x'] }] });
        ok({ events: ['*'], conditions: [{ field: 'data.subject', op: 'contains', values: 'x' }] }, 'a single value is a list of one');
        ok({ events: ['*'], conditions: [{ field: 'data.cc', op: 'notExists' }] });
        bad({ events: ['*'], conditions: [{ field: 'data.cc', op: 'exists', values: ['x'] }] }, 'exists takes no values');
        bad({ events: ['*'], conditions: [{ field: 'data.subject', op: 'contains' }] }, 'contains needs values');
        bad({ events: ['*'], conditions: [{ field: 'data.subject', op: 'contains', values: [''] }] }, 'an empty value');
        bad({ events: ['*'], conditions: [{ field: 'data.subject', op: 'matches', values: ['.*'] }] }, 'no regular expressions');
        bad({ events: ['*'], conditions: [{ field: 'data subject', op: 'exists' }] }, 'not a field path');
        bad({ events: ['*'], conditions: [{ field: 'data.subject', op: 'exists', extra: 1 }] }, 'unknown keys');
        bad({ events: ['*'], conditions: new Array(21).fill({ field: 'data.subject', op: 'exists' }) }, 'at most 20 conditions');
        bad(
            { events: ['*'], conditions: [{ field: 'data.subject', op: 'equals', values: new Array(51).fill(0).map((x, i) => `v${i}`) }] },
            'at most 50 values'
        );
        ok({ events: ['*'], template: { text: '{{data.subject|data.from.address|"none"}}' } });
        bad({ events: ['*'], fields: ['account'], template: { a: 1 } }, 'fields and template are exclusive');
        bad({ events: ['*'], template: { a: '{{data.subject|"x"|account}}' } }, 'a quoted default must come last');
        bad({ events: ['*'], template: { a: '{{payload.subject}}' } }, 'a placeholder must name a field path');
        bad({ events: ['*'], template: JSON.parse('{"__proto__": {"polluted": 1}}') }, '__proto__ keys');
        bad({ events: ['*'], template: { a: 'x'.repeat(17 * 1024) } }, 'size limit');
        let deep = 'x';
        for (let i = 0; i < 9; i++) {
            deep = { d: deep };
        }
        bad({ events: ['*'], template: deep }, 'depth limit');
        bad({ events: ['*'], template: { a: new Array(201).fill('{{account}}').join(' ') } }, 'placeholder limit');
        bad({ events: ['*'], template: ['not', 'an', 'object'] }, 'the template is an object');
        assert.equal(templateProblem({ text: 'Hello {{data.subject}}' }), null);
    });

    // Every operator against a payload it holds for, then the smallest changes that must flip it.
    // A mutation that leaves the result unchanged would mean the operator does not look at what it
    // claims to look at
    const MATRIX = [
        {
            condition: { field: 'data.subject', op: 'equals', values: ['quarterly report'] },
            flips: [
                ['one letter more', p => (p.data.subject = 'Quarterly reports')],
                ['one letter less', p => (p.data.subject = 'Quarterly repor')],
                ['field missing', p => delete p.data.subject],
                ['field null', p => (p.data.subject = null)],
                ['field is an object', p => (p.data.subject = { text: 'Quarterly report' })]
            ],
            holds: [['other letter case', p => (p.data.subject = 'QUARTERLY REPORT')]]
        },
        {
            condition: { field: 'data.subject', op: 'equals', values: ['Quarterly report'], caseSensitive: true },
            flips: [['other letter case', p => (p.data.subject = 'quarterly report')]],
            holds: []
        },
        {
            condition: { field: 'data.subject', op: 'notEquals', values: ['Invoice'] },
            flips: [
                ['equal', p => (p.data.subject = 'Invoice')],
                ['equal in other case', p => (p.data.subject = 'INVOICE')]
            ],
            holds: [
                ['field missing', p => delete p.data.subject],
                ['longer', p => (p.data.subject = 'Invoice 2')]
            ]
        },
        {
            condition: { field: 'data.subject', op: 'contains', values: ['urgent', 'critical'] },
            base: p => (p.data.subject = 'Re: URGENT server down'),
            flips: [
                ['word gone', p => (p.data.subject = 'Re: server down')],
                ['word broken', p => (p.data.subject = 'Re: urg ent server down')],
                ['field missing', p => delete p.data.subject]
            ],
            holds: [
                ['second value', p => (p.data.subject = 'critical: disk')],
                ['inside a word', p => (p.data.subject = 'nonurgently')]
            ]
        },
        {
            condition: { field: 'data.subject', op: 'notContains', values: ['unsubscribe'] },
            flips: [['contains it', p => (p.data.subject = 'Click to Unsubscribe')]],
            holds: [['field missing', p => delete p.data.subject]]
        },
        {
            condition: { field: 'data.from.address', op: 'endsWith', values: ['@example.com'] },
            flips: [
                ['subdomain lookalike', p => (p.data.from.address = 'ana@example.com.evil.test')],
                ['other domain', p => (p.data.from.address = 'ana@example.org')],
                ['from missing', p => delete p.data.from],
                ['address missing', p => delete p.data.from.address]
            ],
            holds: [['other case', p => (p.data.from.address = 'ANA@EXAMPLE.COM')]]
        },
        {
            condition: { field: 'account', op: 'startsWith', values: ['customer-a-'] },
            base: p => (p.account = 'customer-a-17'),
            flips: [
                ['other prefix', p => (p.account = 'customer-b-17')],
                ['prefix inside', p => (p.account = 'x-customer-a-17')]
            ],
            holds: [['prefix only', p => (p.account = 'customer-a-')]]
        },
        {
            condition: { field: 'data.to.address', op: 'equals', values: ['b@example.com'] },
            base: p => (p.data.to = [{ address: 'a@example.com' }, { name: 'B', address: 'b@example.com' }]),
            flips: [
                ['recipient gone', p => p.data.to.pop()],
                ['empty list', p => (p.data.to = [])],
                ['to missing', p => delete p.data.to]
            ],
            holds: [['recipient first', p => p.data.to.reverse()]]
        },
        {
            condition: { field: 'data.labels', op: 'equals', values: ['\\Important'] },
            base: p => (p.data.labels = ['\\Inbox', '\\Important']),
            flips: [['label gone', p => (p.data.labels = ['\\Inbox'])]],
            holds: []
        },
        {
            condition: { field: 'data.attachments', op: 'exists' },
            base: p => (p.data.attachments = [{ filename: 'a.pdf' }]),
            flips: [
                ['empty list', p => (p.data.attachments = [])],
                ['missing', p => delete p.data.attachments],
                ['null', p => (p.data.attachments = null)]
            ],
            holds: []
        },
        {
            condition: { field: 'data.inReplyTo', op: 'notExists' },
            flips: [['set', p => (p.data.inReplyTo = '<x@example.com>')]],
            holds: [['empty string', p => (p.data.inReplyTo = '')]]
        },
        {
            condition: { field: 'data.attachments.contentType', op: 'startsWith', values: ['application/pdf'] },
            base: p => (p.data.attachments = [{ contentType: 'image/png' }, { contentType: 'application/pdf' }]),
            flips: [['pdf gone', p => p.data.attachments.pop()]],
            holds: []
        },
        {
            condition: { field: 'data.headers.x-mailer', op: 'contains', values: ['outlook'] },
            base: p => (p.data.headers = { 'x-mailer': ['Microsoft Outlook 16.0'] }),
            flips: [
                ['other mailer', p => (p.data.headers['x-mailer'] = ['Thunderbird'])],
                ['headers missing', p => delete p.data.headers]
            ],
            holds: []
        },
        {
            condition: { field: 'data.unseen', op: 'equals', values: ['true'] },
            base: p => (p.data.unseen = true),
            flips: [['seen', p => (p.data.unseen = false)]],
            holds: []
        },
        {
            condition: { field: 'data.size', op: 'equals', values: ['2048'] },
            base: p => (p.data.size = 2048),
            flips: [['other size', p => (p.data.size = 2049)]],
            holds: []
        }
    ];

    await t.test('condition mutation matrix: every operator flips on the smallest change', () => {
        const covered = new Set();
        for (const entry of MATRIX) {
            covered.add(entry.condition.op);
            const holds = compileCondition(entry.condition);
            const base = messageNew();
            base.data = structuredClone(base.data);
            if (entry.base) {
                entry.base(base);
            }
            const label = JSON.stringify(entry.condition);
            assert.equal(holds(base), true, `${label} holds for its base payload`);
            for (const [name, mutate] of entry.flips) {
                const payload = structuredClone(base);
                mutate(payload);
                assert.equal(holds(payload), false, `${label}: ${name} flips it`);
            }
            for (const [name, mutate] of entry.holds) {
                const payload = structuredClone(base);
                mutate(payload);
                assert.equal(holds(payload), true, `${label}: ${name} keeps it`);
            }
            // the same condition inside a filter decides the same way
            assert.equal(compileFilter({ events: ['messageNew'], conditions: [entry.condition] }).matches(base), true, label);
        }
        assert.deepEqual([...covered].sort(), [...CONDITION_OPS].sort(), 'the matrix covers every operator');
    });

    await t.test('conditions: all must hold, any value matches, and the other lists still apply', () => {
        const filter = {
            events: ['messageNew'],
            paths: ['\\Inbox'],
            conditions: [
                { field: 'data.from.address', op: 'endsWith', values: ['@example.com'] },
                { field: 'data.subject', op: 'contains', values: ['report', 'invoice'] }
            ]
        };
        const { matches } = compileFilter(filter);
        assert.equal(matches(messageNew()), true);
        assert.equal(matches(messageNew({ data: { ...messageNew().data, subject: 'Lunch' } })), false, 'the second condition fails');
        assert.equal(matches(messageNew({ data: { ...messageNew().data, from: { address: 'x@other.test' } } })), false, 'the first fails');
        assert.equal(matches(messageNew({ event: 'messageDeleted' })), false, 'the event list still applies');
        assert.equal(
            matches(messageNew({ path: 'Archive', specialUse: null, data: { ...messageNew().data, path: 'Archive', labels: [], messageSpecialUse: null } })),
            false,
            'the folder list still applies'
        );
    });

    await t.test('conditions never read inherited properties, and an unknown operator never matches', () => {
        assert.equal(compileCondition({ field: 'data.constructor', op: 'exists' })(messageNew()), false);
        assert.equal(compileCondition({ field: 'toString', op: 'exists' })(messageNew()), false);
        assert.equal(compileCondition({ field: 'data.subject', op: 'matches', values: ['.*'] })(messageNew()), false);
        assert.equal(compileCondition({ field: '__proto__', op: 'notExists' })(messageNew()), true);
    });

    await t.test('template: placeholders, fallbacks, types and text formatting', () => {
        const payload = messageNew();
        payload.data.to = [{ address: 'a@example.com' }, { name: 'Bo', address: 'b@example.com' }];
        payload.data.size = 2048;
        const { project } = compileFilter({
            events: ['*'],
            template: {
                text: 'From {{data.from}} to {{data.to}}: {{data.subject}}',
                subject: '{{data.subject}}',
                size: '{{data.size}}',
                to: '{{data.to.address}}',
                toObjects: '{{data.to}}',
                fallback: '{{data.sender.name|data.from.name}}',
                quoted: '{{data.nothing|"(none)"}}',
                empty: '{{data.nothing}}',
                inline: 'x{{data.nothing}}y',
                nested: [{ deep: { value: '{{account}}' } }, 3, true, null],
                literal: 'no placeholders'
            }
        });
        assert.deepEqual(project(payload), {
            text: 'From Ana <ana@example.com> to a@example.com, Bo <b@example.com>: Quarterly report',
            subject: 'Quarterly report',
            size: 2048,
            to: ['a@example.com', 'b@example.com'],
            toObjects: [{ address: 'a@example.com' }, { name: 'Bo', address: 'b@example.com' }],
            fallback: 'Ana',
            quoted: '(none)',
            empty: null,
            inline: 'xy',
            nested: [{ deep: { value: 'acc1' } }, 3, true, null],
            literal: 'no placeholders'
        });
    });

    await t.test('template: truncate shortens the value to its limit, ellipsis included', () => {
        const payload = messageNew();
        payload.data.subject = 'Quarterly report for the whole team';
        payload.data.to = [{ address: 'a@example.com' }, { name: 'Bo', address: 'b@example.com' }];
        const { project } = compileFilter({
            events: ['*'],
            template: {
                whole: '{{data.subject|truncate:10}}',
                inline: 'Re: {{data.subject|truncate:8}}!',
                fits: '{{data.subject|truncate:35}}',
                fallback: '{{data.nothing|"a very long default"|truncate:6}}',
                missing: '{{data.nothing|truncate:5}}',
                address: '{{data.from|truncate:100}}',
                list: '{{data.to|truncate:20}}',
                spaced: '{{ data.subject | truncate : 9 }}',
                one: '{{data.subject|truncate:1}}'
            }
        });
        assert.deepEqual(project(payload), {
            whole: 'Quarterly\u2026',
            inline: 'Re: Quarter\u2026!',
            fits: 'Quarterly report for the whole team',
            fallback: 'a ver\u2026',
            missing: '',
            address: 'Ana <ana@example.com>',
            list: 'a@example.com, Bo <\u2026',
            spaced: 'Quarterl\u2026',
            one: '\u2026'
        });
    });

    await t.test('truncateText never splits a surrogate pair and counts UTF-16 units', () => {
        assert.equal(truncateText('abc', 3), 'abc');
        assert.equal(truncateText('ab\u{1F600}cd', 4), 'ab\u2026');
        assert.equal(truncateText('ab\u{1F600}cd', 5), 'ab\u{1F600}\u2026');
        assert.ok(truncateText('x'.repeat(5000), 4096).length <= 4096);
    });

    await t.test('schema: truncate comes last and takes a length within bounds', () => {
        const problem = template => templateProblem({ a: template });
        assert.equal(problem('{{data.subject|truncate:256}}'), null);
        assert.equal(problem('{{data.subject|"none"|truncate:256}}'), null);
        assert.match(problem('{{data.subject|truncate:0}}'), /truncate takes a length/);
        assert.match(problem('{{data.subject|truncate:100001}}'), /truncate takes a length/);
        assert.match(problem('{{data.subject|truncate:5|"none"}}'), /truncate goes last/);
        assert.match(problem('{{data.subject|truncate}}'), /truncate goes last/);
        assert.match(problem('{{data.subject|truncate:-1}}'), /truncate goes last/);
        // a lone truncate shortens nothing
        assert.match(problem('{{truncate:5}}'), /truncate goes last/);
    });

    await t.test('template: the rendered body shares nothing with the payload and reaches no prototype', () => {
        const payload = messageNew();
        const { project } = compileFilter({ events: ['*'], template: { from: '{{data.from}}', proto: '{{constructor}}' } });
        const body = project(payload);
        body.from.address = 'changed';
        assert.equal(payload.data.from.address, 'ana@example.com');
        assert.equal(body.proto, null);
        // a template stored some other way still cannot write a prototype
        const stored = JSON.parse('{"__proto__": {"polluted": "yes"}, "a": "{{account}}"}');
        const rendered = compileFilter({ events: ['*'], template: stored }).project(payload);
        assert.deepEqual(rendered, { a: 'acc1' });
        assert.equal({}.polluted, undefined);
    });

    await t.test('template wins over the field projection rules: no forced event field', () => {
        const { project } = compileFilter({ events: ['*'], template: { s: '{{data.subject}}' } });
        assert.deepEqual(project(messageNew()), { s: 'Quarterly report' });
    });

    await t.test('normalize: conditions keep values as a list and drop a false caseSensitive', () => {
        assert.deepEqual(
            normalizeFilter({
                events: ['messageNew'],
                conditions: [
                    { field: 'data.subject', op: 'contains', values: ['a', 'a', 'b'], caseSensitive: false },
                    { field: 'data.cc', op: 'notExists' },
                    { field: 'account', op: 'equals', values: ['x'], caseSensitive: true }
                ],
                template: { a: '{{account}}' }
            }),
            {
                events: ['messageNew'],
                conditions: [
                    { field: 'data.subject', op: 'contains', values: ['a', 'b'] },
                    { field: 'data.cc', op: 'notExists' },
                    { field: 'account', op: 'equals', values: ['x'], caseSensitive: true }
                ],
                template: { a: '{{account}}' }
            }
        );
    });

    await t.test('explain names the first check that fails, in the order matches applies them', () => {
        const explainMismatch = (filter, payload) => compileFilter(filter).explain(payload);
        const filter = {
            events: ['messageNew'],
            accounts: ['acc1'],
            paths: ['INBOX'],
            conditions: [
                { field: 'data.subject', op: 'contains', values: ['report'] },
                { field: 'data.from.address', op: 'endsWith', values: ['@corp.test', '@corp.example'] }
            ]
        };
        assert.match(explainMismatch(filter, messageNew({ event: 'messageDeleted' })), /does not take messageDeleted/);
        assert.match(explainMismatch(filter, messageNew({ account: 'acc2' })), /account "acc2"/);
        assert.match(explainMismatch(filter, messageNew({ path: 'Sent', specialUse: '\\Sent', data: { ...messageNew().data, path: 'Sent' } })), /folders/);
        assert.equal(explainMismatch(filter, messageNew()), 'condition 2 does not hold: data.from.address ends with one of "@corp.test", "@corp.example"');
        const fixed = messageNew();
        fixed.data = { ...fixed.data, from: { address: 'x@corp.test' } };
        assert.equal(explainMismatch(filter, fixed), null);
    });

    await t.test('explain and matches always agree', () => {
        const filter = { events: ['messageNew'], paths: ['INBOX'], conditions: [{ field: 'data.subject', op: 'contains', values: ['report'] }] };
        const { matches, explain } = compileFilter(filter);
        for (const payload of [messageNew(), messageNew({ event: 'x' }), messageNew({ path: 'Sent', data: { path: 'Sent' } }), null, 'text']) {
            assert.equal(explain(payload) === null, matches(payload), JSON.stringify(payload));
        }
        assert.equal(compileFilter({ events: [] }).explain(messageNew()), 'the route takes no events');
    });
});
