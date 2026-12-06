'use strict';

// The code-free AI pre-processing filter (lib/ai-filter.js): which new messages go to the AI
// provider. The condition rules themselves are the webhook route filter's and are pinned in
// test/webhook-filter-test.js; these tests pin what the AI filter adds on top: the payload the
// conditions read, the fixed event, what the schema accepts and how a refusal is explained.

const test = require('node:test');
const assert = require('node:assert').strict;

const { aiFilterSchema, normalizeAiFilter, compileAiFilter, aiFilterPayload, hasAiFilter, AI_FILTER_EVENT } = require('../lib/ai-filter');
const { createPreProcessingScriptReporter, LOG_INTERVAL, SCRIPT_ROUTES_REMOVAL_DATE } = require('../lib/deprecations');

const message = {
    account: 'acc-1',
    path: 'INBOX',
    messageSpecialUse: '\\Inbox',
    subject: 'Invoice 42',
    from: { name: 'Ann', address: 'ann@example.com' },
    to: [{ address: 'me@example.net' }, { address: 'team@example.net' }]
};

test('the conditions read the message as the messageNew webhook carries it', () => {
    assert.deepEqual(aiFilterPayload(message), { event: AI_FILTER_EVENT, account: 'acc-1', path: 'INBOX', data: message });
    assert.equal(AI_FILTER_EVENT, 'messageNew');
});

test('an empty filter sends every message', () => {
    for (const filter of [{}, null]) {
        assert.equal(compileAiFilter(filter).matches(message), true);
        assert.equal(compileAiFilter(filter).explain(message), null);
    }
});

test('accounts, folders and conditions must all hold', () => {
    const filter = {
        accounts: ['acc-1'],
        paths: ['\\Inbox'],
        conditions: [
            { field: 'data.from.address', op: 'endsWith', values: ['@example.com'] },
            { field: 'data.to.address', op: 'equals', values: ['team@example.net'] }
        ]
    };
    const { matches, explain } = compileAiFilter(filter);

    assert.equal(matches(message), true);
    assert.equal(matches({ ...message, account: 'acc-2' }), false);
    assert.equal(matches({ ...message, path: 'Archive', messageSpecialUse: null }), false);
    assert.equal(matches({ ...message, from: { address: 'x@other.test' } }), false);
    assert.equal(matches({ ...message, to: [{ address: 'me@example.net' }] }), false);

    assert.equal(explain({ ...message, account: 'acc-2' }), 'the message belongs to the account "acc-2", which the filter does not list');
    assert.equal(explain({ ...message, path: 'Archive', messageSpecialUse: null }), 'the message is not about one of the listed folders');
    assert.match(explain({ ...message, from: { address: 'x@other.test' } }), /^condition 1 does not hold: data\.from\.address ends with "@example\.com"$/);
});

test('a folder path matches the way the sync matches it', () => {
    const { matches } = compileAiFilter({ paths: ['inbox'] });
    assert.equal(matches({ ...message, messageSpecialUse: null }), true);
});

test('a stored filter can not reach the webhook-only parts', () => {
    // fields and a template shape a delivery, an event list selects events: none of them means
    // anything here, and a filter stored some other way must not change what goes to the provider
    const { matches } = compileAiFilter({ events: ['accountAdded'], fields: ['account'], template: { a: 1 } });
    assert.equal(matches(message), true);
});

test('the schema takes accounts, paths and conditions only', () => {
    const ok = aiFilterSchema.validate({ accounts: ['acc-1'], paths: ['INBOX'], conditions: [{ field: 'data.subject', op: 'contains', values: ['x'] }] });
    assert.equal(ok.error, undefined);

    for (const bad of [
        { events: ['messageNew'] },
        { fields: ['account'] },
        { template: { a: 1 } },
        { conditions: [{ field: 'constructor.prototype', op: 'equals', values: ['x'] }] },
        { conditions: [{ field: 'data.subject', op: 'matchesRegex', values: ['.*'] }] }
    ]) {
        assert.ok(aiFilterSchema.validate(bad).error, JSON.stringify(bad));
    }
});

test('normalizing keeps the stored filter small', () => {
    assert.deepEqual(normalizeAiFilter({ accounts: [], paths: ['INBOX'], conditions: [{ field: 'data.subject', op: 'exists', values: ['ignored'] }] }), {
        paths: ['INBOX'],
        conditions: [{ field: 'data.subject', op: 'exists' }]
    });
    // a filter that narrows nothing is no filter, so it can not win over a stored script by accident
    assert.equal(normalizeAiFilter({}), null);
    assert.equal(normalizeAiFilter({ accounts: [], conditions: [] }), null);
    assert.equal(normalizeAiFilter(null), null);
});

test('only an object that narrows something is a filter in use', () => {
    assert.equal(hasAiFilter({ paths: ['INBOX'] }), true);
    for (const value of [null, undefined, '', 'x', [], 0, {}]) {
        assert.equal(hasAiFilter(value), false, JSON.stringify(value));
    }
});

test('the deprecated script is reported at most once an hour', () => {
    const lines = [];
    let now = 1000;
    const report = createPreProcessingScriptReporter({ getLogger: () => ({ warn: entry => lines.push(entry) }), now: () => now });

    report('load');
    report('run');
    now += LOG_INTERVAL - 1;
    report('run');
    assert.equal(lines.length, 1);
    assert.equal(lines[0].setting, 'openAiPreProcessingFn');
    assert.equal(lines[0].source, 'load');
    assert.equal(lines[0].removal, SCRIPT_ROUTES_REMOVAL_DATE);

    now += 1;
    report('write');
    assert.equal(lines.length, 2);
    assert.equal(lines[1].source, 'write');
});
