'use strict';

// What a code-free webhook or AI filter may cost: it runs on threads all accounts share, and a substring
// search can take the length of the text times the length of the value.

const test = require('node:test');
const assert = require('node:assert').strict;
const { performance } = require('node:perf_hooks');
const { compileFilter, filterSchema } = require('../lib/webhook-filter');
const { aiFilterSchema } = require('../lib/ai-filter');
const vals = (n, length) => Array.from({ length: n }, (_, i) => 'ab' + 'a'.repeat(length - 2 - i));
const cond = values => ({ field: 'data.text.plain', op: 'notContains', values });
const payload = plain => ({ event: 'messageNew', data: { text: { plain } } });

test('a filter over the search budget is refused, and a stored one selects nothing', () => {
    const filter = { events: ['*'], conditions: [cond(vals(16, 1024))] };
    assert.match(String(filterSchema.validate(filter).error), /add up to at most/);
    assert.match(String(aiFilterSchema.validate({ conditions: filter.conditions }).error), /add up to at most/);
    assert.equal(compileFilter(filter).matches(payload('a'.repeat(262144))), false);
    assert.match(compileFilter(filter).explain(payload('x')), /too many characters/);
});
test('the largest accepted filter over the largest tested text stays cheap', () => {
    const filter = { events: ['*'], conditions: [cond(vals(8, 1024))] };
    assert.ifError(filterSchema.validate(filter).error);
    const { matches } = compileFilter(filter);
    const time = length => {
        const text = payload('a'.repeat(length));
        const s = performance.now();
        assert.equal(matches(text), true);
        return performance.now() - s;
    };
    const t = [65536, 262144, 1048576].map(time);
    assert.ok(t[2] < 1000);
});
test('ordinary conditions still hold', () => {
    const { matches } = compileFilter({ events: ['*'], conditions: [{ field: 'data.text.plain', op: 'contains', values: ['Invoice'] }] });
    assert.equal(matches(payload('x'.repeat(60000) + ' invoice')), true);
    assert.equal(matches(payload('nothing')), false);
});
