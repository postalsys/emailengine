'use strict';

// Regression: the parser read the tail of the value it was still building, or matched a regular
// expression over it, for every character. That is quadratic, and it runs before login
const test = require('node:test');
const assert = require('node:assert');
const parser = require('../lib/imapproxy/imap-core/lib/handler/imap-parser');

const SIZE = 256 * 1024;
const LIMIT = 1000; // ms. The old parser needed 2.5 to 4 seconds, the linear one needs well under 100 ms

for (const [name, line] of [
    ['a sequence of digits', 'a NOOP 1:' + '1'.repeat(SIZE)],
    ['an atom of separators', 'a NOOP x' + ':'.repeat(SIZE)],
    ['a partial of digits', 'a NOOP BODY[]<' + '1'.repeat(SIZE) + '>']
]) {
    test(`${name} is parsed in linear time`, () => {
        const start = process.hrtime.bigint();
        parser(line);
        const elapsed = Number(process.hrtime.bigint() - start) / 1e6;
        assert.ok(elapsed < LIMIT, `took ${Math.round(elapsed)} ms`);
    });
}
