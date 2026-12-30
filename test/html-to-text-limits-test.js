'use strict';

// lib/utils/html-to-text.js: the text of an HTML body that a sender built to be slow or huge.

const test = require('node:test');
const assert = require('node:assert').strict;

const { htmlToText } = require('../lib/utils/html-to-text');

const timed = fn => {
    const start = Date.now();
    const result = fn();
    return { result, ms: Date.now() - start };
};

test('ordinary HTML is converted as before', () => {
    assert.equal(htmlToText('<p>Hello <b>world</b></p><p>Bye &amp; thanks</p>'), 'Hello world\n\nBye & thanks'.replace('\n\n', '\n'));
    assert.equal(htmlToText(''), '');
    assert.equal(htmlToText(null), '');
    const rows = Array.from({ length: 1000 }, (_, i) => `<tr><td>row ${i}</td><td>value</td></tr>`).join('');
    assert.match(htmlToText(`<table>${rows}</table>`), /row 999 +value/);
});

for (const [name, html] of Object.entries({
    'large spans': `<table>${'<tr><td colspan=1000 rowspan=100>x</td></tr>'.repeat(40)}</table>`,
    'one row of large spans': `<table><tr>${'<td colspan=1000>x</td>'.repeat(40)}</tr></table>`,
    'tens of thousands of rows': `<table>${'<tr><td>x</td></tr>'.repeat(40000)}</table>`,
    'elements that are never closed': '<b>x'.repeat(130000)
})) {
    test(`${name} end in time and keep their text`, () => {
        const { result, ms } = timed(() => htmlToText(`<p>first &amp; foremost</p>${html}<p>last</p>`));
        assert.ok(ms < 3000, `${ms} ms`);
        assert.match(result, /first & foremost/);
        assert.match(result, /x/);
    });
}

test('a column padded to one long word does not multiply the text', () => {
    const logged = [];
    const html = `<table><tr><td>${'w'.repeat(40000)}</td><td>a</td></tr>${'<tr><td>b</td><td>c</td></tr>'.repeat(2000)}</table>`;
    const { result, ms } = timed(() => htmlToText(html, { warn: entry => logged.push(entry.msg) }));
    assert.ok(ms < 3000, `${ms} ms`);
    assert.ok(result.length < 200 * 1024, `${result.length} characters`);
    assert.equal(logged.length, 1);
});
