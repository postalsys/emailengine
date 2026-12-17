'use strict';

// Unit tests for lib/body-trim.js: what newContentOnly removes from a body, from the extractor's
// classification. Pure: no Redis, no server. The first half drives the rules with hand-made
// analyses, so each rule is pinned on its own; the second runs the real extractor over messages
// shaped like the ones mail clients write.

const test = require('node:test');
const assert = require('node:assert').strict;
const { analyze, canonicalisePlainText } = require('@postalsys/email-content');

const { planTrim, trimHtml, trimText, findQuotedTail, nextElementStart, documentEndOffset } = require('../lib/body-trim');
const exitWhenStandalone = require('./helpers/exit-standalone');

// A segment of a hand-made analysis, over a source string, found by the text it covers
function segment(source, type, text, { visibility = type === 'NEW_CONTENT' ? 'show' : 'collapse', representation = 'html', from = 0 } = {}) {
    const start = source.indexOf(text, from);
    assert.ok(start >= 0, `"${text}" is in the source`);
    return { type, text, visibility, source: { kind: 'mime-part', representation, start, end: start + text.length } };
}

function analysis(representation, segments) {
    return { primaryRepresentation: representation, segments, hiddenSegments: [] };
}

test('findQuotedTail', async t => {
    const seg = (type, text, visibility) => ({ type, text, visibility: visibility || (type === 'NEW_CONTENT' ? 'show' : 'collapse'), source: { start: 0 } });

    await t.test('finds the run of history at the end', () => {
        const segments = [seg('NEW_CONTENT', 'hi'), seg('REPLY_HISTORY', 'old'), seg('DISCLAIMER', 'legal')];
        segments.forEach((s, i) => (s.source.start = i * 10));
        assert.deepEqual(findQuotedTail(segments, 1), { index: 1, offset: 10 });
    });

    await t.test('a quote the extractor left visible is not part of a tail', () => {
        const segments = [seg('NEW_CONTENT', 'hi'), seg('REPLY_HISTORY', 'old', 'show')];
        assert.equal(findQuotedTail(segments, 1), null);
    });

    await t.test('a tail exactly the minimum size counts', () => {
        const segments = [seg('NEW_CONTENT', 'hi'), seg('REPLY_HISTORY', 'old')];
        segments[1].source.start = 5;
        assert.deepEqual(findQuotedTail(segments, 3), { index: 1, offset: 5 });
        assert.equal(findQuotedTail([seg('NEW_CONTENT', 'hi')], 0), null);
    });

    await t.test('never leaves a body with no text, and honours the minimum size', () => {
        assert.equal(findQuotedTail([seg('NEW_CONTENT', '  '), seg('REPLY_HISTORY', 'old')], 1), null);
        assert.equal(findQuotedTail([seg('REPLY_HISTORY', 'old')], 1), null);
        assert.equal(findQuotedTail([seg('NEW_CONTENT', 'hi'), seg('REPLY_HISTORY', 'old')], 120), null);
        assert.equal(findQuotedTail([seg('NEW_CONTENT', 'hi')], 1), null);
    });
});

test('planTrim and trimHtml', async t => {
    const html = '<html><body><div>Yes, Monday works.</div><div>--<br>Alice Smith<br>Engineer</div><blockquote><p>Can we meet?</p></blockquote></body></html>';
    const segments = [
        segment(html, 'NEW_CONTENT', 'Yes, Monday works.'),
        segment(html, 'SIGNATURE', '--<br>Alice Smith<br>Engineer'),
        segment(html, 'REPLY_HISTORY', '<blockquote><p>Can we meet?</p></blockquote>')
    ];
    // the signature segment covers the whole of its div, as the extractor's ranges do
    segments[1].source.start = html.indexOf('<div>--');
    segments[1].source.end = html.indexOf('</div><blockquote>') + '</div>'.length;

    await t.test('removes the quoted tail and the signature, and keeps the document end tags', () => {
        const plan = planTrim(analysis('html', segments));
        const trimmed = trimHtml(html, plan);
        assert.equal(trimmed.html, '<html><body><div>Yes, Monday works.</div></body></html>');
        assert.deepEqual(trimmed.removed, { quotes: true, signature: true });
    });

    await t.test('reports a tail of disclaimers only as a signature, and cuts it', () => {
        const withDisclaimer = [segments[0], Object.assign({}, segments[2], { type: 'DISCLAIMER' })];
        const trimmed = trimHtml(html, planTrim(analysis('html', withDisclaimer)));
        assert.deepEqual(trimmed.removed, { quotes: false, signature: true });
        assert.doesNotMatch(trimmed.html, /Can we meet/);
        assert.match(trimmed.html, /<\/body><\/html>$/);
    });

    await t.test('splices out a signature from a body with no quoted tail', () => {
        const noTail = '<div>Yes, Monday works.</div><div>--<br>Alice Smith</div>';
        const signature = segment(noTail, 'SIGNATURE', '--<br>Alice Smith');
        signature.source.start = noTail.indexOf('<div>--');
        signature.source.end = noTail.length;
        const trimmed = trimHtml(noTail, planTrim(analysis('html', [segment(noTail, 'NEW_CONTENT', 'Yes, Monday works.'), signature])));
        assert.equal(trimmed.html, '<div>Yes, Monday works.</div>');
        assert.deepEqual(trimmed.removed, { quotes: false, signature: true });
    });

    await t.test('removes only the part of an element that lies inside the footer', () => {
        // the span starts inside the signature's range and runs past it: the span stays, the text
        // node inside the range goes
        const partial = '<p>Hi there.</p><span>-- Sig <b>kept</b></span>';
        const signature = segment(partial, 'SIGNATURE', '<span>-- Sig ');
        const trimmed = trimHtml(partial, planTrim(analysis('html', [segment(partial, 'NEW_CONTENT', 'Hi there.'), signature])));
        assert.equal(trimmed.html, '<p>Hi there.</p><span><b>kept</b></span>');
    });

    await t.test('reads only the representation the extractor classified', () => {
        const mixed = segments.concat([Object.assign({}, segments[1], { source: Object.assign({}, segments[1].source, { representation: 'text' }) })]);
        const plan = planTrim(analysis('html', mixed));
        assert.equal(plan.segments.length, 3);
    });

    await t.test('keeps a signature the extractor left visible', () => {
        const visible = [segments[0], Object.assign({}, segments[1], { visibility: 'show' }), segments[2]];
        const trimmed = trimHtml(html, planTrim(analysis('html', visible)));
        assert.match(trimmed.html, /Alice Smith/);
        assert.deepEqual(trimmed.removed, { quotes: true, signature: false });
    });

    await t.test('keeps an element that also holds text of a segment that must stay', () => {
        // one div holds the new text and the signature: removing the div would take the text too
        const shared = '<div>Short reply.<br>--<br>Alice</div>';
        const plan = planTrim(
            analysis('html', [
                segment(shared, 'NEW_CONTENT', 'Short reply.'),
                Object.assign(segment(shared, 'SIGNATURE', '--<br>Alice'), {
                    source: { kind: 'mime-part', representation: 'html', start: 0, end: shared.length }
                })
            ])
        );
        const trimmed = trimHtml(shared, plan);
        assert.equal(trimmed.html, shared);
        assert.deepEqual(trimmed.removed, { quotes: false, signature: false });
    });

    await t.test('never cuts a body down to its signature alone', () => {
        const only = '<div>--<br>Alice</div>';
        const plan = planTrim(analysis('html', [Object.assign(segment(only, 'SIGNATURE', only))]));
        assert.deepEqual(plan.footers, []);
        assert.equal(trimHtml(only, plan).html, only);
    });

    await t.test('leaves a body with nothing to remove untouched', () => {
        const plain = '<p>Just this.</p>';
        const trimmed = trimHtml(plain, planTrim(analysis('html', [segment(plain, 'NEW_CONTENT', 'Just this.')])));
        assert.equal(trimmed.html, plain);
        assert.deepEqual(trimmed.removed, { quotes: false, signature: false });
    });

    await t.test('has nothing to plan without a primary representation', () => {
        assert.equal(planTrim({ primaryRepresentation: 'none', segments: [], hiddenSegments: [] }), null);
        assert.equal(planTrim(null), null);
    });
});

test('trimText', async t => {
    await t.test('cuts the tail and splices out a signature', () => {
        const text = 'Thanks, done.\n\n-- \nAlice\n\nOn Mon, Bob wrote:\n> old';
        const plan = planTrim(
            analysis('text', [
                segment(text, 'NEW_CONTENT', 'Thanks, done.', { representation: 'text' }),
                segment(text, 'SIGNATURE', '-- \nAlice', { representation: 'text' }),
                segment(text, 'REPLY_HISTORY', 'On Mon, Bob wrote:\n> old', { representation: 'text' })
            ])
        );
        const trimmed = trimText(text, plan);
        assert.equal(trimmed.text, 'Thanks, done.');
        assert.deepEqual(trimmed.removed, { quotes: true, signature: true });
    });

    await t.test('removes a signature that ends where the quoted tail starts', () => {
        const text = 'Thanks.\n-- \nAlice\nOn Mon, Bob wrote:\n> old';
        const plan = planTrim(
            analysis('text', [
                segment(text, 'NEW_CONTENT', 'Thanks.', { representation: 'text' }),
                segment(text, 'SIGNATURE', '\n-- \nAlice\n', { representation: 'text' }),
                segment(text, 'REPLY_HISTORY', 'On Mon, Bob wrote:\n> old', { representation: 'text' })
            ])
        );
        assert.equal(trimText(text, plan).text, 'Thanks.');
    });

    await t.test('leaves a text with nothing to remove as it is', () => {
        const text = 'Just a note.';
        const trimmed = trimText(text, planTrim(analysis('text', [segment(text, 'NEW_CONTENT', 'Just a note.', { representation: 'text' })])));
        assert.equal(trimmed.text, 'Just a note.');
        assert.deepEqual(trimmed.removed, { quotes: false, signature: false });
    });
});

test('nextElementStart and documentEndOffset', () => {
    assert.equal(nextElementStart('</p><!-- x --><div>', 0), '</p><!-- x -->'.length);
    assert.equal(nextElementStart('x<<b>', 0), 2);
    assert.equal(nextElementStart('<!-- never closed <div>', 0), -1);
    assert.equal(nextElementStart('</p> text', 0), -1);
    assert.equal(documentEndOffset('<p>a</p></body></html>'), '<p>a</p>'.length);
    assert.equal(documentEndOffset('<p>a</p>'), '<p>a</p>'.length);
});

test('with the real extractor', async t => {
    await t.test('a Gmail reply loses its quote and signature and keeps every word of the new text', async () => {
        const html =
            '<div dir="ltr">Yes, Monday works for me. Let us start at 09:00 so the team has the whole day.' +
            '<div><br></div><div>Thanks,<br>Alice</div></div><br>' +
            '<div class="gmail_quote"><div dir="ltr" class="gmail_attr">On Fri, Jul 25, 2026 at 10:12 AM Bob &lt;bob@example.net&gt; wrote:<br></div>' +
            '<blockquote class="gmail_quote" style="margin:0 0 0 .8ex;border-left:1px #ccc solid;padding-left:1ex"><div dir="ltr">' +
            'Can we meet on Monday to walk through the deploy plan?</div></blockquote></div>';
        const result = await analyze({ html, text: null, subject: 'Re: Deploy', from: 'Alice Smith <alice@example.com>' });
        const trimmed = trimHtml(html, planTrim(result));
        assert.match(trimmed.html, /Yes, Monday works for me\. Let us start at 09:00 so the team has the whole day\./);
        assert.doesNotMatch(trimmed.html, /Can we meet/);
        assert.doesNotMatch(trimmed.html, /gmail_quote/);
        assert.equal(trimmed.removed.quotes, true);
    });

    await t.test('a forward with no text of its own is left whole', async () => {
        const html =
            '<div>---------- Forwarded message ---------<br>From: Bob &lt;bob@example.net&gt;<br>Date: Fri, 25 Jul 2026<br>Subject: Report<br>To: Alice<br></div>' +
            '<div>The quarterly report is attached, please review it before Monday.</div>';
        const result = await analyze({ html, text: null, subject: 'Fwd: Report' });
        const trimmed = trimHtml(html, planTrim(result));
        assert.match(trimmed.html, /quarterly report/);
    });

    await t.test('a plain text reply, through the canonical form the offsets index', async () => {
        const text =
            'Sounds good, let us do the cutover on Saturday morning.\n\n' +
            'On Thu, 24 Jul 2026, Frank <frank@example.net> wrote:\n' +
            '> When do you want to do the server migration? The maintenance window\n' +
            '> closes at the end of the month, so we are running out of weekends.\n';
        const result = await analyze({ html: null, text, subject: 'Re: Migration' });
        const trimmed = trimText(canonicalisePlainText(text), planTrim(result));
        assert.equal(trimmed.text, 'Sounds good, let us do the cutover on Saturday morning.');
        assert.equal(trimmed.removed.quotes, true);
    });
});

exitWhenStandalone();
