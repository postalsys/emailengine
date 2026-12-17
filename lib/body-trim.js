'use strict';

const { parse } = require('node-html-parser');

/**
 * What a message body is cut down to for `newContentOnly`: the text its sender wrote, without the
 * quoted history under it and without signatures and disclaimers.
 *
 * Pure and synchronous. It reads the classification `analyze()` (`@postalsys/email-content`) made
 * of the body and never decides anything about the text itself; lib/web-safe-html.js runs the
 * analysis and renders the result.
 *
 * Two kinds of removal, with different mechanics:
 *
 * - The quoted tail. Everything from the point where the sender stopped writing to the end of the
 *   body goes, which is a truncation: the same cut point the thread-collapse marker folds at.
 * - Signatures and disclaimers. They sit between the new text and the quoted tail, so they are cut
 *   out of the middle. In HTML that has to remove whole elements, never part of one: the analyzer
 *   traces every block to the source range it came from, and the blocks tile the source without
 *   overlapping, so the elements lying entirely inside a removable segment's range are that
 *   segment's and nothing else's. They are found by parsing with the parser (and the options) the
 *   analyzer parsed with, and cut out of the original string, which leaves every other byte of the
 *   message as it was. An element that also touches a segment that is not removable is kept: the
 *   guard costs nothing and keeps a misread from ever taking new text with it.
 *
 * Measured on 3,600 real messages: 99% of the confident signature and disclaimer segments in HTML
 * came out whole this way, and no text the analyzer classified as new content was lost in any of
 * them. Signature detection itself finds about 40% of signatures (the analyzer's own figure), so
 * the removal is best effort, and `removed` reports what actually went.
 */

// Labels whose segments may form the quoted tail. A tail is the run of these at the end of the body
const TAIL_TYPES = new Set(['REPLY_HISTORY', 'FORWARDED_CONTENT', 'DISCLAIMER']);
// Labels that are history rather than a footer: a tail holding one of them removed quotes
const QUOTE_TYPES = new Set(['REPLY_HISTORY', 'FORWARDED_CONTENT']);
// Labels cut out of the middle of the body
const FOOTER_TYPES = new Set(['SIGNATURE', 'DISCLAIMER']);

// The document end tags are within a few bytes of the end of any real body, so only the tail is
// searched for them rather than lowercasing a body that can be a quarter of a megabyte.
const DOCUMENT_END_TAIL = 4096;
const DOCUMENT_END_TAG = /<\/(?:body|html)[\s>]/gi;

/**
 * The segments of the representation the analyzer classified, in document order.
 *
 * Hidden segments are held back from `segments`, so both lists are needed to see the body in
 * document order. Only the representation that drove the classification can be cut.
 *
 * @param {Object} result - analyze() result
 * @returns {{representation: string, segments: Object[]}|null}
 */
function orderedSegments(result) {
    let representation = result && result.primaryRepresentation;
    if (representation !== 'html' && representation !== 'text') {
        return null;
    }
    let segments = result.segments
        .concat(result.hiddenSegments || [])
        .filter(segment => segment.source.kind === 'mime-part' && segment.source.representation === representation)
        .sort((a, b) => a.source.start - b.source.start);
    return { representation, segments };
}

/**
 * Finds where the quoted tail starts: the index of its first segment and the source offset.
 *
 * `visibility` is the extractor's confidence gate. A quote it left visible is one it was not sure
 * about, and removing or folding it anyway would override the one judgement it publishes.
 *
 * @param {Object[]} segments - ordered segments
 * @param {number} minChars - smallest tail worth acting on, in characters of text
 * @returns {{index: number, offset: number}|null} null when there is no tail, the tail is shorter
 *   than `minChars`, or nothing with text would be left before it
 */
function findQuotedTail(segments, minChars) {
    let index = segments.length;
    let tailChars = 0;

    while (index > 0) {
        let segment = segments[index - 1];
        if (!TAIL_TYPES.has(segment.type) || segment.visibility === 'show') {
            break;
        }
        tailChars += segment.text.trim().length;
        index--;
    }

    if (!index || index === segments.length || tailChars < minChars) {
        return null;
    }

    // A body that would be left with nothing but markup is not cut: whatever the extractor
    // thought, the reader would get an empty message
    for (let i = 0; i < index; i++) {
        if (segments[i].text.trim()) {
            return { index, offset: segments[index].source.start };
        }
    }
    return null;
}

/**
 * Decides what `newContentOnly` removes from a body.
 *
 * @param {Object} result - analyze() result for the body
 * @returns {Object|null} The plan, or null when the analysis can not be applied to either body
 */
function planTrim(result) {
    let ordered = orderedSegments(result);
    if (!ordered) {
        return null;
    }
    let { representation, segments } = ordered;

    // Any tail at all: a reader asking for the new content wants even a two line quote gone
    let tail = findQuotedTail(segments, 1);
    let kept = tail ? segments.slice(0, tail.index) : segments;

    let footers = kept.filter(segment => FOOTER_TYPES.has(segment.type) && segment.visibility !== 'show');
    // Never cut a body down to nothing: footers go only when something with text stays
    if (!kept.some(segment => !footers.includes(segment) && segment.text.trim())) {
        footers = [];
    }

    let tailSegments = tail ? segments.slice(tail.index) : [];
    return {
        representation,
        segments,
        tail,
        footers,
        tailQuotes: tailSegments.some(segment => QUOTE_TYPES.has(segment.type)),
        tailFooters: tailSegments.some(segment => FOOTER_TYPES.has(segment.type))
    };
}

/**
 * Locates the next element start at or after an offset, stepping over comments.
 *
 * The offset reported by the extractor sits on the boundary between two blocks, which may still
 * have closing tags of the preceding content in front of it. Cutting (or opening a marker) on the
 * next element start keeps it out of the middle of markup.
 *
 * @param {string} html
 * @param {number} from
 * @returns {number} Offset of the element start, or -1 when there is none
 */
function nextElementStart(html, from) {
    let pos = from;

    while (pos < html.length) {
        let next = html.indexOf('<', pos);
        if (next < 0) {
            return -1;
        }

        if (html.startsWith('<!--', next)) {
            let commentEnd = html.indexOf('-->', next + 4);
            if (commentEnd < 0) {
                return -1;
            }
            pos = commentEnd + 3;
            continue;
        }

        if (/^<[a-z]/i.test(html.slice(next, next + 2))) {
            return next;
        }

        pos = next + 1;
    }

    return -1;
}

/**
 * Where the body content ends, before the document end tags, so a cut or a marker leaves the
 * document epilogue in place.
 *
 * @param {string} html
 * @returns {number} Offset of the first document end tag, or the length of the HTML
 */
function documentEndOffset(html) {
    let tailStart = Math.max(html.length - DOCUMENT_END_TAIL, 0);
    let tail = html.slice(tailStart);

    DOCUMENT_END_TAG.lastIndex = 0;
    let match = DOCUMENT_END_TAG.exec(tail);

    return match ? tailStart + match.index : html.length;
}

// Whether a source range overlaps any segment that must stay
function touchesKeptSegment(range, segments) {
    return segments.some(segment => !FOOTER_TYPES.has(segment.type) && segment.source.start < range[1] && segment.source.end > range[0]);
}

/**
 * The source ranges of the elements and text that make up one footer segment of an HTML body.
 *
 * @returns {Array<[number, number]>}
 */
function footerRanges(root, segment, segments) {
    let { start, end } = segment.source;
    let ranges = [];
    let walk = node => {
        for (let child of node.childNodes) {
            let range = child.range;
            if (!range || range[1] <= start || range[0] >= end) {
                continue;
            }
            if (range[0] >= start && range[1] <= end) {
                if (!touchesKeptSegment(range, segments)) {
                    ranges.push(range);
                }
            } else if (child.childNodes && child.childNodes.length) {
                walk(child);
            }
        }
    };
    walk(root);
    return ranges;
}

// Removes source ranges from a string, from the last one back, so earlier offsets stay valid
function removeRanges(source, ranges) {
    let out = source;
    for (let [start, end] of [...ranges].sort((a, b) => b[0] - a[0])) {
        out = out.slice(0, start) + out.slice(end);
    }
    return out;
}

/**
 * Applies a plan to an HTML body.
 *
 * @param {string} html - The HTML the analysis was run on, unchanged
 * @param {Object} plan - planTrim() result for an HTML representation
 * @returns {{html: string, removed: {quotes: boolean, signature: boolean}}}
 */
function trimHtml(html, plan) {
    let removed = { quotes: false, signature: false };
    let end = html.length;

    if (plan.tail) {
        let cutStart = nextElementStart(html, plan.tail.offset);
        if (cutStart >= 0) {
            end = cutStart;
            removed.quotes = plan.tailQuotes;
            removed.signature = plan.tailFooters;
        }
    }

    let ranges = [];
    if (plan.footers.length) {
        // The analyzer parses with node-html-parser and these options; the ranges only line up when
        // the parse is the same
        let root = parse(html, { comment: false });
        for (let segment of plan.footers) {
            for (let range of footerRanges(root, segment, plan.segments)) {
                if (range[1] <= end) {
                    ranges.push(range);
                }
            }
        }
        if (ranges.length) {
            removed.signature = true;
        }
    }

    if (end === html.length && !ranges.length) {
        return { html, removed };
    }

    // a cut tail keeps the document end tags after it
    let epilogue = end < html.length ? html.slice(Math.max(end, documentEndOffset(html))) : '';
    return { html: removeRanges(html.slice(0, end), ranges) + epilogue, removed };
}

/**
 * Applies a plan to a plain text body.
 *
 * @param {string} text - The text in the analyzer's canonical form (canonicalisePlainText()), whose
 *   offsets the plan refers to
 * @param {Object} plan - planTrim() result for a text representation
 * @returns {{text: string, removed: {quotes: boolean, signature: boolean}}}
 */
function trimText(text, plan) {
    let removed = { quotes: false, signature: false };
    let end = text.length;

    if (plan.tail && plan.tail.offset > 0 && plan.tail.offset < text.length) {
        end = plan.tail.offset;
        removed.quotes = plan.tailQuotes;
        removed.signature = plan.tailFooters;
    }

    let ranges = plan.footers
        .map(segment => [segment.source.start, segment.source.end])
        .filter(range => range[1] <= end && !touchesKeptSegment(range, plan.segments));
    if (ranges.length) {
        removed.signature = true;
    }

    return { text: removeRanges(text.slice(0, end), ranges).trim(), removed };
}

module.exports = {
    findQuotedTail,
    orderedSegments,
    planTrim,
    trimHtml,
    trimText,
    nextElementStart,
    documentEndOffset
};
