'use strict';

// The plain text of an HTML body somebody else wrote or quoted. The converter lays tables out in a
// square grid, so a few kilobytes of cells with large spans take it many seconds, and it pads cells
// to the width of their column, so one long word can turn 66 KB of rows into 80 MB of text. It runs
// under a time limit and its output is cut; what it can not convert in time loses its tags only.

const he = require('he');
const { htmlToText } = require('@postalsys/email-text-tools');
const { runWithDeadline } = require('./deadline');

const MAX_CONVERT_TIME = 1000;
// Text is shorter than the HTML it comes from, except for the padding of tables
const MAX_TEXT_LENGTH = 1024 * 1024;

// Loads the converter now: a module stopped while it loads would stay half loaded
htmlToText('');

function stripTags(html) {
    const text = html
        .slice(0, MAX_TEXT_LENGTH)
        .replace(/<(?:br|\/(?:p|div|li|tr|h[1-6]|blockquote|table))\b[^<>]*>/gi, '\n')
        .replace(/<[^<>]*>/g, ' ');
    return he
        .decode(text)
        .replace(/[^\S\n]+/g, ' ')
        .replace(/ ?\n[ \n]*/g, '\n')
        .trim();
}

/**
 * @param {string} html
 * @param {Object} [logger]
 * @returns {string}
 */
function boundedHtmlToText(html, logger) {
    const source = String(html || '');
    const limit = Math.max(source.length, MAX_TEXT_LENGTH);
    try {
        const text = runWithDeadline(MAX_CONVERT_TIME, () => htmlToText(source));
        if (text.length <= limit) {
            return text;
        }
        logger?.warn({ msg: 'HTML content became too long as text, removing its tags only', htmlLength: source.length, textLength: text.length });
    } catch (err) {
        logger?.warn({ msg: 'Failed to convert HTML content to text, removing its tags only', htmlLength: source.length, err });
    }
    return stripTags(source);
}

module.exports = { htmlToText: boundedHtmlToText };
