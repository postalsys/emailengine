'use strict';

/**
 * Cuts a string to a size in UTF-8 bytes, on a whole character. String.slice() counts UTF-16 code
 * units, so a limit in bytes applied with it let Cyrillic text through at twice the size and
 * Chinese at three times
 * @param {string} text - The text to cut
 * @param {number} maxBytes - Size limit in bytes
 * @returns {string} The text itself when it fits
 */
function cutToBytes(text, maxBytes) {
    // a UTF-16 code unit takes one to three bytes, which settles most texts without measuring them
    if (text.length * 3 <= maxBytes || (text.length <= maxBytes && Buffer.byteLength(text) <= maxBytes)) {
        return text;
    }
    const buf = Buffer.from(text.slice(0, maxBytes + 1));
    let end = Math.max(maxBytes, 0);
    // 0b10xxxxxx marks a continuation byte
    while (end > 0 && (buf[end] & 0xc0) === 0x80) {
        end--;
    }
    return buf.subarray(0, end).toString();
}

module.exports = { cutToBytes };
