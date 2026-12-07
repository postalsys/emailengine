'use strict';

/**
 * Reads a Node stream into a buffer, giving up past `limit` bytes. The stream is destroyed either
 * way, so a stream given up on half way releases what it holds (an attachment stream keeps its
 * MessagePort open until then).
 *
 * @param {Readable} stream
 * @param {number} limit - the most bytes to accept
 * @returns {Promise<Buffer|null>} the content, or null when the stream is larger than the limit
 */
async function readCapped(stream, limit) {
    const chunks = [];
    let size = 0;
    try {
        for await (const chunk of stream) {
            size += chunk.length;
            if (size > limit) {
                return null;
            }
            chunks.push(chunk);
        }
    } finally {
        stream.destroy();
    }
    return Buffer.concat(chunks, size);
}

module.exports = { readCapped };
