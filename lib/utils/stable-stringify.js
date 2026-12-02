'use strict';

/**
 * Deterministic serialization: object keys sorted recursively, so two values that differ only in
 * key order serialize alike. Used where a digest has to depend on content, not on the order a
 * client happened to write it in (the license beacon snapshot, the MCP send confirmation).
 *
 * @param {*} value
 * @returns {String}
 */
function stableStringify(value) {
    if (Array.isArray(value)) {
        return '[' + value.map(stableStringify).join(',') + ']';
    }
    if (value && typeof value === 'object') {
        return (
            '{' +
            Object.keys(value)
                .sort()
                .map(key => JSON.stringify(key) + ':' + stableStringify(value[key]))
                .join(',') +
            '}'
        );
    }
    return JSON.stringify(value);
}

module.exports = { stableStringify };
