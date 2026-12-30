'use strict';

// Split out of lib/tools.js so leaf modules (lib/api-listener.js) can read a switch without loading
// it. Still re-exported from lib/tools.js, which is where most callers reach it.

/**
 * Reads a configuration switch the way every EmailEngine setting reads one.
 *
 * @param {*} value - A boolean, a number, or a string such as "true", "yes", "on", "enabled" or "1"
 * @returns {boolean}
 */
function getBoolean(value) {
    if (typeof value === 'boolean') {
        return value;
    }

    if (typeof value === 'string') {
        value = value.trim();
    }

    if (typeof value === 'string' && !isNaN(value) && /^[0-9]+$/.test(value)) {
        value = Number(value);
    }

    if (typeof value === 'number') {
        return !!value;
    }

    if (typeof value === 'string') {
        // `on` and `enabled` are what several operators write in env files, and joi and
        // resolveHttpProxy() already read `on` as true
        return /^(y|true|on$|enabled$)/i.test(value);
    }

    return false;
}

/**
 * Reads a switch from the environment, where a typing mistake must not decide anything. getBoolean() reads
 * every word it does not know as false, which for a switch that protects something is the wrong way round
 * @param {*} value
 * @returns {boolean|null|undefined} null when it is blank, undefined for a word that is neither yes nor no
 */
function parseSwitch(value) {
    const text = String(value ?? '').trim();
    if (!text) {
        return null;
    }
    if (/^(false|no?|off|disabled|0+)$/i.test(text)) {
        return false;
    }
    return getBoolean(text) || undefined;
}

module.exports = { getBoolean, parseSwitch };
