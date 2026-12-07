'use strict';

// Parses a duration: a number of milliseconds, or a number with a unit ("500ms", "30s", "15m",
// "2h", "7d", "1mo", "1y"). Dependency-free, so modules that are loaded before Redis (lib/consts.js
// through lib/duration-overrides.js) can use it. tools.getDuration() is this function.

const UNIT_MS = { ms: 1, s: 1000, m: 60 * 1000, mo: 30 * 24 * 3600 * 1000, h: 3600 * 1000, d: 24 * 3600 * 1000, y: 365 * 24 * 3600 * 1000 };

/**
 * @param {string|number} val - A duration
 * @param {Object} [opts]
 * @param {boolean} [opts.seconds] - Return seconds, rounded up, instead of milliseconds
 * @returns {number|string} Milliseconds (or seconds); the input as it was when it is not a duration
 */
function parseDuration(val, opts = {}) {
    val = (val || '').toString().replace(/^([\d.]+)\s*([smhdy][a-z]*)$/i, (o, num, m) => {
        if (!num || isNaN(num)) {
            return false;
        }

        num = Number(num);
        if (!num) {
            return num;
        }

        let unit = m.charAt(0).toLowerCase();
        if (unit === 'm' && m.charAt(1).toLowerCase() === 's') {
            unit = 'ms';
        } else if (unit === 'm' && /^mo/i.test(m)) {
            unit = 'mo';
        }

        return Math.round(num * UNIT_MS[unit]);
    });

    if (isNaN(val)) {
        return val;
    }

    if (opts.seconds) {
        return Math.ceil(Number(val) / 1000);
    }

    return Number(val);
}

module.exports = { parseDuration };
