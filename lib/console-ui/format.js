'use strict';

const texts = require('./texts');

/**
 * Date and time without seconds, in local time
 * @param {string|number|Date|null} value
 * @returns {string}
 */
function dateTime(value) {
    const date = value ? new Date(value) : null;
    if (!date || Number.isNaN(date.getTime())) {
        return '';
    }
    const two = number => String(number).padStart(2, '0');
    return `${date.getFullYear()}-${two(date.getMonth() + 1)}-${two(date.getDate())} ${two(date.getHours())}:${two(date.getMinutes())}`;
}

/**
 * The time of day with seconds, in local time
 * @param {number|Date} value
 * @returns {string}
 */
const timeOfDay = value => new Date(value).toTimeString().slice(0, 8);

/**
 * A stored value as one line of text. Secrets are dots unless they are unlocked
 * @param {*} value
 * @param {boolean} [secret]
 * @param {boolean} [unlocked]
 * @returns {string}
 */
function valueText(value, secret, unlocked) {
    if (value === null || value === undefined || value === '') {
        return texts.empty;
    }
    if (secret && !unlocked) {
        return texts.hidden;
    }
    return typeof value === 'string' ? value : JSON.stringify(value);
}

const isBranch = value => typeof value === 'object' && value !== null && Object.keys(value).length > 0;

/**
 * Lists the fields of a decoded value, nested ones indented below their parent
 * @param {string} name - What the value is called
 * @param {Object} decoded - `{value, secretPaths, unreadable}` as readKey() returns it
 * @param {boolean} unlocked - Whether secrets are shown
 * @returns {Array<{field: string, value: string}>}
 */
function flattenValue(name, decoded, unlocked) {
    const secretPaths = new Set(decoded.secretPaths || []);
    const rows = [];
    const visit = (label, value, path, depth, inSecret) => {
        const secret = inSecret || secretPaths.has(path);
        const field = `${'  '.repeat(depth)}${label}`;
        // The structure of a secret would tell something about it, so it is not opened up either
        if (isBranch(value) && !(secret && !unlocked)) {
            rows.push({ field, value: '' });
            for (const [key, item] of Object.entries(value)) {
                visit(key, item, path ? `${path}.${key}` : key, depth + 1, secret);
            }
            return;
        }
        rows.push({ field, value: decoded.unreadable && secret ? texts.browse.unreadable : valueText(value, secret, unlocked) });
    };
    visit(name, decoded.value, '', 0, false);
    return rows;
}

module.exports = { dateTime, valueText, flattenValue, timeOfDay };
