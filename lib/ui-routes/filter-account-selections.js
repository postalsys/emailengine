'use strict';

// The accounts a code-free filter names, as the multiple account picker shows them: the webhook
// route form and the AI page's filter both store account ids one per line, and both show who the
// accounts are rather than bare ids.

const { FILTER_LIMITS } = require('../webhook-filter');
const { parseLines } = require('./form-lists');
const { accountPickerSelection } = require('./route-helpers');

/**
 * The picker entries of the accounts a filter form names. An id naming no account is left out,
 * and the picker shows it as one it could not resolve. Bounded by the filter's own account limit
 *
 * @param {String} lines - account ids, one per line
 * @param {Object} [logger] - request logger for a lookup failure
 * @returns {Promise<Array<Object>>}
 */
async function accountPickerSelections(lines, logger) {
    const ids = [...new Set(parseLines(lines))].slice(0, FILTER_LIMITS.accounts);
    const entries = await Promise.all(ids.map(id => accountPickerSelection(id, logger)));
    return entries.filter(Boolean);
}

module.exports = { accountPickerSelections };
