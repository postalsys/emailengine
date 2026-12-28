'use strict';

const locales = require('../../translations/locales.json');

/**
 * Messages for joi's `.messages()` that a request sees whatever its language. The API server
 * validates with a joi catalog per language (`messages` and `errors.language` in workers/api.js), and
 * joi looks a code up under the request's language first, so a message given for the code alone
 * lost to the catalog's generic one in every language, English included
 * @param {Object} messages - Error code to message
 * @returns {Object} The same messages, for every language served
 */
function fixedMessages(messages) {
    return Object.assign({}, messages, Object.fromEntries(locales.map(({ locale }) => [locale, messages])));
}

module.exports = { fixedMessages };
