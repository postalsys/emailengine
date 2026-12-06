'use strict';

// The code-free filter that decides which new messages go to the AI provider, the replacement of
// the deprecated `openAiPreProcessingFn` script (see lib/deprecations.js). It is the webhook
// route filter of lib/webhook-filter.js narrowed to what a summary needs: the accounts, the folders
// and the conditions, tested against the message as a messageNew webhook carries it, so a
// condition reads the same here as on a route ("data.from.address", "data.subject"). No fields,
// no template and no event list: only messageNew messages are ever summarized.
//
// Stored in the `openAiPreProcessingFilter` setting:
//   accounts   - optional, account ids whose messages may go
//   paths      - optional, folder paths or special-use flags such as "\Inbox"
//   conditions - optional, payload tests that must all hold, as on a webhook route
// A filter that narrows nothing is stored as null, no filter: every message goes.
//
// A pure module, so the rules are unit tested without Redis (test/ai-filter-test.js).

const Joi = require('joi');
const { filterSchema, normalizeFilter, compileSelection } = require('./webhook-filter');

// The event whose payload the conditions read
const AI_FILTER_EVENT = 'messageNew';

const aiFilterSchema = Joi.object({
    accounts: filterSchema
        .extract('accounts')
        .description('Only send messages of these accounts to the AI provider. Omit for every account')
        .label('AiFilterAccounts'),
    paths: filterSchema
        .extract('paths')
        .description('Only send messages of these folders. A folder path, or a special-use flag such as "\\Inbox". Omit for every folder')
        .label('AiFilterPaths'),
    conditions: filterSchema
        .extract('conditions')
        .description(
            'Tests on the message, as the messageNew webhook carries it ("data.subject", "data.from.address"), that must all hold for it to be sent. Omit to send every message the other lists select'
        )
        .label('AiFilterConditions')
})
    .description('Which new messages are sent to the AI provider. Replaces the deprecated openAiPreProcessingFn script')
    .label('AiPreProcessingFilter');

/**
 * Normalizes a filter for storage: duplicates and empty lists dropped, and a filter that narrows
 * nothing stored as no filter at all (null), which is what it means
 *
 * @param {Object|null} filter - a filter that passed aiFilterSchema
 * @returns {Object|null}
 */
function normalizeAiFilter(filter) {
    if (!filter) {
        return null;
    }
    const normalized = normalizeFilter(filter);
    delete normalized.events;
    return Object.keys(normalized).length ? normalized : null;
}

/**
 * The payload the conditions are tested against: the message as the messageNew webhook carries it
 *
 * @param {Object} messageData - the new message, with the account it belongs to in `account`
 * @returns {Object}
 */
function aiFilterPayload(messageData) {
    return { event: AI_FILTER_EVENT, account: messageData.account, path: messageData.path, data: messageData };
}

/**
 * Compiles a stored filter
 *
 * @param {Object} filter - the stored filter
 * @returns {{matches: Function, explain: Function}} `matches(messageData)` decides,
 *          `explain(messageData)` says why a message is not sent (null when it is)
 */
function compileAiFilter(filter) {
    const { matches, explain } = compileSelection(filter, { item: 'message', owner: 'filter' });
    return { matches: messageData => matches(aiFilterPayload(messageData)), explain: messageData => explain(aiFilterPayload(messageData)) };
}

/**
 * Whether a stored setting value is a filter in use. An empty object narrows nothing, so it is not
 * one; the schema stores it as null anyway
 *
 * @param {*} value - the openAiPreProcessingFilter setting
 * @returns {Boolean}
 */
function hasAiFilter(value) {
    return !!value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length > 0;
}

module.exports = { aiFilterSchema, normalizeAiFilter, compileAiFilter, aiFilterPayload, hasAiFilter, AI_FILTER_EVENT };
