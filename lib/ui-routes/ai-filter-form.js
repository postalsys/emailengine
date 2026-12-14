'use strict';

// The "Which emails to send" section of the AI page (views/config/ai.hbs): the account and folder
// lists and the condition rows posted by the page, turned into the stored openAiPreProcessingFilter
// (lib/ai-filter.js), and a stored filter turned back into form values. The rows are the webhook
// route form's (views/partials/webhook_condition_row.hbs) and are parsed by the same code, so a
// condition is written and read the same way on both pages.

const Joi = require('joi');
const { aiFilterSchema, normalizeAiFilter } = require('../ai-filter');
const {
    filterFormSchema,
    selectionFromForm,
    validateFormFilter,
    filterFormValues,
    conditionRows,
    opOptions,
    MESSAGE_FIELD_SUGGESTIONS
} = require('./webhook-route-filter-form');

// How the page decides: the code-free filter, or the deprecated script while one is stored
const FILTER_MODES = ['filter', 'script'];

// The form fields of the section. No joi default on the lists: an absent field means the section
// was not on the page
const aiFilterFormSchema = {
    filterMode: Joi.string()
        .valid(...FILTER_MODES)
        .default('filter'),
    filterAccounts: filterFormSchema.filterAccounts,
    filterPaths: filterFormSchema.filterPaths,
    conditionField: filterFormSchema.conditionField,
    conditionOp: filterFormSchema.conditionOp,
    conditionValues: filterFormSchema.conditionValues,
    conditionCase: filterFormSchema.conditionCase
};

/**
 * The filter to store for a submitted form, or null when it selects nothing narrower than every
 * message, which is what no filter means too
 *
 * @param {Object} payload - the validated form payload
 * @returns {Object|null}
 * @throws {Error} with `details` naming the fields at fault, every section checked at once
 */
function aiFilterFromForm(payload) {
    const errors = {};
    const raw = selectionFromForm(payload, errors);
    return normalizeAiFilter(validateFormFilter(aiFilterSchema, raw, errors));
}

// The form values of a stored filter: the webhook form's, less what only a route has
const AI_FORM_FIELDS = ['filterAccounts', 'filterPaths', 'conditionField', 'conditionOp', 'conditionValues', 'conditionCase'];

/**
 * The form values of a stored filter
 *
 * @param {Object|null} filter - the stored openAiPreProcessingFilter
 * @returns {Object}
 */
function aiFilterFormValues(filter) {
    const values = filterFormValues({ filter: filter || null });
    return Object.fromEntries(AI_FORM_FIELDS.map(field => [field, values[field]]));
}

/**
 * What the section's markup needs from the form values
 *
 * @param {Object} values - form values
 * @returns {Object}
 */
function aiFilterViewContext(values) {
    return {
        // Only Inbox emails are ever sent (runLlmSummary()), so a folder list can only narrow that to
        // nothing; the field is shown only while a stored filter still holds one, so saving keeps it
        showFolders: !!String((values && values.filterPaths) || '').trim(),
        conditionRows: conditionRows(values || {}),
        conditionOpsBlank: opOptions('equals'),
        conditionFieldSuggestions: MESSAGE_FIELD_SUGGESTIONS
    };
}

module.exports = { FILTER_MODES, aiFilterFormSchema, aiFilterFromForm, aiFilterFormValues, aiFilterViewContext };
