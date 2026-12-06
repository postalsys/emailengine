'use strict';

// The code-free filter section of the webhook route form (views/partials/webhook_form.hbs): the
// posted event checkboxes, line lists, condition rows and "what to send" choice turned into a
// stored filter (lib/webhook-filter.js), and a stored filter turned back into form values. Moved
// out of webhook-route-form.js when conditions and the template came in.

const Joi = require('joi');
const { filterSchema, normalizeFilter, hasScripts, CONDITION_OPS, CONDITION_OP_LABELS, VALUELESS_OPS, FILTER_LIMITS } = require('../webhook-filter');
const { assertFilterMatchesAccount } = require('../webhook-route-policy');
const { formBoolean } = require('../schemas');
const { parseLines } = require('./form-lists');

const ROUTE_MODES = ['filter', 'scripts'];

function formError(field, message) {
    const err = new Error(message);
    err.details = { [field]: message };
    return err;
}

// What a code-free route sends
const OUTPUT_MODES = ['payload', 'fields', 'template'];

// Fields a condition commonly tests, offered as suggestions in the field input
const MESSAGE_FIELD_SUGGESTIONS = [
    'account',
    'path',
    'data.subject',
    'data.from.address',
    'data.from.name',
    'data.to.address',
    'data.cc.address',
    'data.replyTo.address',
    'data.sender.address',
    'data.messageId',
    'data.labels',
    'data.flags',
    'data.attachments.filename',
    'data.attachments.contentType',
    'data.text.plain'
];

// What a condition on a new message tests (the AI page), and on any event, which adds the fields
// of the bounce and complaint events
const CONDITION_FIELD_SUGGESTIONS = MESSAGE_FIELD_SUGGESTIONS.concat(['data.bounceMessage', 'data.recipient']);

// The form fields of the code-free filter. No joi default on any of them: an absent field means
// the section was not on the page (see the `in request.payload` note in .claude/rules/admin-ui.md)
const filterFormSchema = {
    routeMode: Joi.string()
        .valid(...ROUTE_MODES)
        .default('filter'),
    filterAll: formBoolean(),
    filterEvents: Joi.array().items(Joi.string().max(64)).single().max(64),
    filterAccounts: Joi.string()
        .allow('')
        .max(64 * 1024),
    filterPaths: Joi.string()
        .allow('')
        .max(64 * 1024),
    filterFields: Joi.string()
        .allow('')
        .max(16 * 1024),
    // One entry per condition row, in row order; every row posts each of the four
    conditionField: Joi.array()
        .items(Joi.string().allow('').max(256))
        .single()
        .max(FILTER_LIMITS.conditions + 5),
    conditionOp: Joi.array()
        .items(Joi.string().valid(...CONDITION_OPS))
        .single()
        .max(FILTER_LIMITS.conditions + 5),
    conditionValues: Joi.array()
        .items(
            Joi.string()
                .allow('')
                .max(64 * 1024)
        )
        .single()
        .max(FILTER_LIMITS.conditions + 5),
    conditionCase: Joi.array()
        .items(Joi.string().valid('ignore', 'match'))
        .single()
        .max(FILTER_LIMITS.conditions + 5),
    outputMode: Joi.string().valid(...OUTPUT_MODES),
    filterTemplate: Joi.string()
        .allow('')
        .max(64 * 1024)
};

// Maps a filterSchema error path to the form field that carries it
const FILTER_FIELD_FOR = {
    events: 'filterEvents',
    accounts: 'filterAccounts',
    paths: 'filterPaths',
    conditions: 'filterConditions',
    fields: 'filterFields',
    template: 'filterTemplate'
};

// The four lists every condition row posts (or a stored filter reads back into), paired up by
// position
function zipConditions(values) {
    const fields = [].concat((values && values.conditionField) || []);
    const ops = [].concat((values && values.conditionOp) || []);
    const valueTexts = [].concat((values && values.conditionValues) || []);
    const cases = [].concat((values && values.conditionCase) || []);
    return fields.map((field, i) => ({ field: field || '', op: ops[i] || 'equals', values: valueTexts[i] || '', caseMatch: cases[i] === 'match' }));
}

// The operator choices of a condition row's select, each marked when it is a test without values
function opOptions(selected) {
    return CONDITION_OPS.map(op => ({ value: op, label: CONDITION_OP_LABELS[op], selected: op === selected, valueless: VALUELESS_OPS.includes(op) }));
}

/**
 * The condition rows of a submitted form, blank rows left out.
 *
 * @param {Object} payload - the validated form payload
 * @returns {Array<{field: String, op: String, values: Array<String>, caseSensitive: Boolean}>}
 */
function conditionsFromForm(payload) {
    const rows = [];
    for (const posted of zipConditions(payload)) {
        const field = posted.field.trim();
        const op = posted.op;
        const list = [...new Set(parseLines(posted.values))];
        if (!field && !list.length) {
            continue;
        }
        if (!field) {
            throw formError('filterConditions', `Condition ${rows.length + 1} has values but no field. Name the field to test, such as data.subject`);
        }
        const row = { field, op };
        if (!VALUELESS_OPS.includes(op)) {
            if (!list.length) {
                throw formError('filterConditions', `The condition on ${field} needs at least one value`);
            }
            row.values = list;
        }
        if (posted.caseMatch) {
            row.caseSensitive = true;
        }
        rows.push(row);
    }
    return rows;
}

// What a submitted form sends: the explicit choice, or, for a form posted without one, fields
// when some are listed
function outputModeOf(payload) {
    if (OUTPUT_MODES.includes(payload.outputMode)) {
        return payload.outputMode;
    }
    return parseLines(payload.filterFields).length ? 'fields' : 'payload';
}

/**
 * The template of a submitted form, parsed.
 *
 * @param {String} text
 * @returns {Object}
 * @throws {Error} with `details` naming the field
 */
function templateFromForm(text) {
    if (!text || !text.trim()) {
        throw formError('filterTemplate', 'Enter the JSON body to send, or choose another option');
    }
    let template;
    try {
        template = JSON.parse(text);
    } catch (err) {
        throw formError('filterTemplate', `This is not valid JSON: ${err.message}`);
    }
    if (!template || typeof template !== 'object' || Array.isArray(template)) {
        throw formError('filterTemplate', 'The template must be a JSON object, such as { "text": "{{data.subject}}" }');
    }
    return template;
}

// A filterSchema error as the form shows it: the message a custom rule threw, or joi's message
// with the schema's own label for the field ("WebhookRouteFilterEvents") read as "This entry"
function readableFilterError(detail) {
    if (detail.context && detail.context.error) {
        return detail.context.error.message;
    }
    const label = detail.context && detail.context.label;
    const prefix = label ? `"${label}" ` : null;
    return prefix && detail.message.startsWith(prefix) ? `This entry ${detail.message.slice(prefix.length)}` : detail.message;
}

/**
 * The parts of a submitted form both filter forms share (the webhook route form and the AI page):
 * the account and folder lists and the condition rows. Problems go into `errors` by form field
 *
 * @param {Object} payload - the validated form payload
 * @param {Object} errors - form field to message, added to
 * @returns {Object} `{ accounts?, paths?, conditions? }`
 */
function selectionFromForm(payload, errors) {
    const raw = {};
    for (const [key, field] of [
        ['accounts', 'filterAccounts'],
        ['paths', 'filterPaths']
    ]) {
        const list = parseLines(payload[field]);
        if (list.length) {
            raw[key] = [...new Set(list)];
        }
    }
    try {
        const conditions = conditionsFromForm(payload);
        if (conditions.length) {
            raw.conditions = conditions;
        }
    } catch (err) {
        if (!err.details) {
            throw err;
        }
        Object.assign(errors, err.details);
    }
    return raw;
}

/**
 * Validates a filter built from a form and throws every problem at once, each on its form field
 *
 * @param {Object} schema - the joi schema of the stored filter
 * @param {Object} raw - the filter as the form gave it
 * @param {Object} errors - problems found while building it, form field to message
 * @returns {Object} the validated filter
 * @throws {Error} with `details` naming the fields
 */
function validateFormFilter(schema, raw, errors) {
    const { error, value } = schema.validate(raw, { abortEarly: false });
    for (const detail of (error && error.details) || []) {
        const key = detail.path[0];
        const field = FILTER_FIELD_FOR[key] || 'filterEvents';
        if (field in errors) {
            continue;
        }
        let message = readableFilterError(detail);
        if (key === 'conditions' && typeof detail.path[1] === 'number') {
            message = `Condition ${detail.path[1] + 1}: ${message}`;
        }
        errors[field] = message;
    }

    if (Object.keys(errors).length) {
        const err = new Error(Object.values(errors)[0]);
        err.details = errors;
        throw err;
    }
    return value;
}

/**
 * The stored filter for a submitted form. A bound route's filter may not name other accounts.
 *
 * @param {Object} payload - the validated form payload
 * @param {String|null} [account] - the route's account binding
 * @returns {Object} the filter to store
 * @throws {Error} with `details` naming the field
 */
function filterFromForm(payload, account) {
    // Every section is checked before anything is reported, so the form shows all of its
    // problems at once rather than one per submit
    const errors = {};

    const events = payload.filterAll ? ['*'] : [].concat(payload.filterEvents || []);
    if (!events.length) {
        errors.filterEvents = 'Choose at least one event, or All events';
    }
    const raw = Object.assign({ events }, selectionFromForm(payload, errors));

    const outputMode = outputModeOf(payload);
    if (outputMode === 'fields') {
        const list = parseLines(payload.filterFields);
        if (list.length) {
            raw.fields = [...new Set(list)];
        } else {
            errors.filterFields = 'List at least one field, or choose another option';
        }
    } else if (outputMode === 'template') {
        try {
            raw.template = templateFromForm(payload.filterTemplate);
        } catch (err) {
            if (!err.details) {
                throw err;
            }
            Object.assign(errors, err.details);
        }
    }

    const filter = normalizeFilter(validateFormFilter(filterSchema, raw, errors));
    try {
        assertFilterMatchesAccount(filter, account || null);
    } catch (err) {
        throw formError('filterAccounts', err.message);
    }
    return filter;
}

/**
 * The form values of a stored route's filter section, and which section starts selected.
 *
 * @param {Object} [content] - stored route content
 * @returns {Object}
 */
function filterFormValues(content) {
    const filter = (content && content.filter) || null;
    const events = filter ? filter.events || [] : [];
    const conditions = (filter && filter.conditions) || [];
    let outputMode = 'payload';
    if (filter && filter.template) {
        outputMode = 'template';
    } else if (filter && filter.fields && filter.fields.length) {
        outputMode = 'fields';
    }
    return {
        routeMode: !filter && hasScripts(content) ? 'scripts' : 'filter',
        filterAll: events.includes('*'),
        filterEvents: events.filter(event => event !== '*'),
        filterAccounts: ((filter && filter.accounts) || []).join('\n'),
        filterPaths: ((filter && filter.paths) || []).join('\n'),
        conditionField: conditions.map(condition => condition.field),
        conditionOp: conditions.map(condition => condition.op),
        conditionValues: conditions.map(condition => [].concat(condition.values || []).join('\n')),
        conditionCase: conditions.map(condition => (condition.caseSensitive ? 'match' : 'ignore')),
        outputMode,
        filterFields: ((filter && filter.fields) || []).join('\n'),
        filterTemplate: filter && filter.template ? JSON.stringify(filter.template, null, 2) : ''
    };
}

/**
 * The condition rows the form renders, from stored or submitted values, with one blank row when
 * there are none so the section shows how a condition reads.
 *
 * @param {Object} values - form values
 * @returns {Array<Object>}
 */
function conditionRows(values) {
    const rows = zipConditions(values);
    if (!rows.length) {
        rows.push({ field: '', op: 'equals', values: '', caseMatch: false });
    }
    return rows.map((row, index) => ({ ...row, index, valueless: VALUELESS_OPS.includes(row.op), ops: opOptions(row.op) }));
}

/**
 * Which "what to send" option the form shows selected.
 *
 * @param {Object} values - form values
 * @returns {Object} `{ outputPayload, outputFields, outputTemplate }`
 */
function outputModeFlags(values) {
    const mode = outputModeOf(values || {});
    return { outputPayload: mode === 'payload', outputFields: mode === 'fields', outputTemplate: mode === 'template' };
}

module.exports = {
    CONDITION_FIELD_SUGGESTIONS,
    MESSAGE_FIELD_SUGGESTIONS,
    selectionFromForm,
    validateFormFilter,
    filterFormSchema,
    filterFromForm,
    filterFormValues,
    conditionRows,
    opOptions,
    outputModeFlags,
    formError
};
