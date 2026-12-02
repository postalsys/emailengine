'use strict';

// The webhook route form's two ways to pick events, and how the pages describe a route.
//
// The code-free filter (lib/webhook-filter.js) is the default: event checkboxes and three line
// lists. Scripts are the advanced option, kept for the operator who needs them; they run with
// full server privileges, which is also why the API keeps them to unrestricted tokens.

const Joi = require('joi');
const tokens = require('../tokens');
const { filterSchema, normalizeFilter, hasScripts } = require('../webhook-filter');
const { assertFilterMatchesAccount, parseHostEntry, MAX_TARGET_HOST_ENTRIES } = require('../webhook-route-policy');
const { formBoolean } = require('../schemas');
const { parseCustomHeaders, parseLines } = require('./form-lists');

const ROUTE_MODES = ['filter', 'scripts'];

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
        .max(16 * 1024)
};

// Maps a filterSchema error path to the form field that carries it
const FILTER_FIELD_FOR = { events: 'filterEvents', accounts: 'filterAccounts', paths: 'filterPaths', fields: 'filterFields' };

function formError(field, message) {
    const err = new Error(message);
    err.details = { [field]: message };
    return err;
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
    const raw = { events: payload.filterAll ? ['*'] : [].concat(payload.filterEvents || []) };
    if (!raw.events.length) {
        throw formError('filterEvents', 'Choose at least one event, or All events');
    }
    for (const [key, field] of [
        ['accounts', 'filterAccounts'],
        ['paths', 'filterPaths'],
        ['fields', 'filterFields']
    ]) {
        const list = parseLines(payload[field]);
        if (list.length) {
            raw[key] = [...new Set(list)];
        }
    }

    const { error, value } = filterSchema.validate(raw, { abortEarly: true });
    if (error) {
        const detail = error.details[0];
        throw formError(FILTER_FIELD_FOR[detail.path[0]] || 'filterEvents', detail.message.replace(/"[^"]*"/, 'This entry'));
    }
    const filter = normalizeFilter(value);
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
    return {
        routeMode: !filter && hasScripts(content) ? 'scripts' : 'filter',
        filterAll: events.includes('*'),
        filterEvents: events.filter(event => event !== '*'),
        filterAccounts: ((filter && filter.accounts) || []).join('\n'),
        filterPaths: ((filter && filter.paths) || []).join('\n'),
        filterFields: ((filter && filter.fields) || []).join('\n')
    };
}

/**
 * The event checkboxes, each marked from the submitted or stored values.
 *
 * @param {Array} notificationTypes - `{ name, description }` entries
 * @param {Object} values - form values
 * @returns {Array}
 */
function eventOptions(notificationTypes, values) {
    const selected = new Set([].concat(values.filterEvents || []));
    return notificationTypes.map(type => {
        // "New email - A new email is found in a folder (new email)": the short name is the label,
        // the rest is what hovering it says
        const [label, ...rest] = String(type.description || type.name).split(' - ');
        return { name: type.name, label, title: `${type.name}: ${rest.join(' - ') || label}`, checked: selected.has(type.name) };
    });
}

/**
 * Who a route's createdBy / updatedBy names, for the detail page: the admin interface, the API, or
 * an access token (linked while it exists, named by its id prefix once it is gone).
 *
 * @param {String} [value]
 * @returns {Promise<Object|null>} `{ label, href?, revoked? }`
 */
async function describeWriter(value) {
    if (!value) {
        return null;
    }
    if (value === 'admin') {
        return { label: 'Admin interface' };
    }
    if (!/^[0-9a-f]{64}$/i.test(value)) {
        return { label: 'API' };
    }
    try {
        const tokenData = await tokens.get(value, true, { allowExpired: true });
        return { label: tokenData.description || `Access token ${value.slice(0, 8)}`, href: `/admin/tokens/token/${value}` };
    } catch (err) {
        return { label: `Access token ${value.slice(0, 8)}`, revoked: true };
    }
}

/**
 * What the detail page shows of a route's filter, in words.
 *
 * @param {Object} filter - stored filter
 * @param {Array} notificationTypes - `{ name, description }` entries
 * @returns {Object}
 */
function filterSummary(filter, notificationTypes) {
    const events = [].concat(filter.events || []);
    const describe = new Map(notificationTypes.map(type => [type.name, type.description]));
    return {
        allEvents: events.includes('*'),
        events: events.filter(event => event !== '*').map(name => ({ name, description: describe.get(name) || name })),
        accounts: [].concat(filter.accounts || []).join(', '),
        paths: [].concat(filter.paths || []).join(', '),
        // the event name always travels with a projection (lib/webhook-filter.js)
        fields: filter.fields && filter.fields.length ? ['event'].concat(filter.fields.filter(field => field !== 'event')).join(', ') : ''
    };
}

/**
 * The content and custom headers a submitted admin form stores.
 *
 * @param {Object} payload - the validated form payload
 * @param {Function} parseScripts - the scripts parser of the form (parseWebhookForm)
 * @param {String|null} [account] - the route's account binding
 * @returns {{content: Object, customHeaders: Array}}
 */
function contentFromForm(payload, parseScripts, account) {
    if (payload.routeMode === 'scripts') {
        const { contentFn, contentMap, customHeaders } = parseScripts(payload);
        return { content: { fn: contentFn, map: contentMap }, customHeaders };
    }
    return { content: { filter: filterFromForm(payload, account) }, customHeaders: parseCustomHeaders(payload.customHeaders) };
}

/**
 * The `webhookRouteTargetHosts` setting from the Webhooks configuration page's textarea, one host
 * per line.
 *
 * @param {String} text
 * @returns {Array<String>}
 * @throws {Error} with `details` naming the field, for an entry that is not a host
 */
function targetHostsFromForm(text) {
    const entries = [...new Set(parseLines(text))];
    const invalid = entries.find(entry => !parseHostEntry(entry));
    if (invalid) {
        throw formError('webhookRouteTargetHosts', `"${invalid}" is not a host. Use hooks.example.com, hooks.example.com:8443 or *.example.com`);
    }
    if (entries.length > MAX_TARGET_HOST_ENTRIES) {
        throw formError('webhookRouteTargetHosts', `List at most ${MAX_TARGET_HOST_ENTRIES} hosts`);
    }
    return entries;
}

module.exports = {
    targetHostsFromForm,
    filterFormSchema,
    filterFromForm,
    filterFormValues,
    eventOptions,
    describeWriter,
    filterSummary,
    contentFromForm,
    ROUTE_MODES
};
