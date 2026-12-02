'use strict';

// The webhook route form's two ways to pick events, and how the pages describe a route.
//
// The code-free filter is the default; its section of the form is parsed by
// webhook-route-filter-form.js. Scripts are deprecated (lib/deprecations.js) and kept until their
// removal date so existing routes can be read and converted; they run with full server
// privileges, which is also why the API keeps them to unrestricted tokens.

const tokens = require('../tokens');
const { parseHostEntry, MAX_TARGET_HOST_ENTRIES } = require('../webhook-route-policy');
const { parseCustomHeaders, parseLines } = require('./form-lists');
const { CONDITION_OP_LABELS } = require('../webhook-filter');
const { filterFromForm, formError } = require('./webhook-route-filter-form');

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
        conditions: [].concat(filter.conditions || []).map(condition => ({
            field: condition.field,
            op: CONDITION_OP_LABELS[condition.op] || condition.op,
            values: [].concat(condition.values || []),
            caseSensitive: !!condition.caseSensitive
        })),
        // the event name always travels with a projection (lib/webhook-filter.js)
        fields: filter.fields && filter.fields.length ? ['event'].concat(filter.fields.filter(field => field !== 'event')).join(', ') : '',
        template: filter.template ? JSON.stringify(filter.template, null, 2) : ''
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
    eventOptions,
    describeWriter,
    filterSummary,
    contentFromForm
};
