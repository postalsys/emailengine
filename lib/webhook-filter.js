'use strict';

// The code-free filter of a webhook route. A route either runs operator scripts (`fn`/`map`,
// SubScript, full server privileges) or carries this filter, which is plain data evaluated here in
// plain JavaScript: no vm, no regular expression from the caller, no expression language. It is
// what a restricted credential (a narrowed or account-bound token, every MCP token) may write.
//
// Stored in the route content as `filter`:
//   events   - event names the route takes, or ['*'] for all of them
//   accounts - optional, account ids the route takes events of
//   paths    - optional, folder paths (matched like the sync matches them, so "inbox" names INBOX)
//              or special-use flags such as "\Inbox", which also match a Gmail message by label
//   fields   - optional, the payload fields to deliver ("account", "data.subject"). Without it the
//              whole payload is delivered
//
// A pure module, so the rules are unit tested without Redis (test/webhook-filter-test.js).

const Joi = require('joi');
const { samePath } = require('./utils/mailbox-path');

const FILTER_LIMITS = {
    events: 64,
    accounts: 100,
    paths: 50,
    fields: 50
};

// A field path: a top-level key, or `data.` followed by one to three keys. Keys are plain
// identifiers, which also keeps `__proto__`-style names from ever addressing anything but an own
// property (see pick() below)
const FIELD_PATH = /^(?:[A-Za-z][A-Za-z0-9_]{0,63}|data(?:\.[A-Za-z][A-Za-z0-9_]{0,63}){1,3})$/;

// Fields every projection carries, so a receiver can always tell what it got
const ALWAYS_FIELDS = ['event'];

const filterSchema = Joi.object({
    events: Joi.array()
        .items(Joi.string().trim().min(1).max(64).example('messageNew'))
        .min(1)
        .max(FILTER_LIMITS.events)
        .unique()
        .required()
        .example(['messageNew'])
        .description('Event names the route delivers, or ["*"] for every event')
        .label('WebhookRouteFilterEvents'),
    accounts: Joi.array()
        .items(Joi.string().trim().min(1).max(256).example('example'))
        .max(FILTER_LIMITS.accounts)
        .unique()
        .example(['example'])
        .description('Only deliver events of these accounts. Omit for every account')
        .label('WebhookRouteFilterAccounts'),
    paths: Joi.array()
        .items(Joi.string().trim().min(1).max(1024).example('INBOX'))
        .max(FILTER_LIMITS.paths)
        .unique()
        .example(['INBOX'])
        .description('Only deliver events of these folders. A folder path, or a special-use flag such as "\\Inbox". Omit for every folder')
        .label('WebhookRouteFilterPaths'),
    fields: Joi.array()
        .items(Joi.string().trim().pattern(FIELD_PATH).example('data.subject'))
        .max(FILTER_LIMITS.fields)
        .unique()
        .example(['account', 'event', 'data.id', 'data.subject'])
        .description('Payload fields to deliver: top-level names or data.* paths. "event" is always included. Omit to deliver the whole payload')
        .label('WebhookRouteFilterFields')
})
    .description('Code-free event filter. Use this or scripts, never both')
    .label('WebhookRouteFilter');

/**
 * Normalizes a filter for storage: trimmed, empty optional lists dropped.
 *
 * @param {Object} filter - a filter that passed filterSchema
 * @returns {Object}
 */
function normalizeFilter(filter) {
    const result = { events: [...new Set(filter.events)] };
    if (result.events.includes('*')) {
        result.events = ['*'];
    }
    for (const key of ['accounts', 'paths', 'fields']) {
        if (Array.isArray(filter[key]) && filter[key].length) {
            result[key] = [...new Set(filter[key])];
        }
    }
    return result;
}

// The folder of an event matches one entry: by path, or by the special-use flag of the folder or
// of the message (a Gmail message reports \Inbox through its labels, since it is listed from All Mail)
function folderMatches(payload, entry) {
    if (entry.startsWith('\\')) {
        const data = payload.data || {};
        return (
            payload.specialUse === entry ||
            data.messageSpecialUse === entry ||
            data.specialUse === entry ||
            (Array.isArray(data.labels) && data.labels.includes(entry))
        );
    }
    return samePath(payload.path, entry) || samePath(payload.data && payload.data.path, entry);
}

// An own property only: a key like `constructor` must not reach the prototype
function own(obj, key) {
    return obj && typeof obj === 'object' && Object.hasOwn(obj, key) ? obj[key] : undefined;
}

function pick(payload, fieldPath, target) {
    const keys = fieldPath.split('.');
    let value = payload;
    for (const key of keys) {
        value = own(value, key);
        if (typeof value === 'undefined') {
            return;
        }
    }

    let node = target;
    for (let i = 0; i < keys.length - 1; i++) {
        if (!own(node, keys[i])) {
            node[keys[i]] = {};
        }
        node = node[keys[i]];
    }
    node[keys[keys.length - 1]] = structuredClone(value);
}

/**
 * Compiles a stored filter into the two functions the queueing code calls.
 *
 * @param {Object} filter - the stored filter
 * @returns {{matches: Function, project: (Function|null)}} `matches(payload)` decides, `project(payload)`
 *          builds the delivered body (null when the whole payload is delivered)
 */
function compileFilter(filter) {
    filter = filter || {};
    const events = new Set([].concat(filter.events || []));
    const allEvents = events.has('*');
    const accounts = Array.isArray(filter.accounts) && filter.accounts.length ? new Set(filter.accounts) : null;
    const paths = Array.isArray(filter.paths) && filter.paths.length ? filter.paths : null;
    const fields = Array.isArray(filter.fields) && filter.fields.length ? [...new Set(ALWAYS_FIELDS.concat(filter.fields))] : null;

    const matches = payload => {
        if (!payload || typeof payload !== 'object') {
            return false;
        }
        if (!allEvents && !events.has(payload.event)) {
            return false;
        }
        if (accounts && !accounts.has(payload.account)) {
            return false;
        }
        if (paths && !paths.some(entry => folderMatches(payload, entry))) {
            return false;
        }
        return true;
    };

    const project = fields
        ? payload => {
              const result = {};
              for (const fieldPath of fields) {
                  // validated on write, checked again here for a filter stored some other way
                  if (FIELD_PATH.test(fieldPath)) {
                      pick(payload, fieldPath, result);
                  }
              }
              return result;
          }
        : null;

    return { matches, project };
}

/**
 * Whether stored route content carries scripts, the thing only unrestricted credentials may write
 *
 * @param {Object} content - the route content
 * @returns {Boolean}
 */
function hasScripts(content) {
    return !!(content && ((typeof content.fn === 'string' && content.fn.trim()) || (typeof content.map === 'string' && content.map.trim())));
}

module.exports = { filterSchema, normalizeFilter, compileFilter, hasScripts, FILTER_LIMITS, FIELD_PATH };
