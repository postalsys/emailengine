'use strict';

// The code-free filter of a webhook route. A route either runs operator scripts (`fn`/`map`,
// SubScript, full server privileges, deprecated - see lib/deprecations.js) or carries this filter,
// which is plain data evaluated here in plain JavaScript: no vm, no regular expression from the
// caller, no expression language. It is what a restricted credential (a narrowed or account-bound
// token, every MCP token) may write, and what replaces the scripts.
//
// Stored in the route content as `filter`:
//   events     - event names the route takes, or ['*'] for all of them
//   accounts   - optional, account ids the route takes events of
//   paths      - optional, folder paths (matched like the sync matches them, so "inbox" names INBOX)
//                or special-use flags such as "\Inbox", which also match a Gmail message by label
//   conditions - optional, payload tests that must all hold: { field, op, values, caseSensitive }.
//                A field that reaches an array tests every element ("data.to.address" is each
//                recipient); a positive operator holds when any element equals/contains/... any
//                value, a negated one when none does
//   fields     - optional, the payload fields to deliver ("account", "data.subject"). Without it
//                (and without a template) the whole payload is delivered
//   template   - optional, instead of fields: the JSON body to deliver, whose strings may carry
//                {{data.subject}} placeholders with fallbacks, {{data.from.name|data.from.address|"someone"}},
//                and an optional length limit last, {{data.subject|truncate:256}}
//
// A pure module, so the rules are unit tested without Redis (test/webhook-filter-test.js).

const Joi = require('joi');
const { fixedMessages } = require('./utils/joi-messages');
const { samePath } = require('./utils/mailbox-path');

const FILTER_LIMITS = {
    events: 64,
    accounts: 100,
    paths: 50,
    fields: 50,
    conditions: 20,
    conditionValues: 50,
    conditionValueLength: 1024,
    // A filter runs on threads all accounts share, so the work of one is bounded, not only its
    // counts: a substring search can cost the length of the text times the length of the value
    searchValuesLength: 8192,
    searchedText: 64 * 1024,
    testedEntries: 4096,
    templateBytes: 16 * 1024,
    templateDepth: 8,
    templatePlaceholders: 200,
    renderedSize: 256 * 1024,
    truncate: 100000
};

// A field path: a top-level key, or `data.` followed by one to three keys. Keys are plain
// identifiers (a data key may also hold a hyphen, as header names do), which also keeps
// `__proto__`-style names from ever addressing anything but an own property (see own() below)
const FIELD_PATH = /^(?:[A-Za-z][A-Za-z0-9_]{0,63}|data(?:\.[A-Za-z][A-Za-z0-9_-]{0,63}){1,3})$/;

// Fields every projection carries, so a receiver can always tell what it got
const ALWAYS_FIELDS = ['event'];

// The condition operators, and how each reads in the admin form, on the route page and in the
// filter test's explanation
const CONDITION_OP_LABELS = {
    equals: 'is',
    notEquals: 'is not',
    contains: 'contains',
    notContains: 'does not contain',
    startsWith: 'starts with',
    endsWith: 'ends with',
    exists: 'is set',
    notExists: 'is not set'
};
const CONDITION_OPS = Object.keys(CONDITION_OP_LABELS);
const VALUELESS_OPS = ['exists', 'notExists'];

// A negated operator holds when its positive form does not
const NEGATED = { notEquals: 'equals', notContains: 'contains', notExists: 'exists' };

const STRING_TESTS = {
    equals: (actual, expected) => actual === expected,
    contains: (actual, expected) => actual.includes(expected),
    startsWith: (actual, expected) => actual.startsWith(expected),
    endsWith: (actual, expected) => actual.endsWith(expected)
};

// `{{ ... }}` in a template string. Braces never appear inside one, so a literal can not hold them
const PLACEHOLDER = /\{\{([^{}]*)\}\}/g;

// One alternative of a placeholder: a JSON string literal
const LITERAL = /^"(?:[^"\\]|\\.)*"$/;

// The length limit that may end a placeholder, `truncate:256`
const TRUNCATE = /^truncate\s*:\s*(\d+)$/;

// What a shortened value ends with, counted in its limit
const ELLIPSIS = '\u2026';

// Template keys that would reach a prototype when the body is decoded by msgpack or assigned
const FORBIDDEN_KEYS = new Set(['__proto__']);

/**
 * Parses the expression inside `{{ }}`: field paths separated by `|`, the first one with a value
 * wins, an optional quoted literal after them, and an optional `truncate:N` last.
 *
 * @param {String} expression
 * @returns {{alternatives: Array<{path: String}|{literal: String}>, limit: (Number|null)}}
 * @throws {Error} naming what is wrong
 */
function parsePlaceholder(expression) {
    const alternatives = [];
    const parts = splitAlternatives(expression);
    let limit = null;
    const truncate = parts.length > 1 && TRUNCATE.exec(parts[parts.length - 1].trim());
    if (truncate) {
        parts.pop();
        limit = Number(truncate[1]);
        if (limit < 1 || limit > FILTER_LIMITS.truncate) {
            throw new Error(`In {{${expression}}}, truncate takes a length from 1 to ${FILTER_LIMITS.truncate}`);
        }
    }
    for (let i = 0; i < parts.length; i++) {
        const part = parts[i].trim();
        if (LITERAL.test(part)) {
            if (i !== parts.length - 1) {
                throw new Error(`In {{${expression}}}, a quoted default can only be the last alternative`);
            }
            alternatives.push({ literal: JSON.parse(part) });
            continue;
        }
        if (/^truncate\b/.test(part)) {
            // a bare "truncate" would otherwise read as a top-level field of that name
            throw new Error(`In {{${expression}}}, truncate goes last, after a field and with a length, as data.subject|truncate:256`);
        }
        if (!FIELD_PATH.test(part)) {
            throw new Error(`{{${expression}}} names "${part}", which is not a field path such as data.subject or a quoted default`);
        }
        alternatives.push({ path: part });
    }
    return { alternatives, limit };
}

// Splits on `|` outside quoted literals
function splitAlternatives(expression) {
    const parts = [];
    let current = '';
    let quoted = false;
    for (let i = 0; i < expression.length; i++) {
        const char = expression[i];
        if (quoted && char === '\\') {
            current += char + (expression[i + 1] || '');
            i++;
            continue;
        }
        if (char === '"') {
            quoted = !quoted;
        }
        if (char === '|' && !quoted) {
            parts.push(current);
            current = '';
            continue;
        }
        current += char;
    }
    parts.push(current);
    return parts;
}

/**
 * Checks a template: its size, depth, keys and every placeholder.
 *
 * @param {Object} template
 * @returns {String|null} what is wrong, or null
 */
function templateProblem(template) {
    let size;
    try {
        size = Buffer.byteLength(JSON.stringify(template));
    } catch (err) {
        return 'The template must be plain JSON';
    }
    if (size > FILTER_LIMITS.templateBytes) {
        return `The template must be at most ${FILTER_LIMITS.templateBytes} bytes as JSON`;
    }

    let placeholders = 0;
    const walk = (node, depth) => {
        if (depth > FILTER_LIMITS.templateDepth) {
            throw new Error(`The template can be nested at most ${FILTER_LIMITS.templateDepth} levels deep`);
        }
        if (typeof node === 'string') {
            for (const match of node.matchAll(PLACEHOLDER)) {
                parsePlaceholder(match[1]);
                if (++placeholders > FILTER_LIMITS.templatePlaceholders) {
                    throw new Error(`The template can hold at most ${FILTER_LIMITS.templatePlaceholders} placeholders`);
                }
            }
            return;
        }
        if (Array.isArray(node)) {
            node.forEach(item => walk(item, depth + 1));
            return;
        }
        if (node && typeof node === 'object') {
            for (const key of Object.keys(node)) {
                if (FORBIDDEN_KEYS.has(key)) {
                    throw new Error(`The template can not use "${key}" as a key`);
                }
                walk(node[key], depth + 1);
            }
        }
    };

    try {
        walk(template, 1);
    } catch (err) {
        return err.message;
    }
    return null;
}

// A field path that does not parse, in words rather than as the pattern
const FIELD_PATH_MESSAGES = {
    'string.pattern.base': '"{#value}" is not a field path: use a top-level name such as account, or a data path such as data.subject'
};

const conditionSchema = Joi.object({
    field: Joi.string()
        .trim()
        .pattern(FIELD_PATH)
        .messages(fixedMessages(FIELD_PATH_MESSAGES))
        .required()
        .example('data.from.address')
        .description('Payload field to test: a top-level name or a data.* path. A path through a list, such as data.to.address, tests every entry'),
    op: Joi.string()
        .valid(...CONDITION_OPS)
        .required()
        .example('endsWith')
        .description('How to test the field. The negated operators hold when no entry matches, including when the field is missing')
        .label('WebhookRouteConditionOperator'),
    values: Joi.array()
        .items(Joi.string().min(1).max(FILTER_LIMITS.conditionValueLength).example('@example.com'))
        .single()
        .min(1)
        .max(FILTER_LIMITS.conditionValues)
        .when('op', { is: Joi.valid(...VALUELESS_OPS), then: Joi.forbidden(), otherwise: Joi.required() })
        .example(['@example.com'])
        .description('Values to test against; the condition holds when any of them matches. Not used by exists and notExists')
        .label('WebhookRouteConditionValues'),
    caseSensitive: Joi.boolean().example(false).description('Compare letter case too. By default the case is ignored')
}).label('WebhookRouteFilterCondition');

// The characters all contains and notContains values of a filter add up to
function searchValuesLength(conditions) {
    let length = 0;
    for (const condition of [].concat(conditions || [])) {
        if (condition && (NEGATED[condition.op] || condition.op) === 'contains') {
            length += [].concat(condition.values || []).reduce((sum, value) => sum + String(value).length, 0);
        }
    }
    return length;
}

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
    conditions: Joi.array()
        .items(conditionSchema)
        .max(FILTER_LIMITS.conditions)
        .custom(value => {
            if (searchValuesLength(value) > FILTER_LIMITS.searchValuesLength) {
                throw new Error(`The values of all contains and notContains conditions can add up to at most ${FILTER_LIMITS.searchValuesLength} characters`);
            }
            return value;
        })
        .example([{ field: 'data.from.address', op: 'endsWith', values: ['@example.com'] }])
        .description('Payload tests that must all hold for an event to be delivered. Omit to deliver every event the other lists select')
        .label('WebhookRouteFilterConditions'),
    fields: Joi.array()
        .items(Joi.string().trim().pattern(FIELD_PATH).messages(fixedMessages(FIELD_PATH_MESSAGES)).example('data.subject'))
        .max(FILTER_LIMITS.fields)
        .unique()
        .example(['account', 'event', 'data.id', 'data.subject'])
        .description('Payload fields to deliver: top-level names or data.* paths. "event" is always included. Omit to deliver the whole payload')
        .label('WebhookRouteFilterFields'),
    template: Joi.object()
        .unknown(true)
        .custom(value => {
            // thrown rather than passed to helpers.message(), which would read the {{ }} of a
            // placeholder in the text as a joi template
            const problem = templateProblem(value);
            if (problem) {
                throw new Error(problem);
            }
            return value;
        })
        .example({ text: 'New email from {{data.from.name|data.from.address}}: {{data.subject|"(no subject)"|truncate:200}}' })
        .description(
            'The JSON body to deliver instead of the payload. Strings may hold {{field.path}} placeholders: several paths separated by | fall back in turn, a quoted default may follow them, and truncate:N at the very end shortens the value to N characters, ending it with an ellipsis. A string that is only a placeholder keeps the value as it is (an object, a list, a number) unless it is truncated; inside text, addresses read as "Name <address>" and lists are joined with commas. Use this or fields, not both'
        )
        .label('WebhookRouteFilterTemplate')
})
    .oxor('fields', 'template')
    .messages(fixedMessages({ 'object.oxor': 'Use fields or template, not both' }))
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
    if (Array.isArray(filter.conditions) && filter.conditions.length) {
        result.conditions = filter.conditions.map(condition => {
            const entry = { field: condition.field, op: condition.op };
            if (!VALUELESS_OPS.includes(condition.op)) {
                entry.values = [...new Set([].concat(condition.values || []))];
            }
            if (condition.caseSensitive) {
                entry.caseSensitive = true;
            }
            return entry;
        });
    }
    if (filter.template && typeof filter.template === 'object') {
        result.template = filter.template;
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

/**
 * The keys of a field path, split once when a filter is compiled.
 *
 * @param {String} fieldPath
 * @returns {Array<String>|null} null for a path that does not parse (validated on write, checked
 *          again here for a filter stored some other way)
 */
function pathKeys(fieldPath) {
    return typeof fieldPath === 'string' && FIELD_PATH.test(fieldPath) ? fieldPath.split('.') : null;
}

/**
 * Every value a field path reaches. A list met on the way is walked entry by entry, so
 * data.to.address reaches the address of each recipient.
 *
 * @param {Object} payload
 * @param {Array<String>|null} keys - from pathKeys()
 * @returns {{values: Array, list: Boolean}} the values found (null and undefined left out), and
 *          whether the path went through a list
 */
function resolve(payload, keys) {
    if (!keys) {
        return { values: [], list: false };
    }
    let nodes = [payload];
    let list = false;
    for (const key of keys) {
        const next = [];
        for (const node of nodes) {
            if (Array.isArray(node)) {
                list = true;
            }
            for (const item of Array.isArray(node) ? node : [node]) {
                const value = own(item, key);
                if (value !== undefined && value !== null) {
                    next.push(value);
                }
            }
        }
        nodes = next;
        if (!nodes.length) {
            break;
        }
    }
    return { values: nodes, list };
}

// The text values among resolved values, a list's entries included
function textValues(values, depth = 0) {
    const result = [];
    for (const value of values) {
        if (typeof value === 'string') {
            result.push(value);
        } else if (typeof value === 'number' || typeof value === 'boolean') {
            result.push(String(value));
        } else if (Array.isArray(value) && depth < 3) {
            result.push(...textValues(value, depth + 1));
        }
    }
    return result;
}

// The part of the texts a substring search reads: the first FILTER_LIMITS.searchedText characters
function searchedTexts(texts) {
    let left = FILTER_LIMITS.searchedText;
    const result = [];
    for (const text of texts) {
        if (left <= 0) {
            break;
        }
        result.push(text.slice(0, left));
        left -= text.length;
    }
    return result;
}

// A value counts as present unless it is empty
function present(value) {
    return value !== '' && !(Array.isArray(value) && !value.length);
}

/**
 * Compiles one condition into a predicate over the payload.
 *
 * @param {Object} condition - a stored condition
 * @returns {Function} payload => Boolean
 */
function compileCondition(condition) {
    const op = (condition && condition.op) || '';
    const keys = pathKeys(condition && condition.field);
    const positive = NEGATED[op] || op;
    const fold = condition && condition.caseSensitive ? value => value : value => value.toLowerCase();
    const expected = textValues([].concat((condition && condition.values) || [])).map(fold);
    const expectedSet = new Set(expected);
    const entries = payload => textValues(resolve(payload, keys).values).slice(0, FILTER_LIMITS.testedEntries);
    const actual = payload => (positive === 'contains' ? searchedTexts(entries(payload)) : entries(payload)).map(fold);

    let holds;
    if (positive === 'exists') {
        holds = payload => resolve(payload, keys).values.some(present);
    } else if (positive === 'equals') {
        holds = payload => actual(payload).some(value => expectedSet.has(value));
    } else if (Object.hasOwn(STRING_TESTS, positive)) {
        const test = STRING_TESTS[positive];
        holds = payload => actual(payload).some(value => expected.some(entry => test(value, entry)));
    } else {
        // an operator this version does not know: never deliver on a guess
        return () => false;
    }

    return NEGATED[op] ? payload => !holds(payload) : holds;
}

// How a value reads inside text: an address as "Name <address>", a list joined with commas
function asText(value) {
    if (value === undefined || value === null) {
        return '';
    }
    if (typeof value === 'string') {
        return value;
    }
    if (typeof value === 'number' || typeof value === 'boolean') {
        return String(value);
    }
    if (Array.isArray(value)) {
        return value
            .map(asText)
            .filter(text => text)
            .join(', ');
    }
    if (typeof value === 'object') {
        const address = own(value, 'address');
        if (typeof address === 'string') {
            const name = own(value, 'name');
            return typeof name === 'string' && name ? `${name} <${address}>` : address;
        }
        return JSON.stringify(value);
    }
    return '';
}

// The alternatives of a placeholder with their paths split, for placeholderValue(), and its limit
function compilePlaceholder(expression) {
    const { alternatives, limit } = parsePlaceholder(expression);
    return {
        alternatives: alternatives.map(alternative => ('literal' in alternative ? alternative : { keys: pathKeys(alternative.path) })),
        limit
    };
}

/**
 * Shortens text to at most `limit` UTF-16 code units, the strictest way a destination counts
 * (Discord, Slack), ending it with an ellipsis that counts toward the limit. A surrogate pair is
 * never split.
 *
 * @param {String} text
 * @param {Number} limit
 * @returns {String}
 */
function truncateText(text, limit) {
    if (text.length <= limit) {
        return text;
    }
    let end = limit - ELLIPSIS.length;
    const code = text.charCodeAt(end - 1);
    if (code >= 0xd800 && code <= 0xdbff) {
        end--;
    }
    return text.slice(0, Math.max(end, 0)).trimEnd() + ELLIPSIS;
}

/**
 * The size budget of one rendered body: `renderedSize` characters, or twice the event when that is
 * more, so a template can always hold the largest field of an event but can not repeat it at will.
 *
 * @param {Object} payload
 * @returns {Function} (value) => void, counts a value and throws once the budget is spent
 */
function renderBudget(payload) {
    let limit = FILTER_LIMITS.renderedSize;
    let measured = false;
    let used = 0;
    return value => {
        used += typeof value === 'string' ? value.length : (JSON.stringify(value) || '').length;
        if (used > limit && !measured) {
            // only now, most bodies are far smaller than this
            measured = true;
            limit = Math.max(limit, 2 * JSON.stringify(payload).length);
        }
        if (used > limit) {
            const err = new Error(`The template renders more than ${limit} characters for this event`);
            err.statusCode = 400;
            err.code = 'TemplateOutputTooLarge';
            throw err;
        }
    };
}

// The rendered value of a placeholder: a copy of the value as it is, or with a limit, its text shortened
function renderPlaceholder(payload, placeholder, inText, charge) {
    const value = placeholderValue(payload, placeholder.alternatives);
    // text when it is shortened or goes inside text, otherwise the value with its type
    const rendered = placeholder.limit ? truncateText(asText(value), placeholder.limit) : inText ? asText(value) : value;
    charge(rendered);
    // a copy, so a body never shares an object with the payload it came from
    return typeof rendered === 'string' ? rendered : structuredClone(rendered);
}

// The value of a placeholder: the first alternative that has one, or the quoted default. An
// empty value (an empty string or list) moves on to the next alternative, the way `a || b` does,
// but is what the placeholder renders when no alternative has more than that
function placeholderValue(payload, alternatives) {
    let empty = null;
    for (const alternative of alternatives) {
        if ('literal' in alternative) {
            return alternative.literal;
        }
        const { values, list } = resolve(payload, alternative.keys);
        const found = values.filter(present);
        if (found.length) {
            return list ? found : found[0];
        }
        if (values.length && empty === null) {
            empty = list ? [] : values[0];
        }
    }
    return empty;
}

// A template string compiled into a renderer: the whole string as one placeholder keeps the
// value's type, text with placeholders is split into its literal and placeholder parts once here
function compileTemplateString(text) {
    const matches = [...text.matchAll(PLACEHOLDER)];
    if (!matches.length) {
        return () => text;
    }
    let parts;
    try {
        parts = [];
        let position = 0;
        for (const match of matches) {
            parts.push(text.slice(position, match.index), compilePlaceholder(match[1]));
            position = match.index + match[0].length;
        }
        parts.push(text.slice(position));
    } catch (err) {
        // validated on write; a template stored some other way renders the text unchanged
        return () => text;
    }
    if (matches.length === 1 && matches[0][0] === text) {
        const placeholder = parts[1];
        return (payload, charge) => renderPlaceholder(payload, placeholder, false, charge);
    }
    return (payload, charge) => parts.map(part => (typeof part === 'string' ? part : renderPlaceholder(payload, part, true, charge))).join('');
}

/**
 * Compiles a template into a function that renders the body for a payload.
 *
 * @param {Object} template
 * @returns {Function} payload => Object
 */
function compileTemplate(template) {
    const build = node => {
        if (typeof node === 'string') {
            return compileTemplateString(node);
        }
        if (Array.isArray(node)) {
            const items = node.map(build);
            return (payload, charge) => items.map(item => item(payload, charge));
        }
        if (node && typeof node === 'object') {
            const entries = Object.keys(node)
                .filter(key => !FORBIDDEN_KEYS.has(key))
                .map(key => [key, build(node[key])]);
            // fromEntries defines own properties, so no key reaches a prototype
            return (payload, charge) => Object.fromEntries(entries.map(([key, render]) => [key, render(payload, charge)]));
        }
        return () => node;
    };
    const render = build(template);
    return payload => render(payload, renderBudget(payload));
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

// How the explanations name what is tested and what decides. A webhook route tests events; the AI
// filter (lib/ai-filter.js) tests messages with the same checks
const ROUTE_WORDS = { item: 'event', owner: 'route' };

// The selection checks of a filter, in the order they apply, each with what its failure means.
// One list serves both delivery (all must hold) and the filter test's explanation (the first
// that does not). The event check applies only to a filter that has an event list
function selectionChecks(filter, words = ROUTE_WORDS) {
    const { item, owner } = words;
    const accounts = Array.isArray(filter.accounts) && filter.accounts.length ? new Set(filter.accounts) : null;
    const paths = Array.isArray(filter.paths) && filter.paths.length ? filter.paths : null;

    const checks = [];
    if (searchValuesLength(filter.conditions) > FILTER_LIMITS.searchValuesLength) {
        // stored before the limit existed: never run it on a shared thread
        checks.push({ test: () => false, reason: () => `the ${owner} has too many characters in its contains and notContains values, shorten or remove some` });
    }
    if (Array.isArray(filter.events)) {
        const events = new Set(filter.events);
        if (!events.has('*')) {
            checks.push({
                test: payload => events.has(payload.event),
                reason: payload => `the ${owner} does not take ${payload.event ? `${payload.event} events` : 'events without a name'}`
            });
        }
    }
    if (accounts) {
        checks.push({
            test: payload => accounts.has(payload.account),
            reason: payload => `the ${item} belongs to the account "${payload.account || ''}", which the ${owner} does not list`
        });
    }
    if (paths) {
        checks.push({
            test: payload => paths.some(entry => folderMatches(payload, entry)),
            reason: () => `the ${item} is not about one of the listed folders`
        });
    }
    [].concat(filter.conditions || []).forEach((condition, i) => {
        const values = [].concat(condition.values || []).map(value => `"${value}"`);
        const expected = values.length ? ` ${values.length > 1 ? `one of ${values.join(', ')}` : values[0]}` : '';
        const words = `${condition.field} ${CONDITION_OP_LABELS[condition.op] || condition.op}${expected}`;
        checks.push({ test: compileCondition(condition), reason: () => `condition ${i + 1} does not hold: ${words}` });
    });
    return checks;
}

/**
 * Compiles the accounts, paths and conditions of a filter, without its event list or projection,
 * for a caller that tests something other than webhook events (lib/ai-filter.js)
 *
 * @param {Object} filter - `{ accounts?, paths?, conditions? }`
 * @param {Object} [words] - `{ item, owner }`, how the explanation names what is tested and what decides
 * @returns {{matches: Function, explain: Function}} `matches(payload)` decides, `explain(payload)`
 *          says why a payload is not selected (null when it is)
 */
function compileSelection(filter, words = ROUTE_WORDS) {
    filter = filter || {};
    const checks = selectionChecks({ accounts: filter.accounts, paths: filter.paths, conditions: filter.conditions }, words);
    const isObject = payload => !!payload && typeof payload === 'object';
    return {
        matches: payload => isObject(payload) && checks.every(check => check.test(payload)),
        explain: payload => {
            if (!isObject(payload)) {
                return `the ${words.item} is not a JSON object`;
            }
            const failed = checks.find(check => !check.test(payload));
            return failed ? failed.reason(payload) : null;
        }
    };
}

/**
 * Compiles a stored filter into the functions the queueing code and the filter test call.
 *
 * @param {Object} filter - the stored filter
 * @returns {{matches: Function, explain: Function, project: (Function|null)}} `matches(payload)`
 *          decides, `explain(payload)` says why an event is not selected (null when it is), and
 *          `project(payload)` builds the delivered body (null when the whole payload is delivered)
 */
function compileFilter(filter) {
    filter = filter || {};
    const checks = selectionChecks(Object.assign({ events: [] }, filter));
    // a filter that names no event selects nothing
    const selectsNothing = ![].concat(filter.events || []).length;
    const fields = Array.isArray(filter.fields) && filter.fields.length ? [...new Set(ALWAYS_FIELDS.concat(filter.fields))] : null;

    const explain = payload => {
        if (!payload || typeof payload !== 'object') {
            return 'the event is not a JSON object';
        }
        if (selectsNothing) {
            return 'the route takes no events';
        }
        const failed = checks.find(check => !check.test(payload));
        return failed ? failed.reason(payload) : null;
    };

    const matches = payload => !!payload && typeof payload === 'object' && !selectsNothing && checks.every(check => check.test(payload));

    let project = null;
    if (filter.template && typeof filter.template === 'object') {
        project = compileTemplate(filter.template);
    } else if (fields) {
        project = payload => {
            const result = {};
            for (const fieldPath of fields) {
                // validated on write, checked again here for a filter stored some other way
                if (FIELD_PATH.test(fieldPath)) {
                    pick(payload, fieldPath, result);
                }
            }
            return result;
        };
    }

    return { matches, explain, project };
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

module.exports = {
    filterSchema,
    normalizeFilter,
    compileFilter,
    compileSelection,
    compileCondition,
    templateProblem,
    truncateText,
    hasScripts,
    FILTER_LIMITS,
    FIELD_PATH,
    CONDITION_OPS,
    CONDITION_OP_LABELS,
    VALUELESS_OPS
};
