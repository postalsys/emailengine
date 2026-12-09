'use strict';

/**
 * Scrubs an error report before it leaves an instance whose license forces error reporting to the
 * EmailEngine developers (the Developer plan, lib/license-limits.js forceSentry). What stays: the
 * error type, a scrubbed message, the stack frames (file, function, line: EmailEngine's own code),
 * the release, the worker tag and the runtime. What goes: email addresses, hostnames and domain
 * names, the server name, the request, the user, breadcrumbs and every free-form context or extra,
 * which is where subjects and message content would otherwise travel.
 */

const MAX_VALUE_LENGTH = 500;

// an address, then anything shaped like a hostname (labels and a letter-only top level), then an
// IPv4 address
const EMAIL_RE = /[^\s@<>"'(),;:[\]]+@[^\s@<>"'(),;:[\]]+/g;
const HOST_RE = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b/gi;
const IPV4_RE = /\b\d{1,3}(?:\.\d{1,3}){3}\b/g;

// file names in messages ("Cannot find module './x.js'") are not hostnames
const CODE_EXTENSIONS = /\.(?:js|cjs|mjs|json|ts|node|hbs|toml|lua)$/i;

// The contexts the SDK fills from the runtime; anything else is the caller's
const RUNTIME_CONTEXTS = ['os', 'runtime', 'app', 'device', 'culture', 'cloud_resource', 'trace'];

/**
 * Removes addresses and hostnames from a string, and caps its length
 * @param {*} value
 * @returns {*} the scrubbed string, or the value unchanged when it is not one
 */
function scrubText(value) {
    if (typeof value !== 'string') {
        return value;
    }
    return value
        .replace(EMAIL_RE, '[email]')
        .replace(HOST_RE, match => (CODE_EXTENSIONS.test(match) ? match : '[host]'))
        .replace(IPV4_RE, '[ip]')
        .slice(0, MAX_VALUE_LENGTH);
}

/**
 * The Sentry beforeSend hook for a forced report
 * @param {Object} event
 * @returns {Object} the same event, scrubbed in place
 */
function scrubEvent(event) {
    if (!event || typeof event !== 'object') {
        return event;
    }

    for (let key of ['request', 'user', 'breadcrumbs', 'extra', 'server_name', 'fingerprint_details']) {
        delete event[key];
    }

    if (event.message) {
        event.message = scrubText(typeof event.message === 'string' ? event.message : event.message.formatted || '');
    }
    if (event.logentry) {
        event.logentry = { message: scrubText(event.logentry.message || '') };
    }

    if (event.contexts && typeof event.contexts === 'object') {
        event.contexts = Object.fromEntries(Object.entries(event.contexts).filter(([name]) => RUNTIME_CONTEXTS.includes(name)));
    }

    let values = event.exception && Array.isArray(event.exception.values) ? event.exception.values : [];
    for (let exception of values) {
        exception.value = scrubText(exception.value);
        let frames = exception.stacktrace && Array.isArray(exception.stacktrace.frames) ? exception.stacktrace.frames : [];
        for (let frame of frames) {
            // local variables could hold anything the code was handling
            delete frame.vars;
        }
    }

    if (event.tags && typeof event.tags === 'object') {
        for (let [name, value] of Object.entries(event.tags)) {
            event.tags[name] = scrubText(value);
        }
    }

    return event;
}

module.exports = { scrubEvent, scrubText };
