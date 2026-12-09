'use strict';

/**
 * Scrubs an error report before it leaves an instance whose license forces error reporting to the
 * EmailEngine developers (the Developer plan, lib/license-limits.js forceSentry). What stays: the
 * error type, a scrubbed message, the stack frames (file, function, line: EmailEngine's own code),
 * the release, the worker tag and the runtime. What goes: email addresses, hostnames and domain
 * names, the server name, the request, the user, breadcrumbs and every free-form context or extra,
 * which is where subjects and message content would otherwise travel.
 */

const pathlib = require('path');
const net = require('net');

const MAX_VALUE_LENGTH = 500;

// In the order scrubText() applies them: a URL keeps only its scheme; a quoted string in a message
// is anything the code was handed (a subject, a folder name, a header); an address; an IPv6 address;
// anything shaped like a hostname (labels and a letter-only top level); an IPv4 address; and a
// single-label host where a message names one as a host (`host:port`, or after the codes Node uses
// for a failed lookup or connection)
const URL_RE = /\b([a-z][a-z0-9+.-]{1,15}):\/\/[^\s"'<>]+/gi;
const QUOTED_RE = /(["'`])(?:(?!\1)[^\\\n]|\\.){1,500}\1/g;
const EMAIL_RE = /[^\s@<>"'(),;:[\]]+@[^\s@<>"'(),;:[\]]+/g;
// candidates only: a match is replaced when net.isIPv6() accepts it, so a time of day is left alone
const IPV6_RE = /\[?((?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?:\.\d{1,3}){0,3})(%[0-9a-z]+)?\]?/gi;
const HOST_RE = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b/gi;
const IPV4_RE = /\b\d{1,3}(?:\.\d{1,3}){3}\b/g;
const HOST_PORT_RE = /(?<![\w./[-])[a-z][a-z0-9-]{0,62}:(\d{1,5})\b/gi;
const LOOKUP_HOST_RE = /\b(ENOTFOUND|EAI_AGAIN|ECONNREFUSED|ETIMEDOUT|EHOSTUNREACH|ECONNRESET)\s+(?!\[)[a-z0-9][a-z0-9.-]*/gi;

// The application directory: a frame's absolute path is reported relative to it
const APP_ROOT = pathlib.join(__dirname, '..');

// file names in messages ("Cannot find module './x.js'") are not hostnames
const CODE_EXTENSIONS = /\.(?:js|cjs|mjs|json|ts|node|hbs|toml|lua)$/i;

// The contexts the SDK fills from the runtime; anything else is the caller's. Not culture: it names
// the locale and time zone of the machine
const RUNTIME_CONTEXTS = ['os', 'runtime', 'app', 'device', 'cloud_resource', 'trace'];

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
        .replace(URL_RE, (match, scheme) => `${scheme}://[url]`)
        .replace(QUOTED_RE, quote => `${quote[0]}[text]${quote[0]}`)
        .replace(EMAIL_RE, '[email]')
        .replace(IPV6_RE, (match, address) => (net.isIPv6(address) ? '[ip]' : match))
        .replace(HOST_RE, match => (CODE_EXTENSIONS.test(match) ? match : '[host]'))
        .replace(IPV4_RE, '[ip]')
        .replace(HOST_PORT_RE, (match, port) => `[host]:${port}`)
        .replace(LOOKUP_HOST_RE, (match, code) => `${code} [host]`)
        .slice(0, MAX_VALUE_LENGTH);
}

/**
 * A stack frame's path as the report carries it: relative to the application, or from the last
 * node_modules for a dependency, so the directory EmailEngine is installed in is not sent
 * @param {string} path
 * @returns {string}
 */
function appRelativePath(path) {
    if (typeof path !== 'string' || !path) {
        return path;
    }
    const posix = path.replace(/\\/g, '/');
    const modules = posix.lastIndexOf('/node_modules/');
    if (modules !== -1) {
        return posix.slice(modules + 1);
    }
    const root = APP_ROOT.replace(/\\/g, '/');
    if (posix.startsWith(`${root}/`)) {
        return posix.slice(root.length + 1);
    }
    return pathlib.posix.basename(posix);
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
            for (let key of ['abs_path', 'filename']) {
                if (frame[key]) {
                    frame[key] = appRelativePath(frame[key]);
                }
            }
        }
    }

    if (event.tags && typeof event.tags === 'object') {
        for (let [name, value] of Object.entries(event.tags)) {
            event.tags[name] = scrubText(value);
        }
    }

    return event;
}

module.exports = { scrubEvent, scrubText, appRelativePath };
