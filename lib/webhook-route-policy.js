'use strict';

// What a credential may do to a webhook route or the global target, beyond the route grant the api-token strategy has
// already checked. A pure module: the handlers in lib/api-routes/webhook-route-write-routes.js read
// the stored state and the settings and ask these functions, and test/webhook-route-policy-test.js
// pins every rule.
//
// Three kinds of writer:
//   - unrestricted: an API token with no permissions record, not MCP-scoped and not bound to an
//     account. It already reaches everything, so it may write scripts and any target.
//   - restricted: every other API token (narrowed, MCP-scoped, account-bound). Scripts run with
//     full server privileges (lib/sub-script.js is not a sandbox), so it writes the code-free
//     filter only, and only to an https host the operator listed in `webhookRouteTargetHosts`.
//   - the admin interface, which is not an API credential and is handled by the admin pages.

const net = require('net');
const { addressRange } = require('./egress-filter');

// Routes one account-bound token may hold at once, and routes all restricted credentials together
// may hold on one instance. Unrestricted tokens and the admin interface are not capped.
const MAX_ROUTES_PER_BOUND_TOKEN = 50;
const MAX_RESTRICTED_ROUTES = 500;

const MAX_TARGET_HOST_ENTRIES = 100;

class PolicyError extends Error {
    constructor(statusCode, message, code) {
        super(message);
        this.statusCode = statusCode;
        this.code = code;
    }
}

const stripDot = host => host.replace(/\.$/, '');
const unbracket = host => host.replace(/^\[(.*)\]$/, '$1');

/**
 * Parses one `webhookRouteTargetHosts` entry: `host`, `host:port`, `*.example.com` (every
 * subdomain, not the domain itself), with or without a port. Hosts are compared the way a URL
 * parser spells them, so the entry goes through the same parser: lowercased, IDN in punycode, IPv4
 * shorthand expanded, trailing dot removed. A port of 443 is the https default and reads as none.
 *
 * @param {String} entry
 * @returns {{host: String, port: String, wildcard: Boolean}|null} null for an entry that is not a host
 */
function parseHostEntry(entry) {
    if (typeof entry !== 'string') {
        return null;
    }
    let value = entry.trim();
    if (!value || /[\s/@?#\\]/.test(value)) {
        return null;
    }
    let wildcard = false;
    if (value.startsWith('*.')) {
        wildcard = true;
        value = value.slice(2);
    }
    if (value.includes('*')) {
        return null;
    }
    // a bare IPv6 address has to be bracketed to be read as a host
    if (net.isIPv6(value)) {
        value = `[${value}]`;
    }
    let parsed;
    try {
        parsed = new URL(`https://${value}`);
    } catch (err) {
        return null;
    }
    const host = stripDot(unbracket(parsed.hostname));
    if (!host || (wildcard && net.isIP(host))) {
        return null;
    }
    return { host, port: parsed.port, wildcard };
}

/**
 * Whether a target URL is on the allowlist. https only; the host is taken from the parsed URL, so
 * userinfo (`https://allowed.example@other.example/`) cannot pass for the host. A URL port has to
 * match an entry that lists it; an entry without a port allows the https default only.
 *
 * @param {String} url
 * @param {Array<String>} entries - the `webhookRouteTargetHosts` setting
 * @returns {Boolean}
 */
function targetHostAllowed(url, entries) {
    let parsed;
    try {
        parsed = new URL(url);
    } catch (err) {
        return false;
    }
    if (parsed.protocol !== 'https:') {
        return false;
    }
    const host = stripDot(unbracket(parsed.hostname));
    if (!host) {
        return false;
    }
    for (const entry of [].concat(entries || [])) {
        const rule = parseHostEntry(entry);
        if (!rule || rule.port !== parsed.port) {
            continue;
        }
        if (rule.wildcard ? !net.isIP(host) && host.endsWith(`.${rule.host}`) : host === rule.host) {
            return true;
        }
    }
    return false;
}

// A host that reaches this machine: the localhost names, or an address the egress policy's own
// classification calls loopback or unspecified (127/8, ::1, 0.0.0.0, ::, and their IPv6 wrappings)
function isLoopbackHost(host) {
    if (host === 'localhost' || host.endsWith('.localhost')) {
        return true;
    }
    return net.isIP(host) > 0 && ['loopback', 'unspecified'].includes(addressRange(host));
}

function effectivePort(parsed) {
    return Number(parsed.port) || (parsed.protocol === 'https:' ? 443 : 80);
}

/**
 * Whether a target URL points back at this instance: the host of the service URL (any port), the
 * API listener's own host and port, or a loopback address on the API port.
 *
 * @param {String} url
 * @param {Object} instance
 * @param {String} [instance.serviceUrl]
 * @param {String} [instance.apiHost]
 * @param {Number} [instance.apiPort]
 * @returns {Boolean}
 */
function isSelfTarget(url, instance) {
    instance = instance || {};
    let parsed;
    try {
        parsed = new URL(url);
    } catch (err) {
        return false;
    }
    const host = stripDot(unbracket(parsed.hostname));

    if (instance.serviceUrl) {
        try {
            if (stripDot(unbracket(new URL(instance.serviceUrl).hostname)) === host) {
                return true;
            }
        } catch (err) {
            // an unparseable service URL names no host
        }
    }

    const apiPort = Number(instance.apiPort) || 0;
    if (!apiPort || effectivePort(parsed) !== apiPort) {
        return false;
    }
    if (isLoopbackHost(host)) {
        return true;
    }
    const listenHost = instance.apiHost ? stripDot(unbracket(String(instance.apiHost).toLowerCase())) : '';
    return !!listenHost && listenHost === host;
}

/**
 * Whether a writer may change a route that runs scripts or set scripts on one. Only an
 * unrestricted credential (and the admin interface) may.
 *
 * @param {Object} writer - `{ unrestricted }`
 * @param {Object} change
 * @param {Boolean} change.setsScripts - the request carries fn or map
 * @param {Boolean} change.existingHasScripts - the stored route runs fn or map
 * @throws {PolicyError}
 */
function assertScriptRules(writer, change) {
    if (writer.unrestricted) {
        return;
    }
    if (change.setsScripts) {
        throw new PolicyError(
            403,
            'A token with restricted permissions can not set filter or map scripts. Use the code-free filter, or the admin interface',
            'ScriptsNotAllowed'
        );
    }
    if (change.existingHasScripts) {
        throw new PolicyError(
            403,
            'This route runs filter or map scripts, which only the admin interface or an unrestricted token may change',
            'ScriptedRouteLocked'
        );
    }
}

/**
 * Whether a restricted writer may aim a route, or the global target, at a URL: https, on the allowlist, not this instance.
 * Unrestricted writers are not limited here (the egress policy still applies to every delivery).
 *
 * @param {Object} writer - `{ unrestricted }`
 * @param {String} url - the target URL being set
 * @param {Object} context - `{ allowedHosts, serviceUrl, apiHost, apiPort }`
 * @throws {PolicyError}
 */
function assertTargetAllowed(writer, url, context) {
    if (writer.unrestricted) {
        return;
    }
    const allowedHosts = [].concat(context.allowedHosts || []);
    if (!allowedHosts.length) {
        throw new PolicyError(
            403,
            'No hosts are allowed for webhook targets set with a restricted token. An administrator lists them in the webhookRouteTargetHosts setting',
            'TargetHostNotAllowed'
        );
    }
    if (!targetHostAllowed(url, allowedHosts)) {
        throw new PolicyError(
            403,
            'The target URL must be an https URL whose host (and port, if any) is listed in the webhookRouteTargetHosts setting',
            'TargetHostNotAllowed'
        );
    }
    if (isSelfTarget(url, context)) {
        throw new PolicyError(403, 'Webhooks can not target this EmailEngine instance', 'SelfTarget');
    }
}

/**
 * Whether a restricted writer may create one more route.
 *
 * @param {Object} writer - `{ unrestricted, account }`
 * @param {Object} counts - `{ byToken, restricted }`: routes the writing token holds, and routes all
 *        restricted credentials hold
 * @throws {PolicyError}
 */
function assertRouteCaps(writer, counts) {
    if (writer.unrestricted) {
        return;
    }
    if (writer.account && counts.byToken >= MAX_ROUTES_PER_BOUND_TOKEN) {
        throw new PolicyError(403, `An account-bound token may hold at most ${MAX_ROUTES_PER_BOUND_TOKEN} webhook routes`, 'RouteLimitReached');
    }
    if (counts.restricted >= MAX_RESTRICTED_ROUTES) {
        throw new PolicyError(
            403,
            `Tokens with restricted permissions may hold at most ${MAX_RESTRICTED_ROUTES} webhook routes on this instance`,
            'RouteLimitReached'
        );
    }
}

/**
 * The account a route is bound to after a write. An account-bound writer always binds the route to
 * its own account and may not name another.
 *
 * @param {Object} writer - `{ account }`
 * @param {String|null|undefined} requested - the `account` the request names (undefined: not named)
 * @param {String|null} [stored] - the route's current binding
 * @returns {String|null}
 * @throws {PolicyError}
 */
function resolveRouteAccount(writer, requested, stored) {
    if (writer.account) {
        if (requested && requested !== writer.account) {
            throw new PolicyError(403, 'An account-bound token can only create routes for its own account', 'AccountMismatch');
        }
        return writer.account;
    }
    if (typeof requested === 'undefined') {
        return stored || null;
    }
    return requested || null;
}

/**
 * Refuses a filter that names accounts other than the one its route is bound to. The binding is
 * what holds (pushToQueue() and the worker check it), so such a filter would only read as wider
 * than the route is, or match nothing at all.
 *
 * @param {Object|null} filter - the filter the route will carry
 * @param {String|null} account - the route's binding
 * @throws {PolicyError}
 */
function assertFilterMatchesAccount(filter, account) {
    if (!account || !filter || !Array.isArray(filter.accounts) || !filter.accounts.length) {
        return;
    }
    if (filter.accounts.some(entry => entry !== account)) {
        throw new PolicyError(
            400,
            `The route is bound to the account "${account}", so filter.accounts can only name that account. Leave it out`,
            'FilterAccountMismatch'
        );
    }
}

// Rendered by the event itself, so the only value that can not name another account
const OWN_ACCOUNT = /^\{\{\s*account\s*\}\}$/;

/**
 * Refuses a template that states another account in the envelope of an event. Every delivery is
 * signed with the same secret, so a receiver takes the top-level `account` for the event's own.
 *
 * @param {Object} writer - `{ unrestricted }`
 * @param {Object|null} filter - the filter being stored
 * @throws {PolicyError}
 */
function assertTemplateEnvelope(writer, filter) {
    const template = filter && filter.template;
    if (writer.unrestricted || !template) {
        return;
    }
    // some JSON decoders match names in any letter case
    const named = name => Object.keys(template).filter(key => key.toLowerCase() === name);
    const accounts = named('account');
    if (!accounts.length && !named('event').length) {
        return;
    }
    if (!accounts.length || accounts.some(key => !OWN_ACCOUNT.test(template[key]))) {
        throw new PolicyError(
            403,
            'A template with a top-level "event" or "account" must set "account" to "{{account}}" when a token with restricted permissions writes it',
            'TemplateAccountNotAllowed'
        );
    }
}

// The admin interface as a writer: not an API credential, never restricted
const ADMIN_WRITER = Object.freeze({ admin: true, unrestricted: true, tokenId: null, account: null });

/**
 * The provenance and restriction markers of one write, for every caller that stores a route (the
 * API create and update, the admin form), so none of them can forget one:
 *   updatedBy / createdBy - the token id, "admin" for the admin interface, "api" for a caller with
 *                           no token id
 *   createdByToken        - indexes the route under its token (lib/webhooks.js)
 *   createdRestricted     - counts it against the restricted-writer cap
 *   restrictedTarget      - its target was set by a restricted writer: deliveries never follow a
 *                           redirect. Rewritten whenever the target is, cleared by an unrestricted one
 *
 * @param {Object} writer - `{ admin?, unrestricted, tokenId }`
 * @param {Object} [opts]
 * @param {Boolean} [opts.created] - the write creates the route
 * @param {Boolean} [opts.retargeted] - the write sets a new target URL
 * @returns {Object} meta fields to store; an undefined value removes the field
 */
function writerMeta(writer, opts) {
    const { created = false, retargeted = false } = opts || {};
    const by = writer.admin ? 'admin' : writer.tokenId || 'api';
    const restricted = !writer.unrestricted || undefined;
    const meta = { updatedBy: by };
    if (created) {
        Object.assign(meta, {
            createdBy: by,
            createdByToken: (!writer.admin && writer.tokenId) || undefined,
            createdRestricted: restricted
        });
    }
    if (created || retargeted) {
        meta.restrictedTarget = restricted;
    }
    return meta;
}

module.exports = {
    PolicyError,
    parseHostEntry,
    targetHostAllowed,
    isSelfTarget,
    assertScriptRules,
    assertTargetAllowed,
    assertRouteCaps,
    resolveRouteAccount,
    assertFilterMatchesAccount,
    assertTemplateEnvelope,
    writerMeta,
    ADMIN_WRITER,
    MAX_ROUTES_PER_BOUND_TOKEN,
    MAX_RESTRICTED_ROUTES,
    MAX_TARGET_HOST_ENTRIES
};
