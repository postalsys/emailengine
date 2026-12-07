'use strict';

// Moves the Google and Microsoft API hosts EmailEngine calls to another origin, which is how a test suite points the
// Gmail API, Pub/Sub, Google OAuth, Entra ID and Microsoft Graph backends at an emulator instead of the real services.
//
// Three variables, each an origin (scheme, host and port, no path) that stands in for every host of its group:
//
// - EENGINE_GOOGLE_API_URL: accounts.google.com and every host under googleapis.com (OAuth, Gmail, Pub/Sub, IAM
//   credentials, STS). Their paths do not overlap, so one server can answer all of them.
// - EENGINE_MICROSOFT_LOGIN_URL: the Entra ID login host of every cloud.
// - EENGINE_MICROSOFT_GRAPH_URL: the Graph host of every cloud.
//
// Requests are moved where they are dispatched (createProviderInterceptor(), composed into every shared dispatcher in
// lib/tools.js), so no caller builds a URL differently; the consent page URLs a browser is sent to are moved with
// providerUrl(). Everything else on those hosts moves too, the admin SSO discovery of a Google or Entra issuer
// included. Graph paging links (@odata.nextLink, deltaLink) are followed only on a Graph host
// (lib/email-client/outlook/graph-api.js), so an emulator returns them on graph.microsoft.com and they are moved
// when they are requested. Scopes are names, not addresses, and keep their real values. Environment only, never a setting or an
// API field, the rule EENGINE_LICENSE_SERVER_URL and EENGINE_GCP_METADATA_HOST follow: the requests carry client
// secrets, refresh tokens and mail, so whoever can move them must already control the process. A malformed value is
// an error at startup, not a fallback.

const { endpointFromEnv } = require('./external-endpoints');
const { readEnvValue } = require('./read-env-value');

const PROVIDER_GROUPS = [
    {
        variable: 'EENGINE_GOOGLE_API_URL',
        hosts: ['accounts.google.com'],
        // every Google API host, the regional STS hosts of workload identity federation included
        domains: ['googleapis.com']
    },
    {
        variable: 'EENGINE_MICROSOFT_LOGIN_URL',
        hosts: ['login.microsoftonline.com', 'login.microsoftonline.us', 'login.chinacloudapi.cn']
    },
    {
        variable: 'EENGINE_MICROSOFT_GRAPH_URL',
        hosts: ['graph.microsoft.com', 'graph.microsoft.us', 'dod-graph.microsoft.us', 'microsoftgraph.chinacloudapi.cn']
    }
];

/**
 * The origin a group's variable names, or null when it is not set
 * @throws {Error} naming the variable, when the value is not an http(s) origin
 */
function overrideOrigin(variable, read) {
    const href = endpointFromEnv(variable, null, { base: true, read });
    if (!href) {
        return null;
    }
    const url = new URL(href);
    if (url.pathname !== '/') {
        throw new Error(`${variable} is an origin that stands in for the provider's hosts: leave out the path (${url.pathname})`);
    }
    return url.origin;
}

/**
 * Reads the overrides
 * @param {Function} [read] - Reads a variable, for tests
 * @returns {Function|null} origin => the origin that replaces it, or undefined when it is not moved; null when no
 *     variable is set
 * @throws {Error} naming the variable, when a value is malformed
 */
function loadProviderOverrides(read = readEnvValue) {
    const groups = [];
    for (const { variable, hosts, domains = [] } of PROVIDER_GROUPS) {
        const origin = overrideOrigin(variable, read);
        if (origin) {
            groups.push({ origin, hosts: new Set(hosts), domains });
        }
    }
    if (!groups.length) {
        return null;
    }
    // a handful of origins reach the dispatchers, so each one is looked up once
    const answers = new Map();
    return from => {
        if (!answers.has(from)) {
            const url = new URL(from);
            const group =
                url.protocol === 'https:' && !url.port
                    ? groups.find(({ hosts, domains }) => hosts.has(url.hostname) || domains.some(domain => url.hostname.endsWith(`.${domain}`)))
                    : null;
            answers.set(from, group ? group.origin : undefined);
        }
        return answers.get(from);
    };
}

let cached;
// Read once per thread: the environment does not change under a running process
const providerOverrides = () => (cached === undefined ? (cached = loadProviderOverrides()) : cached);

/**
 * A URL with a moved provider origin replaced, for addresses that are not dispatched here (the consent page a browser
 * is sent to). Any other URL is returned as it is.
 * @param {string} href
 * @param {Function} [overrides] - From loadProviderOverrides()
 * @returns {string}
 */
function providerUrl(href, overrides = providerOverrides()) {
    if (!overrides) {
        return href;
    }
    const url = new URL(href);
    const origin = overrides(url.origin);
    return origin ? new URL(`${url.pathname}${url.search}${url.hash}`, origin).href : href;
}

/**
 * An undici interceptor that sends a request for a moved provider origin to its replacement
 * @param {Function} [overrides] - From loadProviderOverrides()
 * @returns {Function|null} null when nothing is moved, so the dispatchers stay as they are
 */
function createProviderInterceptor(overrides = providerOverrides()) {
    if (!overrides) {
        return null;
    }
    return dispatch => (opts, handler) => {
        const origin = opts.origin && overrides(String(opts.origin));
        return dispatch(origin ? Object.assign({}, opts, { origin }) : opts, handler);
    };
}

module.exports = { loadProviderOverrides, providerOverrides, providerUrl, createProviderInterceptor };
