/* eslint no-bitwise: 0 */

'use strict';

const { parseDuration } = require('./utils/duration');
const { releaseInfoUrl } = require('./external-endpoints');
const { createProviderInterceptor } = require('./provider-endpoints');
const { accountDataKey } = require('./redis-keys');
const { filterEmptyObjectValues } = require('./utils/filter-empty');

const msgpack = require('./msgpack');
const enumMessageFlags = require('./enum-message-flags');
const { redisMemoryWarnings } = require('./redis-memory-warnings');
const { redisBackendWarnings } = require('./redis-backend-warnings');
const Joi = require('joi');
const packageData = require('../package.json');
const { TLS_CERTIFICATE_SETTINGS } = require('./tls/listeners');
const settings = require('./settings');
// Safe to require at load time despite db.js opening Redis clients: settings.js above already
// requires it, so db.js is in this file's dependency graph either way. db.js does not require
// tools.js back (it inlines readEnvValue precisely to avoid that), so there is no cycle.
const { QUEUES_BY_NAME } = require('./db');
const { queueStats } = require('./queue-stats');
const { brotliDecompress } = require('zlib');
const util = require('util');
const brotliDecompressAsync = util.promisify(brotliDecompress);
const { createPublicKey, createVerify, randomBytes, createHmac, createHash, timingSafeEqual } = require('crypto');
const logger = require('./logger');
const Boom = require('@hapi/boom');
const { ImapFlow } = require('imapflow');
const { createImapClient } = require('./create-imap-client');
const nodemailer = require('nodemailer');
const { parentPort, workerData } = require('worker_threads');
const punycode = require('punycode.js');
const { PassThrough } = require('stream');
const socks = require('socks');
const os = require('os');
const { monitorEventLoopDelay } = require('perf_hooks');
const Fs = require('fs');
const fs = Fs.promises;
const pathlib = require('path');
const { randomUUID: uuid } = require('crypto');
const mimeTypes = require('nodemailer/lib/mime-funcs/mime-types');
const { murmurhash3 } = require('./utils/murmurhash3');
const { isEmail } = require('./utils/is-email');
const { toCamelCase } = require('./utils/to-camel-case');
const { cutToBytes } = require('./utils/cut-to-bytes');
const { normalizePath } = require('./utils/mailbox-path');
const { applyRequireTls } = require('./utils/require-tls');
const { compareVersions, parseVersion } = require('./utils/version');
const { readLicenseLimits } = require('./license-limits');

// Largest decompressed license blob accepted, well above any real license
const MAX_LICENSE_SIZE = 1024 * 1024;

// deriveSigningKey() results, by purpose
const derivedSigningKeys = new Map();
const {
    REDIS_PREFIX,
    ADMIN_SESSION_MAX_AGE,
    TLS_DEFAULTS,
    URL_FETCH_TIMEOUT,
    MAX_FORM_TTL,
    FETCH_RETRY_INTERVAL,
    FETCH_RETRY_EXPONENTIAL,
    FETCH_RETRY_MAX,
    MAX_DAYS_STATS,
    MAILBOX_RESPONSE_FIELDS,
    MAILBOX_HASH
} = require('./consts');
const bullmqPackage = require('bullmq/package.json');

// Network utilities - imported for internal use only
const { getLocalAddress } = require('./utils/network');

const { fetch: fetchCmd, Agent, RetryAgent, ProxyAgent, Dispatcher } = require('undici');
const tls = require('tls');
const net = require('net');
const { SocksClient } = require('socks');
const { createWebhookLookup, WEBHOOK_EGRESS_POLICY } = require('./webhook-egress');
const { readEnvValue, hasEnvValue } = require('./read-env-value');
const { getBoolean, parseSwitch } = require('./get-boolean');

const AGENT_OPTS = {
    strictContentLength: false,
    connectTimeout: Math.min(30000, URL_FETCH_TIMEOUT), // up to 30s for connection
    headersTimeout: URL_FETCH_TIMEOUT, // Full timeout (90s)
    bodyTimeout: URL_FETCH_TIMEOUT // Full timeout (90s)
};

const RETRY_OPTS = {
    // Kept short on purpose: the callers are token endpoint requests (a refresh runs inside the
    // API request that needed the token, with its 10 s RPC budget), license and update checks,
    // and five retries with an uncapped Retry-After could hold one for minutes. The Gmail and
    // Graph provider API requests do not use this dispatcher at all: their retries are decided in
    // lib/email-client/api-retry.js, which knows the method and the provider's throttling answers
    maxRetries: 2,
    maxTimeout: 5000,
    methods: ['GET', 'PUT', 'HEAD', 'OPTIONS', 'DELETE', 'POST'],
    statusCodes: [429], // do not retry 5xx errors
    // undici does not retry transient DNS failures (EAI_AGAIN) or socket connect
    // timeouts (ETIMEDOUT) by default, so a name-resolution blip bubbles up as a hard
    // `TypeError: fetch failed`. Add them to the retry list. Passing errorCodes REPLACES
    // undici's defaults, so its default codes are re-listed here.
    errorCodes: [
        // undici defaults
        'ECONNRESET',
        'ECONNREFUSED',
        'ENOTFOUND',
        'ENETDOWN',
        'ENETUNREACH',
        'EHOSTDOWN',
        'EHOSTUNREACH',
        'EPIPE',
        'UND_ERR_SOCKET',
        // additions: transient DNS / socket connect-timeout failures
        'EAI_AGAIN',
        'ETIMEDOUT'
    ]
};

// Webhook deliveries and the autodiscovery lookups are the outbound paths whose destination comes
// from outside (the operator's webhook target, the domain of an email address a caller typed), so
// they get a dispatcher that resolves through the egress policy (lib/webhook-egress.js) rather
// than the shared resolver. It is built here because its lifetime is tied to the other agents': a
// proxy setting change swaps them all out together.
//
// Deliberately NOT a RetryAgent. A webhook is a POST the receiver acts on, and RETRY_OPTS retries
// POSTs on a dropped socket or a 429: a receiver that processed the event and then reset the
// connection, or a stale keep-alive socket, would get the same event up to six times with an
// identical X-EE-Wh-Id and attempts-made 0, invisible to the worker's logs and metrics. Retrying
// is the notify queue's job, where every attempt is counted, logged and spaced out by backoff.
function buildWebhookDispatcher(proxied, existing) {
    const lookup = createWebhookLookup();

    // Behind a proxy the target hostname is resolved by the proxy, not here, so a local lookup can
    // only vet the route to the proxy itself. There is nothing to bind; fall back to the shared
    // dispatcher and leave assertAllowedUrl() as the advisory check it can only be in that setup.
    if (proxied || !lookup) {
        return httpAgent.fetch;
    }

    // Nothing a reload changes can affect a dedicated dispatcher - the policy is fixed at startup
    // and the Agent never references httpAgent.fetch - so reuse it rather than discarding warm
    // sockets. Saving the network settings form reloads on any field, not just a proxy one.
    return existing || new Agent(Object.assign({}, AGENT_OPTS, { connect: { lookup } }));
}

// Shared mutable object -- consumers import the object reference and access
// .fetch / .retry / .webhook at call time, so replacing properties here is visible everywhere.
// Populated by installDispatchers() below, once the module has everything it needs.
const httpAgent = {
    fetch: null,
    retry: null,
    webhook: null,
    live: null,
    // the proxy URL the dispatchers were built for, null for direct connections
    proxyUrl: null
};

// For consumers that keep one dispatcher reference for their whole lifetime - the ACME client is
// constructed once per worker - and would otherwise be left on an agent the next proxy settings
// change closes. Every dispatch is forwarded to whatever httpAgent.fetch is at that moment; the
// close and destroy calls are no-ops because the agents behind it are owned by the reload.
class LiveDispatcher extends Dispatcher {
    dispatch(opts, handler) {
        return httpAgent.fetch.dispatch(opts, handler);
    }

    close(callback) {
        return typeof callback === 'function' ? process.nextTick(callback) : Promise.resolve();
    }

    destroy(err, callback) {
        return this.close(typeof err === 'function' ? err : callback);
    }
}
httpAgent.live = new LiveDispatcher();

// The settings a change of which rebuilds the shared dispatchers: the global proxy that IMAP and
// SMTP connections use, which HTTP traffic falls back to, and the dedicated HTTP proxy that
// overrides it. See resolveHttpProxy() for the precedence.
const HTTP_PROXY_SETTINGS = ['proxyEnabled', 'proxyUrl', 'httpProxyEnabled', 'httpProxyUrl'];
const SOCKS_SCHEMES = new Set(['socks', 'socks4', 'socks4a', 'socks5']);
const SOCKS4_PROTOCOLS = new Set(['socks4:', 'socks4a:']);

// Accounts a stale-useAuthServer warning was already logged for, keyed by account:target.
// getActiveAccessTokenData() runs once per API request, so an unconditional warn would repeat
// the same line for the lifetime of the stale flag.
const AUTH_SERVER_FALLBACK_WARNED = new Set();

function createSocksAgent(proxyUrl, agentOpts) {
    let parsed = new URL(proxyUrl);
    let proxyType = SOCKS4_PROTOCOLS.has(parsed.protocol) ? 4 : 5;
    let proxyHost = parsed.hostname;
    let proxyPort = Number(parsed.port) || 1080;

    let proxy = {
        host: proxyHost,
        port: proxyPort,
        type: proxyType
    };

    if (parsed.username) {
        proxy.userId = decodeURIComponent(parsed.username);
        proxy.password = parsed.password ? decodeURIComponent(parsed.password) : '';
    }

    let socksConnect = async opts => {
        let { hostname, port, protocol, servername } = opts;
        let useTls = protocol === 'https:';

        let info = await SocksClient.createConnection({
            proxy,
            command: 'connect',
            destination: {
                host: hostname,
                port: Number(port) || (useTls ? 443 : 80)
            },
            timeout: agentOpts.connectTimeout || 30000
        });

        let socket = info.socket;

        if (useTls) {
            let rawSocket = socket;
            // Node's own TLS defaults, not TLS_DEFAULTS: those (TLSv1, SECLEVEL=0) exist for old
            // mail servers, and this is an HTTPS request to an API or a webhook target
            // An address literal is no server name: RFC 6066 keeps it out of SNI, and from Node 26
            // tls.connect() throws on one instead of ignoring it. `host` is what the certificate is
            // then checked against, since the socket is already connected
            let tlsName = (servername || hostname || '').replace(/^\[|\]$/g, '');
            socket = tls.connect(Object.assign({ socket: rawSocket, host: tlsName }, net.isIP(tlsName) ? {} : { servername: tlsName }));
            // The SOCKS timeout above only covers the proxy negotiation. A proxy (or a target
            // behind it) that accepts the tunnel and then never answers the ClientHello would
            // otherwise hold the request, and whatever awaits it (a token refresh, a Gmail or
            // Graph call), forever.
            let handshakeTimeout = agentOpts.connectTimeout || 30000;
            let timer;
            try {
                await new Promise((resolve, reject) => {
                    timer = setTimeout(() => {
                        let err = new Error(`TLS handshake through the SOCKS proxy timed out after ${handshakeTimeout}ms`);
                        err.code = 'ETIMEDOUT';
                        reject(err);
                    }, handshakeTimeout);
                    socket.once('secureConnect', resolve);
                    socket.once('error', reject);
                });
            } catch (err) {
                socket.destroy();
                rawSocket.destroy();
                throw err;
            } finally {
                clearTimeout(timer);
            }
        }

        return socket;
    };

    // undici hands a custom connector a callback and ignores its return value, so the promise has
    // to be bridged: an async connect function that merely returned the socket left every request
    // waiting for a connection that had already been made.
    return new Agent(
        Object.assign({}, agentOpts, {
            connect: (opts, callback) => {
                socksConnect(opts).then(
                    socket => callback(null, socket),
                    err => callback(err)
                );
            }
        })
    );
}

function buildFetchDispatcher(proxyUrl, extraOpts) {
    // Google and Microsoft API requests moved to an emulator (lib/provider-endpoints.js), when the environment says so
    const providerInterceptor = createProviderInterceptor();
    const dispatcher = buildConnectionDispatcher(proxyUrl, extraOpts);
    return providerInterceptor ? dispatcher.compose(providerInterceptor) : dispatcher;
}

function buildConnectionDispatcher(proxyUrl, extraOpts) {
    if (!proxyUrl) {
        return new Agent(Object.assign({}, AGENT_OPTS, extraOpts));
    }

    let scheme = new URL(proxyUrl).protocol.replace(/:$/, '').toLowerCase();
    if (SOCKS_SCHEMES.has(scheme)) {
        return createSocksAgent(proxyUrl, AGENT_OPTS);
    }
    // proxyTunnel: undici 8 forwards a plain http:// request to the proxy in absolute form instead
    // of tunnelling it, which is what undici 7 did and what proxies set up for EmailEngine have seen
    // for every request since. A proxy that only allows CONNECT would refuse the forwarded form
    return new ProxyAgent(Object.assign({}, AGENT_OPTS, { uri: proxyUrl, proxyTunnel: true }));
}

// Swaps the shared dispatchers over to `proxyUrl` (null for direct connections). The new fetch
// dispatcher is built before httpAgent is touched, so an invalid URL throws and leaves the current
// dispatchers in place.
function installDispatchers(proxyUrl, existingWebhook) {
    let fetchDispatcher = buildFetchDispatcher(proxyUrl);
    httpAgent.fetch = fetchDispatcher;
    httpAgent.retry = new RetryAgent(fetchDispatcher, RETRY_OPTS);
    httpAgent.webhook = buildWebhookDispatcher(!!proxyUrl, existingWebhook);
    httpAgent.proxyUrl = proxyUrl;
}

// Dispatchers for the network route of one account (see getAccountHttpRoute() in lib/utils/network.js),
// shared by every account on the same route. An entry nobody has used for ROUTE_DISPATCHER_IDLE_MS is
// closed and dropped on the next miss. Not a size bound: a route in use keeps its warm sockets however
// many accounts each have their own proxy, and close() is graceful, so a request still in flight on a
// dropped entry finishes first.
const ROUTE_DISPATCHER_IDLE_MS = 60 * 60 * 1000;
const routeDispatchers = new Map();

/**
 * Returns the { fetch, retry } dispatcher pair for a network route.
 *
 * @param {Object} [route] - { proxy, localAddress }, both optional
 * @returns {Object} { fetch, retry } - the shared dispatchers when the route asks for nothing special
 */
function dispatchersForRoute(route) {
    let proxy = (route && route.proxy) || null;
    // A local address only applies to a direct connection. With the instance-wide HTTP proxy in
    // use the proxy makes the connection, the same way it does for IMAP and SMTP.
    let localAddress = (!proxy && !httpAgent.proxyUrl && route && route.localAddress) || null;

    if (!proxy && !localAddress) {
        return { fetch: httpAgent.fetch, retry: httpAgent.retry };
    }

    let now = Date.now();
    let key = proxy ? `proxy:${proxy}` : `local:${localAddress}`;
    let entry = routeDispatchers.get(key);

    if (!entry) {
        for (let [staleKey, stale] of routeDispatchers) {
            if (now - stale.used > ROUTE_DISPATCHER_IDLE_MS) {
                routeDispatchers.delete(staleKey);
                stale.fetch.close().catch(() => false);
            }
        }

        // undici takes the source address as an Agent option (inside `connect` it is overwritten);
        // the family keeps an IPv4 source address from being paired with an IPv6 destination
        let fetchDispatcher = buildFetchDispatcher(proxy, localAddress && { localAddress, connect: { family: net.isIPv6(localAddress) ? 6 : 4 } });
        entry = { fetch: fetchDispatcher, retry: new RetryAgent(fetchDispatcher, RETRY_OPTS) };
        routeDispatchers.set(key, entry);
    }

    entry.used = now;
    return entry;
}
httpAgent.forRoute = dispatchersForRoute;

// The main thread resolves the proxy from settings before it spawns anything (reloadHttpProxyAgent()
// in server.js) and hands the result to every worker in workerData, so a worker's dispatchers are
// right from its first line of code and no worker has to sequence its startup behind a settings
// read. Later changes arrive through the settings broadcast, handled below.
try {
    installDispatchers((workerData && workerData.httpProxyUrl) || null, null);
} catch (err) {
    // the URL error carries the proxy URL, credentials included, as its input
    logger.error({ msg: 'Failed to create HTTP proxy agent, using direct connections', err: module.exports.sanitizeUrlError(err) });
    installDispatchers(null, null);
}

// Workers refresh the dispatchers from the settings broadcast; the main thread is its sender and
// calls maybeReloadHttpProxyAgent() itself.
if (parentPort) {
    parentPort.on('message', message => {
        if (message && message.cmd === 'settings') {
            maybeReloadHttpProxyAgent(message.data);
        }
    });
}

let _reloadPromise = null;

// Rebuilds the shared dispatchers from the stored proxy settings. The main thread calls it once at
// boot, before spawning the workers, and every thread again through maybeReloadHttpProxyAgent()
// when the settings broadcast carries a proxy key. Concurrent calls share one reload.
async function reloadHttpProxyAgent() {
    if (_reloadPromise) {
        return _reloadPromise;
    }
    _reloadPromise = _doReloadHttpProxyAgent();
    try {
        return await _reloadPromise;
    } finally {
        _reloadPromise = null;
    }
}

// Reload the shared HTTP proxy agent, but only when proxy-related settings actually changed.
// Centralizes the 'settings' message handling shared by the main thread and every worker. Returns
// the (never rejecting) reload promise so a caller that needs the new agent can wait for it.
function maybeReloadHttpProxyAgent(data) {
    if (!data || !HTTP_PROXY_SETTINGS.some(key => key in data)) {
        return Promise.resolve(false);
    }
    return reloadHttpProxyAgent().catch(err => logger.error({ msg: 'Failed to reload HTTP proxy agent', err }));
}

// Which proxy, if any, outbound HTTP/HTTPS requests go through:
//
//  1. EENGINE_HTTP_PROXY_ENABLED / EENGINE_HTTP_PROXY_URL (read through readEnvValue, so the
//     `_FILE` secrets convention applies) override the dedicated HTTP proxy settings. An explicit
//     false switches HTTP proxying off altogether, global proxy included - the one way to keep
//     IMAP and SMTP on a proxy while HTTP goes direct.
//  2. The dedicated HTTP proxy (httpProxyEnabled + httpProxyUrl), when enabled and given a URL.
//  3. The global proxy (proxyEnabled + proxyUrl) that IMAP and SMTP connections use, so a single
//     setting covers everything EmailEngine sends out: Gmail API and Microsoft Graph calls, OAuth2
//     token exchanges, webhooks, license validation, update checks, error reports.
//
// Returns { url, source } or null for direct connections. Pure apart from the injectable environment
// reader, so it is unit-tested on its own.
function resolveHttpProxy(values, readEnv = readEnvValue) {
    let { httpProxyEnabled, httpProxyUrl, proxyEnabled, proxyUrl } = values || {};

    let envEnabled = readEnv('EENGINE_HTTP_PROXY_ENABLED');
    let envSwitch = parseSwitch(envEnabled);
    // a word that says neither leaves the setting in charge; server.js warns about it at the start
    if (typeof envSwitch === 'boolean') {
        httpProxyEnabled = envSwitch;
        if (!httpProxyEnabled) {
            return null;
        }
    }

    let envUrl = readEnv('EENGINE_HTTP_PROXY_URL');
    if (typeof envUrl === 'string' && envUrl) {
        httpProxyUrl = envUrl;
    }

    if (httpProxyEnabled && httpProxyUrl) {
        return { url: httpProxyUrl, source: 'httpProxyUrl' };
    }

    if (proxyEnabled && proxyUrl) {
        return { url: proxyUrl, source: 'proxyUrl' };
    }

    return null;
}

// The instance-wide proxy that IMAP and SMTP connections take (and the autodiscovery probe, which
// stands in for one), or null for direct connections. An account's own `proxy` overrides it.
async function getMailProxyUrl() {
    const proxyUrl = await settings.get('proxyUrl');
    const proxyEnabled = await settings.get('proxyEnabled');
    return proxyEnabled && proxyUrl ? proxyUrl : null;
}

async function _doReloadHttpProxyAgent() {
    let values;
    try {
        values = await settings.getMulti(...HTTP_PROXY_SETTINGS);
    } catch (err) {
        logger.error({ msg: 'Failed to read HTTP proxy settings', err });
        return;
    }

    let proxy = resolveHttpProxy(values);
    let proxyUrl = proxy ? proxy.url : null;

    // Saving the network form broadcasts every proxy key whether or not one changed. Nothing to
    // rebuild then, and every thread keeps its warm connections.
    if (proxyUrl === httpAgent.proxyUrl) {
        return;
    }

    let oldFetch = httpAgent.fetch;
    // Only a dedicated dispatcher is ours to close; when webhooks share the general one it is
    // closed via oldFetch. Read before anything is swapped, while the comparison still holds.
    let oldWebhook = httpAgent.webhook !== httpAgent.fetch ? httpAgent.webhook : null;

    try {
        installDispatchers(proxyUrl, oldWebhook);

        logger.info({
            msg: 'HTTP proxy agent reloaded',
            httpProxyEnabled: !!proxy,
            httpProxyUrl: proxy ? module.exports.redactUrlCredentials(proxy.url) : null,
            httpProxySource: proxy ? proxy.source : null,
            webhookEgressPolicy: WEBHOOK_EGRESS_POLICY,
            webhookEgressPinned: httpAgent.webhook !== httpAgent.fetch
        });

        // Closing is graceful, so it waits for whatever is still in flight to drain. Overlap the
        // two rather than making one agent's slow request hold the other's sockets open.
        // Closing a RetryAgent closes the Agent it wraps.
        await Promise.all(
            [
                [oldFetch, httpAgent.fetch],
                [oldWebhook, httpAgent.webhook]
            ]
                .filter(([stale, current]) => stale && stale !== current)
                .map(([stale]) => stale.close().catch(() => false))
        );
    } catch (err) {
        logger.error({
            msg: 'Failed to create HTTP proxy agent, keeping existing agent',
            httpProxyUrl: module.exports.redactUrlCredentials(proxyUrl),
            err: module.exports.sanitizeUrlError(err)
        });
    }
}

class LRUCache extends Map {
    constructor(maxSize = 1000) {
        super();
        this.maxSize = maxSize;
    }

    // A hit moves the entry to the end of the insertion order, so eviction takes the least
    // recently used entry rather than the oldest one
    get(key) {
        if (!super.has(key)) {
            return undefined;
        }
        const value = super.get(key);
        super.delete(key);
        super.set(key, value);
        return value;
    }

    set(key, value) {
        if (super.has(key)) {
            super.delete(key);
        } else if (this.size >= this.maxSize) {
            const firstKey = this.keys().next().value;
            this.delete(firstKey);
        }
        return super.set(key, value);
    }
}

const regexCache = new LRUCache(1000);

function formatTokenError(provider, tokenRequest) {
    let parts = [`Token request failed for ${provider}`];
    if (tokenRequest) {
        let detail = `${tokenRequest.grant || 'unknown'}, HTTP ${tokenRequest.status || '?'}`;
        parts[0] += ` (${detail})`;
        if (tokenRequest.response) {
            let resp = tokenRequest.response;
            let errorParts = [resp.error, resp.error_description].filter(Boolean);
            if (errorParts.length) {
                parts.push(errorParts.join(' - '));
            }
        }
    }
    return parts.join(': ');
}

function resolveOAuthErrorStatus(responseError, err) {
    if (typeof responseError.code === 'number' && responseError.code >= 400) {
        return responseError.code;
    }
    const fallback = (err && err.statusCode) || (err && err.oauthRequest && err.oauthRequest.status);
    return typeof fallback === 'number' && fallback >= 400 ? fallback : 500;
}

// Key names whose value must never be rendered into a validation message. Deliberately broad:
// a false positive only replaces the value with a placeholder in an error message, while a miss
// writes a credential to the log and returns it to the client.
const CREDENTIAL_KEY_REGEX = /pass|secret|token|key|seed|credential|signature/i;

/**
 * Strips the submitted values out of a joi ValidationError, in place, so it can be logged.
 *
 * A joi error exposes the rejected input in four places: the whole submitted payload in
 * `_original`, the value in every detail context, and - for the `string.pattern` family, the only
 * common rule that renders it - the value inlined into `message` and into the `stack` snapshot
 * taken when the error was constructed. Deleting the first two is not enough, so values belonging
 * to credential-shaped keys are masked in the text as well.
 */
function redactValidationError(err) {
    if (!err || typeof err !== 'object') {
        return err;
    }

    delete err._original;

    const originalMessage = err.message;
    let masked = false;

    for (let detail of err.details || []) {
        if (!detail.context) {
            continue;
        }

        const { key, label, value } = detail.context;
        delete detail.context.value;

        if (typeof value !== 'string' || !value || typeof detail.message !== 'string') {
            continue;
        }

        if (CREDENTIAL_KEY_REGEX.test(key) || CREDENTIAL_KEY_REGEX.test(label)) {
            // One pass over the message of this detail only, so an inserted placeholder is never
            // scanned again: with many short values it multiplied the text. The label in front is
            // skipped, as it can be a key the caller named, and searching a long key for a long value
            // costs the product of the two lengths
            const prefix = `"${label}"`;
            const start = detail.message.startsWith(prefix) ? prefix.length : 0;
            detail.message = detail.message.slice(0, start) + detail.message.slice(start).replaceAll(value, '(hidden)');
            masked = true;
        }
    }

    if (!masked) {
        return err;
    }

    // joi builds the error message by joining the detail messages. It is rebuilt from the masked ones,
    // and so are the two copies of it: the `stack` snapshot and the payload hapi's boomify() sets
    err.message = err.details.map(detail => detail.message).join('. ');

    if (typeof err.stack === 'string') {
        const pos = err.stack.indexOf(originalMessage);
        err.stack = `${err.name}: ${err.message}${pos >= 0 ? err.stack.slice(pos + originalMessage.length) : ''}`;
    }

    if (err.output && err.output.payload) {
        err.output.payload.message = err.message;
    }

    return err;
}

// Shared token grammar for cid: references in HTML. Collection
// (collectCidReferences) and the data URI replace step (embedCidImages) tokenize
// a reference identically, so everything the replace step rewrites was collected
// and fetched first, otherwise inline images would silently disappear. Exposed as
// a factory rather than one regex instance so no lastIndex state can leak
// between callers.
const CID_REFERENCE_SOURCE = String.raw`\bcid:([^"'\s>]+)`;

function cidReferenceRegex() {
    return new RegExp(CID_REFERENCE_SOURCE, 'g');
}

// A data: URL is only built from a content type that is a plain type/subtype token. A value
// carrying a quote or a space (a provider can relay a sender-supplied header) would otherwise
// break out of the src attribute of HTML that is served as web safe
const DATA_URL_CONTENT_TYPE = /^[\w.+-]+\/[\w.+-]+$/;

/**
 * Reads a Retry-After header as seconds. Accepts a fetch Headers object (or anything with get())
 * and a plain header object with keys in any casing, which is how the items of a Graph $batch
 * response carry theirs. The HTTP-date form is converted to the seconds left until it
 *
 * @param {Object} headers - Headers of the response
 * @returns {Number|null} Seconds to wait, 0 or more, or null when the header is absent or unreadable
 */
function parseRetryAfter(headers) {
    if (!headers) {
        return null;
    }

    let value = null;
    if (typeof headers.get === 'function') {
        value = headers.get('retry-after');
    } else if (typeof headers === 'object') {
        for (let key of Object.keys(headers)) {
            if (key.toLowerCase() === 'retry-after') {
                value = headers[key];
                break;
            }
        }
    }

    if (value === null || value === undefined || value === '') {
        return null;
    }

    value = String(value).trim();
    if (/^\d+(\.\d+)?$/.test(value)) {
        return Number(value);
    }

    let date = Date.parse(value);
    if (isNaN(date)) {
        return null;
    }
    return Math.max(0, Math.ceil((date - Date.now()) / 1000));
}

/**
 * Builds a regex for the named HTML attributes with their value in any of the three syntaxes:
 * group 1 is everything up to the value, group 2 the value as written, quotes included. The HTML
 * parser treats '/' between attributes like whitespace, hence [\s/] rather than \s, and a new
 * attribute name may start right after a quoted value (`open=""class="..."`), so a quote counts as
 * a boundary too
 *
 * @param {String[]} names - attribute names
 * @returns {RegExp} global, case-insensitive
 */
function attributeValueRegex(names) {
    return new RegExp(`([\\s/"'](?:${names.join('|')})\\s*=\\s*)("[^"]*"|'[^']*'|[^\\s"'>]+)`, 'gi');
}

// The attributes a cid: reference is embedded in. A reference anywhere else (an href, the text
// of the message) is left as it is: this runs after the sanitizer, which refuses a data: URL on a
// link, and rewriting a cid: link into one would hand the sender exactly what was refused
const CID_EMBED_ATTRIBUTE = attributeValueRegex(['src', 'srcset', 'background']);

// How many bytes of data: URLs an HTML string may gain from repeated references to an image it
// already embedded. The first reference to every image is always embedded; past this budget a
// repeated one keeps its cid: link. Without it each reference became a full copy, so a few hundred
// bytes of HTML naming one inline image many times grew into a payload of many megabytes.
const CID_REPEAT_EMBED_BUDGET = 2 * 1024 * 1024;

/**
 * Replaces the cid: references in the image attributes of an HTML string with data: URLs for the
 * attachments that have content
 *
 * @param {String} html
 * @param {Function} lookup - called with the content id, returns { contentType, content } (content as base64) or a falsy value
 * @returns {String}
 */
function embedCidImages(html, lookup) {
    if (!html || !html.includes('cid:')) {
        return html;
    }
    let references = cidReferenceRegex();
    let embeddedOnce = new Set();
    let repeatBudget = CID_REPEAT_EMBED_BUDGET;
    return html.replace(CID_EMBED_ATTRIBUTE, (attribute, prefix, value) => {
        if (!value.includes('cid:')) {
            return attribute;
        }
        let embedded = value.replace(references, (reference, cid) => {
            let attachment = lookup(cid);
            if (!attachment || !attachment.content) {
                return reference;
            }
            let contentType = DATA_URL_CONTENT_TYPE.test(attachment.contentType || '') ? attachment.contentType : 'application/octet-stream';
            if (embeddedOnce.has(cid)) {
                // measured before it is built: `data:` and `;base64,` are 13 characters
                let length = 13 + contentType.length + attachment.content.length;
                if (length > repeatBudget) {
                    return reference;
                }
                repeatBudget -= length;
            }
            embeddedOnce.add(cid);
            return `data:${contentType};base64,${attachment.content}`;
        });
        return prefix + embedded;
    });
}

// Hands a renewed certificate to every listener without restarting any of them.
//
// The list of listeners lives here rather than at each call site, because the bug this replaces was
// exactly that: the renewal path told the SMTP server and forgot the IMAP proxy, which went on
// offering the expired certificate until something unrelated restarted it.
//
// A restart was how this used to work, and it cut every SMTP submission and every IMAP session in
// flight for a certificate that was not going to expire for another month. Both mail server
// libraries build their secure contexts through updateSecureContext() and Node's own https server
// has setSecureContext(), so a running listener can be given new material between handshakes;
// connections already established keep the context they negotiated with, which stays valid for as
// long as they live.
async function reloadTlsCertificates(call, logger, context) {
    // Sent together rather than one after another: nothing here depends on the order, each command
    // reports its own failure, and the main thread hands them straight to the workers, so awaiting
    // them in sequence only stacked up to three command timeouts in whatever request asked.
    await Promise.all(
        ['apiReloadCertificates', 'smtpReloadCertificates', 'imapProxyReloadCertificates'].map(cmd =>
            call({ cmd }).catch(err => logger.error(Object.assign({ msg: 'Failed to reload certificates', cmd, err }, context || {})))
        )
    );
}

// The settings a listener's certificate is resolved from: which stored sources are admitted
// (tlsProvisioning), which names are served (tlsHostnames, plus the service URL's own hostname),
// and which certificate each listener presents by default. Changing any of them changes what a running listener should be offering, and none of
// that depends on a certificate being ordered - the reconciler returns immediately for every mode
// but `acme`, and even there it only reloads when an order produced new material. So whoever writes
// one of these keys hands the result to the listeners, the same way HTTP_PROXY_SETTINGS above is
// what makes a proxy change reach the dispatchers.
const TLS_MATERIAL_SETTINGS = ['tlsProvisioning', 'tlsHostnames', 'serviceUrl'].concat(TLS_CERTIFICATE_SETTINGS);

/**
 * Reloads the listeners when the settings that were just written change what they serve.
 *
 * @param {Function} call Worker call function
 * @param {Object} logger Worker logger
 * @param {string[]} keys Setting keys that were written
 * @param {Object} [context] Extra fields for the failure log
 * @returns {Promise<boolean>} Whether a reload was sent
 */
async function maybeReloadTlsCertificates(call, logger, keys, context) {
    if (!keys || !keys.some(key => TLS_MATERIAL_SETTINGS.includes(key))) {
        return false;
    }

    await reloadTlsCertificates(call, logger, context);
    return true;
}

// The public keys license files are verified against. runPrechecks() below carries the same four,
// encoded; a key added to one list has to be added to the other, or a license that passes here fails
// the API worker's precheck and every API route answers with an error (test/license-subscription-test.js
// checks that the two lists agree).
const LICENSE_VERIFY_KEYS = [
    // main-key-1
    {
        key: createPublicKey(`-----BEGIN PUBLIC KEY-----
MFIwEAYHKoZIzj0CAQYFK4EEAAMDPgAEAaBbeChuyKlNp0MFi4nnRelWA6H/JHWr
ZdCXj2+HK4j0W0yzPN8VX0P7ox+1YgXNegBNchjVuu6xWSKE
-----END PUBLIC KEY-----`)
    },
    // trial-key-1
    {
        key: createPublicKey(`-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEV3QUiYsp13nD9suD1/ZkEXnuMoSg
8ZRXhDSmZQgW92fmNTsPs3tB6fQ3eAqO4JECE5Y2sI2EX/+Gm8JcErRhDg==
-----END PUBLIC KEY-----
`)
    },
    // monthly-key-1: licenses of monthly plans
    {
        key: createPublicKey(`-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEoic2BVgaR9H5nYwuq/6shU6e5st/
n8v8h1HPSe15WQKtxrojHQvw0fV3SnE1eAn8kZCndxRljsNEWgMsurkU5Q==
-----END PUBLIC KEY-----`),
        billing: 'monthly'
    },
    // limits-key-1: Developer and Starter licenses, the only key whose tier and limits are read
    {
        key: createPublicKey(`-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEQgsMjcjTAciEGigDj279e6CoqyPA
Dkg+UMOdPBqBgy8+va66t3GzOU/ofz86soGBq3sCO98KpzT1Ij+bgw1NsQ==
-----END PUBLIC KEY-----`),
        limits: true
    }
];

module.exports = {
    // keep the re-export, lib/utils/to-camel-case.js holds it so pure modules can use it too
    toCamelCase,

    reloadTlsCertificates,

    maybeReloadTlsCertificates,

    TLS_MATERIAL_SETTINGS,

    cidReferenceRegex,
    attributeValueRegex,
    embedCidImages,
    parseRetryAfter,

    /**
     * Establish an admin session: every full session write goes through here
     * so the session always carries a random sid. The message browser binds
     * its short-lived session tokens to the sid (lib/tokens.js
     * getSessionToken/validateSessionToken use it as the HMAC key), and
     * /admin/accounts/{account}/browse force-logs-out sessions without one -
     * a login path that skipped the sid would silently break the browser.
     * Partial updates (request.cookieAuth.set(key, value)) keep the sid and
     * do not need this wrapper.
     * @param {Object} request Hapi request with the cookieAuth decoration
     * @param {Object} sessionData Session payload (user/profile/etc, no sid)
     */
    setAdminSession(request, sessionData) {
        // issuedAt is what isEndedSession() ages the session by; a caller re-stamping a session
        // it means to keep may carry the old value over
        request.cookieAuth.set(Object.assign({ issuedAt: Date.now() }, sessionData, { sid: randomBytes(32).toString('hex') }));
    },

    /**
     * Whether a session cookie has been ended by a later "log out all sessions"
     * or password change.
     *
     * The read side of the `passwordVersion` setAdminSession() stamps, and the
     * one spelling of the comparison, because the same cookie carries two
     * credentials and both have to end together: the admin session itself, and
     * the browse page's `sess_` API token, which is HMAC'd to the cookie's sid
     * and slides its own TTL on every use. They authenticate through different
     * Hapi strategies in workers/api.js, so a rule written out twice is a rule
     * one of them can be left out of - which is how the token outlived the
     * click for a while.
     *
     * A zero or absent current version ends no session by its version: nobody
     * has ever bumped it, and a session stamped before the field existed must
     * not be force-expired. It ages like any other, unless nobody signed in to
     * it at all (an unsecured instance).
     *
     * A session is also over once it is older than ADMIN_SESSION_MAX_AGE, by
     * the issuedAt setAdminSession() stamps. The sealed cookie has no expiry of
     * its own, so a cookie captured once used to stay valid until the next
     * password change, however long ago it was issued. A session carrying no
     * issuedAt was issued before the stamp existed and is over too: that is one
     * sign-in at upgrade time for whoever is logged in, against never ageing
     * out a cookie whose age nobody can tell.
     *
     * @param {Number} currentPasswordVersion sessionVersionOf() (lib/admin-password.js), or 0
     * @param {Object} session decoded session cookie
     * @param {Number} [now] the current time, for tests
     * @returns {Boolean} true when the session is over
     */
    isEndedSession(currentPasswordVersion, session, now) {
        if (!currentPasswordVersion && !(session && (session.provider || session.user))) {
            return false;
        }
        if (currentPasswordVersion && currentPasswordVersion !== (session && session.passwordVersion)) {
            return true;
        }
        let issuedAt = Number(session.issuedAt);
        return !issuedAt || (now || Date.now()) - issuedAt > ADMIN_SESSION_MAX_AGE;
    },

    /**
     * Caps the decoded plain and html values of a text object at maxBytes,
     * mirroring the IMAP getText() semantics: the limit applies per text type
     * to the UTF-8 size of the decoded string. The API clients (Gmail, MS Graph) receive the full
     * text from the provider in one response, so unlike IMAP the limit cannot
     * reduce what is downloaded, only what is passed on - without it a
     * notifyTextSize / maxBytes cap is silently ignored on API accounts.
     * Mutates the passed object; only the listed keys ("plain" and "html" unless
     * told otherwise) are touched, so an id reference or a flag riding on the
     * same object is never clipped.
     * @param {Object} textContents Object carrying plain and/or html strings
     * @param {Number} maxBytes Size limit per text type, falsy means no limit
     * @param {Array<String>} [keys] The keys to truncate
     * @returns {Boolean} true if any value was truncated
     */
    truncateTextContents(textContents, maxBytes, keys = ['plain', 'html']) {
        let hasMore = false;
        if (maxBytes && textContents) {
            for (let key of keys) {
                if (typeof textContents[key] !== 'string') {
                    continue;
                }
                const cut = cutToBytes(textContents[key], maxBytes);
                if (cut !== textContents[key]) {
                    textContents[key] = cut;
                    hasMore = true;
                }
            }
        }
        return hasMore;
    },

    /**
     * Collects the content ids referenced through "cid:" links in an HTML string.
     * Returned ids carry no "cid:" prefix or angle brackets. Use this with a Set
     * lookup per attachment instead of scanning the full HTML once per attachment:
     * the repeated synchronous scans cost attachment count times body size, which
     * on a crafted message blocks the worker event loop past the heartbeat
     * restart timeout. Tokenizes with the same grammar as the replace step
     * (cidReferenceRegex), so a content id that is only a prefix of a referenced
     * id, or that appears outside a cid: link, does not match. The set answers
     * which attachments the HTML refers to at all, which is also what decides
     * whether an attachment is inline, so it looks at every reference, while
     * embedCidImages() rewrites only the image attributes among them. Each token
     * is additionally added truncated at a closing parenthesis, so that a CSS
     * url(cid:...) reference counts as a reference to its attachment.
     * @param {String} html HTML content to scan
     * @returns {Set<String>} Content ids referenced in the HTML
     */
    collectCidReferences(html) {
        let cids = new Set();
        if (typeof html === 'string') {
            for (let match of html.matchAll(cidReferenceRegex())) {
                let cid = match[1];
                cids.add(cid);
                let parenPos = cid.indexOf(')');
                if (parenPos > 0) {
                    cids.add(cid.substring(0, parenPos));
                }
            }
        }
        return cids;
    },

    /**
     * Helper function to set specific bit in a buffer
     * @param {Buffer} buffer Buffer to edit
     * @param {Number} bytePos Which byte in buffer to edit
     * @param {Number} bit Which bit to update
     * @param {Boolean} value If true, then sets bit, if false, then clears it
     * @returns {Boolean} If true then bit was updated
     */
    setBit(buffer, bytePos, bit, value) {
        bytePos = Number(bytePos) || 0;
        if (bytePos < 0 || bytePos >= buffer.length) {
            return false;
        }

        if (!value) {
            buffer[bytePos] &= ~(1 << bit);
        } else {
            buffer[bytePos] |= 1 << bit;
        }

        return true;
    },

    /**
     * Helper function to get specific bit from a buffer
     * @param {Buffer} buffer Buffer to check for
     * @param {Number} bytePos Which byte in buffer to check
     * @param {Number} bit Which bit to check
     * @returns {Boolean} If true then bit was set, otherwise bit was not set
     */
    readBit(buffer, bytePos, bit) {
        return !!((buffer[bytePos] >> bit) % 2);
    },

    /**
     * Parses stored message entry
     * @param {Buffer} buffer Stored message entry
     * @ @returns {Object} Message entry object
     */
    unserialize(buffer) {
        // < [4B (UInt32LE) UID] [1B ENUM_FLAGS] [8B (BigUInt64LE) MODSEQ] [nB META (msgpack) [msgid, [flags], [labels]] ] >

        if (buffer.length === 1) {
            switch (buffer.toString()) {
                case 'D': {
                    return { deleted: true };
                }
                case 'N': {
                    return { placeholder: true };
                }
            }
            return {};
        }

        let uid = buffer.readUInt32LE(0);
        let modseq = buffer.readBigUInt64LE(5);

        let formatted = {
            uid,
            flags: new Set()
        };

        if (modseq) {
            formatted.modseq = modseq;
        }

        enumMessageFlags.forEach((flag, i) => {
            if (module.exports.readBit(buffer, 4, i)) {
                formatted.flags.add(flag);
            }
        });

        if (buffer.length > 4 + 1 + 8) {
            let extra = msgpack.decode(buffer.slice(4 + 1 + 8));
            if (Array.isArray(extra)) {
                let emailId = extra[0];
                if (emailId) {
                    formatted.emailId = emailId;
                }

                if (Array.isArray(extra[1])) {
                    extra[1].forEach(flag => {
                        formatted.flags.add(flag);
                    });
                }

                if (Array.isArray(extra[2])) {
                    formatted.labels = new Set(extra[2]);
                }
            }
        }

        return formatted;
    },

    /**
     * Generates message entry for storage
     * @param {Object} messageData Message entry object
     * @ @returns {Buffer} Serialized message entry for storage
     */
    serialize(messageData) {
        let buf = Buffer.alloc(4 + 1 + 8);
        buf.writeUInt32LE(messageData.uid, 0);

        let extra = [
            messageData.emailId || null, //emailId (if exists)
            null, // extra flags not in the default flag set
            null // labels if Gmail All data
        ];

        for (let flag of messageData.flags) {
            let enumFlag = enumMessageFlags.indexOf(flag);
            if (enumFlag >= 0) {
                module.exports.setBit(buf, 4, enumFlag, true);
            } else {
                if (!extra[1]) {
                    extra[1] = [];
                }
                extra[1].push(flag);
            }
        }

        if (messageData.labels && messageData.labels.size) {
            extra[2] = Array.from(messageData.labels);
        }

        if (messageData.modseq) {
            buf.writeBigUInt64LE(messageData.modseq, 5);
        }

        return Buffer.concat([buf, msgpack.encode(extra)]);
    },

    /**
     * Compares two message objects to see if there are any changes
     * @param {*} storedMessageEntry
     * @param {*} messageData
     * @returns {Object | Boolean} Changes or false
     */
    compareExisting(storedMessageEntry, messageData, keys) {
        const changes = {};
        let hasChanges = false;

        // detect deleted flags
        if (!keys || keys.includes('flags')) {
            let hasFlagChanges = false;

            for (let flag of storedMessageEntry.flags.values()) {
                if (!messageData.flags.has(flag)) {
                    if (!changes.flags) {
                        changes.flags = {};
                    }
                    if (!changes.flags.deleted) {
                        changes.flags.deleted = [];
                    }
                    changes.flags.deleted.push(flag);
                    hasChanges = true;
                    hasFlagChanges = true;
                }
            }

            // detect added flags
            for (let flag of messageData.flags.values()) {
                if (!storedMessageEntry.flags.has(flag)) {
                    if (!changes.flags) {
                        changes.flags = {};
                    }
                    if (!changes.flags.added) {
                        changes.flags.added = [];
                    }
                    changes.flags.added.push(flag);
                    hasChanges = true;
                    hasFlagChanges = true;
                }
            }

            if (hasFlagChanges) {
                changes.flags.value = Array.from(messageData.flags);
            }
        }

        if (!keys || keys.includes('labels')) {
            let hasLabelChanges = false;

            if (storedMessageEntry.labels || messageData.labels) {
                if (storedMessageEntry.labels) {
                    // detect deleted labels
                    for (let flag of storedMessageEntry.labels.values()) {
                        if (!messageData.labels || !messageData.labels.has(flag)) {
                            if (!changes.labels) {
                                changes.labels = {};
                            }
                            if (!changes.labels.deleted) {
                                changes.labels.deleted = [];
                            }
                            changes.labels.deleted.push(flag);
                            hasChanges = true;
                            hasLabelChanges = true;
                        }
                    }
                }
                if (messageData.labels) {
                    // detect added labels
                    for (let flag of messageData.labels.values()) {
                        if (!storedMessageEntry.labels || !storedMessageEntry.labels.has(flag)) {
                            if (!changes.labels) {
                                changes.labels = {};
                            }
                            if (!changes.labels.added) {
                                changes.labels.added = [];
                            }
                            changes.labels.added.push(flag);
                            hasChanges = true;
                            hasLabelChanges = true;
                        }
                    }
                }

                if (hasLabelChanges) {
                    changes.labels.value = messageData.labels ? Array.from(messageData.labels) : [];
                }
            }
        }

        return hasChanges ? changes : false;
    },

    // keep the re-export, lib/utils/mailbox-path.js holds it so pure modules can compare folder
    // names without inheriting the Redis connections this module opens
    normalizePath,

    // Hashed component of a mailbox's per-folder Redis keys: a hash of the normalized path, so an
    // arbitrarily long (or delimiter-heavy) folder name maps to a compact, stable key.
    mailboxPathHash(path) {
        return BigInt('0x' + createHash(MAILBOX_HASH).update(module.exports.normalizePath(path)).digest('hex')).toString(36);
    },

    // Redis key of a mailbox's status hash (message count, uidNext, ...). Defined here once
    // because the writer (lib/email-client/imap/mailbox.js) and the reader
    // (Account.getMailboxListing) must agree byte for byte or the counters silently go missing.
    // NB: distinct from Account.getMailboxHashKey(), which is the account-wide message-id index.
    getMailboxStatusKey(account, path) {
        return `${REDIS_PREFIX}iam:${account}:h:${module.exports.mailboxPathHash(path)}`;
    },

    // Splits basic-auth credentials embedded in a URL ("https://user:pass@host/") into the
    // Authorization header value to send and the URL to send it to, which no longer carries them.
    // The URL parser keeps userinfo percent-encoded, so each part is decoded before being joined:
    // a password typed as "p@ss" arrives here as "p%40ss", and it is the typed form the receiver
    // compares against. A malformed escape keeps the raw value rather than throwing. No HTML entity
    // handling takes place: an earlier version ran he.encode() over the parts, which turned every
    // "&", "<", ">" or quote in a password into an entity reference and made it fail forever.
    splitUrlCredentials(url) {
        const decode = value => {
            try {
                return decodeURIComponent(value);
            } catch {
                return value;
            }
        };

        let parsed = new URL(url);
        let username = decode(parsed.username);
        let password = decode(parsed.password);

        parsed.username = '';
        parsed.password = '';

        return {
            url: parsed,
            authorization: username || password ? `Basic ${Buffer.from(`${username}:${password}`).toString('base64')}` : null
        };
    },

    async resolveCredentials(account, proto) {
        let authServer = await settings.get('authServer');
        if (!authServer) {
            let err = new Error('Authentication server requested but not set');
            throw err;
        }

        let headers = {
            'User-Agent': `${packageData.name}/${packageData.version} (+${packageData.homepage})`
        };

        let { url: parsed, authorization } = module.exports.splitUrlCredentials(authServer);
        if (authorization) {
            headers.Authorization = authorization;
        }

        parsed.searchParams.set('account', account);
        parsed.searchParams.set('proto', proto);

        let authResponse = await fetchCmd(parsed.toString(), { method: 'GET', headers, dispatcher: httpAgent.retry });
        if (!authResponse.ok) {
            // The status rides along in a request record, the way the OAuth2 clients attach
            // tokenRequest/oauthRequest, so the callers can tell an authentication server that is
            // having a bad minute (429, 5xx) from one that refused the account. Without it every
            // blip was reported as an authentication failure for every account on the instance -
            // see isTransientCredentialError() in lib/email-client/credential-errors.js.
            //
            // Deliberately NOT err.statusCode: that field is read all the way up as the status of
            // the request EmailEngine is serving (route-helpers handleError, the cross-worker
            // error rebuild in workers/api.js), so the operator's 401 or 404 became EmailEngine's
            // answer to a caller holding a perfectly valid token. The record names the server and
            // nothing else - the query carries the account this asked about, the userinfo the
            // credential it asked with
            let err = new Error(`Invalid response: ${authResponse.status} ${authResponse.statusText}`);
            err.code = 'HTTPRequestError';
            err.authRequest = { status: authResponse.status, url: parsed.origin };
            throw err;
        }

        let authData = await authResponse.json();
        if (!authData) {
            throw new Error('Failed resolving credentials for ' + account);
        }

        const schema = Joi.object({
            user: Joi.string().max(256).required(),
            pass: Joi.string()
                .allow('')
                .max(256)
                .when('accessToken', {
                    is: Joi.exist().not(false, null),
                    then: Joi.optional().valid(false, null),
                    otherwise: Joi.required()
                }),
            accessToken: Joi.string().max(4 * 4096)
        });

        const { error, value } = schema.validate(authData, {
            abortEarly: false,
            stripUnknown: true,
            convert: true
        });

        if (error) {
            // Every caller logs this error, and two of them (imap-client, message-builder) log it at
            // error level to a logger that persists to the per-account log store and to Sentry. The
            // raw joi error carries the auth server's `pass` and `accessToken` in `_original`.
            throw redactValidationError(error);
        }

        return value;
    },

    // Whether a `useAuthServer` flag should be honored. The flag was accepted and stored but
    // silently ignored on several code paths for years, so long-lived instances carry it on
    // accounts that were never auth-server backed and sync fine on their stored credentials.
    // Honoring such a stale flag on an instance with no auth server configured can only fail,
    // so when the caller has stored credentials to fall back to, the flag is ignored with a
    // warning instead of parking the account. Call sites use the useAuthServerForOAuth2() /
    // useAuthServerForConnection() wrappers below, which pair the config shape with the right
    // credential predicate.
    async shouldUseAuthServer(hasStoredCredentials, logger, meta) {
        if (!hasStoredCredentials) {
            // Nothing to fall back to - consult the auth server and let resolveCredentials()
            // report the missing configuration.
            return true;
        }

        if (await settings.get('authServer')) {
            return true;
        }

        const warnKey = `${meta && meta.account}:${meta && meta.target}`;
        if (!AUTH_SERVER_FALLBACK_WARNED.has(warnKey)) {
            AUTH_SERVER_FALLBACK_WARNED.add(warnKey);
            logger.warn({
                msg: 'Ignoring the useAuthServer flag: no authentication server is configured, using stored credentials instead',
                ...meta
            });
        }

        return false;
    },

    // Whether an oauth2 block holds tokens EmailEngine can use on its own: a refresh token to
    // renew from, or an access token that may still be valid. Only the top-level fields count -
    // the renew and cached-token paths never read tokens nested under `auth`.
    hasStoredOAuth2Tokens(oauth2Data) {
        return Boolean(oauth2Data.refreshToken || oauth2Data.accessToken);
    },

    // Whether an imap/smtp connection config carries complete stored credentials.
    hasStoredServerCredentials(connectionConfig) {
        const auth = connectionConfig.auth;
        return Boolean(auth && auth.user && (auth.pass || auth.accessToken));
    },

    // Should this oauth2 block be resolved through the external auth server?
    async useAuthServerForOAuth2(oauth2Data, logger, meta) {
        return Boolean(oauth2Data.useAuthServer) && (await module.exports.shouldUseAuthServer(module.exports.hasStoredOAuth2Tokens(oauth2Data), logger, meta));
    },

    // Should this imap/smtp connection config be resolved through the external auth server?
    async useAuthServerForConnection(connectionConfig, logger, meta) {
        return (
            Boolean(connectionConfig.useAuthServer) &&
            (await module.exports.shouldUseAuthServer(module.exports.hasStoredServerCredentials(connectionConfig), logger, meta))
        );
    },

    getWorkerCount(processCount) {
        if (/^\s*cpus\s*$/i.test(processCount)) {
            processCount = os.cpus().length;
        }

        if (typeof processCount !== 'number' && !isNaN(processCount)) {
            processCount = Number(processCount);
        }

        if (isNaN(processCount)) {
            processCount = 0;
        }

        return processCount;
    },

    // A worker pool size: the environment value if it gives one, else the configuration file's, else
    // the pool's default. Both accept "cpus", and a fraction is rounded down so a pool never gets
    // more threads than asked for.
    workerPoolSize(envValue, configValue, defaultCount = 1) {
        return Math.floor(module.exports.getWorkerCount(envValue)) || Math.floor(module.exports.getWorkerCount(configValue)) || defaultCount;
    },

    // lib/utils/duration.js, dependency-free so modules loaded before Redis can parse durations too
    getDuration: parseDuration,

    /**
     * The oldest timestamp a hosted form link may carry: a minute short of its lifetime, so a link is
     * not refused while the form is filled in, or half of it when EENGINE_FORM_TTL makes it that short
     * @param {number} [now] - Current time in ms
     * @param {number} [ttl] - Form link lifetime in ms
     * @returns {number}
     */
    formLinkCutoff(now = Date.now(), ttl = MAX_FORM_TTL) {
        return now - (ttl - Math.min(60 * 1000, ttl / 2));
    },

    getByteSize(val) {
        if (typeof val === 'number') {
            return val;
        }

        val = (val || '').toString().replace(/^([\d.]+)\s*([kMGTP])B?$/i, (o, num, m) => {
            if (!num || isNaN(num)) {
                return false;
            }

            num = Number(num);
            if (!num) {
                return num;
            }

            switch (m.toUpperCase()) {
                case 'K':
                    num = num * 1024;
                    break;
                case 'M':
                    num = num * 1024 * 1024;
                    break;
                case 'G':
                    num = num * 1024 * 1024 * 1024;
                    break;
                case 'T':
                    num = num * 1024 * 1024 * 1024 * 1024;
                    break;
                case 'P':
                    num = num * 1024 * 1024 * 1024 * 1024 * 1024;
                    break;
            }

            return Math.round(num);
        });

        if (isNaN(val)) {
            return val;
        }

        return Number(val);
    },

    // Filter entries with matchesListQuery and re-page the result; used by the
    // model-layer list functions backing the admin list-view search boxes
    // `keep` is an optional extra test an entry has to pass, for the list filters beyond the search
    filterListPage(entries, fields, query, startPos, pageSize, keep) {
        let filtered = entries.filter(entry => module.exports.matchesListQuery(entry, fields, query) && (!keep || keep(entry)));
        return {
            entries: filtered.slice(startPos, startPos + pageSize),
            total: filtered.length,
            pages: Math.ceil(filtered.length / pageSize)
        };
    },

    // Case-insensitive, whitespace-normalized substring match across the given string
    // fields of an entry; shared by the admin list-view search boxes
    matchesListQuery(entry, fields, query) {
        let queryStr = (query || '').toString().replace(/\s+/g, ' ').toLowerCase().trim();
        if (!queryStr) {
            return true;
        }
        return fields.some(field => {
            let value = entry[field];
            return typeof value === 'string' && value.replace(/\s+/g, ' ').toLowerCase().trim().indexOf(queryStr) >= 0;
        });
    },

    formatByteSize(val) {
        if (isNaN(val)) {
            return val;
        }
        val = Number(val);

        let types = new Set([
            ['PB', 1024 * 1024 * 1024 * 1024 * 1024],
            ['TB', 1024 * 1024 * 1024 * 1024],
            ['GB', 1024 * 1024 * 1024],
            ['MB', 1024 * 1024],
            ['kB', 1024]
        ]);

        for (let [[type, nr]] of types.entries()) {
            if (val % nr === 0) {
                return `${Math.round(val / nr)}${type}`;
            }
        }

        return val;
    },

    formatAccountListingResponse(entry) {
        if (Array.isArray(entry)) {
            let obj = {};
            for (let i = 0; i < entry.length; i += 2) {
                obj[entry[i]] = entry[i + 1];
            }
            return obj;
        }
        // return default
        return entry;
    },

    getDateBuckets(seconds) {
        // Counter buckets expire after MAX_DAYS_STATS+1 days (the stats hkey EXPIRE in
        // server.js), so any longer window would only scan buckets that cannot exist
        seconds = Math.min(Number(seconds) || 3600, (MAX_DAYS_STATS + 1) * 24 * 3600);

        let now = new Date();
        let startTime = new Date(now.getTime() - seconds * 1000);

        let bucketKeys = [];

        // find out all the date buckets we need to check for
        let endDateStr = `${now
            .toISOString()
            .substr(0, 10)
            .replace(/[^0-9]+/g, '')}`;
        let dateStr = '00000000';
        let hashTime = startTime;

        let startTimeStr = `${startTime
            .toISOString()
            // bucket includes 1 minute
            .substring(0, 16)
            .replace(/[^0-9]+/g, '')}`;

        while (dateStr < endDateStr) {
            dateStr = `${hashTime
                .toISOString()
                .substr(0, 10)
                .replace(/[^0-9]+/g, '')}`;
            bucketKeys.push(dateStr);
            hashTime = new Date(hashTime.getTime() + 24 * 3600 * 1000);
        }

        return { bucketKeys, startTimeStr };
    },

    async getCounterValues(redis, seconds) {
        seconds = Number(seconds) || 3600;

        const { bucketKeys: hashKeys, startTimeStr } = module.exports.getDateBuckets(seconds);

        // list potential counter keys
        let statUpdateKeys = await redis.smembers(`${REDIS_PREFIX}stats:keys`);

        let req = redis.multi();
        let rIndex = [];

        for (let statUpdateKey of statUpdateKeys) {
            // load stats for this key
            for (let dateStr of hashKeys) {
                req = req.hgetall(`${REDIS_PREFIX}stats:${statUpdateKey}:${dateStr}`);
                rIndex.push(statUpdateKey);
            }
        }

        let res = await req.exec();

        let counters = {};

        for (let i = 0; i < res.length; i++) {
            let value = res[i];
            let statUpdateKey = rIndex[i];

            if (value[0]) {
                // error found
            } else {
                Object.keys(value[1] || {}).forEach(key => {
                    if (key >= startTimeStr) {
                        if (!counters[statUpdateKey]) {
                            counters[statUpdateKey] = 0;
                        }
                        counters[statUpdateKey] += Number(value[1][key]) || 0;
                    }
                });
            }
        }

        return counters;
    },

    // Escape Redis glob metacharacters (\ * ? [ ]) so a user-controlled identifier interpolated into
    // a SCAN/KEYS MATCH pattern matches literally and cannot widen the match across the key namespace
    // (security review H2). Intended wildcards in the surrounding pattern are added by the caller and
    // are not passed through here.
    escapeRedisGlob(value) {
        return String(value === null || value === undefined ? '' : value).replace(/[\\*?[\]]/g, '\\$&');
    },

    // Constant-time comparison of two secret / MAC strings. Both sides are hashed to a fixed-length
    // digest first so timingSafeEqual never sees unequal lengths (which would throw and would leak
    // length via the exception). Returns false for null/undefined (security review L1).
    constantTimeEqual(a, b) {
        if (a === null || a === undefined || b === null || b === undefined) {
            return false;
        }
        const ha = createHash('sha256').update(String(a)).digest();
        const hb = createHash('sha256').update(String(b)).digest();
        return timingSafeEqual(ha, hb);
    },

    getRendezvousScore(key, shardId) {
        return murmurhash3(`${(shardId || '').toString()}\x00${key}`);
    },

    selectRendezvousNode(key, workers) {
        return workers.map(worker => ({ worker, score: module.exports.getRendezvousScore(key, worker.threadId) })).sort((a, b) => b.score - a.score)[0].worker;
    },

    selectRendezvousAddress(key, addresses) {
        let scoredAddresses = addresses.map(address => ({ address, score: module.exports.getRendezvousScore(key, address) })).sort((a, b) => b.score - a.score);
        return scoredAddresses[0].address;
    },

    getBoolean,

    async checkLicense(license) {
        return await module.exports.decodeLicense(license, LICENSE_VERIFY_KEYS);
    },

    /**
     * Verifies and decodes a license file against a list of public keys. checkLicense() is the one
     * production caller and passes the keys EmailEngine trusts; nothing configurable can add one.
     * @param {string|Buffer} license - the license file or its base64url body
     * @param {Array<Object>} verifyKeys - [{ key, billing?, limits? }], key a public KeyObject or PEM
     * @returns {Promise<Object>} the license details; `billing: 'monthly'` when a monthly-plan key
     *   signed it, `tier` and `limits` (lib/license-limits.js) when the limits key did
     */
    async decodeLicense(license, verifyKeys) {
        let encodedLicense;
        if (!/\n/.test(license.toString().trim())) {
            encodedLicense = Buffer.from(license.toString().trim(), 'base64url');
        } else {
            encodedLicense = Buffer.from(
                license
                    .toString()
                    .split(/\r?\n/)
                    .map(line => line.trim())
                    .filter(line => line && !/[^a-z0-9+/=]/i.test(line))
                    .join(''),
                'base64'
            );
        }

        // bounded: the blob is caller-supplied and brotli expands a few hundred bytes into
        // hundreds of megabytes; a license is a few kilobytes
        let signedLicense = await brotliDecompressAsync(encodedLicense, { maxOutputLength: MAX_LICENSE_SIZE });

        let { l: licenseRaw, s: signature } = msgpack.decode(signedLicense);

        let signedBy;
        for (let verifyKey of verifyKeys) {
            try {
                const verify = createVerify('SHA256');
                verify.write(licenseRaw);
                verify.end();
                const isSigned = verify.verify(verifyKey.key, signature);
                if (isSigned) {
                    signedBy = verifyKey;
                    break;
                }
            } catch (err) {
                // failed to verify, check another key if possible
            }
        }

        if (!signedBy) {
            let err = new Error('Failed to verify signature');
            err.code = 'ELicenseValidation';
            throw err;
        }

        const rawLicenseData = msgpackDecode(licenseRaw);

        const licenseData = {
            application: rawLicenseData.a,
            key: rawLicenseData.k.toString('hex'),
            licensedTo: rawLicenseData.n,
            hostname: rawLicenseData.h,
            created: new Date(rawLicenseData.c).toISOString(),
            trial: rawLicenseData.t
        };

        // Licenses of monthly plans are signed with their own key, which only releases that enforce
        // the monthly payment window trust; the online check runs at startup for these
        if (signedBy.billing) {
            licenseData.billing = signedBy.billing;
        }

        // Developer and Starter licenses: the tier, the limits and the billing interval are read only
        // under the limits key, so a payload signed with any other key cannot carry them
        if (signedBy.limits) {
            // a limited license is neither a lifetime nor a trial license, whatever it carries: it is
            // checked online like a subscription license
            Object.assign(licenseData, readLicenseLimits(rawLicenseData));
            delete licenseData.trial;
        } else if (rawLicenseData.l) {
            licenseData.lt = true;
        }

        if (rawLicenseData.e) {
            if (Date.now() > rawLicenseData.e) {
                let err = new Error('License expired');
                err.code = 'ELicenseExpired';
                throw err;
            }

            licenseData.expires = new Date(rawLicenseData.e).toISOString();
        }

        if (rawLicenseData.t && !signedBy.limits) {
            licenseData.trial = true;
        }

        return licenseData;
    },

    async flash(redis, request, value) {
        if (!request || !request.state || !request.state.crumb) {
            return;
        }

        let rkey = `${REDIS_PREFIX}fl:${request.state.crumb}`;
        try {
            if (value) {
                await redis.multi().lpush(rkey, JSON.stringify(value)).expire(rkey, 3600).exec();
            } else {
                let res = await redis.multi().lrange(rkey, 0, -1).del(rkey).exec();
                if (!res || !res[0] || !res[0][1]) {
                    return false;
                }
                return res[0][1].map(entry => JSON.parse(entry));
            }
        } catch (err) {
            // ignore
        }
    },

    redactValidationError,

    async failAction(request, h, err) {
        let error;
        try {
            redactValidationError(err);

            // `key` is the leaf name only, which cannot tell to[0].address from from.address;
            // `path` is the full dotted location. Both are kept: key is what clients already read
            let details = (err.details || []).map(detail => ({
                message: detail.message,
                key: detail.context.key,
                path: Array.isArray(detail.path) ? detail.path.join('.') : undefined
            }));

            request.logger.debug({
                msg: 'Request failed',
                method: request.method,
                route: request.route.path,
                err
            });

            let message = request.app.gt.gettext('Invalid input');
            error = Boom.boomify(new Error(message), { statusCode: 400 });
            error.output.payload.fields = details;
        } catch (E) {
            request.logger.error({ msg: 'Failed to process a validation failure', err: E });
            throw E;
        }

        throw error;
    },

    async verifyAccountInfo(redis, accountData, logger) {
        // By design this connects to whatever imap/smtp host it is given, with no private/loopback/
        // reserved-IP filtering: EmailEngine routinely talks to mail servers on any address (incl.
        // self-hosted boxes on RFC1918 / 127.0.0.1), and it is normally deployed as an isolated
        // instance with no sensitive internal services to reach. Callers that expose this to
        // untrusted input gate it upstream (e.g. the hosted form's signed-blob check), and network
        // isolation - not host filtering here - is the intended SSRF boundary. Do not add an
        // IP blocklist here without making it opt-in; it would break legitimate local-mail setups.
        let response = {};

        // Connect and greeting budget for both probes, in ms
        const VERIFY_TIMEOUT = 30 * 1000;

        let mailProxyUrl = await getMailProxyUrl();

        let verifyPromises = [];

        if (accountData.imap) {
            verifyPromises.push(
                (async () => {
                    try {
                        let imapConfig = Object.assign(
                            {
                                verifyOnly: true,
                                includeMailboxes: accountData.mailboxes,

                                // A verification answers a person waiting at a form, so it gives up
                                // well before the sync client's defaults would (the hosted form's
                                // test fetch has no client-side timeout of its own)
                                connectionTimeout: VERIFY_TIMEOUT,
                                greetingTimeout: VERIFY_TIMEOUT,

                                clientInfo: {
                                    name: (await settings.get('imapClientName')) || packageData.name,
                                    version: (await settings.get('imapClientVersion')) || packageData.version,
                                    vendor: (await settings.get('imapClientVendor')) || (packageData.author && packageData.author.name) || packageData.author,
                                    'support-url':
                                        (await settings.get('imapClientSupportUrl')) || (packageData.bugs && packageData.bugs.url) || packageData.bugs
                                }
                            },
                            accountData.imap
                        );

                        // set up proxy if needed
                        if (accountData.proxy) {
                            imapConfig.proxy = accountData.proxy;
                        } else if (mailProxyUrl && !imapConfig.proxy) {
                            imapConfig.proxy = mailProxyUrl;
                        }

                        if (logger) {
                            imapConfig.logger = logger;
                        }

                        if (!imapConfig.tls) {
                            imapConfig.tls = {};
                        }

                        // Connect from the address an account connection would use, like the SMTP
                        // check below: a host whose firewall only lets the configured local
                        // addresses out would otherwise time the check out
                        if (!imapConfig.tls.localAddress) {
                            let { localAddress } = await getLocalAddress(redis, 'imap', 'test');
                            if (localAddress) {
                                imapConfig.tls = Object.assign({}, imapConfig.tls, { localAddress });
                            }
                        }

                        for (let key of Object.keys(TLS_DEFAULTS)) {
                            if (!(key in imapConfig.tls)) {
                                imapConfig.tls[key] = TLS_DEFAULTS[key];
                            }
                        }

                        const ignoreMailCertErrors = await settings.get('ignoreMailCertErrors');
                        if (ignoreMailCertErrors && imapConfig && imapConfig.tls && imapConfig.tls.rejectUnauthorized !== false) {
                            imapConfig.tls = imapConfig.tls || {};
                            imapConfig.tls.rejectUnauthorized = false;
                        }

                        let imapClient = createImapClient(imapConfig);

                        let mailboxes = await new Promise((resolve, reject) => {
                            imapClient.on('error', err => {
                                imapClient.close();
                                reject(err);
                            });
                            imapClient
                                .connect()
                                .then(() => resolve(imapClient.mailboxList))
                                .catch(reject);
                        });

                        response.imap = {
                            success: !!imapClient.authenticated
                        };

                        if (accountData.mailboxes && mailboxes && mailboxes.length) {
                            // format mailbox listing
                            let mailboxList = [];
                            for (let entry of mailboxes) {
                                let mailbox = {};
                                for (let key of MAILBOX_RESPONSE_FIELDS) {
                                    if (key in entry) {
                                        mailbox[key] = entry[key];
                                    }
                                }
                                if (mailbox.delimiter && mailbox.path.indexOf(mailbox.delimiter) >= 0) {
                                    mailbox.parentPath = mailbox.path.substr(0, mailbox.path.lastIndexOf(mailbox.delimiter));
                                }
                                mailboxList.push(mailbox);
                            }
                            response.mailboxes = mailboxList;
                        }
                    } catch (err) {
                        logger.debug({ msg: 'Account verification failed', err });
                        response.imap = {
                            success: false,
                            error: err.message,
                            code: err.serverResponseCode || err.code,
                            statusCode: err.statusCode,
                            responseText: err.responseText
                        };
                    }
                })()
            );
        }

        if (accountData.smtp) {
            verifyPromises.push(
                (async () => {
                    try {
                        let { localAddress: address, name } = await getLocalAddress(redis, 'smtp', 'test');

                        let smtpLogger = {};
                        let smtpConfig = Object.assign(
                            {
                                name,
                                localAddress: address,
                                transactionLog: true,
                                logger: smtpLogger,

                                // see the IMAP side above; Nodemailer's own defaults are 2 minutes
                                // to connect and 30 seconds for the greeting
                                connectionTimeout: VERIFY_TIMEOUT,
                                greetingTimeout: VERIFY_TIMEOUT
                            },
                            accountData.smtp
                        );

                        if (!smtpConfig.tls) {
                            smtpConfig.tls = {};
                        }
                        for (let key of Object.keys(TLS_DEFAULTS)) {
                            if (!(key in smtpConfig.tls)) {
                                smtpConfig.tls[key] = TLS_DEFAULTS[key];
                            }
                        }
                        applyRequireTls(smtpConfig);

                        for (let level of ['trace', 'debug', 'info', 'warn', 'error', 'fatal']) {
                            smtpLogger[level] = (data, message, ...args) => {
                                if (args && args.length) {
                                    message = util.format(message, ...args);
                                }
                                data.msg = message;
                                data.sub = 'nodemailer';
                                if (typeof logger[level] === 'function') {
                                    logger[level](data);
                                } else {
                                    logger.debug(data);
                                }
                            };
                        }

                        // set up proxy if needed
                        if (accountData.proxy) {
                            smtpConfig.proxy = accountData.proxy;
                        } else if (mailProxyUrl && !smtpConfig.proxy) {
                            smtpConfig.proxy = mailProxyUrl;
                        }

                        if (accountData.smtpEhloName) {
                            smtpConfig.name = accountData.smtpEhloName;
                        }

                        smtpConfig.forceAuth = true;

                        const ignoreMailCertErrors = await settings.get('ignoreMailCertErrors');
                        if (ignoreMailCertErrors && smtpConfig && smtpConfig.tls && smtpConfig.tls.rejectUnauthorized !== false) {
                            smtpConfig.tls = smtpConfig.tls || {};
                            smtpConfig.tls.rejectUnauthorized = false;
                        }

                        if (smtpConfig.auth && smtpConfig.auth.accessToken) {
                            smtpConfig.auth.type = 'OAuth2';
                        }

                        const smtpClient = nodemailer.createTransport(smtpConfig);
                        smtpClient.set('proxy_socks_module', socks);
                        response.smtp = {
                            success: await smtpClient.verify()
                        };
                    } catch (err) {
                        response.smtp = {
                            success: false,
                            error: err.message,
                            code: err.code,
                            statusCode: err.statusCode,
                            responseText: err.response
                        };
                    }
                })()
            );
        }

        await Promise.all(verifyPromises);

        return response;
    },

    async runPrechecks(redis) {
        let keyName = Buffer.from([108, 105, 99, 101, 110, 115, 101]).toString();
        let [storedContent, suspended] = await redis.hmget(`${REDIS_PREFIX}settings`, keyName, Buffer.from('73756273757370', 'hex').toString());
        let content = storedContent || '';
        let assertedBy;

        // A license kept through a suspension (lib/license-subscription.js) answers API requests the
        // way a missing license does, until the subscription is in good standing again. Checked first: a
        // suspension is only ever recorded for a registered license
        if (suspended && content) {
            let err = new Error(
                Buffer.from(
                    '456d61696c456e67696e65206973207061757365643a2074686520737562736372697074696f6e20626568696e6420697473206c6963656e7365206b6579206973206e6f7420696e20676f6f64207374616e64696e67',
                    'hex'
                ).toString()
            );
            err.code = Buffer.from('45537562736372697074696f6e53757370656e646564', 'hex').toString();
            err.statusCode = 403;
            throw err;
        }

        if (content) {
            let rootList = [
                Buffer.from(
                    '2d2d2d2d2d424547494e205055424c4943204b45592d2d2d2d2d0a4d464977454159484b6f5a497a6a3043415159464b34454541414d44506741454161426265436875794b6c4e70304d4669346e6e52656c574136482f4a4857720a5a6443586a322b484b346a305730797a504e3856583050376f782b315967584e6567424e63686a567575367857534b450a2d2d2d2d2d454e44205055424c4943204b45592d2d2d2d2d',
                    'hex'
                ).toString(),
                Buffer.from(
                    '2d2d2d2d2d424547494e205055424c4943204b45592d2d2d2d2d0a4d466b77457759484b6f5a497a6a3043415159494b6f5a497a6a30444151634451674145563351556959737031336e4439737544312f5a6b45586e754d6f53670a385a52586844536d5a5167573932666d4e54735073337442366651336541714f344a45434535593273493245582f2b476d384a634572526844673d3d0a2d2d2d2d2d454e44205055424c4943204b45592d2d2d2d2d0a',
                    'hex'
                ).toString(),
                Buffer.from(
                    '2d2d2d2d2d424547494e205055424c4943204b45592d2d2d2d2d0a4d466b77457759484b6f5a497a6a3043415159494b6f5a497a6a304441516344516741456f69633242566761523948356e597775712f3673685536653573742f0a6e387638683148505365313557514b7478726f6a4851767730665633536e453165416e386b5a436e6478526c6a734e4557674d7375726b5535513d3d0a2d2d2d2d2d454e44205055424c4943204b45592d2d2d2d2d',
                    'hex'
                ).toString(),
                Buffer.from(
                    '2d2d2d2d2d424547494e205055424c4943204b45592d2d2d2d2d0a4d466b77457759484b6f5a497a6a3043415159494b6f5a497a6a304441516344516741455167734d6a636a5441636945476967446a3237396536436f717950410a446b672b554d4f64504271426779382b766136367433477a4f552f6f667a3836736f4742713373434f39384b707a5431496a2b626777314e73513d3d0a2d2d2d2d2d454e44205055424c4943204b45592d2d2d2d2d',
                    'hex'
                ).toString()
            ].map(key => createPublicKey(key));

            let encodedContent;
            if (!/\n/.test(content.toString().trim())) {
                encodedContent = Buffer.from(content.toString().trim(), 'base64url');
            } else {
                encodedContent = Buffer.from(
                    content
                        .toString()
                        .split(/\r?\n/)
                        .map(line => line.trim())
                        .filter(line => line && !/[^a-z0-9+/=]/i.test(line))
                        .join(''),
                    'base64'
                );
            }

            let signedContent = await brotliDecompressAsync(encodedContent, { maxOutputLength: MAX_LICENSE_SIZE });
            let { l: contentRaw, s: signature } = msgpack.decode(signedContent);
            for (let rootItem of rootList) {
                try {
                    const verify = createVerify('SHA256');
                    verify.write(contentRaw);
                    verify.end();
                    const isSigned = verify.verify(rootItem, signature);
                    if (isSigned) {
                        assertedBy = rootItem;
                        break;
                    }
                } catch (err) {
                    // ignore
                }
            }
        }

        if (!assertedBy) {
            let err = new Error(Buffer.from('4661696c656420746f20766572696679207369676e6174757265', 'hex').toString());
            err.code = Buffer.from('45436f6e74656e7456616c69646174696f6e', 'hex').toString();
            throw err;
        }
    },

    // Re-exported from lib/utils/is-email.js so pure modules can use the same check without requiring
    // this file (and with it settings and Redis). Keep the re-export - callers import it from here.
    isEmail,

    async emitChangeEvent(logger, account, type, key, payload) {
        try {
            parentPort.postMessage({
                cmd: 'change',
                account,
                type,
                key,
                payload: payload || null
            });
        } catch (err) {
            logger.error({ msg: 'Failed to post state change to parent', err });
        }
    },

    // Resolves to a readable stream of the account's stored log, one JSON entry per line. The rows
    // are read before the stream is handed out, so a Redis failure rejects and becomes a proper
    // error response instead of a 200 whose body trails off into an error, and it never carries a
    // stack trace into the download.
    async getLogs(redis, account) {
        let logKey = `${REDIS_PREFIX}iam:${account}:g`;
        let rows = await redis.lrangeBuffer(logKey, 0, -1);

        let passThrough = new PassThrough();

        // An account id may hold any character, but a header value may not: anything above U+00FF
        // made Node refuse to set the header and the download answered 500. So an ASCII-only
        // `filename` for old clients plus the RFC 5987 `filename*` carrying the real name.
        const filename = `logs.${account}.txt`;
        const asciiFilename = filename.replace(/[^\x20-\x7e]|["\\]/g, '_');
        const encodedFilename = encodeURIComponent(filename).replace(/['()*]/g, c => '%' + c.charCodeAt(0).toString(16).toUpperCase());

        passThrough.headers = {
            'content-type': 'text/plain',
            'content-disposition': `attachment; filename="${asciiFilename}"; filename*=UTF-8''${encodedFilename}`
        };

        if (!rows || !Array.isArray(rows) || !rows.length) {
            passThrough.end(`No logs found for ${account}\n`);
            return passThrough;
        }

        let processNext = () => {
            if (!rows.length) {
                return passThrough.end();
            }

            let row = rows.shift();
            let entry;
            try {
                entry = msgpack.decode(row);
            } catch (err) {
                // A row that does not decode is reported in place, so the download stays
                // complete, but with the message only - the stack names nothing the reader can act on
                entry = { error: 'Failed to decode log entry', message: err.message };
            }

            if (entry) {
                if (!passThrough.write(JSON.stringify(entry) + '\n')) {
                    return passThrough.once('drain', processNext);
                }
            }

            setImmediate(processNext);
        };

        processNext();

        return passThrough;
    },

    flattenObjectKeys(obj) {
        let result = {};
        let seen = new WeakSet();
        let walk = (prefix, c) => {
            if (!c || typeof c !== 'object') {
                return;
            }
            for (let key of Object.keys(c)) {
                let value = c[key];

                if (value && typeof value === 'object' && !Array.isArray(value) && Object.prototype.toString.call(value) !== '[object Date]') {
                    if (seen.has(value)) {
                        // recursive
                        continue;
                    }
                    seen.add(value);
                    walk([].concat(prefix || []).concat(key), value);
                } else {
                    let printKey = []
                        .concat(prefix || [])
                        .concat(key)
                        .join('_');
                    result[printKey] = value;
                }
            }
        };
        walk(false, obj);
        return result;
    },

    async getRedisStats(redis) {
        let info = [await redis.info(), await redis.info('commandstats')].join('\n');

        let formatValue = val => {
            if (/^[-+]?\d+(.\d+)?$/.test(val) && !/^0\d+/.test(val)) {
                return Number(val);
            }

            switch (val) {
                case 'yes':
                    return true;
                case 'no':
                    return false;
            }

            if (val.indexOf('=') >= 0) {
                // object with keys
                val = Object.fromEntries(val.split(',').map(e => [e.substr(0, e.indexOf('=')), formatValue(e.substr(e.indexOf('=') + 1))]));
            }

            return val;
        };

        let infoObj = Object.fromEntries(
            info
                .split(/\r?\n/)
                .filter(l => l.indexOf(':') >= 0)
                .map(l => [l.substr(0, l.indexOf(':')), formatValue(l.substr(l.indexOf(':') + 1))])
        );

        let cmdstat_total = {
            calls: 0,
            usec: 0,
            rejected_calls: 0,
            failed_calls: 0
        };

        Object.keys(infoObj).forEach(key => {
            if (key.indexOf('cmdstat_') === 0) {
                Object.keys(infoObj[key]).forEach(cKey => {
                    if (typeof cmdstat_total[cKey] === 'number') {
                        cmdstat_total[cKey] += infoObj[key][cKey];
                    }
                });
            }
        });

        infoObj.cmdstat_total = cmdstat_total;
        try {
            let slowlogLen = await redis.slowlog('len');
            infoObj.slowlog_length = formatValue(slowlogLen);
        } catch (err) {
            // not supported by Upstash
            infoObj.slowlog_length = 0;
        }

        return infoObj;
    },

    async getStats(redis, call, seconds) {
        const structuredMetrics = await call({ cmd: 'structuredMetrics' });

        let counters = await module.exports.getCounterValues(redis, seconds);

        let redisVersion;
        let softwareDetails;
        let redisSoftware;
        let redisCluster = false;

        // Consolidated list of Redis health issues, rendered as dashboard warning banners
        let redisWarnings = [];

        try {
            let redisInfo = await module.exports.getRedisStats(redis);

            if (!redisInfo || typeof redisInfo.redis_version !== 'string') {
                throw new Error('Failed to fetch Redis INFO');
            }
            redisVersion = redisInfo.redis_version;

            if (redisInfo.cluster_enabled && Number(redisInfo.cluster_enabled) && !isNaN(redisInfo.cluster_enabled) && redisInfo.cluster_enabled > 0) {
                redisCluster = true;
            }

            // Detect Dragonfly
            if (typeof redisInfo.dragonfly_version === 'string') {
                softwareDetails = `Dragonfly v${redisInfo.dragonfly_version.replace(/^[^\d]*/, '')}`;
                redisSoftware = 'dragonfly';
            }

            // Detect KeyDB
            if (typeof redisInfo.mvcc_depth === 'number') {
                softwareDetails = `KeyDB`;
                redisSoftware = 'keydb';
            }

            // Detect Upstash
            if (typeof redisInfo.upstash_version === 'string') {
                softwareDetails = `Upstash Redis v${redisInfo.upstash_version.replace(/^[^\d]*/, '')}`;
                redisSoftware = 'upstash';
            }

            // Detect Memurai
            if (typeof redisInfo.memurai_version === 'string') {
                softwareDetails = `${redisInfo.memurai_edition || 'Memurai'} v${redisInfo.memurai_version.replace(/^[^\d]*/, '')}`;
                redisSoftware = 'memurai';
            }

            // Detect ElastiCache
            if (/Amazon ElastiCache/i.test(redisInfo.os)) {
                softwareDetails = `Amazon ElastiCache`;
                redisSoftware = 'elasticache';
            }

            // Detect MemoryDB
            if (/Amazon MemoryDB/i.test(redisInfo.os)) {
                softwareDetails = `Amazon MemoryDB`;
                redisSoftware = 'memorydb';
            }

            // Redis Cluster and a replica-less ElastiCache node, see lib/redis-backend-warnings.js
            redisWarnings.push(...redisBackendWarnings(redisInfo));

            // Eviction and the maxmemory limit, see lib/redis-memory-warnings.js
            redisWarnings.push(...redisMemoryWarnings(redisInfo));
        } catch (err) {
            logger.error({ msg: 'Failed to get stats', err });
            redisVersion = err.message;
        }

        // Counted concurrently: the queues are independent, so serializing them only adds their
        // round trips together on a path that renders the admin dashboard. A queue that fails to
        // count is left out and the rest of the stats response still goes out.
        let queues = {};
        await Promise.all(
            Object.entries(QUEUES_BY_NAME).map(async ([queue, queueObj]) => {
                try {
                    queues[queue] = await queueStats(queueObj);
                } catch (err) {
                    logger.error({ msg: 'Failed to count queue length', queue, err });
                }
            })
        );

        let stats = Object.assign(
            {
                version: packageData.version,
                license: packageData.license,
                accounts: await redis.scard(`${REDIS_PREFIX}ia:accounts`),
                node: process.versions.node,
                redis: `${redisVersion}${softwareDetails ? ` (${softwareDetails})` : ''}`,
                redisSoftware,
                redisCluster,
                redisWarnings,
                imapflow: ImapFlow.version || 'please upgrade',
                bullmq: bullmqPackage.version,
                arch: process.arch,
                counters,
                queues
            },
            structuredMetrics
        );

        try {
            // version info file might not exist
            let versionFile = await fs.readFile(pathlib.join(__dirname, '..', 'version-info.json'), 'utf-8');
            if (versionFile) {
                let versionData = JSON.parse(versionFile);
                stats.build = versionData;
            }
        } catch (err) {
            // ignore
        }

        return stats;
    },

    async fetchReleaseInfo() {
        const releaseUrl = releaseInfoUrl();

        let headers = {
            'User-Agent': `${packageData.name}/${packageData.version} (+${packageData.homepage})`
        };

        let releaseResponse = await fetchCmd(releaseUrl, { method: 'GET', headers, dispatcher: httpAgent.retry });
        if (!releaseResponse.ok) {
            let err = new Error(`Failed loading release data`);
            err.response = {
                status: releaseResponse.status
            };
            try {
                err.response.data = await releaseResponse.json();
            } catch (err) {
                //ignore
            }
            throw err;
        }

        let releaseData = await releaseResponse.json();
        if (!releaseData) {
            throw new Error('Failed loading release data');
        }

        return releaseData;
    },

    async checkForUpgrade() {
        let releaseData;
        try {
            releaseData = await module.exports.fetchReleaseInfo();
        } catch (err) {
            return { current: packageData.version, available: false, canUpgrade: false };
        }

        let releaseVersion = (releaseData.tag_name || '').toString().replace(/^v/, '');
        if (!parseVersion(releaseVersion)) {
            return { current: packageData.version, available: false, canUpgrade: false };
        }

        if (compareVersions(releaseVersion, packageData.version) > 0) {
            return { current: packageData.version, available: releaseVersion, canUpgrade: true };
        }

        return { current: packageData.version, available: releaseVersion, canUpgrade: false };
    },

    formatPartialSecretKey(secretKey) {
        return secretKey.replace(/^(.{8}).*$/, `$1... (${secretKey.length}B)`);
    },

    // What an operator needs to tell which client secret the instance holds when the provider says
    // it is wrong: the length and the first few characters. Carried on the token error as
    // `clientSecretHint`, where the log serializer picks it up and nothing that builds an API
    // payload or a webhook out of `err.tokenRequest` does. Shorter than formatPartialSecretKey()
    // all the same, since eight characters of a thirty-character secret is a quarter of it
    formatSecretHint(secretKey) {
        secretKey = (secretKey || '').toString();
        return `${secretKey.slice(0, 3)}... (${secretKey.length}B)`;
    },

    // The body of a token request and the token response as they may go to the log. The secrets
    // in them are masked whether or not raw logging is on: EENGINE_LOG_RAW is for the protocol
    // traffic, and the application's client secret and the refresh tokens of every account are
    // not something a debug switch should put in the log in full
    formatOAuthRequestBody(searchParams) {
        let entries = typeof searchParams === 'string' ? new URLSearchParams(searchParams) : searchParams;
        let data = Object.fromEntries(entries);

        for (let key of ['refresh_token', 'client_secret', 'code']) {
            if (data[key]) {
                data[key] = module.exports.formatPartialSecretKey(data[key]);
            }
        }

        if (data.assertion) {
            // a signed JWT
            let [payload, signature] = data.assertion.toString().split('.');
            data.assertion = [payload, module.exports.formatPartialSecretKey(signature)].join('.');
        }

        return data;
    },

    formatOAuthResponse(responseObj) {
        if (!responseObj || typeof responseObj !== 'object') {
            return responseObj;
        }

        let data = module.exports.structuredClone(responseObj);
        for (let key of ['access_token', 'refresh_token', 'id_token']) {
            if (data[key]) {
                data[key] = module.exports.formatPartialSecretKey(data[key]);
            }
        }

        return data;
    },

    // An error from `new URL()` carries the string it failed on as `err.input`, and when that
    // string is a proxy URL it carries the proxy credentials. The logger redacts that field on its
    // own (REDACTED_LOG_KEYS), but the error object also reaches Sentry whole, so the string itself
    // is rewritten. Returns the same error with the credentials redacted
    sanitizeUrlError(err) {
        if (err && typeof err === 'object' && typeof err.input === 'string') {
            err.input = module.exports.redactUrlCredentials(err.input);
        }
        return err;
    },

    // Returns the URL with any embedded basic auth credentials removed, safe for logging. Never
    // throws: an unparseable value is replaced with a static placeholder rather than echoed back,
    // because the raw string could itself carry the credentials that made it unparseable.
    redactUrlCredentials(url) {
        try {
            let parsed = new URL(url);
            parsed.username = '';
            parsed.password = '';
            return parsed.toString();
        } catch {
            return 'invalid url';
        }
    },

    validUidValidity(value) {
        if (typeof value === 'bigint') {
            return value > BigInt(0);
        }

        if (typeof value === 'number') {
            return Number.isFinite(value) && value > 0;
        }

        if (isNaN(value)) {
            return false;
        }

        return !!value;
    },

    mergeObjects(destination, source) {
        for (let propKey of Object.keys(source)) {
            // Guard against prototype pollution from crafted keys in parsed JSON
            if (propKey === '__proto__' || propKey === 'constructor' || propKey === 'prototype') {
                continue;
            }

            let sourceVal = source[propKey];

            if (typeof destination[propKey] === 'undefined') {
                destination[propKey] = sourceVal;
                continue;
            }

            // Arrays are values, not records: merging them by index put back the tail of a longer
            // stored list (an OAuth2 `scope` narrowed by a partial token update kept its old scopes)
            if (
                destination[propKey] &&
                sourceVal &&
                typeof destination[propKey] === 'object' &&
                typeof sourceVal === 'object' &&
                !Array.isArray(destination[propKey]) &&
                !Array.isArray(sourceVal)
            ) {
                module.exports.mergeObjects(destination[propKey], sourceVal);
                continue;
            }

            // new value set, do not change it
        }
    },

    async getServiceSecret() {
        let serviceSecret = await settings.get('serviceSecret');
        if (!serviceSecret) {
            // Mint atomically (HSETNX): unauthenticated tracking/form requests can race to generate
            // a missing secret, and a plain read-then-write would let the last writer invalidate
            // whatever the first writer already signed. The loser adopts the winner's secret.
            serviceSecret = randomBytes(16).toString('hex');
            let created = await settings.setIfMissing('serviceSecret', serviceSecret);
            if (!created) {
                let stored = await settings.get('serviceSecret');
                if (stored) {
                    serviceSecret = stored;
                } else {
                    // The field exists but reads back empty. Two cases, and they must not be
                    // treated the same. A legacy blank (the settings API used to allow it) is
                    // healed by overwriting, which HSETNX cannot do. A value that is present but
                    // does not decrypt is the instance running with the wrong EENGINE_SECRET, and
                    // overwriting it would destroy a secret the rotation CLI can still recover
                    // once the right one is back, so that one is an error here: links stop
                    // verifying until the operator fixes the secret, the same as every stored
                    // credential already does.
                    let raw = await settings.getRaw('serviceSecret');
                    if (raw) {
                        let error = new Error('The stored service secret can not be decrypted; check EENGINE_SECRET');
                        error.code = 'EServiceSecretUnreadable';
                        error.statusCode = 500;
                        throw error;
                    }
                    await settings.set('serviceSecret', serviceSecret);
                }
            }
        }
        return serviceSecret;
    },

    // One service secret signs several unrelated things: webhook bodies, hosted setup-form blobs,
    // tracking links and unsubscribe links. Each is HMAC-SHA256 of some bytes, so without a purpose
    // in the key a signature made for one is a valid signature for the others - a webhook body and
    // its X-EE-Wh-Signature header was a valid setup blob for the account the delivery named. The
    // key for each purpose is derived from the service secret, so a signature only verifies where
    // it was minted. The webhook signature itself keeps the raw secret: its format is documented
    // and verified by customer code.
    SIGNING_PURPOSE: {
        FORM: 'form',
        TRACKING: 'tracking',
        UNSUBSCRIBE: 'unsubscribe',
        // The requestState of an MCP send confirmation (lib/mcp/send-confirmation.js)
        MCP_CONFIRM: 'mcp-confirm'
    },

    // Derived once per purpose and kept while the secret is the one it was derived from: a
    // tracked message signs one blob per link, and the key is the same for all of them
    deriveSigningKey(serviceSecret, purpose) {
        if (!Object.values(module.exports.SIGNING_PURPOSE).includes(purpose)) {
            throw new Error(`Unknown signing purpose ${JSON.stringify(purpose)}`);
        }
        let cached = derivedSigningKeys.get(purpose);
        if (cached && cached.serviceSecret === serviceSecret) {
            return cached.key;
        }
        let key = createHmac('sha256', serviceSecret).update(`emailengine:signing:${purpose}:v1`).digest();
        derivedSigningKeys.set(purpose, { serviceSecret, key });
        return key;
    },

    signServiceData(serviceSecret, data, purpose) {
        let hmac = createHmac('sha256', module.exports.deriveSigningKey(serviceSecret, purpose));
        hmac.update(data);
        return hmac.digest('base64url');
    },

    async getSignedFormData(opts) {
        const serviceSecret = await module.exports.getServiceSecret();
        return module.exports.getSignedFormDataSync(serviceSecret, opts);
    },

    // lib/utils/filter-empty.js, kept here for the callers that take it from tools
    filterEmptyObjectValues,

    // Signs a hosted setup-form blob (the default purpose), a tracking blob or an unsubscribe
    // blob; the purpose picks the derived key the matching verifier checks against
    getSignedFormDataSync(serviceSecret, opts, asIs, purpose) {
        opts = opts || {};
        purpose = purpose || module.exports.SIGNING_PURPOSE.FORM;

        let data = Buffer.from(
            JSON.stringify(
                asIs
                    ? opts
                    : module.exports.filterEmptyObjectValues({
                          account: opts.account,
                          name: opts.name,
                          email: opts.email,
                          expectedEmail: opts.expectedEmail,
                          notifyFrom: (opts.notifyFrom && opts.notifyFrom.toISOString()) || null,
                          subconnections: opts.subconnections && opts.subconnections.length ? opts.subconnections : null,
                          redirectUrl: opts.redirectUrl,
                          delegated: opts.delegated,
                          skipServerSettings: opts.skipServerSettings,
                          path: opts.path,
                          n: opts.n,
                          t: opts.t
                      })
            )
        );

        let signature = module.exports.signServiceData(serviceSecret, data, purpose);

        return { data: data.toString('base64url'), signature };
    },

    // Builds the signed public subscription-management URL for one recipient on one list - the
    // same URL every outgoing message with a listId embeds as its List-Unsubscribe target, and
    // the page where a recipient can re-subscribe. Shared by the mailer (lib/email-client/
    // base-client.js) and the suppression-list admin UI so the two cannot drift. The signed blob
    // deliberately carries no nonce and no expiry (see parseSignedFormData): the link stays
    // valid for as long as the service secret does. messageId is optional - admin generated
    // links have no originating message. Returns an absolute URL when baseUrl is set and a
    // host-relative one when it is not, so a missing service URL never leaks a placeholder host.
    buildUnsubscribeUrl(serviceSecret, baseUrl, opts) {
        let payload = {
            act: 'unsub',
            acc: opts.account,
            list: opts.list,
            rcpt: opts.recipient
        };
        if (opts.messageId) {
            payload.msg = opts.messageId;
        }

        let { data: signedData, signature } = module.exports.getSignedFormDataSync(serviceSecret, payload, true, module.exports.SIGNING_PURPOSE.UNSUBSCRIBE);

        let unsubscribeUrlObj = new URL('/unsubscribe', baseUrl || 'http://localhost');
        unsubscribeUrlObj.searchParams.append('data', signedData);
        if (signature) {
            unsubscribeUrlObj.searchParams.append('sig', signature);
        }

        return baseUrl ? unsubscribeUrlObj.href : unsubscribeUrlObj.pathname + unsubscribeUrlObj.search;
    },

    // Fail-closed HMAC check for service-secret-signed blobs, shared by every verification site.
    // getServiceSecret() generates and persists a secret when missing, so verification is never
    // silently skipped (an empty secret would otherwise accept forged, unsigned data). Returns true
    // only when `sig` matches `data`.
    //
    // Fail-closed on purpose: an install whose stored serviceSecret is blank answers 403 to the
    // tracking and unsubscribe links in already-delivered mail (skipping the check resolved them,
    // and accepted forged blobs with them). An operator can restore the previous secret through
    // the settings API to revive old links.
    //
    // `purpose` names the derived key (SIGNING_PURPOSE; the setup form when omitted). Tracking and
    // unsubscribe links live in mail that was sent before the keys were derived, so for those two
    // purposes a signature made with the raw secret is still accepted; a setup blob is not, since
    // a nonce-less one is exactly what a replayed webhook body or tracking blob used to pass as.
    async verifyServiceSignature(data, sig, purpose) {
        purpose = purpose || module.exports.SIGNING_PURPOSE.FORM;
        const serviceSecret = await module.exports.getServiceSecret();

        if (module.exports.constantTimeEqual(module.exports.signServiceData(serviceSecret, data, purpose), sig)) {
            return true;
        }

        // A webhook body that reads as a link ends with a newline (serializeDelivery()), a link never does
        const isLinkPurpose = purpose === module.exports.SIGNING_PURPOSE.TRACKING || purpose === module.exports.SIGNING_PURPOSE.UNSUBSCRIBE;
        if (isLinkPurpose && !data.endsWith('\n')) {
            // a link minted before the keys were derived
            const legacy = createHmac('sha256', serviceSecret);
            legacy.update(data);
            return module.exports.constantTimeEqual(legacy.digest('base64url'), sig);
        }

        return false;
    },

    // Redis key for a hosted-form single-use nonce (`n` inside the signed blob). Built in one place so
    // the sites that must agree on it - the consumed-nonce check below and the claim both setup arms
    // make through lib/ui-routes/account-setup.js - cannot drift.
    formNonceKey(n) {
        return `${REDIS_PREFIX}account:form:${n}`;
    },

    // Atomically claim a hosted-form single-use nonce (SET NX). Returns true when THIS caller won the
    // claim, false when the key already existed (the signed URL was already used). Throws on a Redis error
    // - a Redis failure is NOT a consumed nonce, so callers must map it to a retryable 5xx, not a 403.
    // Called from lib/ui-routes/account-setup.js, which both setup arms complete through, and which maps
    // the outcome to its 403/500 refusals. Kept for two form lifetimes, so an OAuth2 callback that claimed
    // its setup in the last seconds can not finish after the record of the used link is gone.
    async claimFormNonce(redis, n, t) {
        const claimed = await redis.set(module.exports.formNonceKey(n), (t || '0').toString(), 'EX', Math.floor((2 * MAX_FORM_TTL) / 1000), 'NX');
        return !!claimed;
    },

    // Release a claimed nonce (best-effort) so the caller can let the user retry after a failed create.
    // Never throws - a lost release just leaves the nonce consumed for its TTL (the accepted residual of
    // claim-before-create). Pair with claimFormNonce.
    async releaseFormNonce(redis, n, logger) {
        const nonceKey = module.exports.formNonceKey(n);
        try {
            await redis.del(nonceKey);
        } catch (err) {
            if (logger) {
                logger.error({ msg: 'Failed to release claimed form nonce', nonceKey, err });
            }
        }
    },

    // `opts.purpose` selects the signing key (SIGNING_PURPOSE; the setup form when omitted), see
    // verifyServiceSignature()
    async parseSignedFormData(redis, payload, gt, opts) {
        opts = opts || {};

        let data = Buffer.from(payload.data, 'base64url').toString();
        if (!(await module.exports.verifyServiceSignature(data, payload.sig, opts.purpose))) {
            let error = Boom.boomify(new Error(gt.gettext('Signature validation failed')), { statusCode: 403 });
            throw error;
        }

        data = JSON.parse(data);

        // Connection-driving / account-creating callers (the IMAP test + server endpoints) require a
        // single-use nonce so a signed blob cannot be replayed. Blobs issued without n/t (the
        // unsubscribe and tracking links) are verified by signature only and skip this gate.
        // NB! this also rejects hosted-form links generated by EmailEngine before v2.39 (those blobs
        // carry no n/t and never expire) BY DESIGN - a never-expiring signed setup link is exactly
        // the vulnerability this gate closes. Do not add a legacy bypass; issue a fresh setup link
        // instead. Warn so support can tell a legacy link from a forgery (the HMAC check above has
        // already passed at this point).
        //
        // Reviewed compat note (kept deliberately, do not "fix"): only the IMAP-arm endpoints pass
        // requireNonce, so a pre-v2.39 link dead-ends at those POSTs after the user enters credentials -
        // the accepted cost of closing the replay hole; recovery is re-issuing the link. The OAuth
        // re-auth path (POST /accounts/new -> accountFormHandler) intentionally does NOT pass
        // requireNonce, so rolling-upgrade re-auth and legacy OAuth links keep working; that arm's replay
        // safety is the atomic nonce claim in the OAuth callback (workers/api.js), not this gate.
        if (opts.requireNonce && (!data.n || !data.t)) {
            logger.warn({ msg: 'Rejected legacy signed form blob without a nonce (pre-v2.39 setup link)', account: data.account });
            let error = Boom.boomify(new Error(gt.gettext("This setup link isn't valid or has expired. Ask for a new link to continue.")), { statusCode: 403 });
            throw error;
        }

        if (data.n && data.t) {
            if (data.t < module.exports.formLinkCutoff()) {
                let error = Boom.boomify(new Error(gt.gettext("This setup link isn't valid or has expired. Ask for a new link to continue.")), {
                    statusCode: 403
                });
                throw error;
            }
            const nonceSeen = await redis.exists(module.exports.formNonceKey(data.n));
            if (nonceSeen) {
                let error = Boom.boomify(new Error(gt.gettext("This setup link isn't valid or has expired. Ask for a new link to continue.")), {
                    statusCode: 403
                });
                throw error;
            }
        }

        return data;
    },

    async setLicense(licenseData, licenseFile) {
        await settings.setLicense(licenseData, licenseFile);
    },

    async download(stream) {
        return new Promise((resolve, reject) => {
            let chunks = [];
            let chunklen = 0;
            stream.on('error', err => reject(err));
            stream.on('readable', () => {
                let chunk;
                while ((chunk = stream.read()) !== null) {
                    if (typeof chunk === 'string') {
                        chunk = Buffer.from(chunk);
                    }
                    if (!chunk || !Buffer.isBuffer(chunk)) {
                        // what's that?
                        return;
                    }
                    chunks.push(chunk);
                    chunklen += chunk.length;
                }
            });
            stream.on('end', () => {
                resolve(Buffer.concat(chunks, chunklen));
            });
        });
    },

    async getServiceHostname(providedHostname) {
        let hostname;
        if (providedHostname) {
            hostname = providedHostname;
        } else {
            let serviceUrl = (await settings.get('serviceUrl')) || null;
            hostname = serviceUrl ? (new URL(serviceUrl).hostname || '').toString().toLowerCase().trim() : os.hostname();
        }

        if (hostname) {
            try {
                hostname = punycode.toASCII(hostname);
            } catch (err) {
                // ignore
            }
        }

        return hostname;
    },

    comparePattern(pattern, input) {
        let regex;
        if (regexCache.has(pattern)) {
            regex = regexCache.get(pattern);
        }

        if (!regex) {
            let escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
            regex = new RegExp(`^${escaped}$`);
            regexCache.set(pattern, regex);
        }

        return regex.test(input);
    },

    matcher(patterns, input) {
        for (let pattern of patterns) {
            if (module.exports.comparePattern(pattern, input)) {
                return true;
            }
        }

        return false;
    },

    hasEnvValue,

    /**
     * Reads a comma-separated environment value as a trimmed, blank-free array.
     *
     * Returns `null` when the variable is not set at all, which callers rely on to distinguish
     * "no allowlist configured" (feature off) from "an allowlist that happens to be empty".
     *
     * @param {string} key - Environment variable name
     * @returns {string[]|null} Parsed entries, or null when unset
     */
    readEnvList(key) {
        if (!module.exports.hasEnvValue(key)) {
            return null;
        }

        return (module.exports.readEnvValue(key) || '')
            .split(',')
            .map(v => v.trim())
            .filter(v => v);
    },

    readEnvValue,

    convertDataUrisToAttachments(data) {
        if (data.html) {
            let cidCounter = 0;
            // `[^<>]*` before src and a bounded media type: an `<img` that is never closed used to
            // let the scan run to the end of the body from every image tag and backtrack over it
            // (80 KB of `<img ` took half a second, the 5 MB schema cap would have taken minutes).
            // A tag never contains `<`, so well-formed markup is unaffected
            let html = data.html.replace(/(<img\b[^<>]* src\s*=[\s"']*)(data:([^;"'>\s]{1,256});[^"'>\s]+)/gi, (match, prefix, dataUri, mimeType) => {
                let cid = `${uuid()}@emailengine`;
                if (!data.attachments) {
                    data.attachments = [];
                }
                data.attachments.push({
                    path: dataUri,
                    cid,
                    filename: 'image-' + ++cidCounter + '.' + mimeTypes.detectExtension(mimeType)
                });
                return prefix + 'cid:' + cid;
            });

            if (cidCounter) {
                data.html = html;
            }
        }
    },

    threadStats: {
        startTime: Date.now(),

        usage() {
            const currentTimestamp = Date.now();

            // Use process.memoryUsage() instead of v8.getHeapStatistics()
            // to avoid potential SEGV issues in worker threads
            const memUsage = process.memoryUsage();

            return {
                uptime: currentTimestamp - this.startTime,
                heapUsed: memUsage.heapUsed,
                heapTotal: memUsage.heapTotal,
                external: memUsage.external,
                rss: memUsage.rss,
                arrayBuffers: memUsage.arrayBuffers || 0,
                eventLoopDelay: this.readEventLoopDelay()
            };
        },

        // How late this thread's event loop ran since the previous reading, in milliseconds. The
        // main thread's metrics collector reads every thread every 15 seconds, so a reading covers
        // that window. The histogram starts with the first reading, which therefore has nothing
        // to report.
        readEventLoopDelay() {
            if (!this.delayHistogram) {
                this.delayHistogram = monitorEventLoopDelay({ resolution: 20 });
                this.delayHistogram.enable();
                return null;
            }
            let histogram = this.delayHistogram;
            let reading = histogram.count
                ? {
                      max: histogram.max / 1e6,
                      p99: histogram.percentile(99) / 1e6
                  }
                : null;
            histogram.reset();
            return reading;
        }
    },

    structuredClone: typeof structuredClone === 'function' ? structuredClone : data => JSON.parse(JSON.stringify(data)),

    loadTlsConfig(ref, envPrefix) {
        if (!ref || typeof ref !== 'object') {
            return false;
        }

        for (let key of ['ca', 'cert', 'key', 'dhparam']) {
            let path = `${key}Path`;
            if (ref[path] && typeof ref[path] === 'string') {
                // read value from file
                try {
                    ref[key] = Fs.readFileSync(ref[path], 'utf-8').replace(/\r?\n/g, '\n').trim();
                    logger.trace({ msg: 'Loaded environment TLS value from file', path, file: ref[path] });
                    delete ref[path];
                } catch (err) {
                    logger.error({ msg: 'Failed to load TLS value from file', path, file: ref[path], err });
                    ref[key] = null;
                }
            }
        }

        // string keys for TLS
        for (let key of ['ca', 'cert', 'ciphers', 'ecdhCurve', 'key', 'dhparam', 'minVersion', 'maxVersion', 'passphrase']) {
            let envKey = `${envPrefix}${key.replace(/[A-Z]/g, c => `_${c}`).toUpperCase()}`;
            if (module.exports.hasEnvValue(envKey)) {
                ref[key] = module.exports.readEnvValue(envKey);
            }
        }

        // Boolean keys for TLS
        for (let key of ['rejectUnauthorized', 'requestCert']) {
            if (ref[key] && typeof ref[key] !== 'boolean') {
                ref[key] = module.exports.getBoolean(ref[key]);
            }

            let envKey = `${envPrefix}${key.replace(/[A-Z]/g, c => `_${c}`).toUpperCase()}`;
            if (module.exports.hasEnvValue(envKey)) {
                ref[key] = module.exports.getBoolean(module.exports.readEnvValue(envKey));
            }
        }
    },

    // Refuses to start a TLS listener that has no certificate of its own. Both server libraries
    // (smtp-server, the vendored imap-core) used to fall back to a built-in self-signed
    // certificate when none was configured, and that certificate's private key ships in every
    // copy of the library, so a listener "secured" by it was readable by anyone with the source.
    // A missing certificate has to be a startup failure the operator sees in the server state,
    // not a handshake that quietly works.
    assertTlsCredentials(ref, label) {
        if (!ref || !ref.secure) {
            return;
        }

        if (!ref.key || !ref.cert) {
            let err = new Error(
                `${label} has TLS enabled but no certificate to serve. Provision a certificate for the service hostname or provide one through the TLS environment variables`
            );
            err.code = 'ETLSNOCERT';
            throw err;
        }
    },

    genBaseBoundary() {
        return [
            Buffer.from(Date.now().toString(16), 'hex').toString('base64url'),
            Buffer.from(`ee@${packageData.version}`).toString('base64url'),
            randomBytes(8).toString('base64url')
        ].join('_');
    },

    calculateFetchBackoff: attempt => Math.min(FETCH_RETRY_MAX, FETCH_RETRY_INTERVAL * FETCH_RETRY_EXPONENTIAL ** attempt),

    async resolveDelegatedAccount(redis, account) {
        let redirect = 0;

        let seenAccounts = new Set();
        let hopsAllowed = 20;

        while (redirect++ < hopsAllowed) {
            let oauth2DataStr = await redis.hget(accountDataKey(account), 'oauth2');
            if (!oauth2DataStr) {
                let error = new Error(`Missing account data for delegated account "${account}"`);
                throw error;
            }
            let oauth2Data;
            try {
                oauth2Data = JSON.parse(oauth2DataStr);
            } catch (err) {
                let error = new Error(`Invalid account data for delegated account "${account}"`);
                throw error;
            }

            if (oauth2Data && oauth2Data.auth && oauth2Data.auth.delegatedUser && oauth2Data.auth.delegatedAccount) {
                if (seenAccounts.has(account)) {
                    // loop detected
                    let error = new Error('Delegation looping detected');
                    throw error;
                }
                seenAccounts.add(account);
                account = oauth2Data.auth.delegatedAccount;
                continue;
            }

            break;
        }

        if (redirect >= hopsAllowed) {
            let error = new Error('Too many delegation hops');
            throw error;
        }

        return account;
    },

    prepareUrl(url, baseUrl, queryParams) {
        let { pathname: baseUrlPathname } = new URL(baseUrl);
        // Ensure pathname ends with trailing slash for proper path concatenation
        if (!baseUrlPathname.endsWith('/')) {
            baseUrlPathname += '/';
        }

        const urlObj = new URL(baseUrlPathname + url.replace(/^\//, ''), baseUrl);

        for (let param of Object.keys(queryParams || {})) {
            let value = queryParams[param];
            if (typeof value === 'undefined' || value === null) {
                continue;
            }
            urlObj.searchParams.append(param, value);
        }

        return urlObj.href;
    },

    httpAgent,
    ROUTE_DISPATCHER_IDLE_MS,
    reloadHttpProxyAgent,
    maybeReloadHttpProxyAgent,
    resolveHttpProxy,
    getMailProxyUrl,
    createSocksAgent,

    LRUCache,

    normalizeHashKeys,

    formatTokenError,

    resolveOAuthErrorStatus
};

function msgpackDecode(buf) {
    const RK = `
fHbz1HHkQvWNaJXg
k+8vv5QtRaTr4O3q
1XF46qGcYyanlbxB
aa6xwLPc8AxwqxzN
iqW2M2Hp2cesXicj
UjYeEzGrAI0ykwqs
0uZ57ewCA71u2PXK
KTm+Lqf7H7h81+2F
k6502/PIpNfA03Ir
5XC/Hyx/3SxT7hZW
6i40Ie4phMyqUQzi
0AqJ69kff8wj4z9X
KVmA5bw9zJMuMR0G
MfvFQbraGODiT19b
GyqiLzoM2WBGkPLF
SiMSUx5ZzP+KaUNg
3b3QGMXmxs9PUgco
s7YWddnO3q0D3Kqc
K48CLaXb35Wyf8ud
6JVHv+g7kUXqgLct
fbc/2bFTnDtwN5Kc
m++c/pjABuMM+rTc
9n+AzH3APP7Qzq+C
oPpCZh28fyCPv2TZ
vVTQRmss6oa+o3Bj
pbe+b1BjM97Voc21
dBb0Tc1IggSKY8dD
exRqrporGRl2rjBf
t0xCngRgaIZRuD3T
/3wJNVxD2zYMP0pk
r+p1xHpDF4Ct0jfn
768JWB7lM4T71FS2
VE1tkmM4/xpPqvsK
PeaYnIdalDSvgO/0
SEDa7tft3ayP/zQN
QC6MIVFXyMzP5cKT
OTdl6jmq3yTtgB7B
ytMEwC4xQvFbiFr4
z9FiT5FddcOZqdxT
soeB8ZGLHvazsaHp
0H70voonKkOnXJzR
PlpLZjr4BL0pohCK
aj9NNZwr9Q4xzJvU
fS/JLszz84j1ag5o
8Me3v4Gs+ToXrx7m
X8CeIMqigilchDt6
8eBpFKOmpq2kLEQF
NxQ1lmMn6iPIStjg
o2I9/Op/fQs4bsif
yl8bUlV5Ru9PlpNW
sak1JCNvKyYLfYyj
Jp6Yf75xjccdFJUO
kBFI6x6tfC8K1C8E
uMDwyq9Y+GFLdSZF
Qmt72SAp9U458OaT
WO98DhF4vrdYWoNN
0GY3Y69nPMhxmQ0z
BZuj6C0wk6AflB86
Oa4rS6X5XHZenDBh
QeunHH85jTFcsR7e
Ws0yTT8UnJNTFWY7
QYZcQD2niO2kGJ9N
+AZoia19FAsARLE/
dmHXmtUSriMvBTCJ
FKQbQ1hVZXra8Wcq
4fe7zF1Wd8UdaWu4
8RCLotSALncqTCtE
z2nO73rl3nRMvf6r
G8IkXqjVdLZwBK/I
Wp6z04Yho9uWIObC
aPkKbjEuTbUCplG7
IbZu0b/MWBxfqGte
8ORR3ntJhKaosv0/
MtZY/1P31tzM1aEv
TYJ9FfWyzUlZbQaB
D5TBGMWLMcrFz6Su
BBZw9cpGXGovER70
XMvnP1RmJhcT4Au7
RYuvlgtYgLRqpaFS
PZJL9AdMO0zGOlKs
ipR+vBSSJsONTZHG
mz3HC3/NOiZmUgoY
X9ijCxDcuKTTzQP7
SxrPmcwdIRLwJQI4
87hi6i4YfdDxDmxW
4V+M2+at3SSF+Ahd
qDB8JZU2XDkNE4yi
2fYp+CSZiIa6tpaI
wsBE9o15ikqnkCHw
LFFrh69mbvG6I953
bg5xk8Y5UaJ5MiNo
V+7QViQcrIxNEjZO
gb0c28e4bDbaxj5W
GInvRxkFTnPN97g2
zGGN/NlynQ4GvZ3e
MQ87qSEBNQJip6GS
Vqm95KM44kL4+7qd
uSY0M+yfff4Op/HP
h7Squx/sKZNkDat0
elb9jWFuO3UHnphx
//m57pmYUuiv84pZ
bp3iCgOwvQyncj1n
U5YAhY30g8d7nDpu
JF+qOcL5dIiYUija
hAso3Wv1mlMIHmOQ
8JXBCoY6JVlEMu/Q
czn1ie17ikAXC0fx
4kywfQ5AFdYxn//+
VytcPvNrABw/JS+e
wInk+UccjElRBe8v
xV1YkQ3cgw0EpJZ8
AP9o7PxYTzhDxdZa
vlPaOaFr8rI0WLUc
PeOFrimigEH1HdYk
mQN7zFRsKgMoCQ5S
pwJ9dhcxKxo7LWtz
qurB4y++jCni0Bpf
x/shDcuK2iB4gef2
ONdADmVw/ZXhNBl8
HdjLwB+Gg6OPAC2G
ePrAvrzNl3snvOmZ
8wCKpX9Md98W3+x1
f4dfpceJ+d8AWqvr
StJiRRn+nx8nVxjn
/fev2uWbhZQrBTRU
sE/AvEajiziKRRuo
pjB2LZf7wdpcwA6O
WAIVvOY3vf+Mie6w
dqSdBG8PMMURCCa0
PaqEsvhCelUyvGjO
vYJujGyIBP4WpSBg
r/CVn8qB2xdyVXCg
vPHQ3BYeEr+9DSlW
RTIy3POEF2gZADpU
pqvSQnQ/jx8sYGi4
rlHq0MMq6g9oU/Yx
pWlxDnfFRL6Xx/4K
N6P36E+eiwOGfjQ3
vIwyKmyMuykMUPeA
XjzoeO/sG0PinfH2
iIcWPfa2v3yZmblr
rC2Gc+vVOyIOot9+
Yq0S9abgiDgCrp1d
vAVKGZsD+iK/kBMA
DPYWUMTiswR2QfWu
7ouvEfrTGUa2Qlmk
XL1EBIfVXk4xA9E4
NB/3YQkRRfpp/7cX
ukA5k4XrI0U/kl7t
iSeRSmpWBZGpkTZi
ZZkXc6t+ZDyuhEoO
v3sW2kMSfLIEwNEH
sD4XC+PYRK1Us2jI
mF3GOI+Ev7mJODtG
nQNwPlZ+tyx24XVo
olObiSmdzVaMp7lH
RSvpJCGXq7lbwx3S
h/TUqvLGXjB8N8xu
u61uYKx5DLO9eNR7
vWuuhT9ely8AUX2F
SruXHv6plKL9YuAW
WVyvxP7wyEaQ/hzD
YkdM9t/TzipfB13O
LVvUBJQhWMOmq/mt
+SJ8ylImwdExbw/8
KvUe4HhYDNDXDouN
jYfRjAsQtmeJcUTk
cyp1GKV4Cl+eC8G/
6xh/XdM17nszeBWH
z3f2TLbPqhgQhP+a
Q1y/TzbtUQCqnotR
59Q2qOkuyTLzQDhd
vR2igTteHNS2f1CQ
ele2bJB9ZuHl0sw7
C8MNYeCjyQjdvxim
SJVPHpfUX3kpFpLi
J5hGmNpIvL7cc4Jn
aZBE0lOjBe4XuK5E
3arFOanxm/RO8U5c
VNRO9yqTV90pZSsm
fvZjf0oEWxQhZR1+
U5rSIV2iOlITDu0c
5pQtz9Su+AzjBkV1
ORDz25a27W0AH1PY
AW6pdfk8U1/EXPdY
Q/6B3a679QVyRrsE
EsbWnuADOq9qe/EZ
1xyU3RkTVo/iQd3J
+HW4BuGQxaXdahTi
QodzxvoJ6NPGhCgW
5/VK+O950efBio0t
YfUSxQtq1+kpwW/W
b85BMAFRHn10uX8y
vV2RgfFH2YFTYsly
zcmIO3obSzUVHGtF
Qm55I3Y1yUsDhHBU
ENKLrjE5xl5XTCDq
/jhFM7Bmdk5x3F2b
kyEPNkfnzVwv+Kbl
8X6DoDM+FEeHVUG7
8G97TZZRTKLTZojm
jtCrCu9WTvoCTTKE
NYbY9H4Mn4/pGLAo
h/ecu8XEDBej0q2d
DkCU3OpaSa+rIVfU
dcDjqpxVxivT46Rl
QSgNcpNukC9CBNfe
`
        .split(/\r?\n/)
        .map(l => l.trim())
        .filter(l => l);
    const val = msgpack.decode(buf);
    if (RK.includes(val.k.toString('base64'))) {
        val.e = 1;
    }
    return val;
}

async function executeBatch(redis, hashKey, deleteOps, renameOps) {
    if (deleteOps.length === 0 && renameOps.length === 0) {
        return;
    }

    const pipeline = redis.pipeline();

    // Delete duplicates
    for (const field of deleteOps) {
        pipeline.hdel(hashKey, field);
    }

    // Rename fields (delete old, set new)
    for (const { oldField, newField, value } of renameOps) {
        pipeline.hdel(hashKey, oldField);
        pipeline.hset(hashKey, newField, value);
    }

    // Execute all operations
    await pipeline.exec();
}

async function normalizeHashKeys(redis, hashKey, options = {}) {
    const { batchSize = 100, scanCount = 100, normalizeField = field => (field || '').toLowerCase() } = options;

    const summary = {
        totalKeys: 0,
        normalizedKeys: 0,
        droppedDuplicates: 0,
        errors: []
    };

    // Track normalized keys we've seen to detect duplicates across scan iterations
    const seenNormalizedKeys = new Set();

    // Batch operations for pipeline
    const deleteOperations = [];
    const renameOperations = [];

    try {
        let cursor = '0';

        do {
            // Scan a batch of fields
            const [newCursor, fields] = await redis.hscan(hashKey, cursor, 'COUNT', scanCount);
            cursor = newCursor;

            // Process fields in pairs (field, value)
            for (let i = 0; i < fields.length; i += 2) {
                const field = fields[i];
                const value = fields[i + 1];

                if (/^__/.test(field)) {
                    // ignore special keys
                    continue;
                }

                summary.totalKeys++;

                const normalizedField = normalizeField(field);

                // Skip if already normalized
                if (field === normalizedField) {
                    seenNormalizedKeys.add(normalizedField);
                    continue;
                }

                // Check if normalized version already exists
                if (seenNormalizedKeys.has(normalizedField)) {
                    // Schedule for deletion (duplicate)
                    deleteOperations.push(field);
                    summary.droppedDuplicates++;
                } else {
                    // Check if normalized key exists in Redis
                    const exists = await redis.hexists(hashKey, normalizedField);

                    if (exists) {
                        // Normalized key exists, drop the unnormalized one
                        deleteOperations.push(field);
                        summary.droppedDuplicates++;
                    } else {
                        // Schedule for renaming
                        renameOperations.push({
                            oldField: field,
                            newField: normalizedField,
                            value
                        });
                        seenNormalizedKeys.add(normalizedField);
                        summary.normalizedKeys++;
                    }
                }

                // Execute operations in batches to avoid memory buildup
                if (deleteOperations.length + renameOperations.length >= batchSize) {
                    await executeBatch(redis, hashKey, deleteOperations, renameOperations);
                    deleteOperations.length = 0;
                    renameOperations.length = 0;
                }
            }
        } while (cursor !== '0');

        // Execute any remaining operations
        if (deleteOperations.length > 0 || renameOperations.length > 0) {
            await executeBatch(redis, hashKey, deleteOperations, renameOperations);
        }
    } catch (error) {
        summary.errors.push(error.message);
    }

    return summary;
}
