'use strict';

// The minimal OAuth 2.1 authorization server behind the MCP endpoint.
//
// It exists for exactly one flow: an MCP client that cannot be configured with a static access
// token (claude.ai web connectors and similar) discovers this server through the protected
// resource metadata, registers itself as a public client, sends the operator's browser to the
// admin consent page, and exchanges the resulting code for an EmailEngine access token carrying
// the MCP scopes the operator approved (`mcp-manage` for the instance, `mcp` for mail, or both).
// Every credential this issues is an ordinary access token: visible on the admin tokens page,
// revocable there, and bounded by the SURFACE_GRANTS table of each scope it holds like any other
// MCP-scoped token. There are no refresh tokens and no expiry by default - revocation is the
// lifecycle.
//
// What is implemented, spec-wise: OAuth 2.0 Dynamic Client Registration (RFC 7591, open
// registration for public clients only, rate limited per IP), authorization code + PKCE S256
// (OAuth 2.1 - PKCE is mandatory, `plain` is not accepted), single-use codes with a short TTL,
// exact-match redirect URIs, RFC 8707 resource validation against this instance's canonical
// MCP resource, and the RFC 9207 `iss` authorization-response parameter. Client secrets do not
// exist here: `token_endpoint_auth_method` is always `none`, which is what PKCE is for.

const { duration } = require('../duration-overrides');
const crypto = require('crypto');

const { redis } = require('../db');
const { REDIS_PREFIX } = require('../consts');
const msgpack = require('../msgpack');
const tokens = require('../tokens');
const settings = require('../settings');
const { constantTimeEqual } = require('../tools');
const { mcpFeatureEnabled } = require('./index');
const { LOOPBACK_HOSTNAMES } = require('./protocol');

// Registered clients and pending codes are throwaway state, not configuration: an unused client
// registration disappears after this long, and re-registering is one unauthenticated call. The
// TTL is refreshed whenever the client starts an authorization, so an actively used client id
// stays stable.
const CLIENT_TTL = 30 * 24 * 3600;

// Registration is open and unauthenticated, so a new registration only lives long enough to reach
// the consent page. It gets the full CLIENT_TTL once it does (touchClient). A registration nobody
// consents to used to hold its record for 30 days, and a caller rotating addresses past the per-IP
// rate limit could grow Redis without a real bound.
const PENDING_CLIENT_TTL = 10 * 60;

// How many registrations may be waiting for consent at once, instance wide. With the short TTL
// above this is a bound on memory, not a quota a working flow ever meets: a real client registers
// once and reaches consent within minutes.
const MAX_PENDING_CLIENTS = 1000;

// An authorization code is redeemed within seconds in a working flow; ten minutes is the
// conventional upper bound.
const CODE_TTL = Math.ceil(duration('mcpOauthCodeTtl') / 1000);

// How many redirect URIs one registration may carry. Consumed by the registration route's joi
// schema too, so the validation layer and the policy here cannot drift apart.
const MAX_REDIRECT_URIS = 10;

// The scopes this server issues, in the order the discovery documents advertise them and the
// order a token response lists them: management first, because that is what the consent page
// offers by default, and mail on request. A client that sends `scope=mcp` in its authorization
// request is asking for mail access; the consent page pre-ticks it, the person still decides.
const MCP_OAUTH_SCOPES = ['mcp-manage', 'mcp'];

/**
 * The subset of the issuable scopes a list names, in canonical order. Anything else is dropped:
 * the scope vocabulary is this server's to define, and an unknown value is not a narrower or
 * wider grant, only noise from a client guessing.
 *
 * @param {Array|String} scopes - a scope list, or a space-separated scope string from the wire
 * @returns {Array<String>}
 */
function normalizeScopes(scopes) {
    const requested = new Set(typeof scopes === 'string' ? scopes.split(/\s+/) : [].concat(scopes || []));
    return MCP_OAUTH_SCOPES.filter(scope => requested.has(scope));
}

const clientKey = clientId => `${REDIS_PREFIX}mcp:oauth:client:${clientId}`;
// Registrations still waiting for consent, scored by when they expire, so they can be counted
const pendingClientsKey = () => `${REDIS_PREFIX}mcp:oauth:pending-clients`;
const codeKey = code => `${REDIS_PREFIX}mcp:oauth:code:${code}`;

/**
 * Whether the OAuth flow is available at all: the MCP endpoint must be live, the feature
 * enabled, and a serviceUrl configured - the metadata documents have to name a canonical origin,
 * which a request-derived address cannot provide.
 *
 * @returns {Promise<String|false>} the canonical origin, or false
 */
async function oauthOrigin() {
    if (!mcpFeatureEnabled) {
        return false;
    }

    // One HMGET for the three settings the answer depends on, not three serialized reads - this
    // runs on every discovery request and on every /mcp 401
    const stored = await settings.getMulti('mcpEnabled', 'mcpOAuthEnabled', 'serviceUrl');
    if (!stored.mcpEnabled || !stored.mcpOAuthEnabled || !stored.serviceUrl) {
        return false;
    }

    try {
        return new URL(stored.serviceUrl).origin;
    } catch (err) {
        return false;
    }
}

function mcpResource(origin) {
    return `${origin}/mcp`;
}

/**
 * A redirect URI a public MCP client may register: https anywhere, http only on the loopback
 * (native clients binding a local callback port), or a private-use scheme (desktop apps).
 * Schemes that execute in a browser context are refused outright.
 */
function isAcceptableRedirectUri(value) {
    if (typeof value !== 'string' || value.length > 2048) {
        return false;
    }

    let url;
    try {
        url = new URL(value);
    } catch (err) {
        return false;
    }

    if (url.hash) {
        return false;
    }

    switch (url.protocol) {
        case 'https:':
            return true;
        case 'http:':
            return LOOPBACK_HOSTNAMES.includes(url.hostname);
        case 'javascript:':
        case 'data:':
        case 'file:':
        case 'blob:':
        case 'vbscript:':
            return false;
        default:
            // Anything else is treated as a private-use scheme (com.example.app:/callback,
            // RFC 8252 territory). The URL parser already guarantees scheme syntax, so beyond
            // the browser-context schemes named above there is nothing left to filter.
            return true;
    }
}

/**
 * Registers a public client (RFC 7591).
 *
 * @param {Object} opts
 * @param {Array} opts.redirectUris
 * @param {String} [opts.clientName]
 * @param {Number} [opts.maxPending] - registrations awaiting consent this one may join, default
 *   MAX_PENDING_CLIENTS; a unit test lowers it rather than filling the set every other suite
 *   shares with a thousand entries
 * @returns {Promise<Object>} the stored client record
 */
async function registerClient({ redirectUris, clientName, maxPending = MAX_PENDING_CLIENTS }) {
    const uris = [].concat(redirectUris || []);

    if (!uris.length || uris.length > MAX_REDIRECT_URIS) {
        throw oauthFailure('invalid_redirect_uri', `redirect_uris must list 1-${MAX_REDIRECT_URIS} redirect URIs`);
    }

    // Any unacceptable URI fails the whole registration (RFC 7591 3.2.2). Silently registering
    // the acceptable subset was tried first, and it just moved the failure to authorize time,
    // where the client sees a generic error page instead of which URI was refused and why.
    const refused = uris.find(uri => !isAcceptableRedirectUri(uri));
    if (refused !== undefined) {
        throw oauthFailure(
            'invalid_redirect_uri',
            `Unacceptable redirect URI (must be https, loopback http, or a private-use scheme): ${String(refused).slice(0, 256)}`
        );
    }

    const client = {
        client_id: crypto.randomBytes(16).toString('hex'),
        client_id_issued_at: Math.floor(Date.now() / 1000),
        redirect_uris: uris,
        token_endpoint_auth_method: 'none',
        grant_types: ['authorization_code'],
        response_types: ['code'],
        client_name: (clientName || '').toString().slice(0, 256) || undefined
    };

    const now = Date.now();
    const [[pruneErr], [countErr, pending]] = await redis.multi().zremrangebyscore(pendingClientsKey(), '-inf', now).zcard(pendingClientsKey()).exec();
    if (pruneErr || countErr) {
        throw pruneErr || countErr;
    }
    if (pending >= maxPending) {
        const err = oauthFailure('temporarily_unavailable', 'Too many client registrations are waiting for consent, try again later');
        err.statusCode = 503;
        throw err;
    }

    const [[setErr], [addErr]] = await redis
        .multi()
        .set(clientKey(client.client_id), msgpack.encode(client), 'EX', PENDING_CLIENT_TTL)
        .zadd(pendingClientsKey(), now + PENDING_CLIENT_TTL * 1000, client.client_id)
        .exec();
    if (setErr || addErr) {
        throw setErr || addErr;
    }

    return client;
}

async function getClient(clientId) {
    if (!/^[0-9a-f]{32}$/.test(clientId || '')) {
        return null;
    }

    const encoded = await redis.getBuffer(clientKey(clientId));
    if (!encoded) {
        return null;
    }

    try {
        return msgpack.decode(encoded);
    } catch (err) {
        return null;
    }
}

// A client that reached the consent page is in active use; keep its registration alive, and stop
// counting it against the registrations waiting for consent
async function touchClient(clientId) {
    await redis.multi().expire(clientKey(clientId), CLIENT_TTL).zrem(pendingClientsKey(), clientId).exec();
}

// Trailing slashes carry no meaning for a resource identifier, so every comparison below runs
// on the stripped form
function normalizeResource(resource) {
    return typeof resource === 'string' ? resource.replace(/\/+$/, '') : resource;
}

/**
 * Validates the resource indicator (RFC 8707) against this instance's canonical MCP resource.
 * Absent is tolerated for interoperability; a present value has to name this instance.
 */
function isAcceptableResource(resource, origin) {
    if (resource === undefined || resource === null || resource === '') {
        return true;
    }
    if (typeof resource !== 'string') {
        return false;
    }

    const normalized = normalizeResource(resource);

    return normalized === mcpResource(origin) || normalized === origin;
}

/**
 * Mints a single-use authorization code after the admin approved the consent page.
 *
 * @param {Object} opts - clientId, redirectUri, codeChallenge, resource, account (optional
 *        binding for the token), scopes (the MCP scopes the operator approved), permissions,
 *        restrictions (the send restrictions the operator turned on), description (for the admin tokens listing)
 * @returns {Promise<String>} the code
 */
async function createAuthorizationCode(opts) {
    const scopes = normalizeScopes(opts.scopes);
    if (!scopes.length) {
        // A code that mints a token with no surface is a token that can do nothing; the consent
        // page refuses the combination before it gets here, so this is the belt to that brace -
        // and a caller that forgot the argument fails here rather than minting a mail credential
        throw oauthFailure('invalid_scope', 'No MCP scope was approved');
    }

    const code = crypto.randomBytes(32).toString('base64url');

    const record = {
        clientId: opts.clientId,
        redirectUri: opts.redirectUri,
        codeChallenge: opts.codeChallenge,
        resource: opts.resource || null,
        account: opts.account || null,
        scopes,
        // The narrowing the operator approved, applied to the token this code mints. Absent
        // means unnarrowed within the scopes, the same shape the admin generator posts.
        permissions: opts.permissions || null,
        // The send restrictions (reply-only, send limit) the operator turned on, or none
        restrictions: opts.restrictions || null,
        description: opts.description,
        created: Date.now()
    };

    await redis.set(codeKey(code), msgpack.encode(record), 'EX', CODE_TTL);

    return code;
}

function oauthFailure(error, description) {
    const err = new Error(description);
    err.oauthError = error;
    return err;
}

function verifyPkce(codeVerifier, codeChallenge) {
    // RFC 7636 verifier alphabet and length, then S256
    if (typeof codeVerifier !== 'string' || codeVerifier.length < 43 || codeVerifier.length > 128 || !/^[A-Za-z0-9\-._~]+$/.test(codeVerifier)) {
        return false;
    }

    const digest = crypto.createHash('sha256').update(codeVerifier).digest('base64url');

    return constantTimeEqual(digest, codeChallenge);
}

/**
 * The token endpoint's whole job: redeem a code for an access token.
 *
 * @param {Object} opts - code, clientId, redirectUri, codeVerifier, resource, origin, ip
 * @returns {Promise<Object>} OAuth token response body
 */
async function redeemAuthorizationCode({ code, clientId, redirectUri, codeVerifier, resource, origin, ip }) {
    if (typeof code !== 'string' || code.length > 256) {
        throw oauthFailure('invalid_grant', 'Unknown authorization code');
    }

    // Single use by construction: whoever gets the record, gets it deleted
    const encoded = await redis.getdelBuffer(codeKey(code));
    if (!encoded) {
        throw oauthFailure('invalid_grant', 'Unknown or expired authorization code');
    }

    let record;
    try {
        record = msgpack.decode(encoded);
    } catch (err) {
        throw oauthFailure('invalid_grant', 'Unknown or expired authorization code');
    }

    if (record.clientId !== clientId) {
        throw oauthFailure('invalid_grant', 'Authorization code was issued to another client');
    }

    if (record.redirectUri !== redirectUri) {
        throw oauthFailure('invalid_grant', 'redirect_uri does not match the authorization request');
    }

    if (!verifyPkce(codeVerifier, record.codeChallenge)) {
        throw oauthFailure('invalid_grant', 'PKCE verification failed');
    }

    if (!isAcceptableResource(resource, origin)) {
        throw oauthFailure('invalid_target', 'The resource parameter does not name this server');
    }

    // RFC 8707: a code issued for a resource named at authorization time is redeemed for that
    // same resource. Absence stays tolerated on either side for interoperability - only one
    // resource exists on this server, so this catches client confusion, not a privilege step.
    if (resource && record.resource && normalizeResource(resource) !== normalizeResource(record.resource)) {
        throw oauthFailure('invalid_target', 'The resource parameter does not match the authorization request');
    }

    // A code minted before the scopes were recorded on it carries none; it was issued for the
    // one scope the flow had then
    const scopes = Array.isArray(record.scopes) && record.scopes.length ? record.scopes : ['mcp'];

    const token = await tokens.provision({
        account: record.account || undefined,
        description: record.description,
        scopes,
        permissions: record.permissions || undefined,
        restrictions: record.restrictions || undefined,
        ip,
        metadata: JSON.stringify({ issuer: 'mcp-oauth', client: record.clientId })
    });

    return {
        access_token: token,
        token_type: 'Bearer',
        // RFC 6749 3.3: space separated, and what was actually granted
        scope: scopes.join(' ')
    };
}

module.exports = {
    oauthOrigin,
    mcpResource,
    MCP_OAUTH_SCOPES,
    normalizeScopes,
    registerClient,
    getClient,
    touchClient,
    isAcceptableRedirectUri,
    isAcceptableResource,
    createAuthorizationCode,
    redeemAuthorizationCode,
    verifyPkce,
    MAX_REDIRECT_URIS,
    CLIENT_TTL,
    PENDING_CLIENT_TTL,
    MAX_PENDING_CLIENTS,
    pendingClientsKey
};
