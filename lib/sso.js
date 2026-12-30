'use strict';

// Generic OIDC (OpenID Connect) SSO for the admin UI login.
//
// This is the provider-agnostic counterpart to the built-in Okta integration
// (OKTA_OAUTH2_* in workers/api.js and lib/ui-routes/auth-routes.js). It targets
// any standards-compliant OIDC identity provider - Keycloak, Authentik, Azure
// AD/Entra, Google Workspace, etc. - by reading the provider's discovery document
// (<issuer>/.well-known/openid-configuration) at API-worker startup and building a
// @hapi/bell custom OAuth2 provider from the advertised endpoints.
//
// Configuration is environment-variable only (mirroring OKTA_OAUTH2_*); there is
// no admin-UI/settings storage. All of OIDC_ISSUER / OIDC_CLIENT_ID /
// OIDC_CLIENT_SECRET must be set for SSO to be enabled.
//
// Trust model: identity is taken from the userinfo endpoint, fetched
// server-to-server over TLS with the freshly issued access token after the
// confidential-client authorization-code exchange. We deliberately do NOT parse or
// verify the id_token - CSRF/injection is covered by bell's signed `state` cookie
// plus PKCE (S256), so the id_token adds nothing we consume. This matches the
// shipped Okta integration's trust model exactly.
//
// Explicit endpoint-override env vars (OIDC_AUTHORIZATION_ENDPOINT, ...) were
// considered and deferred: every target IdP ships a working discovery document,
// and config is env-only, so overrides can be added later without a migration.
//
// Authorization (who may sign in, after authentication) can optionally be
// restricted by an email allow-list (OIDC_ALLOWED_USERS) and/or a group allow-list
// (OIDC_ALLOWED_GROUPS, matched against the OIDC_GROUPS_CLAIM userinfo claim -
// default "groups"). Empty lists mean "anyone the IdP authenticates"; the two are
// OR-ed. Groups are the more portable, IdP-managed control, but the IdP must be
// configured to emit the claim in userinfo (e.g. a Keycloak "Group Membership"
// mapper with "Add to userinfo" enabled). `groups` is a de-facto convention, not a
// standard OIDC claim, which is why the claim name is configurable and may be a
// dotted path (e.g. "realm_access.roles") for IdPs that nest it.

const { fetch: fetchCmd } = require('undici');
const { backOff } = require('./utils/back-off');
const { readEnvValue, httpAgent, getBoolean } = require('./tools');
const packageData = require('../package.json');

const DEFAULT_GROUPS_CLAIM = 'groups';

const OIDC_ISSUER = readEnvValue('OIDC_ISSUER');
const OIDC_CLIENT_ID = readEnvValue('OIDC_CLIENT_ID');
const OIDC_CLIENT_SECRET = readEnvValue('OIDC_CLIENT_SECRET');
const OIDC_PROVIDER_NAME = readEnvValue('OIDC_PROVIDER_NAME') || 'SSO';
const OIDC_SCOPES = readEnvValue('OIDC_SCOPES') || null;
const OIDC_ALLOWED_USERS = readEnvValue('OIDC_ALLOWED_USERS') || null;
const OIDC_ALLOWED_GROUPS = readEnvValue('OIDC_ALLOWED_GROUPS') || null;
const OIDC_GROUPS_CLAIM = readEnvValue('OIDC_GROUPS_CLAIM') || DEFAULT_GROUPS_CLAIM;

// OIDC_FORCED: skip the local login screen entirely - auto-redirect to the OIDC
// provider and refuse local password/passkey login (SSO becomes the only way in).
// A safety net remains: if discovery fails at startup (IdP unreachable) OIDC is not
// usable, so the local login form is shown instead of a dead redirect.
// OIDC_LOGOUT: RP-initiated logout - on sign-out, redirect to the IdP's
// end_session_endpoint to terminate the IdP session too (not just the local cookie).
const OIDC_FORCED = getBoolean(readEnvValue('OIDC_FORCED'));
const OIDC_LOGOUT = getBoolean(readEnvValue('OIDC_LOGOUT'));
// Optional return-to-app target after RP-initiated logout. Must be registered at the
// IdP as a valid post-logout redirect URI. When unset, no post_logout_redirect_uri is
// sent and the IdP shows its own logged-out page (so OIDC_LOGOUT needs no IdP config).
// Point it at `<serviceUrl>/admin/login?loggedout=1` for an in-app "signed out" screen.
const OIDC_POST_LOGOUT_REDIRECT_URI = readEnvValue('OIDC_POST_LOGOUT_REDIRECT_URI') || null;

const USE_OIDC_AUTH = !!(OIDC_ISSUER && OIDC_CLIENT_ID && OIDC_CLIENT_SECRET);

const DISCOVERY_TIMEOUT = 10 * 1000;

// Backoff bounds for retryDiscovery(). Quick at first, because the common failure is
// an IdP that is merely slower to boot than we are (a shared host restarting both at
// once, where the IdP can be a minute behind), then doubling to one probe every five
// minutes so a genuine multi-hour outage costs almost nothing.
const DISCOVERY_RETRY_MIN = 5 * 1000;
const DISCOVERY_RETRY_MAX = 5 * 60 * 1000;

// `openid` is what makes the request an OIDC request; `profile` and `email`
// populate the userinfo claims mapped by mapUserinfoProfile().
const DEFAULT_SCOPES = ['openid', 'profile', 'email'];

// Parse a scope override string (space- or comma-separated) into an array. Falls
// back to DEFAULT_SCOPES when empty and always guarantees `openid` is present.
function parseScopes(scopeStr) {
    let scopes = (scopeStr || '')
        .split(/[\s,]+/)
        .map(scope => scope.trim())
        .filter(scope => scope);

    if (!scopes.length) {
        scopes = DEFAULT_SCOPES.slice();
    }

    if (!scopes.includes('openid')) {
        scopes.unshift('openid');
    }

    return scopes;
}

// Parse OIDC_ALLOWED_USERS into a normalized list of allow-list entries. Entries
// containing "@" are exact email matches, unless the "@" comes first, which makes
// the entry a domain match. An entry with no "@" at all cannot be an email, so it
// is read as a domain too: as an exact-email rule it could never match, and a bare
// "example.com" would have locked every user out with a generic "not authorized".
// Matching is case-insensitive.
function parseAllowList(str) {
    return (str || '')
        .split(',')
        .map(entry => entry.trim().toLowerCase())
        .filter(entry => entry)
        .map(entry => {
            const at = entry.indexOf('@');
            if (at > 0) {
                return { type: 'email', value: entry };
            }
            return { type: 'domain', value: at === 0 ? entry.slice(1) : entry };
        })
        .filter(entry => entry.value);
}

// Normalize a single group name: coerce to string, trim, and strip leading slashes
// so a configured "emailengine-admins" matches Keycloak's path-style
// "/emailengine-admins" regardless of the IdP's "Full group path" setting. Matching
// is case-sensitive because group names are identifiers.
function normalizeGroup(group) {
    return String(group == null ? '' : group)
        .trim()
        .replace(/^\/+/, '');
}

// Parse OIDC_ALLOWED_GROUPS (comma-separated group names) into a normalized list.
function parseGroupList(str) {
    return (str || '')
        .split(',')
        .map(normalizeGroup)
        .filter(group => group);
}

// Resolve a possibly-dotted claim path (e.g. "realm_access.roles") against a
// userinfo object.
function getNestedClaim(obj, path) {
    return String(path)
        .split('.')
        .reduce((cur, key) => (cur && typeof cur === 'object' ? cur[key] : undefined), obj);
}

// Read and normalize the groups claim from a userinfo response into an array of
// group names. The claim may be an array (the common case) or a single string.
function extractGroups(userinfo, groupsClaim) {
    let raw = getNestedClaim(userinfo || {}, groupsClaim || DEFAULT_GROUPS_CLAIM);
    if (raw === undefined || raw === null) {
        return [];
    }

    return (Array.isArray(raw) ? raw : [raw])
        .filter(group => typeof group === 'string')
        .map(normalizeGroup)
        .filter(group => group);
}

// True when the profile's email claim matches the email/domain allow-list. Assumes
// the list is non-empty.
function matchesEmailAllowList(profile, allowList) {
    // Never honor an email/domain match for an address the IdP explicitly reports as
    // unverified - otherwise an IdP that allows self-registration (or unverified email
    // changes) would let an attacker claim any allow-listed address and gain admin. A
    // missing email_verified claim (many IdPs omit it) keeps the prior trust behavior;
    // group-based authorization is unaffected and still evaluated in isAuthorized().
    if (profile && profile.emailVerified === false) {
        return false;
    }

    // The email claim only. The username falls back to preferred_username, which on an
    // IdP with self-registration is whatever the user typed, so a user named
    // "admin@company.com" with no email claim matched an allow-list entry for it. No
    // email claim is no match; groups can still authorize.
    let email = (profile && typeof profile.email === 'string' ? profile.email : '').trim().toLowerCase();
    if (!email) {
        return false;
    }

    let domain = email.indexOf('@') >= 0 ? email.split('@').pop() : null;

    return allowList.some(entry => (entry.type === 'domain' ? domain && entry.value === domain : entry.value === email));
}

// True when any of the profile's groups is in the group allow-list. Assumes the
// list is non-empty.
function matchesGroupAllowList(profile, allowGroups) {
    let groups = (profile && Array.isArray(profile.groups) && profile.groups) || [];
    if (!groups.length) {
        return false;
    }

    let owned = new Set(groups.map(normalizeGroup));
    return allowGroups.some(group => owned.has(group));
}

// Decide whether an authenticated OIDC user may access the admin panel. With no
// constraints configured (both allow-lists empty) anyone the IdP authenticates is
// allowed; otherwise the user must match the email allow-list OR the group
// allow-list.
function isAuthorized(profile, allowList, allowGroups) {
    let hasEmailRule = !!(allowList && allowList.length);
    let hasGroupRule = !!(allowGroups && allowGroups.length);

    if (!hasEmailRule && !hasGroupRule) {
        return true;
    }

    if (hasEmailRule && matchesEmailAllowList(profile, allowList)) {
        return true;
    }

    if (hasGroupRule && matchesGroupAllowList(profile, allowGroups)) {
        return true;
    }

    return false;
}

function normalizeIssuer(issuer) {
    return (issuer || '').replace(/\/+$/, '');
}

// Build the discovery document URL for an issuer. Trailing slashes are stripped so
// issuers that end with "/" (e.g. Authentik) don't produce a double slash.
function getDiscoveryUrl(issuer) {
    return `${normalizeIssuer(issuer)}/.well-known/openid-configuration`;
}

// Validate an OIDC discovery document: it must advertise the three endpoints we
// use and its `issuer` must match the configured issuer (per the OIDC spec). The
// issuer check also blocks the Azure "common"/multi-tenant footgun where a shared
// issuer would otherwise accept tokens from any tenant.
function validateDiscoveryDocument(doc, issuer) {
    if (!doc || typeof doc !== 'object') {
        throw new Error('OIDC discovery document is empty or not an object');
    }

    for (let key of ['authorization_endpoint', 'token_endpoint', 'userinfo_endpoint']) {
        if (!doc[key] || typeof doc[key] !== 'string') {
            throw new Error(`OIDC discovery document is missing "${key}"`);
        }
    }

    if (normalizeIssuer(doc.issuer) !== normalizeIssuer(issuer)) {
        throw new Error(`OIDC issuer mismatch: discovery document reports "${doc.issuer}", expected "${issuer}"`);
    }

    return doc;
}

// Normalize the OIDC `email_verified` claim to a strict tri-state used by the email
// allow-list. The spec says it is a JSON boolean, but some IdPs emit the string
// "true"/"false" (or, via SAML bridges, 1/0). An absent claim stays undefined so an
// IdP that never asserts verification keeps the prior trust behavior; any value that
// IS present resolves to a strict boolean, so a non-standard "unverified" signal (e.g.
// 0) can never be mistaken for "unknown" and silently trusted.
function normalizeEmailVerified(value) {
    if (value === undefined || value === null) {
        return undefined;
    }
    return value === true || value === 'true' || value === 1 || value === '1';
}

// Map an OIDC userinfo response to the minimal profile stored in the session
// cookie. Kept small on purpose (no raw claims) to stay well under the iron-sealed
// cookie size limit - IdPs like Keycloak return large tokens/claim sets. Only the
// group names are carried so the per-request authorization re-check works.
function mapUserinfoProfile(userinfo, groupsClaim) {
    userinfo = userinfo || {};
    return {
        id: userinfo.sub,
        username: userinfo.email || userinfo.preferred_username || userinfo.sub,
        displayName: userinfo.name || userinfo.preferred_username || userinfo.email,
        email: userinfo.email,
        emailVerified: normalizeEmailVerified(userinfo.email_verified),
        groups: extractGroups(userinfo, groupsClaim)
    };
}

// Fetch and validate the discovery document for the configured issuer. Defaults to the
// shared RetryAgent (transient DNS/socket retries) with a hard timeout so a
// slow/unreachable IdP cannot stall API-worker startup indefinitely. Callers that
// retry on their own schedule pass a plain dispatcher instead - see retryDiscovery().
async function fetchOidcDiscovery(options) {
    options = options || {};

    let url = getDiscoveryUrl(OIDC_ISSUER);

    let res = await fetchCmd(url, {
        method: 'GET',
        headers: {
            'User-Agent': `${packageData.name}/${packageData.version} (+${packageData.homepage})`,
            Accept: 'application/json'
        },
        dispatcher: options.dispatcher || httpAgent.retry,
        signal: AbortSignal.timeout(DISCOVERY_TIMEOUT)
    });

    if (!res.ok) {
        throw new Error(`OIDC discovery request failed with HTTP ${res.status}`);
    }

    let doc = await res.json();
    return validateDiscoveryDocument(doc, OIDC_ISSUER);
}

// Keep probing the discovery endpoint until it answers, resolving with the document.
// Callers use this after a failed startup fetch: discovery is what the bell strategy is
// built from, so a failure that is never retried leaves SSO switched off for the
// lifetime of the process - silently, and on a forced instance that looks like the
// admin panel reverting to password login on its own.
//
// Two deliberate departures from a plain fetch-with-retry. It waits before the first
// attempt, because this continues a fetch that has just failed rather than starting a
// fresh one. And each probe uses the plain dispatcher instead of the retrying one
// fetchOidcDiscovery() defaults to: this loop is itself the retry layer, and undici's
// ladder underneath it would turn every "cheap probe" into five connect attempts
// holding a socket for the whole 10s timeout.
async function retryDiscovery(options) {
    options = options || {};

    let fetchDiscovery = options.fetchDiscovery || (() => fetchOidcDiscovery({ dispatcher: httpAgent.fetch }));

    return backOff(fetchDiscovery, {
        delayFirstAttempt: true,
        startingDelay: options.minDelay || DISCOVERY_RETRY_MIN,
        maxDelay: options.maxDelay || DISCOVERY_RETRY_MAX,
        numOfAttempts: Infinity,
        retry: (err, attempt) => {
            if (options.onError) {
                options.onError(err, attempt);
            }
            return true;
        }
    });
}

// Build an OIDC RP-initiated logout URL against the IdP's end_session_endpoint.
// id_token_hint is included when available so the IdP skips its logout-confirmation
// prompt; client_id + post_logout_redirect_uri (the latter must be registered at the
// IdP) let the IdP return the browser to the app afterwards. Returns null if no
// end_session_endpoint is known.
function buildLogoutUrl(endSessionEndpoint, options) {
    options = options || {};
    if (!endSessionEndpoint) {
        return null;
    }

    let url = new URL(endSessionEndpoint);
    if (options.idToken) {
        url.searchParams.set('id_token_hint', options.idToken);
    }
    if (options.clientId) {
        url.searchParams.set('client_id', options.clientId);
    }
    if (options.postLogoutRedirectUri) {
        url.searchParams.set('post_logout_redirect_uri', options.postLogoutRedirectUri);
    }
    return url.toString();
}

/**
 * Builds a @hapi/bell custom OAuth2 provider for the OIDC identity provider.
 *
 * The endpoints are read from the discovery document on every sign-in rather than fixed when the
 * strategy is registered (bell takes functions for them since 13.2), so the strategy and its
 * callback route can be registered at boot before discovery has succeeded. Until a document is
 * available a sign-in fails with an error instead of reaching an IdP endpoint; the login button is
 * not offered then anyway (validateOidcConfig()).
 *
 * @param {() => Object|null} getDocument Returns the current validated discovery document, null while
 *   discovery has not succeeded
 * @param {Object} [options]
 * @param {string} [options.scopes] Scope override
 * @param {string} [options.groupsClaim] Claim the groups are read from
 */
function buildOidcBellProvider(getDocument, options) {
    options = options || {};
    let scopes = parseScopes(options.scopes || OIDC_SCOPES);
    let groupsClaim = options.groupsClaim || OIDC_GROUPS_CLAIM;

    let endpoint = name => {
        let doc = getDocument();
        if (!doc || !doc[name]) {
            let err = new Error('OIDC discovery document is not available yet');
            err.code = 'OidcDiscoveryUnavailable';
            throw err;
        }
        return doc[name];
    };

    return {
        protocol: 'oauth2',
        useParamsAuth: true,
        pkce: 'S256',
        auth: () => endpoint('authorization_endpoint'),
        token: () => endpoint('token_endpoint'),
        scope: scopes,
        profile: async (credentials, params, get) => {
            let userinfo = await get(endpoint('userinfo_endpoint'));
            credentials.profile = mapUserinfoProfile(userinfo, groupsClaim);
        }
    };
}

/**
 * Whether the identity provider of an SSO admin session still admits its user: a profile with an id
 * for Okta and OIDC, and for OIDC the email and group allow-lists, re-checked on every request so a
 * change to them (after a restart) takes effect without waiting out the session cookie. Asked by
 * both the session strategy and the message browser's `sess_` token, which rides the same cookie and
 * used to skip the allow-list, so it kept working for a removed user. A local session is admitted.
 *
 * @param {Object} session - The `ee` session cookie
 * @param {Object} allowList - parseAllowList() result
 * @param {Object} allowGroups - parseGroupList() result
 * @param {String[]} enabledProviders - The SSO providers this instance has configured
 * @returns {boolean}
 */
function ssoSessionAdmitted(session, allowList, allowGroups, enabledProviders) {
    if (!session || (session.provider !== 'oidc' && session.provider !== 'okta')) {
        return true;
    }
    if (!enabledProviders.includes(session.provider)) {
        return false;
    }
    if (!session.profile || !session.profile.id) {
        return false;
    }
    return session.provider !== 'oidc' || isAuthorized(session.profile, allowList, allowGroups);
}

module.exports = {
    ssoSessionAdmitted,
    OIDC_ISSUER,
    OIDC_CLIENT_ID,
    OIDC_CLIENT_SECRET,
    OIDC_PROVIDER_NAME,
    OIDC_ALLOWED_USERS,
    OIDC_ALLOWED_GROUPS,
    OIDC_GROUPS_CLAIM,
    OIDC_FORCED,
    OIDC_LOGOUT,
    OIDC_POST_LOGOUT_REDIRECT_URI,
    USE_OIDC_AUTH,

    parseScopes,
    parseAllowList,
    parseGroupList,
    extractGroups,
    isAuthorized,
    getDiscoveryUrl,
    validateDiscoveryDocument,
    mapUserinfoProfile,
    fetchOidcDiscovery,
    retryDiscovery,
    buildLogoutUrl,
    buildOidcBellProvider
};
