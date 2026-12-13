'use strict';

// When the client secret of a Microsoft OAuth2 app expires, read from Microsoft Entra ahead of time.
//
// Entra client secrets last at most 24 months. When one runs out, the token endpoint answers
// AADSTS7000222, the app gets an authFlag and every account on it is disconnected until someone
// creates a new secret and pastes it in. This module finds out the date beforehand, so the admin
// UI, the API, a webhook and a metric can warn while there is still time.
//
// How: an app can read its own registration with no permission at all (`GET
// /applications(appId='{id}')` with a client credentials token of the app itself; another app's
// registration answers 403), and the registration lists its secrets with their end dates.
// `passwordCredentials[].hint` is the first three characters of each secret, which tells which of
// several secrets (common while rotating) is the one EmailEngine holds. Verified against Entra ID
// on 2026-12-13.
//
// The registration lives only in the app's home tenant. A single tenant app names it as its
// authority; for a multi-tenant app (common, organizations) the tenants of the accounts signed in
// through it are tried, and the service principal's appOwnerOrganizationId read with one of their
// tokens. When none of that works, or Conditional Access blocks the token request, the check
// reports why, and the operator can enter the date by hand (`clientSecretExpiresAt`).
//
// A failed check is never an authentication problem: it never sets the app's authFlag and never
// touches the accounts.

const logger = require('../logger');
const { decodeJwtPayload } = require('./decode-jwt-payload');
// its keys are the authorities that do not name a tenant
const { OUTLOOK_ACCOUNT_TYPES } = require('./microsoft-authority');
const { OAUTH_SECRET_EXPIRING_NOTIFY } = require('../consts');

const SECRET_EXPIRY_PROVIDERS = new Set(['outlook', 'outlookService']);

const DAY = 24 * 3600 * 1000;

// Days before the end date at which the warning and then the danger level start
const WARNING_DAYS = 30;
const DANGER_DAYS = 7;

// The tenant personal Microsoft accounts sign in through. It never holds an app registration
const CONSUMERS_TENANT = '9188040d-6c67-4c5b-b112-36a304b66dad';

// How many accounts of a multi-tenant app are sampled for their tenant
const TENANT_SAMPLE_SIZE = 20;

// Why a check could not read the date, as the API and the admin UI report it
const REASONS = {
    // Microsoft Graph answers the owner lookup with "This API is not supported for MSA accounts" for a
    // personal account's token (verified 2026-12-13), so an app whose accounts are all personal ends here
    tenantUnknown:
        "EmailEngine could not find the app's home tenant, where its registration and secrets are listed: none of the app's accounts belongs to it, and personal Microsoft accounts cannot look it up.",
    conditionalAccess: 'A Conditional Access policy blocked the token request EmailEngine makes to read the date.',
    secretRejected: 'Microsoft Entra refused the client secret.',
    forbidden: 'Microsoft Graph refused to list the app registration.',
    network: 'Microsoft Entra could not be reached.',
    failed: 'The request to Microsoft Entra failed.'
};

const LEVEL_ORDER = { ok: 0, warning: 1, danger: 2, expired: 3 };

/**
 * The level of an end date: ok, warning (WARNING_DAYS or fewer left), danger (DANGER_DAYS or
 * fewer) or expired
 * @param {string|Date} expiresAt
 * @param {number} [now]
 * @returns {{level: string, daysLeft: number}|null} null for a missing or invalid date. daysLeft
 *   counts whole days left, rounded up, so a secret ending later today has 1 left and an expired one 0
 */
function expiryLevel(expiresAt, now) {
    let time = expiresAt ? new Date(expiresAt).getTime() : NaN;
    if (!Number.isFinite(time)) {
        return null;
    }
    let left = time - (now ?? Date.now());
    if (left <= 0) {
        return { level: 'expired', daysLeft: 0 };
    }
    let daysLeft = Math.ceil(left / DAY);
    let level = daysLeft <= DANGER_DAYS ? 'danger' : daysLeft <= WARNING_DAYS ? 'warning' : 'ok';
    return { level, daysLeft };
}

/**
 * Picks the secret EmailEngine holds out of a registration's passwordCredentials: the one whose
 * hint is the first three characters of the stored secret. Two matching hints take the earlier end
 * date, the conservative choice. When Graph sends no hints at all, the earliest end date stands in,
 * marked as such
 * @param {Array<Object>} credentials - passwordCredentials
 * @param {string} secret - the stored client secret
 * @returns {{credential: Object, matched: string}|null} matched is 'hint' or 'earliest'; null when
 *   hints are listed and none is ours
 */
function pickCredential(credentials, secret) {
    let usable = (credentials || []).filter(entry => entry && Number.isFinite(new Date(entry.endDateTime).getTime()));
    let byEnd = (a, b) => new Date(a.endDateTime) - new Date(b.endDateTime);

    if (!usable.length) {
        return null;
    }

    if (!usable.some(entry => typeof entry.hint === 'string' && entry.hint)) {
        return { credential: usable.sort(byEnd)[0], matched: 'earliest' };
    }

    let hint = String(secret || '').slice(0, 3);
    let matches = usable.filter(entry => entry.hint === hint).sort(byEnd);
    return matches.length ? { credential: matches[0], matched: 'hint' } : null;
}

/**
 * Sorts a failed token request or Graph call into a reason, and whether another tenant is worth
 * trying
 * @param {Error} err
 * @returns {{reason: string, nextTenant: boolean}}
 */
function classifyError(err) {
    let description = String(err?.tokenRequest?.response?.error_description || '');
    let status = err?.statusCode;

    // AADSTS700016: the app is not in this tenant, AADSTS90002: no such tenant
    if (/AADSTS(700016|90002)\b/.test(description) || status === 404) {
        return { reason: 'tenantUnknown', nextTenant: true };
    }
    if (/AADSTS53003\b/.test(description)) {
        return { reason: 'conditionalAccess', nextTenant: false };
    }
    if (/AADSTS(7000222|7000215)\b/.test(description)) {
        return { reason: 'secretRejected', nextTenant: false };
    }
    if (status === 403) {
        return { reason: 'forbidden', nextTenant: true };
    }
    if (!status || status >= 500 || status === 429) {
        return { reason: 'network', nextTenant: false };
    }
    return { reason: 'failed', nextTenant: false };
}

/**
 * Whether the expiry of an app's secret can be checked at all
 * @param {Object} app
 * @returns {boolean}
 */
function appliesTo(app) {
    return !!app && SECRET_EXPIRY_PROVIDERS.has(app.provider);
}

/**
 * The expiry of an app's client secret as the API, the admin UI and the alerts report it: the date
 * read from Entra when the last check found it, otherwise the date the operator entered
 * @param {Object} app - app record with meta
 * @param {number} [now]
 * @returns {Object|null} null for an app this does not apply to
 */
function secretExpiryState(app, now) {
    if (!appliesTo(app)) {
        return null;
    }

    let checked = (app.meta && app.meta.secretExpiry) || null;
    let manual = app.clientSecretExpiresAt || null;

    let state = {
        expiresAt: null,
        source: null,
        status: (checked && checked.status) || 'unchecked',
        reason: (checked && checked.reason) || null,
        reasonMessage: (checked && checked.reason && REASONS[checked.reason]) || null,
        checkedAt: (checked && checked.checkedAt) || null,
        level: null,
        daysLeft: null
    };

    if (checked && checked.status === 'ok' && checked.expiresAt) {
        state.expiresAt = checked.expiresAt;
        state.source = 'graph';
        state.matched = checked.matched || 'hint';
    } else if (manual) {
        state.expiresAt = new Date(manual).toISOString();
        state.source = 'manual';
    }

    let level = expiryLevel(state.expiresAt, now);
    if (level) {
        state.level = level.level;
        state.daysLeft = level.daysLeft;
    } else if (state.status === 'notListed') {
        // the secret EmailEngine holds is not among the app's secrets any more
        state.level = 'warning';
    }

    return state;
}

/**
 * The tenants named by the `tid` claim of account access tokens, without the consumers tenant
 * @param {string[]} tokens
 * @returns {string[]}
 */
function tenantsOf(tokens) {
    let tenants = new Set();
    for (let token of tokens) {
        let tid = decodeJwtPayload(token)?.tid;
        if (tid && tid !== CONSUMERS_TENANT) {
            tenants.add(tid);
        }
    }
    return [...tenants];
}

/**
 * The home tenant of a multi-tenant app, read from its service principal with an account's token
 * @returns {Promise<string|null>}
 */
async function ownerTenant(app, client, tokens) {
    for (let token of tokens) {
        try {
            let sp = await client.request(
                token,
                `${client.apiBase}/v1.0/servicePrincipals(appId='${encodeURIComponent(app.clientId)}')?$select=appOwnerOrganizationId`
            );
            if (sp && sp.appOwnerOrganizationId) {
                return sp.appOwnerOrganizationId;
            }
        } catch (err) {
            logger.debug({ msg: 'Could not read the service principal of an OAuth2 app', app: app.id, err });
        }
    }
    return null;
}

/**
 * Reads the registration of an app in one tenant
 * @returns {Promise<Array<Object>>} passwordCredentials
 */
async function readCredentials(app, tenant, deps) {
    let client = await deps.getClient(app.id, { authority: tenant, useClientCredentials: true });
    let token = await client.getClientCredentialsToken();
    let registration = await client.request(
        token.access_token,
        `${client.apiBase}/v1.0/applications(appId='${encodeURIComponent(app.clientId)}')?$select=passwordCredentials`
    );
    return (registration && registration.passwordCredentials) || [];
}

/**
 * Tries the tenants in turn, each at most once. A failure that says the registration is elsewhere
 * moves on to the next one; any other stops the search
 * @returns {Promise<{tenant: string, credentials: Array}|{failure: {reason: string, stop: boolean}}>}
 */
async function tryTenants(app, tenants, deps, tried) {
    let failure = { reason: 'tenantUnknown', stop: false };
    for (let tenant of tenants) {
        if (tried.has(tenant)) {
            continue;
        }
        tried.add(tenant);
        try {
            return { tenant, credentials: await readCredentials(app, tenant, deps) };
        } catch (err) {
            let { reason, nextTenant } = classifyError(err);
            logger.debug({ msg: 'Could not read the client secret expiry of an OAuth2 app', app: app.id, tenant, reason, err });
            failure = { reason, stop: !nextTenant };
            if (failure.stop) {
                break;
            }
        }
    }
    return { failure };
}

/**
 * Finds the registration of an app: in the tenant its authority names, or for a multi-tenant app
 * in the home tenant found last time, then in the tenants of its accounts (read only when needed),
 * then in the tenant its service principal names as the owner
 */
async function findRegistration(app, deps) {
    let tried = new Set();
    let authority = String(app.authority || '').trim();
    if (authority && !Object.hasOwn(OUTLOOK_ACCOUNT_TYPES, authority.toLowerCase())) {
        return tryTenants(app, [authority], deps, tried);
    }

    let home = app.meta && app.meta.secretExpiry && app.meta.secretExpiry.homeTenant;
    let result = await tryTenants(app, home ? [home] : [], deps, tried);
    if (!result.failure || result.failure.stop) {
        return result;
    }

    let tokens = await deps.accountTokens(app);
    result = await tryTenants(app, tenantsOf(tokens), deps, tried);
    if (!result.failure || result.failure.stop || !tokens.length) {
        return result;
    }

    // no account is from the home tenant: its service principal names the owner
    let owner = await ownerTenant(app, await deps.getClient(app.id), tokens);
    return owner ? tryTenants(app, [owner], deps, tried) : result;
}

/**
 * Finds the end date of the secret an app holds and stores the outcome in the app meta as
 * `secretExpiry`
 * @param {string} appId
 * @param {Object} [deps] - injectable for tests
 * @returns {Promise<Object|null>} the stored outcome, null for an app this does not apply to
 */
async function checkSecretExpiry(appId, deps) {
    deps = Object.assign(defaultDeps(), deps || {});

    let app = await deps.getApp(appId);
    if (!appliesTo(app) || !app.clientId || !app.clientSecret) {
        return null;
    }

    let previous = (app.meta && app.meta.secretExpiry) || null;
    let checkedAt = new Date(deps.now()).toISOString();
    let found = await findRegistration(app, deps);
    let outcome;

    if (found.failure) {
        if (found.failure.reason === 'network' && previous && previous.status === 'ok') {
            // a passing network error does not forget a date that was read before
            outcome = Object.assign({}, previous, { lastAttemptAt: checkedAt });
            await deps.setMeta(app.id, { secretExpiry: outcome });
            return outcome;
        }
        outcome = { status: 'unavailable', expiresAt: null, keyId: null, reason: found.failure.reason, homeTenant: (previous && previous.homeTenant) || null };
    } else {
        let picked = pickCredential(found.credentials, await deps.decrypt(app.clientSecret));
        outcome = picked
            ? {
                  status: 'ok',
                  expiresAt: new Date(picked.credential.endDateTime).toISOString(),
                  keyId: picked.credential.keyId || null,
                  matched: picked.matched
              }
            : { status: 'notListed', expiresAt: null, keyId: null };
        outcome.homeTenant = found.tenant;
    }

    outcome.checkedAt = checkedAt;
    // the thresholds a webhook was sent for stay with the secret they were sent about
    if (previous && previous.notified) {
        outcome.notified = previous.notified;
    }

    await deps.setMeta(app.id, { secretExpiry: outcome });
    logger.info({
        msg: 'Checked the client secret expiry of an OAuth2 app',
        app: app.id,
        status: outcome.status,
        expiresAt: outcome.expiresAt,
        reason: outcome.reason
    });
    return outcome;
}

/**
 * The key a webhook threshold is remembered under: one secret (keyId) or one manual date
 */
function notificationKey(state, app) {
    let checked = app.meta && app.meta.secretExpiry;
    return state.source === 'graph' && checked && checked.keyId ? `key:${checked.keyId}` : `date:${state.expiresAt}`;
}

/**
 * The webhook an app is due, if any: the highest threshold its secret has reached that no webhook
 * was sent for. Thresholds are warning (30 days), danger (7 days) and expired
 * @param {Object} app - app record with meta
 * @param {number} [now]
 * @returns {{state: Object, key: string}|null}
 */
function dueNotification(app, now) {
    let state = secretExpiryState(app, now);
    if (!state || !state.expiresAt || !state.level || state.level === 'ok') {
        return null;
    }
    let key = notificationKey(state, app);
    let notified = (app.meta && app.meta.secretExpiry && app.meta.secretExpiry.notified) || {};
    let sent = notified.key === key ? notified.level : null;
    if (sent && LEVEL_ORDER[sent] >= LEVEL_ORDER[state.level]) {
        return null;
    }
    return { state, key };
}

/**
 * The webhook payload of the oauthSecretExpiring event
 */
function notificationPayload(app, state, serviceUrl, now) {
    return {
        serviceUrl,
        account: null,
        date: new Date(now ?? Date.now()).toISOString(),
        event: OAUTH_SECRET_EXPIRING_NOTIFY,
        data: {
            app: app.id,
            name: app.name || null,
            provider: app.provider,
            expiresAt: state.expiresAt,
            daysLeft: state.daysLeft,
            level: state.level,
            source: state.source
        }
    };
}

const days = count => `${count} day${count === 1 ? '' : 's'}`;

/**
 * What a state that needs attention says, worded once for every place that shows it: the admin
 * alert, the notice and badge on the app page, the badge in the apps list
 * @param {Object|null} state - secretExpiryState()
 * @returns {{predicate: string, badge: string, short: string}|null} predicate completes "The
 *   client secret ...", badge is the app page's label, short the apps list's
 */
function secretExpiryWording(state) {
    if (!state || !state.level || state.level === 'ok') {
        return null;
    }
    if (state.level === 'expired') {
        return { predicate: 'has expired', badge: 'Expired', short: 'Expired' };
    }
    if (!state.expiresAt) {
        return { predicate: 'is no longer listed in Microsoft Entra', badge: 'Not listed', short: 'Not listed' };
    }
    return { predicate: `expires in ${days(state.daysLeft)}`, badge: `Expires in ${days(state.daysLeft)}`, short: days(state.daysLeft) };
}

/**
 * The admin alert for an app's client secret, if it needs one
 * @param {Object} app - app record with meta
 * @param {number} [now]
 * @returns {{level: string, message: string, url: string}|null} level is the alert level, warning or danger
 */
function secretExpiryAlert(app, now) {
    let state = secretExpiryState(app, now);
    let wording = secretExpiryWording(state);
    // once the secret is refused the authFlag alert says so already
    if (!wording || (state.level === 'expired' && app.meta && app.meta.authFlag && app.meta.authFlag.message)) {
        return null;
    }
    return {
        level: state.level === 'warning' ? 'warning' : 'danger',
        message: `The client secret of OAuth2 app "${app.name || app.id}" ${wording.predicate}`,
        url: `/admin/config/oauth/app/${encodeURIComponent(app.id)}`
    };
}

function defaultDeps() {
    // required here, not at the top: lib/oauth2-apps.js is a large module with its own dependency chain
    const { oauth2Apps } = require('../oauth2-apps');
    return {
        now: () => Date.now(),
        getApp: id => oauth2Apps.get(id),
        decrypt: value => oauth2Apps.decrypt(value),
        setMeta: (id, meta) => oauth2Apps.setMeta(id, meta),
        // the check is not an authentication: it never sets or clears the app's authFlag
        getClient: (id, opts) => oauth2Apps.getClient(id, Object.assign({ setFlag: async () => {} }, opts || {})),
        accountTokens
    };
}

/**
 * Access tokens of a sample of the accounts signed in through an app, for their tenant ids. Only
 * the oauth2 field of each account is read, and only its access token decrypted
 * @param {Object} app
 * @returns {Promise<string[]>}
 */
async function accountTokens(app) {
    const { redis } = require('../db');
    const { oauth2Apps } = require('../oauth2-apps');
    const { Account } = require('../account');
    const getSecret = require('../get-secret');

    let secret = await getSecret();
    let accounts = await oauth2Apps.sampleAccounts(app.id, TENANT_SAMPLE_SIZE);
    let tokens = await Promise.all(
        accounts.map(async account => {
            try {
                let accountObject = new Account({ redis, account, secret });
                let oauth2 = await accountObject.getStoredField('oauth2');
                return oauth2 && oauth2.accessToken ? accountObject.decryptAccountField('accessToken', oauth2.accessToken, account) : null;
            } catch (err) {
                logger.debug({ msg: 'Could not read an account for its tenant', app: app.id, account, err });
                return null;
            }
        })
    );
    return tokens.filter(Boolean);
}

module.exports = {
    SECRET_EXPIRY_PROVIDERS,
    REASONS,
    appliesTo,
    expiryLevel,
    pickCredential,
    classifyError,
    secretExpiryState,
    tenantsOf,
    checkSecretExpiry,
    dueNotification,
    notificationPayload,
    secretExpiryWording,
    secretExpiryAlert
};
