'use strict';

// What an OAuth2 application has to be granted at the provider, as its admin page lists it: every
// scope its sign-in asks for, grouped by what it is for. The list is requestedScopes() itself, the
// function the client builders request with, so the page cannot list one set of scopes while the
// sign-in asks for another. The page used to hand-write the mail scopes and left the calendar,
// contacts, tasks and custom scopes out, so an operator enabling only what it listed got consent
// errors for the rest.

const { GMAIL_SCOPES, GMAIL_API_SCOPES, OPENID_SCOPES, withOpenIdScopes } = require('./gmail');
const { OUTLOOK_API_SCOPES } = require('./outlook');
const { normalizeMsGraphScope, isSendOnlyGmailApp } = require('./scope-checker');
const { shortScopeName } = require('./scope-list');
const { requestedScopes, defaultScopes } = require('./requested-scopes');
const { pimScopesByFeature, ACCESS_LABELS } = require('../pim/scopes');
const { pimFeatureEnabled } = require('../pim/feature');
const { FEATURES } = require('../pim/ui-format');

const FEATURE_LABELS = Object.fromEntries(FEATURES.map(({ feature, label }) => [feature, label]));

// The Google APIs a feature needs enabled in the Cloud project, on top of the scope itself
const GOOGLE_APIS = { calendar: 'Google Calendar API', contacts: 'People API', tasks: 'Google Tasks API' };

// Sign-in scopes: identify the user and keep the session refreshable. Entra and Google add most of
// them to a new registration by themselves, so the page lists them apart from the ones that grant
// access to data
const SIGN_IN_SCOPES = new Set([...OPENID_SCOPES, OUTLOOK_API_SCOPES.offlineAccess, OUTLOOK_API_SCOPES.userRead]);

// Mail scopes that are not a base scope default. The Gmail read-only and send-only presets swap
// gmail.modify for narrower ones through the custom scopes, which is still mail access rather than
// a custom extra. Compared by the name the page shows
const MAIL_SCOPES = new Set([
    ...GMAIL_SCOPES.imap,
    ...Object.values(GMAIL_API_SCOPES),
    OUTLOOK_API_SCOPES.read,
    OUTLOOK_API_SCOPES.readWrite,
    OUTLOOK_API_SCOPES.send,
    'IMAP.AccessAsUser.All',
    'SMTP.Send'
]);

// The Graph application permissions an Outlook application app needs for mail. Client credentials
// request {resource}/.default, so no scope list names them; views/partials/graph_app_permissions.hbs
// shows the same two on the new app form
const GRAPH_APPLICATION_MAIL = [OUTLOOK_API_SCOPES.readWrite, OUTLOOK_API_SCOPES.send];

/**
 * How a provider's scopes are granted: a user's consent, a Google service account's domain-wide
 * delegation, or Entra application permissions with admin consent
 * @param {string} provider
 * @returns {{consent: boolean, delegation: boolean, application: boolean}}
 */
function grantKind(provider) {
    return {
        consent: provider === 'gmail' || provider === 'outlook',
        delegation: provider === 'gmailService',
        application: provider === 'outlookService'
    };
}

/**
 * How the admin pages name an app's base scope
 * @param {string} provider
 * @param {string} [baseScopes] - imap (also when missing), api or pubsub
 * @returns {string}
 */
function baseScopeLabel(provider, baseScopes) {
    switch (baseScopes) {
        case 'pubsub':
            return 'Cloud Pub/Sub';
        case 'api':
            return provider === 'outlook' || provider === 'outlookService' ? 'MS Graph API' : 'Gmail API';
        default:
            return 'IMAP and SMTP';
    }
}

// The name the page shows for a Microsoft scope. Entra lists permissions by name, so a default
// (an outlook.office.com IMAP scope included) and any Graph scope drop their resource host; a custom
// scope of another resource (Exchange Online's EWS, an api:// URI of the operator's own API) keeps
// it, because the host says under which API Entra lists it
function microsoftNamer(defaults) {
    return scope => (defaults.includes(scope) ? shortScopeName(scope) : normalizeMsGraphScope(scope));
}

// One row per calendar, contacts and tasks feature, with the scopes its access level adds
function pimRows(provider, app, displayName) {
    if (!pimFeatureEnabled) {
        return [];
    }
    return pimScopesByFeature(provider, app).map(({ feature, level, scopes }) => ({
        id: feature,
        label: FEATURE_LABELS[feature],
        access: ACCESS_LABELS[level],
        muted: level === 'none',
        scopes: scopes.map(displayName)
    }));
}

function delegatedPermissions(app) {
    const google = app.provider !== 'outlook';
    const defaults = defaultScopes(app);
    const defaultList = (app.baseScopes && defaults[app.baseScopes]) || defaults.imap;
    const displayName = google ? scope => scope : microsoftNamer(defaultList);

    const pim = pimRows(app.provider, app, displayName);
    const pimNames = new Set(pim.flatMap(row => row.scopes));

    const requested = requestedScopes(app);
    const mail = [];
    const signIn = [];
    const custom = [];
    // a custom scope can name a default by another spelling ("User.Read" beside the Graph URL)
    const seen = new Set();
    // GmailOauth adds the OpenID scopes to an interactive Google sign-in; Microsoft's are in its defaults
    for (const scope of google ? withOpenIdScopes(requested, app) : requested) {
        const name = displayName(scope);
        if (seen.has(name) || pimNames.has(name)) {
            continue;
        }
        seen.add(name);
        if (SIGN_IN_SCOPES.has(name)) {
            signIn.push(name);
        } else if (defaultList.includes(scope) || MAIL_SCOPES.has(name)) {
            mail.push(name);
        } else {
            custom.push(name);
        }
    }

    const rows = [
        { id: 'mail', label: 'Mail', access: baseScopeLabel(app.provider, app.baseScopes), scopes: mail },
        // a service account's delegation takes no sign-in scopes
        ...(signIn.length ? [{ id: 'signin', label: 'Sign-in', access: 'Basic profile', scopes: signIn }] : []),
        ...pim,
        ...(custom.length ? [{ id: 'custom', label: 'Custom scopes', access: '-', muted: true, scopes: custom }] : [])
    ];

    const skipped = defaultList.filter(scope => !requested.includes(scope)).map(displayName);

    const googleApis = [];
    if (google) {
        if (app.baseScopes === 'api') {
            googleApis.push('Gmail API');
        }
        googleApis.push(...pim.filter(row => row.scopes.length).map(row => GOOGLE_APIS[row.id]));
    }

    return { rows, skipped, googleApis };
}

function applicationPermissions(app) {
    const rows = [
        { id: 'mail', label: 'Mail', access: baseScopeLabel(app.provider, 'api'), scopes: GRAPH_APPLICATION_MAIL },
        // the delegated Graph scopes of the same access, named as the application permissions are
        ...pimRows('outlook', app, normalizeMsGraphScope)
    ];
    return { rows, skipped: [], googleApis: [] };
}

/**
 * What the application has to be granted at the provider
 * @param {Object} app - the stored OAuth2 application
 * @returns {Object|null} rows (id, label, access, muted, scopes), skipped default scopes, Google APIs
 *   to enable, the grantKind() flags, whether the provider is Microsoft, the project and service
 *   client the instructions name, and whether the app is a send-only Gmail app; null for an
 *   application whose page explains its requirements otherwise (Mail.ru, a Cloud Pub/Sub app).
 *   Everything views/partials/oauth_app_permissions.hbs reads but the guide link, so the app page
 *   and the app form's live preview render it from this alone
 */
function appPermissions(app) {
    if (!app || app.baseScopes === 'pubsub') {
        return null;
    }
    let result;
    switch (app.provider) {
        case 'gmail':
        case 'gmailService':
        case 'outlook':
            result = delegatedPermissions(app);
            break;
        case 'outlookService':
            result = applicationPermissions(app);
            break;
        default:
            return null;
    }
    return Object.assign(result, grantKind(app.provider), {
        microsoft: app.provider === 'outlook' || app.provider === 'outlookService',
        // what the instructions link to and name
        googleProjectId: app.googleProjectId || null,
        serviceClient: app.serviceClient || null,
        sendOnly: isSendOnlyGmailApp(app)
    });
}

module.exports = { appPermissions, grantKind, baseScopeLabel };
