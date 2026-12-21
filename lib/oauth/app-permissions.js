'use strict';

// What an OAuth2 application has to be granted at the provider, as its admin page lists it: every
// scope its sign-in asks for, grouped by what it is for. The list is requestedScopes() itself, the
// function the client builders request with, so the page cannot list one set of scopes while the
// sign-in asks for another. The page used to hand-write the mail scopes and left the calendar,
// contacts, tasks and custom scopes out, so an operator enabling only what it listed got consent
// errors for the rest.

const { GMAIL_SCOPES, GMAIL_API_SCOPES, OPENID_SCOPES, withOpenIdScopes } = require('./gmail');
const { OUTLOOK_API_SCOPES } = require('./outlook');
const { MAIL_RU_SIGN_IN_SCOPE } = require('./mail-ru');
const { normalizeMsGraphScope, isSendOnlyGmailApp } = require('./scope-checker');
const { shortScopeName } = require('./scope-list');
const { requestedScopes, defaultScopes } = require('./requested-scopes');
const { pimScopesByFeature, ACCESS_LABELS } = require('../pim/scopes');
const { mailLevelLabel, splitMailAccess } = require('./access-levels');
const { pimFeatureEnabled } = require('../pim/feature');
const { FEATURES } = require('../pim/ui-format');

const FEATURE_LABELS = Object.fromEntries(FEATURES.map(({ feature, label }) => [feature, label]));

// How the Access card names a calendar, contacts or tasks level, in its table and its level menus
const LEVEL_LABELS = { ...ACCESS_LABELS, none: 'Off' };

// The line under a row's name: what the access covers
function featureDescription(feature, microsoft) {
    switch (feature) {
        case 'calendar':
            return 'Events, free/busy and invitations';
        case 'contacts':
            return microsoft ? 'Contacts and contact folders' : 'Contacts and contact groups';
        default:
            return microsoft ? 'Microsoft To Do task lists' : 'Google Tasks lists';
    }
}

// The icon of each row of the Access card; safelisted in static/css/src/app.tailwind.css, because the
// class names come from here rather than from a template
const ROW_ICONS = {
    mail: 'icon-[tabler--mail]',
    signin: 'icon-[tabler--login-2]',
    calendar: 'icon-[tabler--calendar]',
    contacts: 'icon-[tabler--address-book]',
    tasks: 'icon-[tabler--checklist]',
    custom: 'icon-[tabler--puzzle]',
    skip: 'icon-[tabler--circle-minus]'
};

const SIGN_IN_DESCRIPTION = 'Identify the account and stay signed in';
const CUSTOM_DESCRIPTION = 'For other services the token is used with';
const LEFT_OUT_DESCRIPTION = 'Default scopes not requested';

// The Google APIs a feature needs enabled in the Cloud project, on top of the scope itself
const GOOGLE_APIS = { calendar: 'Google Calendar API', contacts: 'People API', tasks: 'Google Tasks API' };

// Sign-in scopes: identify the user and keep the session refreshable. Entra and Google add most of
// them to a new registration by themselves, so the page lists them apart from the ones that grant
// access to data
const SIGN_IN_SCOPES = new Set([...OPENID_SCOPES, OUTLOOK_API_SCOPES.offlineAccess, OUTLOOK_API_SCOPES.userRead, MAIL_RU_SIGN_IN_SCOPE]);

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
// request {resource}/.default, so no scope list names them
const GRAPH_APPLICATION_MAIL = [OUTLOOK_API_SCOPES.readWrite, OUTLOOK_API_SCOPES.send];

/**
 * How a provider's scopes are granted: a user's consent, a Google service account's domain-wide
 * delegation, or Entra application permissions with admin consent
 * @param {string} provider
 * @returns {{consent: boolean, delegation: boolean, application: boolean}}
 */
function grantKind(provider) {
    return {
        consent: provider === 'gmail' || provider === 'outlook' || provider === 'mailRu',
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
    const microsoft = provider === 'outlook' || provider === 'outlookService';
    return pimScopesByFeature(provider, app).map(({ feature, level, scopes }) => ({
        id: feature,
        label: FEATURE_LABELS[feature],
        description: featureDescription(feature, microsoft),
        level,
        access: LEVEL_LABELS[level],
        muted: level === 'none',
        scopes: scopes.map(displayName)
    }));
}

function delegatedPermissions(app) {
    const google = app.provider === 'gmail' || app.provider === 'gmailService';
    const microsoft = app.provider === 'outlook';
    const defaults = defaultScopes(app);
    // Mail.ru has one scope list; the other providers one per base scope
    const defaultList = Array.isArray(defaults) ? defaults : (app.baseScopes && defaults[app.baseScopes]) || defaults.imap;
    const displayName = microsoft ? microsoftNamer(defaultList) : scope => scope;

    // Mail.ru serves no calendars, contacts or tasks
    const pim = google || microsoft ? pimRows(app.provider, app, displayName) : [];
    const pimNames = new Set(pim.flatMap(row => row.scopes));

    const requested = requestedScopes(app);
    const mail = [];
    const signIn = [];
    const custom = [];
    // a custom scope can name a default by another spelling ("User.Read" beside the Graph URL)
    const seen = new Set();
    // GmailOauth adds the OpenID scopes to an interactive Google sign-in; Microsoft's are in its defaults
    // a service account's delegation takes no OpenID scopes, also before its client ID is stored
    // (the create form), which withOpenIdScopes() would otherwise read as a user sign-in
    const withSignIn = app.provider === 'gmail' ? withOpenIdScopes(requested, app) : requested;
    for (const scope of withSignIn) {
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

    const skipped = defaultList.filter(scope => !requested.includes(scope)).map(displayName);
    // what the operator left out, apart from what the mail level stands for (send-only leaving out
    // gmail.modify is the level, not a choice of its own)
    const ownSkips = new Set(splitMailAccess(app).skipScopes.map(shortScopeName));
    const leftOut = skipped.filter(name => ownSkips.has(shortScopeName(name)));

    const rows = [
        { id: 'mail', label: 'Mail', description: baseScopeLabel(app.provider, app.baseScopes), access: mailLevelLabel(app), scopes: mail },
        // a service account's delegation takes no sign-in scopes
        ...(signIn.length ? [{ id: 'signin', label: 'Sign-in', description: SIGN_IN_DESCRIPTION, access: 'Always', muted: true, scopes: signIn }] : []),
        ...pim,
        { id: 'custom', label: 'Custom', description: CUSTOM_DESCRIPTION, access: custom.length ? 'Added' : 'None', muted: true, scopes: custom },
        // on the app page only while something is left out; the form always offers it
        { id: 'skip', label: 'Left out', description: LEFT_OUT_DESCRIPTION, access: '-', muted: true, optional: !leftOut.length, scopes: leftOut }
    ];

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
        { id: 'mail', label: 'Mail', description: baseScopeLabel(app.provider, 'api'), access: 'Full access', scopes: GRAPH_APPLICATION_MAIL },
        // the delegated Graph scopes of the same access, named as the application permissions are
        ...pimRows('outlook', app, normalizeMsGraphScope)
    ];
    return { rows, skipped: [], googleApis: [] };
}

/**
 * What the application has to be granted at the provider
 * @param {Object} app - the stored OAuth2 application
 * @returns {Object|null} rows (id, label, description, icon, access, muted, scopes; level on the
 *   calendar, contacts and tasks rows), skipped default scopes, Google APIs
 *   to enable, the grantKind() flags, whether the provider is Microsoft, the project and service
 *   client the instructions name, and whether the app is a send-only Gmail app; null for an
 *   application whose page explains its requirements otherwise (a Cloud Pub/Sub app).
 *   Everything views/partials/oauth_access.hbs reads but the guide link and the form-only values, so the app page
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
        case 'mailRu':
            result = delegatedPermissions(app);
            break;
        case 'outlookService':
            result = applicationPermissions(app);
            break;
        default:
            return null;
    }
    for (const row of result.rows) {
        row.icon = ROW_ICONS[row.id];
    }
    // the Left out row lists scopes that are not requested
    const names = [...new Set(result.rows.filter(row => row.id !== 'skip').flatMap(row => row.scopes))];
    return Object.assign(result, grantKind(app.provider), {
        // what the card's footer counts and its Copy all button copies
        scopeCount: names.length,
        // what the count is of, singular for one
        scopeNoun: (app.provider === 'outlookService' ? 'permission' : 'scope') + (names.length === 1 ? '' : 's'),
        copyText: names.join('\n'),
        microsoft: app.provider === 'outlook' || app.provider === 'outlookService',
        // Mail.ru has no scope list to fill in, so the card says what grants the mail scope instead
        mailRu: app.provider === 'mailRu',
        // what the instructions link to and name
        googleProjectId: app.googleProjectId || null,
        serviceClient: app.serviceClient || null,
        sendOnly: isSendOnlyGmailApp(app)
    });
}

module.exports = { appPermissions, grantKind, baseScopeLabel, LEVEL_LABELS };
