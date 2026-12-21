'use strict';

// The scope list an OAuth2 application's sign-in asks for, before the client adds the OpenID scopes
// (withOpenIdScopes() in lib/oauth/gmail.js). One function for the two places that need it: the
// client builders in lib/oauth2-apps.js request with it, and the application's admin page lists it
// (lib/oauth/app-permissions.js), so the page cannot tell the operator to grant one set of scopes
// while the sign-in asks for another.

const { GMAIL_SCOPES } = require('./gmail');
const { outlookScopes } = require('./outlook');
const { MAIL_RU_SCOPES } = require('./mail-ru');
const { formatExtraScopes } = require('./scope-list');
const { pimScopes } = require('../pim/scopes');
const { pimFeatureEnabled } = require('../pim/feature');

// The base scope defaults of the providers whose sign-in takes a scope list. An Outlook application
// app has none: client credentials request {resource}/.default
function defaultScopes(appData) {
    switch (appData.provider) {
        case 'gmail':
        case 'gmailService':
            return GMAIL_SCOPES;
        case 'outlook':
            return outlookScopes(appData.cloud || 'global');
        case 'mailRu':
            return MAIL_RU_SCOPES;
        default:
            return null;
    }
}

/**
 * @param {Object} appData - the stored application (provider, baseScopes, extraScopes, skipScopes,
 *   cloud, calendarAccess, contactsAccess, tasksAccess)
 * @returns {string[]} the mail scopes (defaults with the custom ones added and the disabled ones
 *   left out), then the calendar, contacts and tasks scopes. Calendar and contacts scopes go after
 *   the mail scopes, never before: Microsoft issues the access token for the resource of the first
 *   scope, and an IMAP application's token has to stay an outlook.office.com one
 */
function requestedScopes(appData) {
    const defaults = defaultScopes(appData);
    if (!defaults) {
        return [];
    }
    const scopes = formatExtraScopes(appData.extraScopes, appData.baseScopes, defaults, appData.skipScopes);
    if (!pimFeatureEnabled) {
        return scopes;
    }
    const extra = pimScopes(appData.provider, appData).filter(scope => !scopes.includes(scope));
    return extra.length ? scopes.concat(extra) : scopes;
}

module.exports = { requestedScopes, defaultScopes };
