'use strict';

const { pimFeatureEnabled } = require('../pim/feature');
const { pimScopeLabels } = require('../pim/scopes');
const { grantKind, appPermissions } = require('../oauth/app-permissions');
const { parseScopeList } = require('./form-lists');

/**
 * Render-context booleans for the OAuth2 app form's base scope radios and the sections they reveal,
 * shared by the create, edit and app pages and their validation re-renders. A missing scope is an
 * app stored before base scopes existed, which used IMAP and SMTP.
 *
 * Also says whether the form offers the calendar and contacts access choice (pimEnabled), which
 * every render path needs as well.
 *
 * @param {string} [baseScopes] - 'imap', 'api' or 'pubsub'
 * @returns {{baseScopesApi: boolean, baseScopesImap: boolean, baseScopesPubsub: boolean, pimEnabled: boolean}}
 */
function baseScopesContext(baseScopes) {
    return {
        baseScopesApi: baseScopes === 'api',
        baseScopesImap: baseScopes === 'imap' || !baseScopes,
        baseScopesPubsub: baseScopes === 'pubsub',
        pimEnabled: pimFeatureEnabled
    };
}

/**
 * Render-context values for the form's calendar, contacts and tasks access choices: the scope or
 * permission name each choice stands for, and how this provider grants it (pimGrant: consent,
 * delegation or application)
 * @param {string} provider
 * @returns {{pimScopeNames: Object, pimGrant: Object}}
 */
function pimScopeContext(provider) {
    return {
        pimScopeNames: pimScopeLabels(provider),
        pimGrant: grantKind(provider)
    };
}

/**
 * The setup guide an OAuth2 app's scope list links: a Gmail API app has its own, the other providers
 * one each
 * @param {Object} app - the application record or the form's values
 * @param {Object} providerData - oauth2ProviderData() of its provider
 * @returns {string|null}
 */
function appGuideUrl(app, providerData) {
    if (app.provider === 'gmail' && app.baseScopes === 'api') {
        return 'https://learn.emailengine.app/docs/accounts/gmail/gmail-api';
    }
    return (providerData && providerData.tutorialUrl) || null;
}

// The form fields the scope list is derived from. The custom and disabled scopes arrive as the
// textarea's text from the browser and as lists from a stored app
const PREVIEW_FIELDS = ['provider', 'baseScopes', 'cloud', 'calendarAccess', 'contactsAccess', 'tasksAccess', 'googleProjectId', 'serviceClient', 'authMethod'];

const scopeList = value => (Array.isArray(value) ? value : parseScopeList(value));

/**
 * Render-context values for the scope list the app form shows below its fields: what the app being
 * created or edited will have to be granted at the provider, as its page will list it once saved.
 * The form keeps it current through POST /admin/config/oauth/scopes-preview
 * @param {Object} values - the form's values (a stored app, the submitted fields, or the defaults)
 * @param {Object} providerData - oauth2ProviderData() of the app's provider
 * @returns {{permissions: Object|null, guideUrl: string|null}}
 */
function scopesPreviewContext(values, providerData) {
    const app = {};
    for (const key of PREVIEW_FIELDS) {
        if (values[key]) {
            app[key] = values[key];
        }
    }
    app.extraScopes = scopeList(values.extraScopes);
    app.skipScopes = scopeList(values.skipScopes);
    return { permissions: appPermissions(app), guideUrl: appGuideUrl(app, providerData) };
}

module.exports = { baseScopesContext, pimScopeContext, scopesPreviewContext, appGuideUrl };
