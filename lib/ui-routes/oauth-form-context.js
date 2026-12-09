'use strict';

const { pimFeatureEnabled } = require('../pim/feature');
const { pimScopeLabels } = require('../pim/scopes');
const { grantKind } = require('../oauth/app-permissions');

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

module.exports = { baseScopesContext, pimScopeContext };
