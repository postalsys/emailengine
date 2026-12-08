'use strict';

const { pimFeatureEnabled } = require('../pim/feature');
const { ACCESS_LABELS, accessOf } = require('../pim/scopes');

/**
 * Render-context booleans for the OAuth2 app form's base scope radios and the sections they reveal,
 * shared by the create, edit and app pages and their validation re-renders. A missing scope is an
 * app stored before base scopes existed, which used IMAP and SMTP.
 *
 * @param {string} [baseScopes] - 'imap', 'api' or 'pubsub'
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
 * The calendar and contacts access an app asks for, as the app page lists it
 * @param {Object} app - the stored OAuth2 application
 * @returns {{calendar: string, contacts: string}}
 */
function pimAccessLabels(app) {
    return {
        calendar: ACCESS_LABELS[accessOf(app, 'calendar')],
        contacts: ACCESS_LABELS[accessOf(app, 'contacts')],
        tasks: ACCESS_LABELS[accessOf(app, 'tasks')]
    };
}

module.exports = { baseScopesContext, pimAccessLabels };
