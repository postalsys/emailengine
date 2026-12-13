'use strict';

// The "Supported account types" choices of an Outlook (delegated) app, as the form names them
const OUTLOOK_ACCOUNT_TYPES = {
    common: 'Work, school and personal Microsoft accounts',
    organizations: 'Work and school accounts from any organization',
    consumers: 'Personal Microsoft accounts only'
};

/**
 * Who may sign in to a Microsoft app, for its page: the account types of a delegated app and the
 * directory of a single-tenant one. The stored authority is one of the account type keys, or the
 * tenant ID itself (always so for application access).
 * @param {Object} app - the stored app
 * @returns {Object} accountTypes and tenant, each when it applies
 */
function microsoftAuthorityContext(app) {
    if (app.provider === 'outlookService') {
        return { tenant: app.authority || null };
    }
    if (app.provider !== 'outlook' || !app.authority) {
        return {};
    }
    if (OUTLOOK_ACCOUNT_TYPES[app.authority]) {
        return { accountTypes: OUTLOOK_ACCOUNT_TYPES[app.authority] };
    }
    return { accountTypes: 'Work and school accounts from one organization', tenant: app.authority };
}

module.exports = { microsoftAuthorityContext, OUTLOOK_ACCOUNT_TYPES };
