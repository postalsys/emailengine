'use strict';

// The calendar and contacts fields of an account: the two sync switches and the CalDAV/CardDAV
// settings of an IMAP account. Only part of the account schemas while the feature switch is on.

const Joi = require('joi');
const { pimFeatureEnabled } = require('./feature');
const { ACCESS_LEVELS } = require('./scopes');

const davAuthSchema = Joi.object({
    user: Joi.string().trim().max(256).required().example('user@example.com').description('Username for the CalDAV and CardDAV servers'),
    pass: Joi.string().max(1024).allow('').example('app-password').description('Password, often an app password. Never returned')
})
    .description('Login for the CalDAV and CardDAV servers, when it differs from the IMAP login')
    .label('DavAuth');

const davSchema = Joi.object({
    caldavUrl: Joi.string()
        .uri({ scheme: ['https', 'http'] })
        .max(2048)
        .allow(null, '')
        .example('https://caldav.example.com/')
        .description('CalDAV server or context URL. Discovered from the email domain when not set'),
    carddavUrl: Joi.string()
        .uri({ scheme: ['https', 'http'] })
        .max(2048)
        .allow(null, '')
        .example('https://carddav.example.com/')
        .description('CardDAV server or context URL. Discovered from the email domain when not set'),
    auth: davAuthSchema.allow(null),
    disabled: Joi.boolean().example(false).description('Set to true to keep the account from using CalDAV and CardDAV at all')
})
    .allow(null)
    .description('CalDAV and CardDAV settings of an IMAP account. When no login is given the IMAP login is tried')
    .label('DavSettings');

// Calendar and contacts access of an OAuth2 application: which scopes it asks for on top of mail
const pimAccessSchema = feature =>
    Joi.string()
        .valid(...ACCESS_LEVELS)
        .example('write')
        .description(`${feature} access the application asks for: none, read (read-only scopes) or write`)
        .label(`App${feature}Access`);

const pimAppFields = pimFeatureEnabled ? { calendarAccess: pimAccessSchema('Calendar'), contactsAccess: pimAccessSchema('Contacts') } : {};

const pimAccountFields = pimFeatureEnabled
    ? {
          calendarSync: Joi.boolean().example(true).description('Sync calendars and send calendar webhooks for this account'),
          contactSync: Joi.boolean().example(true).description('Sync contacts and send contact webhooks for this account'),
          dav: davSchema
      }
    : {};

/**
 * The fields as the account API returns them: switches default to false, the DAV password is masked
 * @param {Object} accountData
 * @param {string} masked - the mask string
 * @returns {Object}
 */
function pimAccountInfo(accountData, masked) {
    if (!pimFeatureEnabled) {
        return {};
    }
    const out = { calendarSync: !!accountData.calendarSync, contactSync: !!accountData.contactSync };
    if (accountData.dav) {
        out.dav = Object.assign({}, accountData.dav);
        if (out.dav.auth) {
            out.dav.auth = Object.assign({}, out.dav.auth, out.dav.auth.pass ? { pass: masked } : {});
        }
    }
    return out;
}

// The account fields the MCP account tools leave out: the DAV settings carry a password. Empty
// while the feature is off, since an omitted name that is not an argument fails the registry
const pimAccountMcpOmit = pimFeatureEnabled ? ['dav'] : [];

module.exports = {
    pimAppFields,
    pimAccountFields,
    pimAccountInfo,
    pimAccountMcpOmit
};
