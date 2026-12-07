'use strict';

const config = require('@zone-eu/wild-config');
const { hasEnvValue, readEnvValue } = require('../read-env-value');
const { getBoolean } = require('../get-boolean');

// Registration switch for calendar and contacts support. While it is off the routes, the account
// and OAuth2 application fields, the admin pages, the webhook events and the MCP tools of the
// feature do not exist on the instance, so work on it can land before it is finished without
// showing up anywhere. Set with EENGINE_CALENDAR_CONTACTS_ENABLED, --calendarContacts.enabled or
// [calendarContacts] enabled.
const pimFeatureEnabled = hasEnvValue('EENGINE_CALENDAR_CONTACTS_ENABLED')
    ? getBoolean(readEnvValue('EENGINE_CALENDAR_CONTACTS_ENABLED'))
    : getBoolean(config.calendarContacts ? config.calendarContacts.enabled : false);

module.exports = { pimFeatureEnabled };
