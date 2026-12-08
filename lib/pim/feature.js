'use strict';

const config = require('@zone-eu/wild-config');
const { hasEnvValue, readEnvValue } = require('../read-env-value');
const { getBoolean } = require('../get-boolean');

// Registration switch for calendar, contacts and tasks support, on by default. Switched off, the
// routes, the account and OAuth2 application fields, the admin pages, the webhook events and the
// MCP tools of the feature do not exist on the instance. Set with
// EENGINE_CALENDAR_CONTACTS_ENABLED, --calendarContacts.enabled or [calendarContacts] enabled.
const pimFeatureEnabled = hasEnvValue('EENGINE_CALENDAR_CONTACTS_ENABLED')
    ? getBoolean(readEnvValue('EENGINE_CALENDAR_CONTACTS_ENABLED'))
    : getBoolean(config.calendarContacts && typeof config.calendarContacts.enabled !== 'undefined' ? config.calendarContacts.enabled : true);

module.exports = { pimFeatureEnabled };
