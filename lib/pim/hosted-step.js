'use strict';

// The calendar and contacts step of the hosted setup form's IMAP path. When new accounts sync
// calendars or contacts by default (calendarSyncDefault, contactSyncDefault), the account's
// CalDAV server is asked to accept the IMAP login before the account is created. A refusal is
// usually a provider that wants an app password for calendars and contacts (iCloud, Fastmail,
// Yahoo, GMX with two-factor sign-in): the form then asks for one, or lets the visitor skip
// calendars and contacts, instead of the account failing its first sync where nobody sees it.

const Joi = require('joi');
const { pimFeatureEnabled } = require('./feature');
const { checkDavLogin } = require('./dav-check');

// The fields the step adds to the hosted form's server submission
const pimHostedFields = pimFeatureEnabled
    ? {
          dav_pass: Joi.string().max(1024).empty(''),
          dav_skip: Joi.boolean().truthy('true')
      }
    : {};

/**
 * Runs the step for a hosted IMAP submission
 * @param {Object} opts
 * @param {Object} opts.payload - the validated submission
 * @param {Object} opts.accountData - the account about to be created, changed in place
 * @param {Object} opts.settings - lib/settings.js
 * @param {Object} [opts.logger]
 * @param {Function} opts.countProbe - awaited right before the check connects anywhere; throws when
 *   the setup link has used up its outbound probes
 * @param {Function} [opts.check] - checkDavLogin(), replaceable in tests
 * @returns {Promise<Object|null>} null to go on and create the account, or what the app password
 *   page shows: `{ wrongAppPassword }`
 */
async function hostedDavStep({ payload, accountData, settings, logger, countProbe, check = checkDavLogin }) {
    if (!pimFeatureEnabled || !accountData.imap || accountData.imap.disabled) {
        return null;
    }
    const defaults = await settings.getMulti('calendarSyncDefault', 'contactSyncDefault', 'taskSyncDefault');
    if (!defaults.calendarSyncDefault && !defaults.contactSyncDefault && !defaults.taskSyncDefault) {
        return null;
    }
    if (payload.dav_skip) {
        // created without calendar, contacts and tasks sync; it can be switched on later
        Object.assign(accountData, { calendarSync: false, contactSync: false, taskSync: false });
        return null;
    }
    // the defaults are settled here, so creating the account does not read them again
    Object.assign(accountData, {
        calendarSync: !!defaults.calendarSyncDefault,
        contactSync: !!defaults.contactSyncDefault,
        taskSync: !!defaults.taskSyncDefault
    });
    const user = accountData.imap.auth.user;
    // a refusal leaves the setup link unspent, so the check draws on the link's probe cap
    await countProbe();
    const result = await check({
        email: accountData.email,
        // the server of a feature that syncs: CardDAV when only contacts do (tasks live on CalDAV)
        service: defaults.calendarSyncDefault || defaults.taskSyncDefault ? 'caldav' : 'carddav',
        user,
        pass: payload.dav_pass || accountData.imap.auth.pass,
        logger
    });
    if (result !== 'refused') {
        if (result === 'ok' && payload.dav_pass) {
            accountData.dav = { auth: { user, pass: payload.dav_pass } };
        }
        // a server that did not answer at all is discovered again when the account first syncs
        return null;
    }
    return { wrongAppPassword: !!payload.dav_pass };
}

module.exports = { hostedDavStep, pimHostedFields };
