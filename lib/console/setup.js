'use strict';

// Prepares an EmailEngine before its first start: what an operator otherwise has to do quickly after it,
// while the admin interface is open to everybody and no license keeps the accounts syncing. The server
// fills in only settings that have no value yet, so what is written here stays.

const config = require('@zone-eu/wild-config');
const Joi = require('joi');
const { REDIS_PREFIX } = require('../consts');
const { readEnvValue } = require('../read-env-value');
const { consoleError } = require('./portable');
const { isServerRunning } = require('./status');
const { getAdminStatus, resetAdminPassword } = require('./admin');
const { getLicense, importLicense } = require('./license');
const { issueToken } = require('./tokens');

// What the setup asks for and stores as it is
const SETTING_KEYS = ['serviceUrl', 'locale', 'timezone', 'webhooks', 'webhookEvents'];
const TOKEN_DESCRIPTION = 'First access token';

// What the configuration writes at every start, or at the first one, which makes another value here
// pointless. A second trial license would even stop the server from starting
const PREPARED = {
    password: () => readEnvValue('EENGINE_PREPARED_PASSWORD') || config.preparedPassword,
    license: () => readEnvValue('EENGINE_PREPARED_LICENSE') || config.preparedLicense
};

const fixedAnswers = () => Object.keys(PREPARED).filter(name => PREPARED[name]());

function fixedSettings() {
    try {
        const prepared = JSON.parse(readEnvValue('EENGINE_SETTINGS') || config.settings || '{}');
        return Object.fromEntries(Object.entries(prepared).filter(([key]) => SETTING_KEYS.includes(key)));
    } catch (err) {
        // The server refuses to start with it and says why
        return {};
    }
}

/**
 * What is prepared so far
 * @param {Object} opts
 * @param {Object} opts.redis
 * @returns {Promise<{started: boolean, values: Object, fixed: string[], passwordSet: boolean, license: Object}>}
 *   `values` are those of the settings, `fixed` the names of what the configuration of this process
 *   decides: settings, `password` and `license`
 */
async function getSetup({ redis }) {
    const [starts, stored, admin, license] = await Promise.all([
        redis.hget(`${REDIS_PREFIX}settings`, 'run'),
        require('../settings').getMulti(...SETTING_KEYS),
        getAdminStatus(),
        getLicense({ redis })
    ]);
    const fixed = fixedSettings();
    return { started: !!starts, values: { ...stored, ...fixed }, fixed: [...Object.keys(fixed), ...fixedAnswers()], passwordSet: admin.passwordSet, license };
}

const present = values => Object.fromEntries(Object.entries(values).filter(([, value]) => value !== undefined && value !== null && value !== ''));

/**
 * Checks settings by the rules of the settings API
 * @param {Object} values - Any of serviceUrl, locale, timezone, webhooks, webhookEvents
 * @returns {Object} The values as they are stored, without the empty ones
 * @throws {Error} `InvalidSetting`, with the name of the setting in `key`
 */
function checkSettings(values) {
    const { settingsSchema } = require('../schemas');
    const schema = Joi.object(Object.fromEntries(SETTING_KEYS.map(key => [key, settingsSchema[key]])));
    const { error, value } = schema.validate(present(values));
    if (error) {
        const [key] = error.details[0].path;
        throw Object.assign(consoleError(error.details[0].message.replace(/"/g, ''), 'InvalidSetting'), { key });
    }
    if (value.timezone && !isTimezone(value.timezone)) {
        throw Object.assign(consoleError(`Unknown time zone: ${value.timezone}`, 'InvalidSetting'), { key: 'timezone' });
    }
    if (value.serviceUrl) {
        value.serviceUrl = new URL(value.serviceUrl).origin;
    }
    return value;
}

function isTimezone(timeZone) {
    try {
        return !!new Intl.DateTimeFormat('en', { timeZone });
    } catch (err) {
        return false;
    }
}

/** What a license key says, without registering it */
async function readLicense(license) {
    const details = await require('../tools').checkLicense(license);
    if (details.expires && new Date(details.expires) < new Date()) {
        throw consoleError('This license key has expired', 'LicenseExpired');
    }
    return details;
}

async function assertNotStarted(redis) {
    if ((await redis.hget(`${REDIS_PREFIX}settings`, 'run')) || (await isServerRunning({ redis }))) {
        throw consoleError('This EmailEngine has been started already. Change its settings in the admin interface', 'AlreadyStarted');
    }
}

/** The answers that can not be given, because the configuration decides them */
function assertNotFixed({ settings, password, license, trial }) {
    const fixed = [...Object.keys(fixedSettings()), ...fixedAnswers()];
    const given = { ...present(settings), ...present({ password, license: license || trial || undefined }) };
    const name = Object.keys(given).find(key => fixed.includes(key));
    if (name) {
        throw consoleError(`The configuration of this server sets "${name}" itself`, 'FixedSetting');
    }
}

/** Stores the settings, and removes those that are given empty */
async function writeSettings(wanted, values) {
    const settings = require('../settings');
    const cleared = SETTING_KEYS.filter(key => key in wanted && wanted[key] !== undefined && !(key in values));
    if (cleared.includes('webhooks')) {
        cleared.push('webhookEvents', 'webhooksEnabled');
    }
    if (cleared.length) {
        await settings.clear(...new Set(cleared));
    }
    if (Object.keys(values).length) {
        await settings.setMulti(values);
    }
}

/**
 * Writes the setup. What can be refused comes first: the values are checked and the license is
 * registered before anything else is stored
 * @param {Object} opts
 * @param {Object} opts.redis
 * @param {Object} [opts.settings] - See checkSettings(). An empty value removes what is stored
 * @param {string|boolean} [opts.password] - The admin password, or true for a random one
 * @param {string} [opts.license] - A license key
 * @param {boolean} [opts.trial] - Requests a trial license instead
 * @param {boolean} [opts.token] - Creates an access token for the API
 * @param {Object} [opts.deps] - requestTrial, readLicense and importLicense, replacements for tests
 * @returns {Promise<{settings: Object, password: string|null, license: Object|null, token: string|null}>}
 *   `password` is the random one, and `token` the new token. Neither can be read again
 * @throws {Error} `AlreadyStarted` when a server has used the database. An error after a random
 *   password was stored has it in `password`
 */
async function applySetup({ redis, settings: wanted = {}, password, license, trial, token, deps = {} }) {
    const {
        requestTrial,
        readLicense: read,
        importLicense: register
    } = {
        requestTrial: opts => require('../license-trial').requestTrial(opts),
        readLicense,
        importLicense,
        ...deps
    };
    await assertNotStarted(redis);
    assertNotFixed({ settings: wanted, password, license, trial });
    const values = checkSettings(wanted);
    if (values.webhooks) {
        values.webhooksEnabled = true;
        values.webhookEvents = values.webhookEvents || ['*'];
    } else {
        delete values.webhookEvents;
    }

    const key = trial ? await requestTrial({ serviceUrl: values.serviceUrl }) : license;
    const details = key ? await read(key) : null;
    // The request can take a while, and a server can have started meanwhile
    await assertNotStarted(redis);
    if (key && !(await register({ license: key }))) {
        throw consoleError('The license key was not accepted', 'LicenseRefused');
    }
    const random = password === true ? (await resetAdminPassword()).password : null;
    try {
        if (password && !random) {
            await resetAdminPassword({ password });
        }
        await writeSettings(wanted, values);
        const created = token ? (await issueToken({ redis, description: TOKEN_DESCRIPTION, scopes: ['api'] })).token : null;
        return { settings: values, password: random, license: details, token: created };
    } catch (err) {
        throw Object.assign(err, random ? { password: random } : {});
    }
}

module.exports = { getSetup, checkSettings, readLicense, applySetup };
