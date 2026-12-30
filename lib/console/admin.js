'use strict';

// The admin account from the console: a new password, and two-factor authentication switched off.
// Both work next to a running server, which reads the settings on every sign-in.

const crypto = require('crypto');
const pbkdf2 = require('../pbkdf2-phc');
const { setAdminPassword } = require('../admin-password');
const { REDIS_PREFIX } = require('../consts');
const { writeIf } = require('./guarded-write');
const { consoleError } = require('./portable');

const MIN_PASSWORD_LENGTH = 8;

const defaults = deps => ({
    settings: deps.settings || require('../settings'),
    passkeys: deps.passkeys || require('../passkeys'),
    logger: deps.logger || { info() {}, error() {} }
});

/**
 * How signing in to the admin UI is set up
 * @param {Object} [deps] - settings, passkeys (the lib modules by default)
 * @returns {Promise<{passwordSet: boolean, user: string|null, twoFactor: boolean, passkeys: number}>}
 */
async function getAdminStatus(deps = {}) {
    const { settings, passkeys } = defaults(deps);
    const { authData, totpEnabled } = await settings.getMulti('authData', 'totpEnabled');
    const user = (authData && authData.user) || null;
    return {
        passwordSet: !!(authData && authData.password),
        user,
        twoFactor: !!totpEnabled,
        passkeys: await passkeys.countCredentials(user || 'admin')
    };
}

/**
 * Replaces the admin password. Ends every session, removes the passkeys and switches two-factor
 * authentication off, so whoever holds the new password can sign in
 * @param {Object} [opts]
 * @param {string} [opts.password] - Generated when not given
 * @param {Object} [opts.settings]
 * @param {Object} [opts.passkeys]
 * @param {Object} [opts.logger]
 * @returns {Promise<{password: string, passwordHash: string, clearedPasskeys: number}>}
 */
async function resetAdminPassword({ password, ...deps } = {}) {
    password = password || crypto.randomBytes(16).toString('hex');
    if (typeof password !== 'string' || password.length < MIN_PASSWORD_LENGTH) {
        throw consoleError(`Password must be at least ${MIN_PASSWORD_LENGTH} characters`, 'InvalidPassword');
    }
    const { settings, passkeys, logger } = defaults(deps);
    const passwordHash = await pbkdf2.hash(password);
    const { clearedPasskeys } = await setAdminPassword(passwordHash, { settings, passkeys, logger });
    await disableTwoFactor({ settings });
    return { password, passwordHash, clearedPasskeys };
}

/**
 * Switches two-factor authentication off and forgets its seed. The password, the passkeys and the
 * open sessions stay as they are
 * @param {Object} [deps] - settings
 * @returns {Promise<{wasEnabled: boolean}>}
 */
async function disableTwoFactor(deps = {}) {
    const { settings } = defaults({ passkeys: {}, ...deps });
    const wasEnabled = !!(await settings.get('totpEnabled'));
    // one write: a seed without the switch, or the switch without a seed, is a state no page expects
    await settings.setMulti({ totpEnabled: false, totpSeed: false });
    return { wasEnabled };
}

// How often a record that changed in between is read again
const WRITE_ATTEMPTS = 5;

/**
 * Ends every session of the admin UI, however it was opened: password, passkey or single sign-on.
 * A running server compares the stored version with that of the session on every request, so nobody
 * has to tell it. The password, two-factor authentication and the passkeys stay as they are
 * @param {Object} [deps]
 * @param {Object} [deps.redis]
 * @returns {Promise<void>}
 */
async function endAdminSessions({ redis = require('../db').redis } = {}) {
    const settingsKey = `${REDIS_PREFIX}settings`;
    const read = ['HGET', settingsKey, 'authData'];
    for (let attempt = 0; attempt < WRITE_ATTEMPTS; attempt++) {
        const stored = await redis.hget(read[1], read[2]);
        const authData = JSON.parse(stored || 'null');
        // Without an admin password the sessions come from single sign-on and have a version of their own
        const [field, next] = authData ? ['authData', { ...authData, passwordVersion: Date.now() }] : ['adminSessionVersion', Date.now()];
        // A password that is changed at the same moment must not be put back
        if (await writeIf(redis, [{ command: read, equals: stored }], [['HSET', settingsKey, field, JSON.stringify(next)]])) {
            return;
        }
    }
    throw consoleError('The admin account kept changing, try again', 'Changed');
}

module.exports = { MIN_PASSWORD_LENGTH, getAdminStatus, resetAdminPassword, disableTwoFactor, endAdminSessions };
