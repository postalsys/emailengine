'use strict';

// The registered license as it can be read without the server, which otherwise answers for it. The
// server keeps the license it started with: a key imported here is picked up at the next start.

const { checkLicense } = require('../tools');
const { parseSuspension, subscriptionView } = require('../license-subscription');
const { REDIS_PREFIX } = require('../consts');

/**
 * The state of the registered license
 * @param {Object} opts
 * @param {Object} opts.redis
 * @returns {Promise<{status: string, details: Object|null, subscription: Object|null, error: string|null}>}
 *   `status` is 'none', 'active', 'expired', 'suspended' or 'invalid'. `details` holds what the key
 *   says (licensedTo, key, created, expires, trial, lt, tier, limits). `subscription` is
 *   { status: 'overdue'|'suspended', until, days, ... } when a payment is due
 */
async function getLicense({ redis }) {
    const [license, subexp, subsusp] = await redis.hmget(`${REDIS_PREFIX}settings`, 'license', 'subexp', 'subsusp');
    if (!license) {
        return { status: 'none', details: null, subscription: null, error: null };
    }
    let details;
    try {
        details = await checkLicense(license);
    } catch (err) {
        return { status: err.code === 'ELicenseExpired' ? 'expired' : 'invalid', details: null, subscription: null, error: err.message };
    }
    const subscription = subscriptionView({ subexp, suspension: parseSuspension(subsusp), now: Date.now() });
    const expired = details.expires && new Date(details.expires) < new Date();
    const suspended = subscription && subscription.status === 'suspended';
    return { status: expired ? 'expired' : suspended ? 'suspended' : 'active', details, subscription, error: null };
}

/**
 * Registers a license key
 * @param {Object} opts
 * @param {string} opts.license - The license file, or its encoded form (`emailengine license export`)
 * @returns {Promise<boolean>}
 */
const importLicense = async ({ license }) => await require('../settings').importLicense(license, checkLicense);

/**
 * The registered license key in its encoded form
 * @returns {Promise<string|null>}
 */
const exportLicense = async () => (await require('../settings').exportLicense()) || null;

/**
 * Removes the registered license key
 * @returns {Promise<boolean>}
 */
const removeLicense = async () => await require('../settings').removeLicense();

module.exports = { getLicense, importLicense, exportLicense, removeLicense };
