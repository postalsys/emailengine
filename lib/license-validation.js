'use strict';

/**
 * The call to the license server's validation endpoint, shared by the subscription check (which
 * acts on the answer, lib/license-subscription.js decide()) and the daily check-in of a trial
 * license (which never does).
 */

const { fetch: fetchCmd } = require('undici');
const packageData = require('../package.json');
const { licenseServerUrl } = require('./external-endpoints');
const { attachBeacon, persistBeaconMarkers } = require('./license-beacon');
const { beaconAllowed } = require('./license-subscription');

/**
 * Posts the registered license with the usage report when it is allowed (beaconAllowed: always under
 * a license that requires it, otherwise unless EENGINE_BEACON_DISABLED is set). The instance is the
 * service id; postalsys.com ties Developer and Starter keys to it
 * @param {Object} ctx
 * @param {Object} ctx.details - the license (checkLicense() output)
 * @param {string|Promise<string>} ctx.instance - the service id
 * @param {Object} ctx.redis
 * @param {Object} ctx.logger
 * @param {boolean} ctx.beaconDisabled
 * @param {Object} [ctx.dispatcher]
 * @param {number} ctx.now
 * @returns {Promise<{res: Object, data: Object, body: Object}>} throws when the server cannot be reached
 */
async function postLicenseValidation({ details, instance, redis, logger, beaconDisabled, dispatcher, now }) {
    let body = {
        key: details.key,
        version: packageData.version,
        app: '@postalsys/emailengine-app',
        instance: (await instance) || ''
    };

    // Best-effort feature beacon: enrich the existing call with a compact, anonymized
    // feature snapshot. Time-boxed and fully isolated (attachBeacon never throws) so it
    // can never block, delay, or alter license validation. The full snapshot is only sent
    // when its digest changes or once every 30 days; otherwise just the digest rides along.
    if (beaconAllowed(details, beaconDisabled)) {
        await attachBeacon(body, { redis, logger, now });
    }

    let res = await fetchCmd(`${licenseServerUrl()}/licenses/validate`, {
        method: 'post',
        headers: {
            'User-Agent': `${packageData.name}/${packageData.version} (+${packageData.homepage})`,
            'Content-Type': 'application/json'
        },
        body: JSON.stringify(body),
        dispatcher
    });

    let data = await res.json();
    return { res, data: data || {}, body };
}

/**
 * The daily check-in of a trial license: the usage report reaches the license server, and the answer
 * is never applied, so it cannot end, suspend or shorten the trial
 * @param {Object} ctx - as postLicenseValidation()
 * @returns {Promise<string>} 'checkin', or 'unreachable'
 */
async function trialLicenseCheckIn(ctx) {
    try {
        let { res, data, body } = await postLicenseValidation(ctx);
        if (res.ok && body.fh) {
            await persistBeaconMarkers({ redis: ctx.redis, logger: ctx.logger, body, now: ctx.now, needFull: data.needFull });
        }
        return 'checkin';
    } catch (err) {
        ctx.logger.debug({ msg: 'Trial license check-in failed', err });
        return 'unreachable';
    }
}

module.exports = { postLicenseValidation, trialLicenseCheckIn };
