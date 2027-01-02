'use strict';

// Asks the license server for a 14-day trial: for the admin UI's license page, for the API and for the
// setup in the console (lib/console/setup.js), which registers the key itself.

const os = require('os');
const packageData = require('../package.json');
const { fetch: fetchCmd } = require('undici');
const { httpAgent } = require('./tools');
const { licenseServerUrl } = require('./external-endpoints');

const trialError = (message, code, statusCode, cause) => Object.assign(new Error(message, { cause }), { code, statusCode });

/**
 * @param {Object} opts
 * @param {string} opts.serviceUrl - The address of this instance. The license server issues no trial
 *   without one
 * @returns {Promise<string>} The license file
 * @throws {Error} `MissingServiceURLSetup`, `LicenseServerUnavailable`, or `TrialRefused` with the
 *   reason the license server gave
 */
async function requestTrial({ serviceUrl } = {}) {
    if (!serviceUrl) {
        throw trialError('A trial license is issued for the address of this server: set the Service URL first', 'MissingServiceURLSetup', 409);
    }

    let res;
    try {
        res = await fetchCmd(`${licenseServerUrl()}/licenses/trial`, {
            method: 'post',
            body: JSON.stringify({
                version: packageData.version,
                app: '@postalsys/emailengine-app',
                hostname: os.hostname() || 'localhost',
                url: serviceUrl
            }),
            headers: {
                'Content-Type': 'application/json',
                'User-Agent': `${packageData.name}/${packageData.version} (+${packageData.homepage})`
            },
            dispatcher: httpAgent.retry
        });
    } catch (err) {
        throw trialError(`Could not reach the license server at ${licenseServerUrl()} to request a trial`, 'LicenseServerUnavailable', 503, err);
    }

    const answer = await res.json().catch(() => null);
    if (res.status >= 500 || (res.ok && !(answer && answer.content))) {
        throw trialError(`The license server could not issue a trial (HTTP ${res.status}). Try again later`, 'LicenseServerUnavailable', 503);
    }
    if (!res.ok) {
        throw trialError((answer && answer.error) || `The license server refused the trial (HTTP ${res.status})`, 'TrialRefused', 403);
    }

    return `-----BEGIN LICENSE-----
${Buffer.from(answer.content, 'base64url').toString('base64')}
-----END LICENSE-----`;
}

/**
 * Requests a trial and registers it with the running server
 * @param {Object} opts
 * @param {Function} opts.call - Sends a command to the main thread
 * @param {string} opts.serviceUrl
 * @param {number} [opts.timeout] - Of the command
 * @returns {Promise<Object>} The answer of the `license` command
 */
async function activateTrial({ call, serviceUrl, timeout }) {
    const license = await requestTrial({ serviceUrl });
    const licenseInfo = await call({ cmd: 'updateLicense', license, timeout });
    if (!licenseInfo || !licenseInfo.active) {
        throw trialError('The trial license was issued, but could not be activated', 'TrialActivationFailed', 500);
    }
    return licenseInfo;
}

module.exports = { requestTrial, activateTrial };
