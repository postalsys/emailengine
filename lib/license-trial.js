'use strict';

// Asks the license server for a 14-day trial, for the admin UI's license page and for the setup in the
// console (lib/console/setup.js). Registering the key is up to the caller.

const os = require('os');
const packageData = require('../package.json');
const { fetch: fetchCmd } = require('undici');
const { httpAgent } = require('./tools');
const { licenseServerUrl } = require('./external-endpoints');

/**
 * @param {Object} [opts]
 * @param {string} [opts.serviceUrl] - The address of this instance, when it is known
 * @returns {Promise<string>} The license file
 */
async function requestTrial({ serviceUrl } = {}) {
    const res = await fetchCmd(`${licenseServerUrl()}/licenses/trial`, {
        method: 'post',
        body: JSON.stringify({
            version: packageData.version,
            app: '@postalsys/emailengine-app',
            hostname: os.hostname() || 'localhost',
            url: serviceUrl || ''
        }),
        headers: {
            'Content-Type': 'application/json',
            'User-Agent': `${packageData.name}/${packageData.version} (+${packageData.homepage})`
        },
        dispatcher: httpAgent.retry
    });

    if (!res.ok) {
        const err = new Error(res.statusText || `Invalid response: ${res.status}`);
        err.statusCode = res.status;
        err.response = await res.json().catch(() => undefined);
        throw err;
    }

    const { content } = await res.json();
    return `-----BEGIN LICENSE-----
${Buffer.from(content, 'base64url').toString('base64')}
-----END LICENSE-----`;
}

module.exports = { requestTrial };
