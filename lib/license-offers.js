'use strict';

/**
 * Which plans an instance with no license, a trial, or an expired trial is offered (the "Get a free
 * developer license" button and the trial-expiry offer on the license page and the missing-license
 * card). The Developer plan and the Starter tier are offered to every such instance: nothing is asked
 * from the license server, which decides when the key is requested from it. The link leads to the
 * Developer plan page of the license server with this instance's service id, so the key it hands out
 * is bound to this server.
 */

const { licenseServerUrl } = require('./external-endpoints');

const NO_OFFERS = Object.freeze({ developer: false, starter: false, url: null });

/**
 * Whether an instance is offered plans at all: no license, a trial, or a trial that has expired (the
 * license is then gone and details false)
 * @param {Object} licenseInfo - the `license` command's answer
 * @returns {boolean}
 */
function offersEligible(licenseInfo) {
    const details = licenseInfo && licenseInfo.details;
    return !details || !!details.trial;
}

/**
 * The Developer plan page of the license server, for this instance
 * @param {string} [instance] - the service id
 * @returns {string}
 */
function developerPlanUrl(instance) {
    const url = new URL(`${licenseServerUrl()}/developer`);
    if (instance) {
        url.searchParams.set('instance', instance);
    }
    return url.href;
}

/**
 * The plans on offer
 * @param {Object} input
 * @param {string} [input.instance] - the service id
 * @returns {Promise<Object>} { developer, starter, url }
 */
async function getOffers({ instance } = {}) {
    return { developer: true, starter: true, url: developerPlanUrl(instance) };
}

module.exports = { offersEligible, developerPlanUrl, getOffers, NO_OFFERS };
