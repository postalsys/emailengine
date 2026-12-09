'use strict';

/**
 * Which plans the license server offers an instance that has no license, a trial, or an expired trial
 * (the "Get a free developer license" button and the trial-expiry offer on the license page and the
 * missing-license card). Asked only when an admin opens one of those, at most once a day: the answer
 * is cached in Redis, and so is a failure, for an hour. EENGINE_BEACON_DISABLED switches it off, and
 * an unreachable server or an unusable answer offers nothing.
 *
 * Request: POST {licenseServer}/licenses/offers { version, instance }, instance being the service id
 * the license check sends too. Answer: { developer, starter, url }.
 */

const { fetch: fetchCmd } = require('undici');
const packageData = require('../package.json');
const { REDIS_PREFIX } = require('./consts');
const { licenseServerUrl } = require('./external-endpoints');

const CACHE_KEY = `${REDIS_PREFIX}license:offers`;
const CACHE_TTL = 24 * 3600;
const FAILURE_TTL = 3600;
const REQUEST_TIMEOUT = 5000;

const NO_OFFERS = Object.freeze({ developer: false, starter: false, url: null });

/**
 * Whether an instance is offered plans at all: no license, a trial, or a trial that has expired (the
 * license is then gone and details false)
 * @param {Object} licenseInfo - the `license` command's answer
 * @param {boolean} beaconDisabled - EENGINE_BEACON_DISABLED
 * @returns {boolean}
 */
function offersEligible(licenseInfo, beaconDisabled) {
    if (beaconDisabled) {
        return false;
    }
    const details = licenseInfo && licenseInfo.details;
    return !details || !!details.trial;
}

/**
 * The usable part of the license server's answer. The link must lead to the license server itself,
 * so an answer cannot turn the button into a link anywhere else
 * @param {Object} data
 * @param {string} serverUrl - the license server base URL
 * @returns {Object} { developer, starter, url }
 */
function parseOffers(data, serverUrl) {
    if (!data || typeof data !== 'object') {
        return { ...NO_OFFERS };
    }
    let url = null;
    try {
        const parsed = new URL(data.url);
        if (parsed.origin === new URL(serverUrl).origin) {
            url = parsed.href;
        }
    } catch (err) {
        url = null;
    }
    return {
        developer: data.developer === true && !!url,
        starter: data.starter === true && !!url,
        url
    };
}

/**
 * The plans on offer, from the cache or the license server
 * @param {Object} input
 * @param {Object} input.redis
 * @param {string} input.instance - the service id
 * @param {Object} [input.logger]
 * @param {Object} [input.dispatcher] - the HTTP dispatcher (lib/tools.js httpAgent.fetch)
 * @returns {Promise<Object>} { developer, starter, url }; nothing on offer when the server cannot be asked
 */
async function getOffers({ redis, instance, logger, dispatcher }) {
    const cached = await redis.get(CACHE_KEY);
    if (cached) {
        try {
            return Object.assign({ ...NO_OFFERS }, JSON.parse(cached));
        } catch (err) {
            // unreadable, ask again
        }
    }

    const serverUrl = licenseServerUrl();
    let offers;
    let ttl = CACHE_TTL;
    try {
        const res = await fetchCmd(`${serverUrl}/licenses/offers`, {
            method: 'post',
            headers: {
                'User-Agent': `${packageData.name}/${packageData.version} (+${packageData.homepage})`,
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ version: packageData.version, instance: instance || '' }),
            signal: AbortSignal.timeout(REQUEST_TIMEOUT),
            dispatcher
        });
        if (!res.ok) {
            throw new Error(`Unexpected response ${res.status}`);
        }
        offers = parseOffers(await res.json(), serverUrl);
    } catch (err) {
        if (logger) {
            logger.debug({ msg: 'Could not ask the license server for offers', err });
        }
        offers = { ...NO_OFFERS };
        ttl = FAILURE_TTL;
    }

    await redis.set(CACHE_KEY, JSON.stringify(offers), 'EX', ttl);
    return offers;
}

module.exports = { offersEligible, parseOffers, getOffers, NO_OFFERS, CACHE_KEY, CACHE_TTL, FAILURE_TTL };
