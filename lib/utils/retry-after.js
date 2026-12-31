'use strict';

/**
 * Tells the client of a throttled or unavailable account how long to wait, when the error behind
 * the answer says so. Dependency-free, lib/account/account-state.js needs it without the settings
 * and the Redis connections the route helpers load
 * @param {Object} error - The Boom error about to be thrown, changed in place
 * @param {Error} err - The original failure, its `retryAfter` is in seconds
 */
function setRetryAfter(error, err) {
    if ([429, 503].includes(error.output.statusCode) && err.retryAfter > 0) {
        error.output.headers['Retry-After'] = Math.ceil(err.retryAfter);
    }
}

module.exports = { setRetryAfter };
