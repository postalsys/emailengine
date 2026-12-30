'use strict';

// The pending OAuth2 setup behind the state of an authorization request. A setup lives for one form
// lifetime from the moment the link was opened, and handing the user back to the provider for
// another try does not extend it: the record of a used link expires, so a setup that could be renewed
// for ever would outlive the only thing that refuses it.

const { REDIS_PREFIX } = require('./consts');

/**
 * Reads and deletes a pending setup in one transaction, so it can be completed only once
 * @param {Object} redis
 * @param {string} state - the validated state parameter
 * @returns {Promise<{accountData: string|null, deadline: number}>} The stored JSON, and when the setup
 *   would have expired
 */
async function claimPendingSetup(redis, state) {
    const key = `${REDIS_PREFIX}${state}`;
    const [[, accountData], [, ttl]] = await redis.multi().get(key).pttl(key).del(key).exec();
    return { accountData, deadline: Date.now() + Math.max(ttl, 0) };
}

/**
 * Stores a setup that continues a claimed one, for the time the claimed one had left
 * @param {Object} redis
 * @param {string} state
 * @param {Object} accountData
 * @param {number} deadline - from claimPendingSetup()
 * @returns {Promise<boolean>} false when no time is left
 */
async function storeRetrySetup(redis, state, accountData, deadline) {
    const timeLeft = deadline - Date.now();
    if (!(timeLeft > 0)) {
        return false;
    }
    await redis.set(`${REDIS_PREFIX}${state}`, JSON.stringify(accountData), 'PX', timeLeft);
    return true;
}

module.exports = { claimPendingSetup, storeRetrySetup };
