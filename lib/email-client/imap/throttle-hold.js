'use strict';

// How long an account stays away from a mail server that throttled it.
//
// Gmail over IMAP answers an account past its command or bandwidth limit with `* BYE [OVERQUOTA]
// Account exceeded command or bandwidth limits.` in the middle of a session, and refuses the login
// with the same text when the account keeps asking. The limit belongs to the account and not to a
// connection, and every new login or command counts towards it, so one hold covers the primary
// connection, the command connection, the subconnections and the API requests. The lengths come
// from one recorded case (2026-12-31): refused logins cleared 1 to 5 minutes after the last one,
// while reconnecting within 30 seconds kept the account throttled for 38 minutes.

const { ReconnectBackoff } = require('../reconnect-backoff');
const { MAX_BACKOFF_DELAY, STABLE_CONNECTION_TIME, THROTTLED_UNTIL_FIELD } = require('../../consts');

const HOLD_BASE_DELAY = 2 * 60 * 1000;
// Keeps accounts throttled at the same moment from logging in at the same moment
const HOLD_JITTER = 10 * 1000;

class ThrottleHold {
    constructor() {
        this.backoff = new ReconnectBackoff({ baseDelay: HOLD_BASE_DELAY, maxDelay: MAX_BACKOFF_DELAY, factor: 2, jitter: HOLD_JITTER });
        this.until = 0;
    }

    /**
     * Starts a hold, longer than the previous one unless the account was served for a while since.
     * One incident is reported by every connection it closes, so a running hold is left as it is
     * @param {number} [now] - Epoch ms
     * @returns {boolean} True when a hold was started, false when one was running
     */
    start(now = Date.now()) {
        if (this.remaining(now)) {
            return false;
        }
        if (now - this.until >= STABLE_CONNECTION_TIME) {
            this.backoff.reset();
        }
        this.until = now + this.backoff.nextDelay();
        return true;
    }

    /**
     * Goes on with a hold that started before this client existed, in a worker that was restarted
     * @param {number} remaining - Milliseconds left of it
     */
    resume(remaining) {
        if (remaining > this.remaining()) {
            this.until = Date.now() + remaining;
            // it was the first at least, so that the next one is longer
            this.backoff.attempts = Math.max(this.backoff.attempts, 1);
        }
    }

    /**
     * @param {number} [now] - Epoch ms
     * @returns {number} Milliseconds left of the hold, 0 when none is running
     */
    remaining(now = Date.now()) {
        return Math.max(0, this.until - now);
    }

    /**
     * Ends the hold early, for a reconnect somebody asked for. The next hold still grows: a server
     * that throttles that login as well has not let go of the account
     * @param {number} [now] - Epoch ms
     */
    release(now = Date.now()) {
        this.until = Math.min(this.until, now);
    }
}

/**
 * The answer to a request for an account that is being held
 * @param {number} remaining - Milliseconds left of the hold
 * @returns {Error} A 429 with the wait in seconds as `retryAfter`
 */
function accountThrottledError(remaining) {
    const err = new Error('The mail server has throttled the requested account, try again later');
    // the code ImapFlow gives a throttled command
    err.code = 'ETHROTTLE';
    err.statusCode = 429;
    err.retryAfter = Math.max(1, Math.ceil(remaining / 1000));
    return err;
}

/**
 * Milliseconds left of a stored hold
 * @param {string} [throttledUntil] - The value of THROTTLED_UNTIL_FIELD
 * @returns {number} 0 when there is none, or it has passed
 */
function remainingUntil(throttledUntil) {
    return Math.max(0, new Date(throttledUntil || 0).getTime() - Date.now()) || 0;
}

/**
 * Why a login outside the IMAP worker (the IMAP proxy) must wait for the hold of the account
 * @param {Object} redis
 * @param {string} accountKey - Key of the account hash
 * @returns {Promise<Error|null>} The refusal, null when the account is not held
 */
async function throttleRefusal(redis, accountKey) {
    const remaining = remainingUntil(await redis.hget(accountKey, THROTTLED_UNTIL_FIELD));
    return remaining ? accountThrottledError(remaining) : null;
}

module.exports = { ThrottleHold, accountThrottledError, remainingUntil, throttleRefusal, HOLD_BASE_DELAY, HOLD_JITTER };
