'use strict';

// A delivery penalty per account, for the submit queue. The queue is shared by every account and
// runs one delivery at a time by default, so an account whose SMTP server holds each delivery until
// the deadline used to hold the whole queue: a few such messages delayed every other account's mail
// by the full deadline each. An account whose delivery ran into the deadline is penalised: for a
// while its next messages are moved back to the delayed set instead of being attempted, with their
// attempt count unchanged, and the queue spends its time on accounts whose servers answer. A delivery
// that merely held the queue for long is penalised too, whatever its server answered in the end.

const { duration } = require('./duration-overrides');
const { REDIS_PREFIX } = require('./consts');
const { setPenalty } = require('./queue-job-actions');

// How long an account is penalised after a delivery ran into the deadline
const SUBMIT_PENALTY_MS = duration('submitPenalty');

/**
 * @param {string} account - Account id
 * @returns {string} The Redis key of the account's penalty
 */
function submitPenaltyKey(account) {
    return `${REDIS_PREFIX}submit:penalty:${account}`;
}

// A submission that held the queue at least this long delays the account's next ones
const SLOW_SUBMIT_MS = 30 * 1000;

/**
 * Penalises an account by the time its submission held the queue. The account's servers choose how
 * long that is and what they answer in the end, so the outcome does not count
 * @param {Object} redis
 * @param {string} account
 * @param {number} held - milliseconds
 */
async function penaliseSlowSubmit(redis, account, held) {
    if (held < SLOW_SUBMIT_MS) {
        return;
    }
    const key = submitPenaltyKey(account);
    const ms = Math.min(2 * held, SUBMIT_PENALTY_MS);
    try {
        // never shorten the penalty an expired deadline has set
        if ((await redis.pttl(key)) >= ms) {
            return;
        }
    } catch (err) {
        // a missed penalty costs one more slow attempt; it must not fail a sent message
        return;
    }
    await setPenalty(redis, key, ms);
}

module.exports = { submitPenaltyKey, penaliseSlowSubmit, SUBMIT_PENALTY_MS };
