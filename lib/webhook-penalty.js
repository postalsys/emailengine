'use strict';

// A delivery penalty per webhook target.
//
// The webhook queue is one queue with a small concurrency, and every attempt against a target
// that accepts the connection and never answers costs the whole attempt timeout (30 seconds by
// default). One account pointing its own webhook URL at such a target, and generating a dozen
// events a minute, kept the queue busy with timeouts and delayed every other account's
// deliveries behind them, indefinitely. So a target whose attempt held the worker for most of the
// timeout is penalised: for a short while, deliveries to the same origin are moved back to the delayed set
// instead of being attempted, and the queue spends its time on targets that answer. The
// penalised delivery is not lost, it is tried again once the penalty is over, with its attempt
// count unchanged.
//
// Only the slow attempts count: one that ran into a deadline, and one that held the worker for at
// least half the attempt timeout before it ended, whatever the receiver answered. The receiver
// chooses its answer, so keying on it let a target hold every attempt just short of the timeout
// and answer 500, or 200, and never be penalised. A refused or reset connection and a name that
// does not resolve fail in milliseconds, so they never hold the queue, and penalising them would
// defer every delivery to a receiver for a minute because it was restarting when one attempt
// arrived. Nor is an egress or redirect refusal penalised, which fails the job for good anyway.
//
// A receiver can also ask for the wait itself: a 429 or 503 answer with a Retry-After header
// (lib/webhook-request.js reads it) penalises the target for as long as it names, up to the same
// cap. That is the one case where the answer is trusted, because all it can do is slow down the
// receiver's own deliveries. The failed attempt still counts and keeps its place in the retry
// schedule; what the header adds is that neither its retry nor any other delivery to the origin
// arrives before the receiver said it would be ready.

const { createHash } = require('crypto');
const { REDIS_PREFIX } = require('./consts');

// At most this long per penalty, whatever the attempt timeout is set to
const MAX_PENALTY_MS = 5 * 60 * 1000;

// The failures that cost the attempt its whole timeout: lib/webhook-request.js reports its
// own deadline as ETIMEDOUT, undici's dispatcher deadlines carry their own codes
const SLOW_FAILURE_CODES = new Set(['ETIMEDOUT', 'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_HEADERS_TIMEOUT', 'UND_ERR_BODY_TIMEOUT']);

/**
 * Redis key of the penalty for a target, by its origin: a receiver is one host, whatever paths
 * its URLs have, and the credentials in the URL are not part of what identifies it.
 *
 * @param {String} url - the delivery URL
 * @returns {String|null} the key, or null for a URL that does not parse
 */
function penaltyKey(url) {
    let origin;
    try {
        origin = new URL(url).origin;
    } catch (err) {
        return null;
    }
    if (!origin || origin === 'null') {
        return null;
    }
    return `${REDIS_PREFIX}webhook:penalty:${createHash('sha256').update(origin).digest('base64url').slice(0, 32)}`;
}

/**
 * How long a target is penalised after an attempt, in milliseconds; 0 when the attempt is not the
 * kind that holds the queue and the receiver did not ask for a wait.
 *
 * @param {Error|null} err - the failure (`retryAfter` in ms when the receiver named a wait), or null
 *     for a delivered attempt
 * @param {Number} attemptTimeout - the per-attempt wall clock cap, in milliseconds
 * @param {Number} [duration] - how long the attempt took, in milliseconds
 * @returns {Number}
 */
function penaltyFor(err, attemptTimeout, duration) {
    let code = err && typeof err === 'object' && (err.code || (err.cause && err.cause.code));
    let timedOut = !!code && SLOW_FAILURE_CODES.has(code);
    let slow = Number(attemptTimeout) > 0 && Number(duration) >= Number(attemptTimeout) / 2;
    // what the receiver asked for with Retry-After, if it did
    let asked = Math.min(Math.max(Number(err && err.retryAfter) || 0, 0), MAX_PENALTY_MS);
    if (!timedOut && !slow) {
        return asked;
    }
    // twice the attempt cap: long enough that a dozen events a minute to a dead target no
    // longer each cost a full timeout, short enough that a target that comes back is not
    // kept waiting for long
    let penalty = 2 * (Number(attemptTimeout) || 0);
    return Math.max(Math.min(Math.max(penalty, 1000), MAX_PENALTY_MS), asked);
}

module.exports = { penaltyKey, penaltyFor, MAX_PENALTY_MS };
