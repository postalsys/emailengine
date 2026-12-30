'use strict';

// The webhook deliveries for the REST API: the ones that failed for good (list them, put one back
// into the queue, or remove it) and, read-only, the ones not delivered yet. The admin queue browser
// (lib/queue-browser) offers more over the whole notify queue; this is the shape an integrator replaying the events a
// receiver outage cost it needs, and optionally held to one account so a token bound to that
// account reaches only its own deliveries.
//
// A listing carries what a delivery was about (event, account, folder, message, the route that
// sent it and why it failed), never the event payload itself, which can hold up to notifyTextSize
// of message text.

const { redis, notifyQueue } = require('./db');
const { CREATED_KEY } = require('./account-cap');
const { QUEUES_BY_NAME, listJobs } = require('./queue-browser');
const { retryFailedJob, assertJobState, getAccountJob } = require('./queue-job-actions');
const { statusError } = require('./utils/status-error');

const NOTIFY_QUEUE = QUEUES_BY_NAME.get('notify');

// The states of a delivery that is still to be made: ready for a worker, waiting for its next
// attempt, and being sent right now
const QUEUED_STATES = ['waiting', 'delayed', 'active'];

/**
 * What a delivery is about and how its last attempt went, from the queue browser's formatted entry
 * @param {Object} entry - Entry from listJobs()
 * @returns {Object}
 */
function formatDelivery(entry) {
    return {
        id: entry.id,
        event: entry.event,
        eventId: entry.eventId,
        account: entry.account,
        path: entry.path,
        messageId: entry.messageId,
        route: entry.routeId ? { id: entry.routeId, name: entry.routeName || null } : null,
        created: entry.created,
        attemptsMade: entry.attemptsMade,
        attempts: entry.attempts,
        error: entry.failure
            ? {
                  message: entry.failure.reason,
                  code: entry.failure.code,
                  statusCode: entry.failure.statusCode,
                  permanent: entry.failure.permanent
              }
            : null
    };
}

/**
 * The API form of a failed delivery
 * @param {Object} entry - Entry from listJobs()
 * @returns {Object}
 */
function formatFailedDelivery(entry) {
    return Object.assign(formatDelivery(entry), { failed: entry.finishedOn });
}

/**
 * The API form of a delivery that is still to be made
 * @param {Object} entry - Entry from listJobs()
 * @returns {Object}
 */
function formatQueuedDelivery(entry) {
    return Object.assign(formatDelivery(entry), { state: entry.state, nextAttempt: entry.dueAt });
}

// When the account was registered under its id, 0 when that is not known. Deliveries queued before it
// belong to an earlier account with the same id, whose content is not this one's to see or resend
async function registeredAt(account) {
    return Number(await redis.zscore(CREATED_KEY, account)) || 0;
}

// The job of a delivery, held to one account when `account` is given
async function getDelivery({ id, account }) {
    const job = await getAccountJob(notifyQueue, id, account);
    return job && account && job.timestamp < (await registeredAt(account)) ? null : job;
}

/**
 * One page of the deliveries in a state, in the API's listing shape
 */
async function listDeliveries(state, options, format) {
    const since = options.account ? await registeredAt(options.account) : 0;
    const result = await listJobs({
        queue: NOTIFY_QUEUE,
        state,
        page: options.page,
        pageSize: options.pageSize,
        account: options.account,
        since,
        route: options.webhookRoute,
        logger: options.logger
    });

    return {
        total: result.total,
        page: result.page,
        pages: result.total ? result.pages : 0,
        scanLimited: result.scanLimited,
        deliveries: result.entries.map(format)
    };
}

/**
 * One page of failed deliveries, most recent first. With an account the failed set is scanned from
 * its head for that account's deliveries, as far as the queue browser scans a filtered listing, and
 * the result says when the scan stopped short of the end.
 *
 * @param {Object} options
 * @param {string} [options.account] - Only deliveries of this account
 * @param {number} [options.page] - Zero-based page
 * @param {number} [options.pageSize] - Entries per page
 * @param {Object} options.logger - Logger instance
 * @returns {Promise<Object>} `{ total, page, pages, scanLimited, deliveries }`
 */
async function list(options) {
    return await listDeliveries('failed', options, formatFailedDelivery);
}

/**
 * One page of the deliveries not made yet, in one of QUEUED_STATES. An account or route filter
 * scans the head of that state, as list() does.
 *
 * @param {Object} options
 * @param {string} options.state - One of QUEUED_STATES
 * @param {string} [options.account] - Only deliveries of this account
 * @param {string} [options.webhookRoute] - Only deliveries of this custom route
 * @param {number} [options.page] - Zero-based page
 * @param {number} [options.pageSize] - Entries per page
 * @param {Object} options.logger - Logger instance
 * @returns {Promise<Object>} `{ total, page, pages, scanLimited, deliveries }`
 */
async function listQueued(options) {
    return await listDeliveries(options.state, options, formatQueuedDelivery);
}

/**
 * Puts a failed delivery back into the queue with a fresh set of attempts.
 *
 * @param {Object} options
 * @param {string} options.id - Job ID
 * @param {string} [options.account] - Account the delivery has to belong to
 * @param {Object} options.logger - Logger instance
 * @returns {Promise<Object|false>} `{ retried: true, id }`, or false when there is no such delivery
 * @throws {Error} 409 NotFailed when the delivery is not in the failed state
 */
async function retry(options) {
    const job = await getDelivery(options);
    if (!job) {
        return false;
    }

    await assertJobState(job, 'failed', NOTIFY_QUEUE.noun, 'retried');
    await retryFailedJob(job, NOTIFY_QUEUE.noun);

    options.logger.info({ msg: 'Retrying failed webhook delivery', job: job.id, event: job.name, account: job.data && job.data.account });
    return { retried: true, id: String(job.id) };
}

/**
 * Removes a failed delivery from the queue.
 *
 * @param {Object} options
 * @param {string} options.id - Job ID
 * @param {string} [options.account] - Account the delivery has to belong to
 * @param {Object} options.logger - Logger instance
 * @returns {Promise<Object|false>} `{ deleted: true, id }`, or false when there is no such delivery
 * @throws {Error} 409 NotFailed when the delivery is not in the failed state
 */
async function del(options) {
    const job = await getDelivery(options);
    if (!job) {
        return false;
    }

    await assertJobState(job, 'failed', NOTIFY_QUEUE.noun, 'removed');

    try {
        await job.remove();
    } catch (err) {
        // retried and picked up by a worker between the check and the removal
        throw statusError('The webhook delivery is being processed and cannot be removed', 'Locked', 409);
    }

    options.logger.info({ msg: 'Removed failed webhook delivery', job: job.id, event: job.name, account: job.data && job.data.account });
    return { deleted: true, id: String(job.id) };
}

module.exports = { list, listQueued, retry, del, formatFailedDelivery, QUEUED_STATES };
