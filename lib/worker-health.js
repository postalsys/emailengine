'use strict';

// How the worker threads are doing, read off the main thread's `threads` answer. One set of rules
// for the Workers page (lib/ui-routes/internals-routes.js) and the instance health the API reports
// (lib/instance-health.js), so the two never disagree about a worker. A pure module.

const { severityRank, worstBy } = require('./utils/severity');

// Worker kinds in the order they are shown (known kinds first; any unrecognized kind is appended
// so nothing is dropped).
const THREAD_TYPE_ORDER = ['main', 'api', 'imap', 'webhooks', 'submit', 'export', 'smtp', 'imapProxy'];

// "Recently restarted" detection. Workers normally come online within seconds of the main
// process; one that came online much later was respawned after a crash (uncaught exception).
// A worker is flagged only when it started well after main (RESTART_GRACE, beyond any normal
// staggered-boot spread) AND that restart is still recent (RECENT_WINDOW), so a long-since
// recovered worker fades back to healthy while a flapping one stays flagged.
const WORKER_RESTART_GRACE = 3 * 60 * 1000; // 3 min after main = a restart, not normal boot
const WORKER_RESTART_RECENT_WINDOW = 30 * 60 * 1000; // keep flagging for 30 min after the restart

const STATUS = {
    healthy: { variant: 'success', label: 'Healthy' },
    unknown: { variant: 'neutral', label: 'Unknown' },
    recentlyRestarted: { variant: 'warning', label: 'Recently restarted' },
    unhealthy: { variant: 'warning', label: 'Unhealthy' },
    critical: { variant: 'error', label: 'Critical' },
    unresponsive: { variant: 'error', label: 'Unresponsive' }
};
const WORKER_STATUSES = Object.keys(STATUS);

const statusOf = code => Object.assign({ code }, STATUS[code]);

// What the health checks say, before the restart rule
function reportedStatus(threadInfo) {
    // the resource-usage probe failed or timed out
    if (threadInfo.resourceUsageError) {
        return 'unresponsive';
    }
    switch (threadInfo.healthStatus) {
        case 'critical':
        case 'restarting':
            return 'critical';
        case 'unhealthy':
        case 'unknown':
            return threadInfo.healthStatus;
        default:
            // 'healthy', or the main thread, which carries none
            return 'healthy';
    }
}

/**
 * When the main thread came online, the reference point of the restart rule: any worker that came
 * online well after it was respawned after boot rather than started with the fleet
 *
 * @param {Array<Object>} threads - Thread entries
 * @returns {number|null}
 */
function mainOnlineTime(threads) {
    const mainThread = threads.find(threadInfo => threadInfo.isMain || threadInfo.type === 'main');
    return mainThread && typeof mainThread.online === 'number' ? mainThread.online : null;
}

/**
 * The health of one worker thread
 *
 * @param {Object} threadInfo - Entry of the `threads` answer
 * @param {Object} times
 * @param {number|null} times.mainOnline - mainOnlineTime() of the same answer
 * @param {number} times.now - Current time, epoch ms
 * @returns {{code: string, variant: string, label: string}}
 */
function workerStatus(threadInfo, { mainOnline, now }) {
    const status = statusOf(reportedStatus(threadInfo));

    // A real error or warning is more specific and takes precedence over the restart
    const restarted =
        !threadInfo.isMain &&
        mainOnline !== null &&
        typeof threadInfo.online === 'number' &&
        threadInfo.online - mainOnline > WORKER_RESTART_GRACE &&
        now - threadInfo.online < WORKER_RESTART_RECENT_WINDOW;

    return restarted && severityRank(status.variant) < severityRank('warning') ? statusOf('recentlyRestarted') : status;
}

/**
 * The threads by worker kind, in display order
 *
 * @param {Array<Object>} threads - Thread entries
 * @returns {Array<{type: string, threads: Array<Object>}>}
 */
function groupThreads(threads) {
    const byType = new Map();
    for (const threadInfo of threads) {
        if (!byType.has(threadInfo.type)) {
            byType.set(threadInfo.type, []);
        }
        byType.get(threadInfo.type).push(threadInfo);
    }
    const types = THREAD_TYPE_ORDER.filter(type => byType.has(type)).concat([...byType.keys()].filter(type => !THREAD_TYPE_ORDER.includes(type)));
    return types.map(type => ({ type, threads: byType.get(type) }));
}

/**
 * How many workers of a kind there should be
 *
 * @param {Array<Object>} threads - Threads of one kind
 * @returns {number|null} null when the kind has no configured count
 */
function expectedCount(threads) {
    const config = threads[0].config;
    const expected = config && config.value != null ? Number(config.value) : NaN;
    return isNaN(expected) ? null : expected;
}

/**
 * The health of a group of workers, which is that of its worst member
 *
 * @param {Array<{code: string, variant: string, label: string}>} statuses - Non-empty
 * @returns {{code: string, variant: string, label: string}}
 */
function worstStatus(statuses) {
    return worstBy(statuses, status => status.variant);
}

module.exports = { WORKER_STATUSES, statusOf, mainOnlineTime, workerStatus, groupThreads, expectedCount, worstStatus };
