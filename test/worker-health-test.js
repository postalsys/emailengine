'use strict';

const test = require('node:test');
const assert = require('node:assert').strict;

const { mainOnlineTime, workerStatus, groupThreads, expectedCount, worstStatus } = require('../lib/worker-health');

const MINUTE = 60 * 1000;
const now = Date.now();
const status = (threadInfo, mainOnline = now - 60 * MINUTE) => workerStatus(threadInfo, { mainOnline, now }).code;

test('worker health', async t => {
    await t.test('follows the health checks, and a failed probe is unresponsive', () => {
        assert.equal(status({ type: 'imap', healthStatus: 'healthy' }), 'healthy');
        assert.equal(status({ type: 'main', isMain: true }), 'healthy');
        assert.equal(status({ type: 'imap', healthStatus: 'unknown' }), 'unknown');
        assert.equal(status({ type: 'imap', healthStatus: 'unhealthy' }), 'unhealthy');
        assert.equal(status({ type: 'imap', healthStatus: 'restarting' }), 'critical');
        assert.equal(status({ type: 'imap', healthStatus: 'healthy', resourceUsageError: { error: 'Timeout' } }), 'unresponsive');
    });

    await t.test('flags a worker that came online long after the main thread, for a while', () => {
        assert.equal(status({ type: 'imap', online: now - 10 * MINUTE }), 'recentlyRestarted');
        assert.equal(status({ type: 'imap', online: now - 59 * MINUTE }), 'healthy', 'started with the fleet');
        assert.equal(status({ type: 'imap', online: now - 40 * MINUTE }), 'healthy', 'recovered long ago');
        assert.equal(status({ type: 'imap', online: now - 10 * MINUTE, healthStatus: 'critical' }), 'critical', 'a real error wins');
        assert.equal(status({ type: 'imap', online: now - 10 * MINUTE }, null), 'healthy', 'no main thread to compare with');
    });

    await t.test('groups by kind in display order, unknown kinds last', () => {
        const threads = [{ type: 'other' }, { type: 'imap', config: { value: '2' } }, { type: 'main', online: 5 }, { type: 'imap' }];
        const groups = groupThreads(threads);
        assert.deepEqual(
            groups.map(group => [group.type, group.threads.length]),
            [
                ['main', 1],
                ['imap', 2],
                ['other', 1]
            ]
        );
        assert.equal(expectedCount(groups[1].threads), 2);
        assert.equal(expectedCount(groups[0].threads), null);
        assert.equal(mainOnlineTime(threads), 5);
        assert.equal(worstStatus([{ variant: 'success' }, { variant: 'error', code: 'critical' }, { variant: 'warning' }]).code, 'critical');
    });
});
