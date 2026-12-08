'use strict';

// Tasks (release 2 of calendar and contacts): the sync round of the tasks feature, the Microsoft To
// Do and Google Tasks backends against a recording request function, and the CalDAV VTODO reader
// and writer. Pins the provider rules: To Do has no cancelled state and keeps a due date, Google
// keeps two states and no priority and is synced by updatedMin, and a CalDAV edit keeps what the
// model does not carry.

const test = require('node:test');
const assert = require('node:assert').strict;

const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const exitWhenStandalone = require('./helpers/exit-standalone');
const { PimIndex } = require('../lib/pim/index-store');
const { syncFeature } = require('../lib/pim/sync');
const { GraphBackend } = require('../lib/pim/backends/graph');
const { GoogleBackend } = require('../lib/pim/backends/google');
const { readTask, writeTask } = require('../lib/pim/dav/tasks');

registerRedisTeardown(redis);
exitWhenStandalone();

function recorder(answers = []) {
    const calls = [];
    const request = async (url, method, payload, options) => {
        calls.push({ url, method, payload, options });
        for (const [pattern, answer] of answers) {
            if (pattern.test(`${method.toUpperCase()} ${url}`)) {
                return typeof answer === 'function' ? answer(url, payload) : answer;
            }
        }
        return {};
    };
    return { calls, request };
}

test('tasks sync reports new, changed and deleted tasks', async t => {
    const account = `pim-tasks-test-${process.pid}`;
    t.after(async () => {
        const keys = await redis.keys(`*${account}*`);
        if (keys.length) {
            await redis.del(...keys);
        }
    });
    const task = (id, extra = {}) => Object.assign({ id, title: `Task ${id}`, status: 'needsAction', etag: 'v1' }, extra);
    const feeds = {
        list: [
            { changes: [task('a'), task('b')], full: true, cursor: 't1' },
            { changes: [task('a', { etag: 'v2', status: 'completed' }), task('c')], removed: ['b'], cursor: 't2' }
        ]
    };
    const backend = {
        listTaskLists: async () => [{ id: 'list', name: 'Tasks', primary: true }],
        taskChanges: async (id, { cursor }) => Object.assign({ asked: cursor }, feeds[id].shift())
    };
    const emitted = [];
    const run = () => syncFeature({ backend, index: new PimIndex(redis, account), feature: 'tasks', emit: (name, data) => emitted.push({ name, data }) });
    await run();
    assert.deepEqual(emitted, [], 'the first round is silent');
    await run();
    assert.deepEqual(
        emitted.map(entry => [entry.name, entry.data.taskList, entry.data.id]),
        [
            ['taskUpdated', 'list', 'a'],
            ['taskNew', 'list', 'c'],
            ['taskDeleted', 'list', 'b']
        ]
    );
    assert.equal(emitted[2].data.title, 'Task b', 'a deletion names the task it removed');
});

test('Microsoft To Do', async t => {
    const item = {
        id: 'T1',
        title: 'Report',
        body: { content: 'Figures', contentType: 'text' },
        status: 'waitingOnOthers',
        importance: 'high',
        dueDateTime: { dateTime: '2027-01-12T00:00:00.0000000', timeZone: 'UTC' },
        lastModifiedDateTime: '2027-01-10T08:00:00Z',
        '@odata.etag': 'W/"e1"'
    };
    const { calls, request } = recorder([
        [
            /GET \/me\/todo\/lists$/,
            {
                value: [
                    { id: 'L1', displayName: 'Tasks', wellknownListName: 'defaultList' },
                    { id: 'L2', displayName: 'Work' }
                ]
            }
        ],
        [/POST \/me\/todo\/lists\/L1\/tasks$/, (url, payload) => Object.assign({ id: 'T2' }, payload)],
        [/GET \/me\/todo\/lists\/L1\/tasks\/T1$/, item]
    ]);
    const backend = new GraphBackend({ request });

    await t.test('lists the default list first-class and reads a task into the model', async () => {
        assert.deepEqual(
            (await backend.listTaskLists()).map(list => [list.id, list.primary]),
            [
                ['L1', true],
                ['L2', false]
            ]
        );
        const task = await backend.getTask('L1', 'T1');
        assert.equal(task.status, 'inProgress', 'waiting on others reads as in progress');
        assert.deepEqual(task.due, { date: '2027-01-12' });
        assert.equal(task.priority, 'high');
        assert.equal(task.notes, 'Figures');
    });

    await t.test('writes the To Do names and refuses a state To Do does not have', async () => {
        await backend.createTask('L1', { title: 'New', status: 'needsAction', due: { date: '2027-02-01' }, priority: 'low', notes: 'n' });
        assert.deepEqual(calls[calls.length - 1].payload, {
            title: 'New',
            status: 'notStarted',
            dueDateTime: { dateTime: '2027-02-01T00:00:00', timeZone: 'UTC' },
            importance: 'low',
            body: { content: 'n', contentType: 'text' }
        });
        await assert.rejects(backend.updateTask('L1', 'T1', { status: 'cancelled' }), err => err.statusCode === 400);
    });

    await t.test('a sync round follows the tasks delta of the list', async () => {
        const delta = recorder([[/delta/, { value: [item, { id: 'T9', '@removed': { reason: 'deleted' } }], '@odata.deltaLink': 'https://graph/next' }]]);
        const result = await new GraphBackend({ request: delta.request }).taskChanges('L1', {});
        assert.match(delta.calls[0].url, /\/me\/todo\/lists\/L1\/tasks\/delta$/);
        assert.deepEqual(result.removed, ['T9']);
        assert.equal(result.cursor, 'https://graph/next');
    });
});

test('Google Tasks', async t => {
    const item = {
        id: 'g1',
        title: 'Report',
        notes: 'Figures',
        status: 'completed',
        due: '2027-01-12T00:00:00.000Z',
        completed: '2027-01-11T10:00:00.000Z',
        parent: 'g0',
        etag: 'e1'
    };
    const { calls, request } = recorder([
        [
            /GET .*\/users\/@me\/lists$/,
            {
                items: [
                    { id: 'LA', title: 'My Tasks' },
                    { id: 'LB', title: 'Work' }
                ]
            }
        ],
        [/GET .*\/lists\/LA\/tasks$/, (url, query) => ({ items: query.updatedMin ? [item, { id: 'g2', deleted: true }] : [item] })],
        [/PATCH .*\/lists\/LA\/tasks\/g1$/, (url, payload) => Object.assign({}, item, payload)]
    ]);
    const backend = new GoogleBackend({ request });

    await t.test('the first list is the default one, and a task keeps its parent', async () => {
        assert.deepEqual(
            (await backend.listTaskLists()).map(list => [list.id, list.primary]),
            [
                ['LA', true],
                ['LB', false]
            ]
        );
        const [task] = await backend.listTasks('LA');
        assert.deepEqual([task.status, task.due, task.parentId, task.priority], ['completed', { date: '2027-01-12' }, 'g0', null]);
    });

    await t.test('reopening clears the completion, and a state Google does not keep is refused', async () => {
        await backend.updateTask('LA', 'g1', { status: 'needsAction', due: { dateTime: '2027-03-01T15:00:00Z' } });
        assert.deepEqual(calls[calls.length - 1].payload, { status: 'needsAction', completed: null, due: '2027-03-01T00:00:00.000Z' });
        await assert.rejects(backend.updateTask('LA', 'g1', { status: 'inProgress' }), err => err.statusCode === 400);
    });

    await t.test('the first round lists everything, later rounds ask what changed since, deletions included', async () => {
        const first = await backend.taskChanges('LA', {});
        assert.equal(first.full, true);
        const next = await backend.taskChanges('LA', { cursor: first.cursor });
        assert.equal(next.full, false);
        assert.deepEqual(next.removed, ['g2']);
        const asked = calls[calls.length - 1].payload;
        assert.equal(asked.updatedMin, first.cursor);
        assert.equal(asked.showDeleted, true);
    });
});

test('CalDAV tasks (VTODO)', async t => {
    const stored = [
        'BEGIN:VCALENDAR',
        'VERSION:2.0',
        'PRODID:-//Other//EN',
        'BEGIN:VTODO',
        'UID:t1',
        'SUMMARY:Report',
        'DESCRIPTION:Figures',
        'STATUS:IN-PROCESS',
        'PRIORITY:3',
        'DUE;VALUE=DATE:20270112',
        'RELATED-TO:parent-1',
        'X-OTHER-CLIENT:keep me',
        'BEGIN:VALARM',
        'ACTION:DISPLAY',
        'TRIGGER:-PT15M',
        'END:VALARM',
        'END:VTODO',
        'END:VCALENDAR',
        ''
    ].join('\r\n');

    await t.test('reads a stored task into the model', () => {
        const task = readTask(stored, { id: 'r1', taskList: 'l1', etag: '"1"' });
        assert.deepEqual(
            { title: task.title, notes: task.notes, status: task.status, priority: task.priority, due: task.due, parentId: task.parentId },
            { title: 'Report', notes: 'Figures', status: 'inProgress', priority: 'high', due: { date: '2027-01-12' }, parentId: 'parent-1' }
        );
        assert.equal(readTask('BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:e\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n', { id: 'x' }), null, 'an event is not a task');
    });

    await t.test('completing keeps what the model does not carry and stamps the completion', () => {
        const now = new Date('2027-01-12T10:00:00Z');
        const text = writeTask(stored, { status: 'completed' }, { now });
        assert.match(text, /X-OTHER-CLIENT:keep me/);
        assert.match(text, /BEGIN:VALARM/);
        assert.match(text, /COMPLETED:20270112T100000Z/);
        assert.match(text, /PERCENT-COMPLETE:100/);
        assert.match(text, /SEQUENCE:1/);
        const reopened = writeTask(text, { status: 'needsAction' }, { now });
        assert.doesNotMatch(reopened, /COMPLETED:/);
        assert.equal(readTask(reopened, { id: 'r1' }).status, 'needsAction');
    });

    await t.test('a new task gets a UID, an open status and the fields asked for', () => {
        const text = writeTask(
            null,
            { title: 'New', due: { dateTime: '2027-02-01T09:30:00Z' }, priority: 'low' },
            { uid: 'u-1', now: new Date('2027-01-10T00:00:00Z') }
        );
        const task = readTask(text, { id: 'n' });
        assert.deepEqual(
            [task.uid, task.title, task.status, task.priority, task.due],
            ['u-1', 'New', 'needsAction', 'low', { dateTime: '2027-02-01T09:30:00.000Z' }]
        );
    });
});
