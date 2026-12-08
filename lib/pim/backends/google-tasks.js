'use strict';

// Tasks on Google: the Google Tasks API. Mixed into GoogleBackend, so `this.request` and
// `this.listAll` are the backend's own. Google keeps a due date (the time of day is dropped), two
// states (needs action, completed) and no priority; subtasks carry a parent. There is no change
// feed: a sync round asks for what changed since the previous round started (updatedMin), deleted
// tasks included.

const { statusError } = require('../../utils/status-error');
const { orNotFound } = require('./common');

const TASKS_API = 'https://tasks.googleapis.com/tasks/v1';
const enc = encodeURIComponent;

const ofList = promise => orNotFound(promise, 'TaskListNotFound', 'Task list');
const ofTask = promise => orNotFound(promise, 'TaskNotFound', 'Task');
const LISTS = `${TASKS_API}/users/@me/lists`;

function normalizeTask(item, taskList) {
    return {
        id: item.id,
        taskList,
        title: item.title || '',
        notes: item.notes || null,
        status: item.status === 'completed' ? 'completed' : 'needsAction',
        due: item.due ? { date: item.due.slice(0, 10) } : null,
        completed: item.completed || null,
        priority: null,
        parentId: item.parent || null,
        updated: item.updated || null,
        etag: item.etag || null
    };
}

function toGoogleTask(input) {
    const out = {};
    if ('title' in input) {
        out.title = input.title;
    }
    if ('notes' in input) {
        out.notes = input.notes || '';
    }
    if ('status' in input) {
        if (!['needsAction', 'completed'].includes(input.status)) {
            throw statusError('Google Tasks keeps only open and completed tasks', 'UnsupportedOperation', 400);
        }
        out.status = input.status;
        // reopening a task clears its completion time
        if (input.status === 'needsAction') {
            out.completed = null;
        }
    }
    if ('due' in input) {
        out.due = input.due ? `${input.due.date || new Date(input.due.dateTime).toISOString().slice(0, 10)}T00:00:00.000Z` : null;
    }
    return out;
}

function normalizeTaskList(item, primaryId) {
    return { id: item.id, name: item.title, primary: item.id === primaryId, readOnly: false };
}

const TASK_QUERY = { showCompleted: true, showHidden: true, maxResults: 100 };

const googleTaskMethods = {
    async listTaskLists() {
        const { items } = await this.listAll(LISTS, { maxResults: 100 }, 'items');
        // the first list is the default one, which Google also names "@default"
        return items.map(item => normalizeTaskList(item, items[0] && items[0].id));
    },

    async getTaskList(id) {
        const [item, primary] = await Promise.all([ofList(this.request(`${LISTS}/${enc(id)}`, 'get')), this.request(`${LISTS}/@default`, 'get')]);
        return normalizeTaskList(item, primary.id);
    },

    async createTaskList(input) {
        return normalizeTaskList(await this.request(LISTS, 'post', { title: input.name }));
    },

    async updateTaskList(id, input) {
        const [item, primary] = await Promise.all([
            ofList(this.request(`${LISTS}/${enc(id)}`, 'patch', { title: input.name })),
            this.request(`${LISTS}/@default`, 'get')
        ]);
        return normalizeTaskList(item, primary.id);
    },

    async deleteTaskList(id) {
        await ofList(this.request(`${LISTS}/${enc(id)}`, 'delete', null, { returnText: true }));
        return { deleted: true };
    },

    async listTasks(taskList) {
        const { items } = await ofList(this.listAll(`${TASKS_API}/lists/${enc(taskList)}/tasks`, TASK_QUERY, 'items'));
        return items.map(item => normalizeTask(item, taskList));
    },

    async getTask(taskList, id) {
        return normalizeTask(await ofTask(this.request(`${TASKS_API}/lists/${enc(taskList)}/tasks/${enc(id)}`, 'get')), taskList);
    },

    async createTask(taskList, input) {
        return normalizeTask(await ofList(this.request(`${TASKS_API}/lists/${enc(taskList)}/tasks`, 'post', toGoogleTask(input))), taskList);
    },

    async updateTask(taskList, id, input) {
        return normalizeTask(await ofTask(this.request(`${TASKS_API}/lists/${enc(taskList)}/tasks/${enc(id)}`, 'patch', toGoogleTask(input))), taskList);
    },

    async deleteTask(taskList, id) {
        await ofTask(this.request(`${TASKS_API}/lists/${enc(taskList)}/tasks/${enc(id)}`, 'delete', null, { returnText: true }));
        return { deleted: true, id };
    },

    /**
     * What changed since the cursor: the time the previous round asked. The first round is a full
     * listing; later rounds report deleted tasks too
     */
    async taskChanges(taskList, { cursor }) {
        // a minute's overlap for clock skew between us and Google; a task seen twice is compared, not reported again
        const started = new Date(Date.now() - 60 * 1000).toISOString();
        const query = Object.assign({}, TASK_QUERY, cursor ? { updatedMin: cursor, showDeleted: true } : {});
        const { items } = await ofList(this.listAll(`${TASKS_API}/lists/${enc(taskList)}/tasks`, query, 'items'));
        const changes = items.filter(item => !item.deleted).map(item => normalizeTask(item, taskList));
        const removed = items.filter(item => item.deleted).map(item => item.id);
        return { changes, removed, cursor: started, reset: false, full: !cursor };
    }
};

module.exports = { googleTaskMethods };
