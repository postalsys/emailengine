'use strict';

// Tasks on Microsoft 365: Microsoft To Do through Graph (/todo/lists). Mixed into GraphBackend,
// so `this.request`, `this.listAll` and `this.deltaChanges` are the backend's own. To Do keeps a
// due date, not a due time, and has no "cancelled" state; its two extra states (waiting on
// others, deferred) read as in progress and not started.

const { statusError } = require('../../utils/status-error');
const { orNotFound } = require('./common');

const enc = encodeURIComponent;
const PAGE_SIZE = 100;

const STATUS_IN = { notStarted: 'needsAction', inProgress: 'inProgress', waitingOnOthers: 'inProgress', deferred: 'needsAction', completed: 'completed' };
const STATUS_OUT = { needsAction: 'notStarted', inProgress: 'inProgress', completed: 'completed' };

const ofList = promise => orNotFound(promise, 'TaskListNotFound', 'Task list');
const ofTask = promise => orNotFound(promise, 'TaskNotFound', 'Task');

function writeDue(due) {
    if (!due) {
        return null;
    }
    return { dateTime: due.date ? `${due.date}T00:00:00` : new Date(due.dateTime).toISOString().slice(0, 19), timeZone: 'UTC' };
}

function toGraphTask(input) {
    const out = {};
    if ('title' in input) {
        out.title = input.title;
    }
    if ('notes' in input) {
        out.body = { content: input.notes || '', contentType: 'text' };
    }
    if ('status' in input) {
        if (!STATUS_OUT[input.status]) {
            throw statusError('Microsoft To Do has no cancelled tasks; complete or delete the task instead', 'UnsupportedOperation', 400);
        }
        out.status = STATUS_OUT[input.status];
    }
    if ('due' in input) {
        out.dueDateTime = writeDue(input.due);
    }
    if ('priority' in input) {
        out.importance = input.priority || 'normal';
    }
    return out;
}

function normalizeTaskList(item) {
    return { id: item.id, name: item.displayName, primary: item.wellknownListName === 'defaultList', readOnly: false };
}

/**
 * @param {Object} helpers - { utc } of the Graph backend: a Graph wall time in UTC as ISO
 * @returns {Object} the task methods
 */
function graphTaskMethods({ utc }) {
    // midnight is a due date, anything else a due instant
    const readDue = value => {
        if (!value || !value.dateTime) {
            return null;
        }
        const iso = utc(value.dateTime);
        return iso.endsWith('T00:00:00.000Z') ? { date: iso.slice(0, 10) } : { dateTime: iso };
    };

    const normalizeTask = (item, taskList) => ({
        id: item.id,
        taskList,
        title: item.title || '',
        notes: (item.body && item.body.content) || null,
        status: STATUS_IN[item.status] || 'needsAction',
        due: readDue(item.dueDateTime),
        completed: item.completedDateTime ? utc(item.completedDateTime.dateTime) : null,
        priority: item.importance || null,
        parentId: null,
        updated: item.lastModifiedDateTime || null,
        etag: item['@odata.etag'] || null
    });

    return {
        async listTaskLists() {
            return (await this.listAll('/todo/lists', { $top: PAGE_SIZE })).map(normalizeTaskList);
        },

        async getTaskList(id) {
            return normalizeTaskList(await ofList(this.request(`/todo/lists/${enc(id)}`, 'get')));
        },

        async createTaskList(input) {
            return normalizeTaskList(await this.request('/todo/lists', 'post', { displayName: input.name }));
        },

        async updateTaskList(id, input) {
            return normalizeTaskList(await ofList(this.request(`/todo/lists/${enc(id)}`, 'patch', { displayName: input.name })));
        },

        async deleteTaskList(id) {
            await ofList(this.request(`/todo/lists/${enc(id)}`, 'delete', Buffer.alloc(0), { returnText: true }));
            return { deleted: true };
        },

        async listTasks(taskList) {
            const items = await ofList(this.listAll(`/todo/lists/${enc(taskList)}/tasks`, { $top: PAGE_SIZE }));
            return items.map(item => normalizeTask(item, taskList));
        },

        async getTask(taskList, id) {
            return normalizeTask(await ofTask(this.request(`/todo/lists/${enc(taskList)}/tasks/${enc(id)}`, 'get')), taskList);
        },

        async createTask(taskList, input) {
            return normalizeTask(await ofList(this.request(`/todo/lists/${enc(taskList)}/tasks`, 'post', toGraphTask(input))), taskList);
        },

        async updateTask(taskList, id, input) {
            return normalizeTask(await ofTask(this.request(`/todo/lists/${enc(taskList)}/tasks/${enc(id)}`, 'patch', toGraphTask(input))), taskList);
        },

        async deleteTask(taskList, id) {
            await ofTask(this.request(`/todo/lists/${enc(taskList)}/tasks/${enc(id)}`, 'delete', Buffer.alloc(0), { returnText: true }));
            return { deleted: true, id };
        },

        taskChanges(taskList, { cursor }) {
            return this.deltaChanges(`/todo/lists/${enc(taskList)}/tasks/delta`, undefined, cursor, item => normalizeTask(item, taskList));
        }
    };
}

module.exports = { graphTaskMethods };
