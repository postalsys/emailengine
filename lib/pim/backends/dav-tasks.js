'use strict';

// Tasks on CalDAV: VTODO resources in the calendar collections whose component set includes
// tasks. Mixed into DavBackend; the id helpers come from lib/pim/backends/dav.js, which passes
// them in rather than this module requiring it back.

const crypto = require('crypto');
const { NS_ATTRS, textOf, escapeXml } = require('@postalsys/dav-client');
const { statusError } = require('../../utils/status-error');
const { readTask, writeTask } = require('../dav/tasks');

const CALENDAR_TYPE = 'text/calendar; charset=utf-8';

/**
 * @param {Object} helpers - { encodeId, decodeId, notFound } of the DAV backend
 * @returns {Object} the task methods
 */
function davTaskMethods({ encodeId, decodeId, notFound }) {
    const listNotFound = err => notFound(err, 'TaskListNotFound', 'Task list');
    const taskNotFound = err => notFound(err, 'TaskNotFound', 'Task');

    return {
        async listTaskLists() {
            const lists = (await this.listCalendars())
                .filter(calendar => calendar.components.includes('task'))
                .map(calendar => ({ id: calendar.id, name: calendar.name, primary: false, readOnly: calendar.readOnly }));
            const writable = lists.find(list => !list.readOnly);
            if (writable) {
                writable.primary = true;
            }
            return lists;
        },

        async getTaskList(id) {
            const list = (await this.listTaskLists()).find(entry => entry.id === id);
            if (!list) {
                throw statusError('Task list was not found', 'TaskListNotFound', 404);
            }
            return list;
        },

        async createTaskList(input) {
            const svc = await this.service('caldav');
            const href = new URL(`${crypto.randomUUID()}/`, svc.homeSet).pathname;
            const body = `<?xml version="1.0" encoding="utf-8"?><c:mkcalendar ${NS_ATTRS}><d:set><d:prop><d:displayname>${escapeXml(input.name)}</d:displayname><c:supported-calendar-component-set><c:comp name="VTODO"/></c:supported-calendar-component-set></d:prop></d:set></c:mkcalendar>`;
            await this.wrap(svc.client.request('MKCALENDAR', href, { body }));
            return this.getTaskList(encodeId(href));
        },

        async updateTaskList(id, input) {
            const svc = await this.service('caldav');
            await this.wrap(svc.client.setDisplayName(await this.collectionPath('task', id, 'Task list'), input.name)).catch(err =>
                Promise.reject(listNotFound(err))
            );
            return this.getTaskList(id);
        },

        async deleteTaskList(id) {
            const svc = await this.service('caldav');
            await this.wrap(svc.client.delete(await this.collectionPath('task', id, 'Task list')));
            return { deleted: true };
        },

        async listTasks(taskList) {
            const svc = await this.service('caldav');
            const body = `<c:calendar-query ${NS_ATTRS}><d:prop><d:getetag/><c:calendar-data/></d:prop><c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="VTODO"/></c:comp-filter></c:filter></c:calendar-query>`;
            const entries = await this.wrap(svc.client.report(await this.collectionPath('task', taskList, 'Task list'), body, 1)).catch(err =>
                Promise.reject(listNotFound(err))
            );
            const tasks = [];
            for (const entry of entries) {
                const data = textOf(entry.props['calendar-data']);
                try {
                    const task = data && readTask(data, { id: encodeId(entry.href), taskList, etag: textOf(entry.props.getetag) });
                    if (task) {
                        tasks.push(task);
                    }
                } catch (err) {
                    // one unreadable resource does not hide the rest of the list
                    if (this.logger) {
                        this.logger.warn({ msg: 'Skipped an unreadable task', href: entry.href, err });
                    }
                }
            }
            return tasks;
        },

        async loadTask(svc, id) {
            const href = await this.itemPath('task', id, 'Task');
            const res = await this.wrap(svc.client.get(href)).catch(err => Promise.reject(taskNotFound(err)));
            if (!/^BEGIN:VTODO\s*$/im.test(res.body)) {
                throw statusError('Task was not found', 'TaskNotFound', 404);
            }
            return { href, text: res.body, etag: res.etag };
        },

        async getTask(taskList, id) {
            const svc = await this.service('caldav');
            const stored = await this.loadTask(svc, id);
            const task = readTask(stored.text, { id, taskList, etag: stored.etag });
            if (!task) {
                throw statusError('Task was not found', 'TaskNotFound', 404);
            }
            return task;
        },

        async createTask(taskList, input) {
            const svc = await this.service('caldav');
            const uid = crypto.randomUUID();
            const href = `${(await this.collectionPath('task', taskList, 'Task list')).replace(/\/?$/, '/')}${uid}.ics`;
            await this.wrap(svc.client.put(href, writeTask(null, input, { uid }), CALENDAR_TYPE, { create: true })).catch(err =>
                Promise.reject(listNotFound(err))
            );
            return this.getTask(taskList, encodeId(href));
        },

        async updateTask(taskList, id, input) {
            const svc = await this.service('caldav');
            const stored = await this.loadTask(svc, id);
            await this.wrap(svc.client.put(stored.href, writeTask(stored.text, input), CALENDAR_TYPE, { etag: stored.etag }));
            return this.getTask(taskList, id);
        },

        async deleteTask(taskList, id) {
            const svc = await this.service('caldav');
            const stored = await this.loadTask(svc, id);
            await this.wrap(svc.client.delete(stored.href, { etag: stored.etag }));
            return { deleted: true, id };
        },

        async taskChanges(taskList, { cursor }) {
            const svc = await this.service('caldav');
            return this.collectionChanges(svc, decodeId(taskList, 'Task list'), cursor, 'calendar', (text, entry) => {
                try {
                    const task = readTask(text, { id: encodeId(entry.href), taskList, etag: textOf(entry.props.getetag) });
                    return task ? [task] : [];
                } catch {
                    // an unreadable resource is skipped here as in a listing
                    return [];
                }
            });
        }
    };
}

module.exports = { davTaskMethods };
