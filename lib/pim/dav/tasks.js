'use strict';

// CalDAV tasks: one stored iCalendar resource holds one VTODO. Reads turn it into the task model;
// writes patch the stored component, so what another client stored that the model does not carry
// (alarms, categories, X- properties, a recurrence) survives an edit made through EmailEngine.

const ical = require('ical.js');
const { statusError } = require('../../utils/status-error');
const { boundedICal } = require('../../utils/icalendar');
const { parseCalendar, setText, touch } = require('./events');

const STATUS_IN = { 'NEEDS-ACTION': 'needsAction', 'IN-PROCESS': 'inProgress', COMPLETED: 'completed', CANCELLED: 'cancelled' };
const STATUS_OUT = { needsAction: 'NEEDS-ACTION', inProgress: 'IN-PROCESS', completed: 'COMPLETED', cancelled: 'CANCELLED' };
// RFC 5545 PRIORITY: 1-4 high, 5 normal, 6-9 low, 0 undefined
const PRIORITY_OUT = { high: 1, normal: 5, low: 9 };

function priorityIn(value) {
    const n = Number(value) || 0;
    if (!n) {
        return null;
    }
    return n < 5 ? 'high' : n === 5 ? 'normal' : 'low';
}

function timeIn(value) {
    if (!value) {
        return null;
    }
    return value.isDate ? { date: value.toString().slice(0, 10) } : { dateTime: value.toJSDate().toISOString() };
}

function findTodo(text) {
    const root = parseCalendar(text);
    return { root, todo: root.name === 'vtodo' ? root : root.getFirstSubcomponent('vtodo') };
}

/**
 * The task a stored resource holds, or null for a resource without a VTODO (an event in a
 * collection that holds both)
 * @param {string} text - iCalendar
 * @param {Object} ctx - { id, taskList, etag }
 * @returns {Object|null}
 */
function readTask(text, ctx) {
    const { todo } = findTodo(text);
    if (!todo) {
        return null;
    }
    const related = todo.getAllProperties('related-to').find(prop => !prop.getParameter('reltype') || prop.getParameter('reltype').toUpperCase() === 'PARENT');
    const lastModified = todo.getFirstPropertyValue('last-modified') || todo.getFirstPropertyValue('dtstamp');
    return {
        id: ctx.id,
        taskList: ctx.taskList,
        uid: todo.getFirstPropertyValue('uid') || null,
        title: todo.getFirstPropertyValue('summary') || '',
        notes: todo.getFirstPropertyValue('description') || null,
        status: STATUS_IN[String(todo.getFirstPropertyValue('status') || '').toUpperCase()] || 'needsAction',
        due: timeIn(todo.getFirstPropertyValue('due')),
        completed: (timeIn(todo.getFirstPropertyValue('completed')) || {}).dateTime || null,
        priority: priorityIn(todo.getFirstPropertyValue('priority')),
        parentId: related ? related.getFirstValue() : null,
        updated: lastModified ? lastModified.toJSDate().toISOString() : null,
        etag: ctx.etag || null
    };
}

function setTime(todo, name, value) {
    todo.removeAllProperties(name);
    if (!value) {
        return;
    }
    const time = value.date ? ical.Time.fromDateString(value.date) : ical.Time.fromJSDate(new Date(value.dateTime), true);
    todo.addPropertyWithValue(name, time);
}

function applyStatus(todo, status, now) {
    if (!STATUS_OUT[status]) {
        throw statusError('Unknown task status', 'InvalidInput', 400);
    }
    const before = STATUS_IN[String(todo.getFirstPropertyValue('status') || '').toUpperCase()];
    setText(todo, 'status', STATUS_OUT[status]);
    if (status === 'completed') {
        if (before !== 'completed') {
            setTime(todo, 'completed', { dateTime: now.toISOString() });
        }
        todo.removeAllProperties('percent-complete');
        todo.addPropertyWithValue('percent-complete', 100);
    } else {
        todo.removeAllProperties('completed');
        if (before === 'completed') {
            todo.removeAllProperties('percent-complete');
        }
    }
}

/**
 * Writes a task: a new resource, or the stored one with the changed fields
 * @param {string|null} text - the stored iCalendar, null for a new task
 * @param {Object} input - the task fields to set
 * @param {Object} opts - { uid, now }
 * @returns {string} iCalendar
 */
function writeTask(text, input, { uid, now = new Date() } = {}) {
    let root;
    let todo;
    if (text) {
        ({ root, todo } = findTodo(text));
        if (!todo) {
            throw statusError('Task was not found', 'TaskNotFound', 404);
        }
    } else {
        root = new ical.Component('vcalendar');
        root.addPropertyWithValue('version', '2.0');
        root.addPropertyWithValue('prodid', '-//Postal Systems//EmailEngine//EN');
        todo = new ical.Component('vtodo');
        todo.addPropertyWithValue('uid', uid);
        todo.addPropertyWithValue('created', ical.Time.fromJSDate(now, true));
        root.addSubcomponent(todo);
    }
    if ('title' in input) {
        setText(todo, 'summary', input.title);
    }
    if ('notes' in input) {
        setText(todo, 'description', input.notes);
    }
    if ('due' in input) {
        setTime(todo, 'due', input.due);
    }
    if ('priority' in input) {
        setText(todo, 'priority', PRIORITY_OUT[input.priority]);
    }
    if ('status' in input) {
        applyStatus(todo, input.status, now);
    } else if (!text) {
        setText(todo, 'status', 'NEEDS-ACTION');
    }
    touch(todo, !!text);
    return root.toString();
}

module.exports = { readTask: boundedICal(readTask), writeTask: boundedICal(writeTask) };
