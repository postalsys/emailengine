'use strict';

// Request input of the calendar and contacts routes, made ready for a backend: event times
// normalized (lib/pim/time.js), a missing end filled in, and listings filtered and paged.

const { normalizeBoundary, addDays } = require('./time');
const { statusError } = require('../utils/status-error');

const HOUR = 3600 * 1000;

/**
 * Normalizes the times of an event input. A timed event without an end lasts an hour, an all-day
 * event without one lasts a day; an end before the start is refused
 * @param {Object} input - validated create or update payload
 * @param {Object} [opts] - { create }
 * @returns {Object} a copy with normalized times
 */
function prepareEventInput(input, opts = {}) {
    const out = Object.assign({}, input);
    const zone = input.start && input.start.timeZone;
    if (input.start) {
        out.start = normalizeBoundary(input.start);
    }
    if (input.end) {
        out.end = normalizeBoundary(input.end, zone);
    }
    if (opts.create && out.start && !out.end) {
        out.end = out.start.date
            ? { date: addDays(out.start.date, 1) }
            : { dateTime: new Date(Date.parse(out.start.dateTime) + HOUR).toISOString(), timeZone: out.start.timeZone };
    }
    if (out.start && out.end) {
        if (!!out.start.date !== !!out.end.date) {
            throw statusError('Start and end have to be both dates (all-day) or both date-times', 'InvalidEventTimes', 400);
        }
        const startMs = Date.parse(out.start.date || out.start.dateTime);
        const endMs = Date.parse(out.end.date || out.end.dateTime);
        if (endMs < startMs || (out.start.date && endMs === startMs)) {
            throw statusError('The event ends before it starts', 'InvalidEventTimes', 400);
        }
        out.allDay = !!out.start.date;
    }
    return out;
}

/**
 * Items whose metadata holds a key (with a value, when one is given)
 */
function filterByMetadata(items, key, value) {
    if (!key) {
        return items;
    }
    return items.filter(
        item => item.metadata && Object.prototype.hasOwnProperty.call(item.metadata, key) && (value === undefined || item.metadata[key] === value)
    );
}

/**
 * One page of a listing
 * @returns {{total: number, page: number, pages: number, items: Object[]}}
 */
function paginate(items, page = 0, pageSize = 100) {
    const total = items.length;
    return {
        total,
        page,
        pages: Math.max(1, Math.ceil(total / pageSize)),
        items: items.slice(page * pageSize, (page + 1) * pageSize)
    };
}

/**
 * A free-text match on the fields a person would search a contact by
 */
function matchesContact(contact, query) {
    const needle = String(query || '').toLowerCase();
    if (!needle) {
        return true;
    }
    const name = contact.name || {};
    const haystack = [name.full, name.given, name.family, contact.nickname, contact.organization && contact.organization.name]
        .concat(
            (contact.emails || []).map(entry => entry.address),
            (contact.phones || []).map(entry => entry.number)
        )
        .filter(Boolean)
        .join(' ')
        .toLowerCase();
    return haystack.includes(needle);
}

const startOf = event => (event.start ? Date.parse(event.start.date || event.start.dateTime) : 0);

/**
 * One page of a listing of events, narrowed by text or metadata and ordered by start
 * @param {Object[]} events
 * @param {Object} filter - { q, metadataKey, metadataValue, page, pageSize }
 * @returns {{total: number, page: number, pages: number, events: Object[]}}
 */
function filterEvents(events, { q, metadataKey, metadataValue, page, pageSize }) {
    let list = filterByMetadata(events, metadataKey, metadataValue);
    if (q) {
        const needle = q.toLowerCase();
        list = list.filter(event => [event.title, event.description, event.location].some(value => value && value.toLowerCase().includes(needle)));
    }
    list.sort((a, b) => startOf(a) - startOf(b));
    const listed = paginate(list, page, pageSize);
    return { total: listed.total, page: listed.page, pages: listed.pages, events: listed.items };
}

module.exports = { prepareEventInput, filterByMetadata, filterEvents, paginate, matchesContact };
