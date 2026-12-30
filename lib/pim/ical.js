'use strict';

// Normalized events to and from iCalendar (RFC 5545), shared by the backends: Graph and Google have
// no iCalendar export of their own, and the import route takes an .ics body on every backend.

const ical = require('ical.js');
const { statusError } = require('../utils/status-error');
const { parseICalendar, boundedICal } = require('../utils/icalendar');
const { calAddress } = require('../calendar/invitation');
const { toIanaZone } = require('./time');

const ROLE_TO_ICAL = { required: 'REQ-PARTICIPANT', optional: 'OPT-PARTICIPANT', resource: 'NON-PARTICIPANT', chair: 'CHAIR' };
const ROLE_FROM_ICAL = { 'REQ-PARTICIPANT': 'required', 'OPT-PARTICIPANT': 'optional', 'NON-PARTICIPANT': 'resource', CHAIR: 'chair' };
const STATUS_TO_ICAL = { 'needs-action': 'NEEDS-ACTION', accepted: 'ACCEPTED', tentative: 'TENTATIVE', declined: 'DECLINED', delegated: 'DELEGATED' };

function icalTime(boundary) {
    if (boundary.date) {
        return ical.Time.fromDateString(boundary.date);
    }
    return ical.Time.fromJSDate(new Date(boundary.dateTime), true);
}

function readTime(time) {
    if (time.isDate) {
        return { date: time.toString() };
    }
    const zone = time.zone && time.zone.tzid && time.zone.tzid !== 'floating' ? toIanaZone(time.zone.tzid) : null;
    return { dateTime: time.toJSDate().toISOString(), timeZone: zone || 'Etc/UTC' };
}

/**
 * A normalized event as an iCalendar document (times in UTC, all-day as dates)
 * @param {Object} event
 * @param {Object} [opts] - { method }
 * @returns {string}
 */
function eventToICalendar(event, opts = {}) {
    const vcal = new ical.Component('vcalendar');
    vcal.updatePropertyWithValue('prodid', '-//Postal Systems//EmailEngine//EN');
    vcal.updatePropertyWithValue('version', '2.0');
    if (opts.method) {
        vcal.updatePropertyWithValue('method', opts.method);
    }

    const vevent = new ical.Component('vevent');
    vevent.updatePropertyWithValue('uid', event.uid || event.id);
    vevent.updatePropertyWithValue('dtstamp', ical.Time.fromJSDate(new Date(event.updated || Date.now()), true));
    if (event.start) {
        vevent.updatePropertyWithValue('dtstart', icalTime(event.start));
    }
    if (event.end) {
        vevent.updatePropertyWithValue('dtend', icalTime(event.end));
    }
    if (event.recurrenceId) {
        vevent.updatePropertyWithValue('recurrence-id', icalTime(event.recurrenceId));
    }
    for (const [prop, value] of [
        ['summary', event.title],
        ['description', event.description],
        ['location', event.location]
    ]) {
        if (value) {
            vevent.updatePropertyWithValue(prop, value);
        }
    }
    if (event.status) {
        vevent.updatePropertyWithValue('status', event.status.toUpperCase());
    }
    if (typeof event.sequence === 'number') {
        vevent.updatePropertyWithValue('sequence', event.sequence);
    }
    if (event.busy === false) {
        vevent.updatePropertyWithValue('transp', 'TRANSPARENT');
    }
    if (event.visibility === 'private') {
        vevent.updatePropertyWithValue('class', 'PRIVATE');
    }
    for (const rule of event.recurrence || []) {
        const [name, value] = rule.includes(':') ? [rule.slice(0, rule.indexOf(':')), rule.slice(rule.indexOf(':') + 1)] : ['RRULE', rule];
        const lower = name.toLowerCase();
        if (lower === 'rrule') {
            vevent.addPropertyWithValue('rrule', ical.Recur.fromString(value));
        } else if (lower === 'exdate' || lower === 'rdate') {
            for (const entry of value.split(',')) {
                vevent.addPropertyWithValue(
                    lower,
                    /T/.test(entry) ? ical.Time.fromDateTimeString(normalizeCompact(entry)) : ical.Time.fromDateString(normalizeCompact(entry))
                );
            }
        }
    }
    if (event.organizer && event.organizer.address) {
        const organizer = new ical.Property('organizer');
        organizer.setValue(`mailto:${event.organizer.address}`);
        if (event.organizer.name) {
            organizer.setParameter('cn', event.organizer.name);
        }
        vevent.addProperty(organizer);
    }
    for (const attendee of event.attendees || []) {
        const prop = new ical.Property('attendee');
        prop.setValue(`mailto:${attendee.address}`);
        if (attendee.name) {
            prop.setParameter('cn', attendee.name);
        }
        prop.setParameter('role', ROLE_TO_ICAL[attendee.role] || 'REQ-PARTICIPANT');
        prop.setParameter('partstat', STATUS_TO_ICAL[attendee.status] || 'NEEDS-ACTION');
        vevent.addProperty(prop);
    }
    for (const reminder of event.reminders || []) {
        const valarm = new ical.Component('valarm');
        valarm.updatePropertyWithValue('action', 'DISPLAY');
        valarm.updatePropertyWithValue('description', event.title || 'Reminder');
        valarm.updatePropertyWithValue('trigger', ical.Duration.fromSeconds(-60 * (reminder.minutesBefore || 0)));
        vevent.addSubcomponent(valarm);
    }

    vcal.addSubcomponent(vevent);
    return vcal.toString();
}

// 20270112T090000Z -> 2027-01-12T09:00:00Z, 20270112 -> 2027-01-12
function normalizeCompact(value) {
    const match = /^(\d{4})(\d{2})(\d{2})(?:T(\d{2})(\d{2})(\d{2})(Z?))?$/.exec(value);
    if (!match) {
        return value;
    }
    return match[4] ? `${match[1]}-${match[2]}-${match[3]}T${match[4]}:${match[5]}:${match[6]}${match[7]}` : `${match[1]}-${match[2]}-${match[3]}`;
}

function readVevent(vevent) {
    const event = new ical.Event(vevent);
    const out = {
        uid: event.uid || null,
        title: event.summary || null,
        description: event.description || null,
        location: event.location || null
    };
    if (vevent.hasProperty('dtstart')) {
        out.start = readTime(event.startDate);
        out.end = readTime(event.endDate);
        out.allDay = !!out.start.date;
    }
    const recurrenceId = vevent.getFirstPropertyValue('recurrence-id');
    if (recurrenceId) {
        out.recurrenceId = readTime(recurrenceId);
    }
    const status = vevent.getFirstPropertyValue('status');
    if (status) {
        out.status = String(status).toLowerCase();
    }
    const sequence = vevent.getFirstPropertyValue('sequence');
    if (Number.isInteger(sequence)) {
        out.sequence = sequence;
    }
    const transp = vevent.getFirstPropertyValue('transp');
    out.busy = !(transp && String(transp).toUpperCase() === 'TRANSPARENT');
    const klass = vevent.getFirstPropertyValue('class');
    out.visibility = klass && ['PRIVATE', 'CONFIDENTIAL'].includes(String(klass).toUpperCase()) ? 'private' : 'default';

    const recurrence = [];
    for (const prop of vevent.getAllProperties()) {
        if (['rrule', 'exdate', 'rdate'].includes(prop.name)) {
            const values = prop.getValues().map(value => (typeof value.toICALString === 'function' ? value.toICALString() : value.toString()));
            recurrence.push(`${prop.name.toUpperCase()}:${values.join(',')}`);
        }
    }
    if (recurrence.length) {
        out.recurrence = recurrence;
    }

    const organizer = vevent.getFirstProperty('organizer');
    if (organizer && calAddress(organizer.getFirstValue())) {
        out.organizer = { address: calAddress(organizer.getFirstValue()) };
        if (organizer.getParameter('cn')) {
            out.organizer.name = String(organizer.getParameter('cn'));
        }
    }
    out.attendees = vevent
        .getAllProperties('attendee')
        .filter(prop => calAddress(prop.getFirstValue()))
        .map(prop => {
            const attendee = { address: calAddress(prop.getFirstValue()) };
            if (prop.getParameter('cn')) {
                attendee.name = String(prop.getParameter('cn'));
            }
            attendee.role = ROLE_FROM_ICAL[String(prop.getParameter('role') || '').toUpperCase()] || 'required';
            attendee.status = String(prop.getParameter('partstat') || 'needs-action').toLowerCase();
            return attendee;
        });
    out.reminders = vevent
        .getAllSubcomponents('valarm')
        .map(valarm => valarm.getFirstPropertyValue('trigger'))
        .filter(trigger => trigger && typeof trigger.toSeconds === 'function')
        .map(trigger => ({ minutesBefore: Math.max(0, Math.round(-trigger.toSeconds() / 60)) }));
    return out;
}

/**
 * The events of an iCalendar document, the series first and its exceptions after it
 * @param {string|Buffer} content
 * @returns {Object[]} normalized event inputs
 * @throws 400 when the content is not iCalendar or holds no event
 */
function eventsFromICalendar(content) {
    let comp;
    try {
        comp = parseICalendar(content);
    } catch (err) {
        throw statusError(`Invalid iCalendar data: ${err.message}`, 'InvalidICalendar', 400);
    }
    return eventsFromComponent(comp);
}

// The same for a document that is parsed already, by a caller that runs under a time limit itself
function eventsFromComponent(comp) {
    // a bare VEVENT is accepted as well as a VCALENDAR
    const vevents = comp.name === 'vevent' ? [comp] : comp.getAllSubcomponents('vevent');
    if (!vevents.length) {
        throw statusError('The iCalendar data holds no event', 'InvalidICalendar', 400);
    }
    return vevents.map(readVevent).sort((a, b) => (a.recurrenceId ? 1 : 0) - (b.recurrenceId ? 1 : 0));
}

module.exports = { eventToICalendar, eventsFromICalendar: boundedICal(eventsFromICalendar), eventsFromComponent };
