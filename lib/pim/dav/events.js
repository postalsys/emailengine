'use strict';

// CalDAV events: one stored iCalendar resource holds an event, or a recurring series with its
// changed occurrences (VEVENTs sharing the UID, the changed ones carrying RECURRENCE-ID). Reads
// turn a resource into normalized events, and expand a series inside a window; writes patch the
// stored resource, so whatever a client stored that the model does not carry (categories, custom
// X- properties, alarms it set) survives an edit made through EmailEngine.

const crypto = require('crypto');
const ical = require('ical.js');
const { statusError } = require('../../utils/status-error');
const { parseICalendar, boundedICal } = require('../../utils/icalendar');
const { calAddress } = require('../../calendar/invitation');
const { eventsFromICalendar } = require('../ical');
const { toIanaZone } = require('../time');
const { buildVTimezone } = require('@postalsys/dav-client');

const METADATA_PROPERTY = 'x-emailengine-metadata';
const ROLE_TO_ICAL = { required: 'REQ-PARTICIPANT', optional: 'OPT-PARTICIPANT', resource: 'NON-PARTICIPANT', chair: 'CHAIR' };

// Occurrence and exception ids: the resource id and the original start, compact
const OCCURRENCE_SEPARATOR = '~';

function compactInstant(boundary) {
    if (!boundary) {
        return '';
    }
    return boundary.date ? boundary.date.replace(/-/g, '') : new Date(boundary.dateTime).toISOString().replace(/[-:]/g, '').slice(0, 15) + 'Z';
}

/**
 * Splits an event id into its resource and, for an occurrence, the original start
 * @param {string} id
 * @returns {{resource: string, recurrence: string|null}}
 */
function splitEventId(id) {
    const at = String(id).indexOf(OCCURRENCE_SEPARATOR);
    return at < 0 ? { resource: id, recurrence: null } : { resource: id.slice(0, at), recurrence: id.slice(at + 1) };
}

function parseCalendar(text) {
    try {
        return parseICalendar(String(text));
    } catch (err) {
        throw statusError(`The server returned invalid iCalendar data: ${err.message}`, 'InvalidICalendar', 502);
    }
}

// Every zone the events name is defined in the document itself, so a time never resolves through
// ical.js TimezoneService: that registry is shared by all accounts of the worker
function defineZones(comp) {
    const defined = new Set(comp.getAllSubcomponents('vtimezone').map(entry => entry.getFirstPropertyValue('tzid')));
    const missing = new Map();
    for (const vevent of comp.getAllSubcomponents('vevent')) {
        for (const prop of vevent.getAllProperties()) {
            const tzid = prop.getParameter('tzid');
            const year = tzid && !defined.has(tzid) ? parseInt(prop.toJSON()[3], 10) : 0;
            if (year) {
                missing.set(tzid, (missing.get(tzid) || []).concat(year));
            }
        }
    }
    for (const [tzid, years] of missing) {
        const zone = toIanaZone(tzid);
        if (zone) {
            addZone(comp, tzid, zone, Math.min(...years) - 1, Math.max(...years, new Date().getUTCFullYear()) + 5);
        }
    }
}

function addZone(comp, tzid, zone, fromYear, toYear) {
    const vtimezone = new ical.Component(ical.parse(`BEGIN:VCALENDAR\r\n${buildVTimezone(zone, fromYear, toYear)}\r\nEND:VCALENDAR`)).getFirstSubcomponent(
        'vtimezone'
    );
    vtimezone.updatePropertyWithValue('tzid', tzid);
    comp.addSubcomponent(vtimezone);
}

function selfOf(attendees, organizer, ownAddresses) {
    const own = new Set((ownAddresses || []).map(address => address.toLowerCase()));
    const isOrganizer = !!(organizer && own.has(organizer.address));
    const self = attendees.find(attendee => own.has(attendee.address));
    return { organizer: isOrganizer, status: self ? self.status : isOrganizer ? 'accepted' : 'needs-action' };
}

// The first entry of each key
function indexBy(entries, keyOf) {
    const index = new Map();
    for (const entry of entries) {
        const key = keyOf(entry);
        if (!index.has(key)) {
            index.set(key, entry);
        }
    }
    return index;
}

/**
 * The events of a stored resource
 * @param {string} text - iCalendar
 * @param {Object} ctx - { resourceId, calendar, etag, ownAddresses }
 * @returns {{series: Object|null, exceptions: Object[], events: Object[]}} events is every VEVENT
 */
function readResource(text, ctx) {
    const comp = parseCalendar(text);
    defineZones(comp);
    const vevents = comp.getAllSubcomponents('vevent');
    const read = eventsFromICalendar(comp.toString());
    // the first VEVENT of each original start, indexed once: a scan per event is quadratic
    const byStart = indexBy(vevents, entry => compactInstant(readRecurrenceId(entry)));
    const events = read.map(event => {
        // matched by original start, never by position: the parsed list is sorted series first
        const vevent = byStart.get(compactInstant(event.recurrenceId));
        const isException = !!event.recurrenceId;
        const normalized = Object.assign({}, event, {
            id: isException ? `${ctx.resourceId}${OCCURRENCE_SEPARATOR}${compactInstant(event.recurrenceId)}` : ctx.resourceId,
            calendar: ctx.calendar,
            type: isException ? 'exception' : event.recurrence && event.recurrence.some(rule => /^RRULE/i.test(rule)) ? 'series' : 'single',
            seriesId: isException ? ctx.resourceId : null,
            recurrenceId: event.recurrenceId || null,
            status: event.status || 'confirmed',
            self: selfOf(event.attendees || [], event.organizer, ctx.ownAddresses),
            organizer: event.organizer || null,
            conference: null,
            // one resource holds the series and its exceptions under one etag, so each event is
            // fingerprinted by its own VEVENT: a change to the series is not a change to every
            // exception, nor the other way round
            etag: vevent ? veventFingerprint(vevent) : ctx.etag || null,
            created: readStamp(vevent, 'created'),
            updated: readStamp(vevent, 'last-modified')
        });
        const metadata = vevent && vevent.getFirstPropertyValue(METADATA_PROPERTY);
        if (metadata) {
            try {
                normalized.metadata = JSON.parse(metadata);
            } catch {
                // not ours to read
            }
        }
        return normalized;
    });
    const series = events.find(event => event.type !== 'exception') || null;
    return { series, exceptions: events.filter(event => event.type === 'exception'), events };
}

// What a VEVENT says, without the stamps every write moves
function veventFingerprint(vevent) {
    const text = vevent
        .toString()
        .split(/\r?\n/)
        .filter(line => !/^(DTSTAMP|LAST-MODIFIED)[;:]/i.test(line))
        .join('\n');
    return crypto.createHash('sha1').update(text).digest('hex');
}

function readStamp(vevent, name) {
    const value = vevent && vevent.getFirstPropertyValue(name);
    return value && typeof value.toJSDate === 'function' ? value.toJSDate().toISOString() : null;
}

function readRecurrenceId(vevent) {
    const value = vevent.getFirstPropertyValue('recurrence-id');
    if (!value) {
        return null;
    }
    return value.isDate ? { date: value.toString() } : { dateTime: value.toJSDate().toISOString() };
}

/**
 * The occurrences of a resource inside a window: plain occurrences of a series, its exceptions in
 * their place, a single event as it is
 * @param {string} text
 * @param {Object} ctx - { resourceId, calendar, etag, ownAddresses }
 * @param {string} start - ISO
 * @param {string} end - ISO
 * @returns {Object[]}
 */
function expandResource(text, ctx, start, end) {
    const { series, exceptions } = readResource(text, ctx);
    const startMs = Date.parse(start);
    const endMs = Date.parse(end);
    const overlaps = event => {
        const from = Date.parse(event.start.date || event.start.dateTime);
        const to = event.end ? Date.parse(event.end.date || event.end.dateTime) : from;
        return from < endMs && (to > startMs || (to === from && from >= startMs));
    };

    if (!series || series.type === 'single') {
        return (series ? [series] : []).concat(exceptions).filter(event => event.start && overlaps(event));
    }

    const comp = parseCalendar(text);
    defineZones(comp);
    const master = comp.getAllSubcomponents('vevent').find(entry => !entry.getFirstProperty('recurrence-id'));
    const icalEvent = new ical.Event(master, { strictExceptions: true });
    const byRecurrence = new Map(exceptions.map(event => [compactInstant(event.recurrenceId), event]));
    const durationMs = series.end ? Date.parse(series.end.date || series.end.dateTime) - Date.parse(series.start.date || series.start.dateTime) : 0;

    const out = [];
    const iterator = icalEvent.iterator();
    let next;
    let guard = 0;
    while ((next = iterator.next()) && guard++ < 5000) {
        const occurrenceStart = next.toJSDate().getTime();
        if (occurrenceStart >= endMs) {
            break;
        }
        const recurrenceId = series.allDay ? { date: next.toString() } : { dateTime: new Date(occurrenceStart).toISOString(), timeZone: series.start.timeZone };
        const key = compactInstant(recurrenceId);
        const exception = byRecurrence.get(key);
        if (exception) {
            if (exception.status !== 'cancelled' && overlaps(exception)) {
                out.push(exception);
            }
            continue;
        }
        if (occurrenceStart + durationMs <= startMs && !(durationMs === 0 && occurrenceStart >= startMs)) {
            continue;
        }
        const occurrence = Object.assign({}, series, {
            id: `${ctx.resourceId}${OCCURRENCE_SEPARATOR}${key}`,
            type: 'occurrence',
            seriesId: ctx.resourceId,
            recurrenceId,
            start: series.allDay ? { date: next.toString() } : { dateTime: new Date(occurrenceStart).toISOString(), timeZone: series.start.timeZone },
            end: series.allDay
                ? { date: new Date(Date.parse(`${next.toString()}T00:00:00Z`) + durationMs).toISOString().slice(0, 10) }
                : { dateTime: new Date(occurrenceStart + durationMs).toISOString(), timeZone: series.start.timeZone }
        });
        delete occurrence.recurrence;
        out.push(occurrence);
    }
    // an exception moved into the window from a date outside it
    const listed = new Set(out.map(event => event.id));
    for (const exception of exceptions) {
        if (!listed.has(exception.id) && exception.status !== 'cancelled' && overlaps(exception)) {
            listed.add(exception.id);
            out.push(exception);
        }
    }
    return out;
}

// -- writes

function icalTime(boundary, zone) {
    if (boundary.date) {
        return ical.Time.fromDateString(boundary.date);
    }
    const utc = ical.Time.fromJSDate(new Date(boundary.dateTime), true);
    if (!zone) {
        return utc;
    }
    return utc.convertToZone(zone);
}

function ensureZone(comp, zone, year) {
    if (!zone || zone === 'Etc/UTC' || zone === 'UTC' || !toIanaZone(zone)) {
        return null;
    }
    if (!comp.getAllSubcomponents('vtimezone').some(entry => entry.getFirstPropertyValue('tzid') === zone)) {
        addZone(comp, zone, zone, year - 1, year + 5);
    }
    return zone;
}

function setTime(vevent, name, boundary, comp) {
    vevent.removeAllProperties(name);
    if (!boundary) {
        return;
    }
    const zone = boundary.date ? null : ensureZone(comp, boundary.timeZone, new Date(boundary.dateTime).getUTCFullYear());
    const time = icalTime(boundary, zone && comp.getTimeZoneByID(zone));
    const prop = vevent.addPropertyWithValue(name, time);
    if (zone) {
        prop.setParameter('tzid', zone);
    }
}

function setText(vevent, name, value) {
    vevent.removeAllProperties(name);
    if (value) {
        vevent.updatePropertyWithValue(name, value);
    }
}

/**
 * Writes the fields of an input onto a VEVENT; fields the input does not name are left as stored
 * @param {Object} vevent - ical.js component
 * @param {Object} input - normalized event input (times already normalized)
 * @param {Object} comp - the VCALENDAR, for time zone definitions
 */
function applyInput(vevent, input, comp) {
    if ('title' in input) {
        setText(vevent, 'summary', input.title);
    }
    if ('description' in input) {
        setText(vevent, 'description', input.description);
    }
    if ('location' in input) {
        setText(vevent, 'location', input.location);
    }
    if (input.start) {
        setTime(vevent, 'dtstart', input.start, comp);
        vevent.removeAllProperties('duration');
    }
    if (input.end) {
        setTime(vevent, 'dtend', input.end, comp);
    }
    if ('recurrence' in input) {
        for (const name of ['rrule', 'exdate', 'rdate']) {
            vevent.removeAllProperties(name);
        }
        for (const rule of input.recurrence || []) {
            const [name, value] = rule.includes(':') ? [rule.slice(0, rule.indexOf(':')).toLowerCase(), rule.slice(rule.indexOf(':') + 1)] : ['rrule', rule];
            if (name === 'rrule') {
                vevent.addPropertyWithValue('rrule', ical.Recur.fromString(value));
            } else if (name === 'exdate' || name === 'rdate') {
                const prop = new ical.Property(ical.parse.property(`${name.toUpperCase()}:${value}`));
                vevent.addProperty(prop);
            }
        }
    }
    if ('attendees' in input) {
        vevent.removeAllProperties('attendee');
        for (const attendee of input.attendees || []) {
            const prop = new ical.Property('attendee');
            prop.setValue(`mailto:${attendee.address}`);
            if (attendee.name) {
                prop.setParameter('cn', attendee.name);
            }
            prop.setParameter('role', ROLE_TO_ICAL[attendee.role] || 'REQ-PARTICIPANT');
            prop.setParameter('partstat', 'NEEDS-ACTION');
            prop.setParameter('rsvp', 'TRUE');
            vevent.addProperty(prop);
        }
    }
    if ('busy' in input) {
        vevent.updatePropertyWithValue('transp', input.busy === false ? 'TRANSPARENT' : 'OPAQUE');
    }
    if ('visibility' in input) {
        vevent.updatePropertyWithValue('class', input.visibility === 'private' ? 'PRIVATE' : 'PUBLIC');
    }
    if ('reminders' in input) {
        for (const valarm of vevent.getAllSubcomponents('valarm')) {
            vevent.removeSubcomponent(valarm);
        }
        for (const reminder of input.reminders || []) {
            const valarm = new ical.Component('valarm');
            valarm.updatePropertyWithValue('action', 'DISPLAY');
            valarm.updatePropertyWithValue('description', input.title || vevent.getFirstPropertyValue('summary') || 'Reminder');
            valarm.updatePropertyWithValue('trigger', ical.Duration.fromSeconds(-60 * (reminder.minutesBefore || 0)));
            vevent.addSubcomponent(valarm);
        }
    }
    if ('metadata' in input) {
        vevent.removeAllProperties(METADATA_PROPERTY);
        if (input.metadata && Object.keys(input.metadata).length) {
            vevent.updatePropertyWithValue(METADATA_PROPERTY, JSON.stringify(input.metadata));
        }
    }
}

function touch(vevent, bumpSequence) {
    const now = ical.Time.fromJSDate(new Date(), true);
    vevent.updatePropertyWithValue('dtstamp', now);
    vevent.updatePropertyWithValue('last-modified', now);
    if (bumpSequence) {
        vevent.updatePropertyWithValue('sequence', (Number(vevent.getFirstPropertyValue('sequence')) || 0) + 1);
    }
}

// Changes attendees have to see: what, when and where
const SCHEDULING_FIELDS = ['start', 'end', 'recurrence', 'location', 'title'];

/**
 * A new resource for an event
 * @param {Object} input
 * @param {Object} opts - { uid, organizer: { address, name } }
 * @returns {string} iCalendar
 */
function createResource(input, opts) {
    const comp = new ical.Component('vcalendar');
    comp.updatePropertyWithValue('prodid', '-//Postal Systems//EmailEngine//EN');
    comp.updatePropertyWithValue('version', '2.0');
    const vevent = new ical.Component('vevent');
    vevent.updatePropertyWithValue('uid', opts.uid);
    comp.addSubcomponent(vevent);
    applyInput(vevent, input, comp);
    if (input.attendees && input.attendees.length && opts.organizer && opts.organizer.address) {
        const organizer = new ical.Property('organizer');
        organizer.setValue(`mailto:${opts.organizer.address}`);
        if (opts.organizer.name) {
            organizer.setParameter('cn', opts.organizer.name);
        }
        vevent.addProperty(organizer);
    }
    vevent.updatePropertyWithValue('sequence', 0);
    vevent.updatePropertyWithValue('created', ical.Time.fromJSDate(new Date(), true));
    touch(vevent, false);
    return comp.toString();
}

function findVevent(comp, recurrence) {
    return comp.getAllSubcomponents('vevent').find(entry => {
        const rid = readRecurrenceId(entry);
        return recurrence ? rid && compactInstant(rid) === recurrence : !rid;
    });
}

// The original start of an occurrence, from its compact id, as the master's DTSTART would write it
function recurrenceTime(master, recurrence) {
    const dtstart = master.getFirstProperty('dtstart');
    const value = dtstart.getFirstValue();
    if (value.isDate) {
        return ical.Time.fromDateString(`${recurrence.slice(0, 4)}-${recurrence.slice(4, 6)}-${recurrence.slice(6, 8)}`);
    }
    const utc = ical.Time.fromDateTimeString(
        `${recurrence.slice(0, 4)}-${recurrence.slice(4, 6)}-${recurrence.slice(6, 8)}T${recurrence.slice(9, 11)}:${recurrence.slice(11, 13)}:${recurrence.slice(13, 15)}Z`
    );
    const tzid = dtstart.getParameter('tzid');
    const zone = tzid && master.getTimeZoneByID(tzid);
    return zone ? utc.convertToZone(zone) : utc;
}

/**
 * Applies a change to a stored resource
 * @param {string} text - the stored iCalendar
 * @param {Object} opts - { recurrence (occurrence key or null), scope, input }
 * @returns {{text: string, scheduling: boolean}} the new iCalendar and whether attendees have to hear of it
 */
function updateResource(text, opts) {
    const comp = parseCalendar(text);
    defineZones(comp);
    const scheduling = SCHEDULING_FIELDS.some(field => field in opts.input) || 'attendees' in opts.input;
    let target;
    if (opts.recurrence && opts.scope !== 'series') {
        target = findVevent(comp, opts.recurrence);
        if (!target) {
            // the first change to an occurrence: an exception starting as a copy of the series
            const master = findVevent(comp, null);
            // a deep copy: ical.js components share their jCal arrays
            target = new ical.Component(JSON.parse(JSON.stringify(master.toJSON())));
            for (const name of ['rrule', 'exdate', 'rdate']) {
                target.removeAllProperties(name);
            }
            const rid = recurrenceTime(master, opts.recurrence);
            const ridProp = target.addPropertyWithValue('recurrence-id', rid);
            const tzid = master.getFirstProperty('dtstart').getParameter('tzid');
            if (tzid && !rid.isDate) {
                ridProp.setParameter('tzid', tzid);
            }
            // the occurrence keeps its own times unless the change moves it
            const duration = master.getFirstPropertyValue('dtend')
                ? master.getFirstPropertyValue('dtend').subtractDate(master.getFirstPropertyValue('dtstart'))
                : null;
            target.removeAllProperties('dtstart');
            const startProp = target.addPropertyWithValue('dtstart', rid.clone());
            if (tzid && !rid.isDate) {
                startProp.setParameter('tzid', tzid);
            }
            if (duration) {
                target.removeAllProperties('dtend');
                const end = rid.clone();
                end.addDuration(duration);
                const endProp = target.addPropertyWithValue('dtend', end);
                if (tzid && !rid.isDate) {
                    endProp.setParameter('tzid', tzid);
                }
            }
            comp.addSubcomponent(target);
        }
    } else {
        target = findVevent(comp, null) || comp.getFirstSubcomponent('vevent');
    }
    if (!target) {
        throw statusError('Event was not found', 'EventNotFound', 404);
    }
    applyInput(target, opts.input, comp);
    touch(target, scheduling);
    return { text: comp.toString(), scheduling };
}

/**
 * Removes one occurrence from a series: an EXDATE on the series, and the exception if one exists
 * @returns {string} iCalendar
 */
function removeOccurrence(text, recurrence) {
    const comp = parseCalendar(text);
    defineZones(comp);
    const master = findVevent(comp, null);
    if (!master) {
        throw statusError('Event was not found', 'EventNotFound', 404);
    }
    const exception = findVevent(comp, recurrence);
    if (exception) {
        comp.removeSubcomponent(exception);
    }
    const time = recurrenceTime(master, recurrence);
    const prop = master.addPropertyWithValue('exdate', time);
    const tzid = master.getFirstProperty('dtstart').getParameter('tzid');
    if (tzid && !time.isDate) {
        prop.setParameter('tzid', tzid);
    }
    touch(master, true);
    return comp.toString();
}

/**
 * Sets the account's own answer on every VEVENT of a resource it was invited to
 * @returns {{text: string, organizer: string|null}}
 */
function setPartstat(text, ownAddresses, status) {
    const comp = parseCalendar(text);
    const own = new Set(ownAddresses.map(address => address.toLowerCase()));
    let found = false;
    let organizer = null;
    for (const vevent of comp.getAllSubcomponents('vevent')) {
        organizer = organizer || calAddress(vevent.getFirstPropertyValue('organizer'));
        for (const prop of vevent.getAllProperties('attendee')) {
            if (own.has(calAddress(prop.getFirstValue()))) {
                prop.setParameter('partstat', { accepted: 'ACCEPTED', tentative: 'TENTATIVE', declined: 'DECLINED' }[status]);
                prop.removeParameter('rsvp');
                found = true;
            }
        }
        vevent.updatePropertyWithValue('dtstamp', ical.Time.fromJSDate(new Date(), true));
    }
    if (!found) {
        throw statusError('The account is not an attendee of this event', 'NotAnAttendee', 400);
    }
    return { text: comp.toString(), organizer };
}

/**
 * The UID of a resource, and whether a resource is one EmailEngine can write: a VCALENDAR whose
 * VEVENTs share one UID
 */
function resourceUid(text) {
    const comp = parseCalendar(text);
    const uids = new Set(comp.getAllSubcomponents('vevent').map(entry => entry.getFirstPropertyValue('uid')));
    if (uids.size !== 1) {
        throw statusError('An imported calendar resource has to hold the events of exactly one UID', 'InvalidICalendar', 400);
    }
    return [...uids][0];
}

function sequenceOf(vevent) {
    return Number(vevent && vevent.getFirstPropertyValue('sequence')) || 0;
}

function ridKey(vevent) {
    const rid = readRecurrenceId(vevent);
    return rid ? compactInstant(rid) : null;
}

// An attendee's answer from a REPLY onto the stored event, for the VEVENT it names
function applyReply(stored, incoming, sender) {
    let changed = false;
    const targets = indexBy(stored.getAllSubcomponents('vevent'), ridKey);
    for (const answer of incoming.getAllSubcomponents('vevent')) {
        const attendee = answer.getAllProperties('attendee').find(prop => calAddress(prop.getFirstValue()) === sender);
        if (!attendee) {
            return { reason: 'sender-mismatch' };
        }
        const target = targets.get(ridKey(answer));
        if (!target) {
            continue;
        }
        if (sequenceOf(answer) < sequenceOf(target)) {
            return { reason: 'stale' };
        }
        const partstat = attendee.getParameter('partstat');
        const listed = target.getAllProperties('attendee').find(prop => calAddress(prop.getFirstValue()) === sender);
        if (listed && partstat && listed.getParameter('partstat') !== partstat) {
            listed.setParameter('partstat', partstat);
            listed.removeParameter('rsvp');
            changed = true;
        }
    }
    return changed ? { text: stored.toString() } : { reason: 'unchanged' };
}

// Occurrences the organizer changed on their own, put into the stored series. Each one is compared
// with the stored version of the same occurrence, or with the series when it was never changed
function mergeOccurrences(stored, incoming, own) {
    const master = findVevent(stored, null);
    const current = indexBy(stored.getAllSubcomponents('vevent'), ridKey);
    let changed = false;
    for (const vevent of incoming.getAllSubcomponents('vevent')) {
        const key = ridKey(vevent);
        const known = current.get(key);
        if (known ? sequenceOf(vevent) <= sequenceOf(known) : sequenceOf(vevent) < sequenceOf(master)) {
            continue;
        }
        const base = known || master;
        const answered = base && base.getAllProperties('attendee').find(prop => own.has(calAddress(prop.getFirstValue())));
        const copy = new ical.Component(JSON.parse(JSON.stringify(vevent.toJSON())));
        keepAnswer(copy, own, answered && answered.getParameter('partstat'));
        if (known) {
            stored.removeSubcomponent(known);
        }
        stored.addSubcomponent(copy);
        current.set(key, copy);
        changed = true;
    }
    if (!changed) {
        return { reason: 'stale' };
    }
    const zones = new Set(stored.getAllSubcomponents('vtimezone').map(zone => zone.getFirstPropertyValue('tzid')));
    for (const zone of incoming.getAllSubcomponents('vtimezone')) {
        if (!zones.has(zone.getFirstPropertyValue('tzid'))) {
            stored.addSubcomponent(new ical.Component(JSON.parse(JSON.stringify(zone.toJSON()))));
        }
    }
    return { text: stored.toString() };
}

// Writes the account's own answer onto a VEVENT the organizer sent, which says needs-action
function keepAnswer(vevent, own, partstat) {
    for (const prop of partstat ? vevent.getAllProperties('attendee') : []) {
        if (own.has(calAddress(prop.getFirstValue()))) {
            prop.setParameter('partstat', partstat);
        }
    }
}

// The organizer's new version of an event, keeping the account's own answers
function applyRequest(stored, incoming, ownAddresses) {
    const own = new Set(ownAddresses);
    if (!findVevent(incoming, null)) {
        return mergeOccurrences(stored, incoming, own);
    }
    const storedMaster = findVevent(stored, null) || stored.getFirstSubcomponent('vevent');
    const incomingMaster = findVevent(incoming, null) || incoming.getFirstSubcomponent('vevent');
    if (sequenceOf(incomingMaster) <= sequenceOf(storedMaster) && ridKey(incomingMaster) === ridKey(storedMaster)) {
        return { reason: 'stale' };
    }
    const answers = new Map();
    for (const vevent of stored.getAllSubcomponents('vevent')) {
        for (const prop of vevent.getAllProperties('attendee')) {
            if (own.has(calAddress(prop.getFirstValue()))) {
                answers.set(ridKey(vevent), prop.getParameter('partstat'));
            }
        }
    }
    incoming.removeAllProperties('method');
    for (const vevent of incoming.getAllSubcomponents('vevent')) {
        keepAnswer(vevent, own, answers.get(ridKey(vevent)) || answers.get(null));
    }
    return { text: incoming.toString() };
}

/**
 * Applies an iTIP message to a stored event, when its sender is the one it speaks for
 * @param {string} storedText - the stored iCalendar
 * @param {Object} incoming - the message's VCALENDAR (ical.js component)
 * @param {Object} opts - { method, sender, ownAddresses }
 * @returns {{text?: string, deleted?: boolean, reason?: string}} the new text, or why nothing applies
 */
function applyItip(storedText, incoming, opts) {
    const stored = parseCalendar(storedText);
    const storedMaster = findVevent(stored, null) || stored.getFirstSubcomponent('vevent');
    const organizer = calAddress(storedMaster && storedMaster.getFirstPropertyValue('organizer'));
    const own = (opts.ownAddresses || []).map(address => address.toLowerCase());

    if (opts.method === 'REPLY') {
        // only the organizer's copy takes answers, and only from the attendee who gives them
        if (!organizer || !own.includes(organizer)) {
            return { reason: 'not-organizer' };
        }
        return applyReply(stored, incoming, opts.sender);
    }

    if (opts.method === 'REQUEST' || opts.method === 'CANCEL') {
        const incomingOrganizer = calAddress(
            (incoming.getFirstSubcomponent('vevent') || { getFirstPropertyValue: () => null }).getFirstPropertyValue('organizer')
        );
        if (!organizer || organizer !== opts.sender || incomingOrganizer !== organizer) {
            return { reason: 'sender-mismatch' };
        }
        if (opts.method === 'REQUEST') {
            return applyRequest(stored, incoming, own);
        }
        const cancelled = incoming.getFirstSubcomponent('vevent');
        if (sequenceOf(cancelled) < sequenceOf(storedMaster)) {
            return { reason: 'stale' };
        }
        const key = ridKey(cancelled);
        if (key) {
            return { text: removeOccurrence(storedText, key) };
        }
        return { deleted: true, text: '' };
    }

    return { reason: 'unsupported-method' };
}

// Everything that reads content of a calendar runs under a time limit, see boundedICal()
module.exports = {
    OCCURRENCE_SEPARATOR,
    METADATA_PROPERTY,
    splitEventId,
    compactInstant,
    setText,
    touch,
    readResource: boundedICal(readResource),
    expandResource: boundedICal(expandResource),
    createResource: boundedICal(createResource),
    updateResource: boundedICal(updateResource),
    removeOccurrence: boundedICal(removeOccurrence),
    setPartstat: boundedICal(setPartstat),
    resourceUid: boundedICal(resourceUid),
    parseCalendar: boundedICal(parseCalendar),
    applyItip: boundedICal(applyItip)
};
