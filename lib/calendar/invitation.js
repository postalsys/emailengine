'use strict';

// Meeting invitations that arrive by email (iTIP over iMIP, RFC 5546 and RFC 6047): reading the
// full invitation out of a text/calendar part and building the REPLY that answers it.
//
// Pure: no Redis, no network. lib/calendar/message-invitations.js loads the parts of a stored
// message, and the reply is queued through the normal submit pipeline, so it is an ordinary sent
// message (outbox, messageSent, the Sent folder) on every backend.
//
// lib/calendar-event.js keeps its own lighter parse for the messageNew webhook: its payload shape
// (a single event, the organizer as a mailto: string) is published and stays as it is.

const ical = require('ical.js');
const { statusError } = require('../utils/status-error');
const { parseICalendar, boundedICal } = require('../utils/icalendar');

// The answers an attendee can give: the PARTSTAT each is written as, and the subject prefix and
// body wording of the reply email (the ones Outlook, Google and Apple use, so the organizer's
// client files it like any other reply)
const RSVP_ANSWERS = {
    accepted: { partstat: 'ACCEPTED', subject: 'Accepted', verb: 'accepted' },
    tentative: { partstat: 'TENTATIVE', subject: 'Tentatively accepted', verb: 'tentatively accepted' },
    declined: { partstat: 'DECLINED', subject: 'Declined', verb: 'declined' }
};

// What a reply carries over from the request it answers. RFC 5546 3.2.3 requires ATTENDEE,
// DTSTAMP, ORGANIZER, UID and (for an instance) RECURRENCE-ID; the rest is what organizer clients
// use to match and display the reply. Description, alarms, attachments and the other attendees
// are left out: they are the organizer's own data and a reply has no business echoing them.
const REPLY_PROPERTIES = new Set([
    'uid',
    'sequence',
    'recurrence-id',
    'dtstart',
    'dtend',
    'duration',
    'summary',
    'location',
    'organizer',
    'rrule',
    'rdate',
    'exdate'
]);

/**
 * The bare address of a calendar user value: `mailto:Ann@Example.com` becomes `ann@example.com`
 * @param {string} value
 * @returns {string|null}
 */
function calAddress(value) {
    if (typeof value !== 'string') {
        return null;
    }
    const address = value
        .replace(/^mailto:/i, '')
        .trim()
        .toLowerCase();
    return address.includes('@') ? address : null;
}

// A participant in the address shape the rest of the API uses ({ name, address })
function readParticipant(prop) {
    const address = prop && calAddress(prop.getFirstValue());
    if (!address) {
        return null;
    }
    const name = prop.getParameter('cn');
    return name ? { name: String(name), address } : { address };
}

function readAttendee(prop) {
    const entry = readParticipant(prop);
    if (!entry) {
        return null;
    }
    const role = prop.getParameter('role');
    const partstat = prop.getParameter('partstat');
    entry.role = role ? String(role).toLowerCase() : 'req-participant';
    entry.status = partstat ? String(partstat).toLowerCase() : 'needs-action';
    const rsvp = prop.getParameter('rsvp');
    if (rsvp) {
        entry.rsvp = String(rsvp).toUpperCase() === 'TRUE';
    }
    return entry;
}

// A DATE value is an all-day boundary and stays a calendar date: turning it into an instant would
// move it a day for every reader west of UTC
function readTime(time) {
    if (!time) {
        return null;
    }
    if (time.isDate) {
        return { date: time.toString() };
    }
    const out = { dateTime: time.toJSDate().toISOString() };
    const zone = time.zone && time.zone.tzid;
    if (zone && zone !== 'floating') {
        out.timeZone = zone;
    }
    return out;
}

function eventSummary(vevent, method) {
    const event = new ical.Event(vevent);

    let start = null;
    let end = null;
    if (vevent.hasProperty('dtstart')) {
        start = readTime(event.startDate);
        // Without DTEND and DURATION ical.js reports the start again, which is what RFC 5545
        // 3.6.1 means for a DATE-TIME start; for a DATE start it means one day
        end = vevent.hasProperty('dtend') || vevent.hasProperty('duration') ? readTime(event.endDate) : null;
    }

    const recurrenceIdProp = vevent.getFirstProperty('recurrence-id');
    const sequence = vevent.getFirstPropertyValue('sequence');
    const status = vevent.getFirstPropertyValue('status');
    const rrules = vevent.getAllProperties('rrule').map(prop => `RRULE:${prop.getFirstValue().toString()}`);

    return {
        uid: event.uid,
        method: method || null,
        sequence: Number.isInteger(sequence) ? sequence : 0,
        status: status ? String(status).toLowerCase() : null,
        title: event.summary || null,
        description: event.description || null,
        location: event.location || null,
        start,
        end,
        allDay: !!(start && start.date),
        ...(rrules.length && { recurrence: rrules }),
        recurrenceId: recurrenceIdProp ? readTime(recurrenceIdProp.getFirstValue()) : null,
        organizer: readParticipant(vevent.getFirstProperty('organizer')),
        attendees: vevent
            .getAllProperties('attendee')
            .map(readAttendee)
            .filter(entry => entry)
    };
}

/**
 * Reads an iCalendar invitation: the method and every VEVENT (the series and its exceptions share
 * a UID, a request for one instance carries a RECURRENCE-ID)
 *
 * @param {string|Buffer} content - iCalendar text
 * @returns {{method: string|null, events: Object[]}|null} null when it holds no VEVENT with a UID
 * @throws When the content is not parseable iCalendar data
 */
function parseInvitation(content) {
    const comp = parseICalendar(content);
    const methodValue = comp.getFirstPropertyValue('method');
    const method = methodValue ? String(methodValue).toUpperCase() : null;

    const events = comp
        .getAllSubcomponents('vevent')
        .filter(vevent => vevent.getFirstPropertyValue('uid'))
        .map(vevent => eventSummary(vevent, method));

    if (!events.length) {
        return null;
    }

    return { method, events };
}

/**
 * Whether an invitation can be answered. Only a REQUEST asks for an answer; a CANCEL, a REPLY or a
 * published calendar does not, and answering one would send the organizer a reply to nothing
 *
 * @param {{method: string|null, events: Object[]}} invitation
 * @returns {Object} the organizer to send the answer to
 */
function assertAnswerable(invitation) {
    if (invitation.method !== 'REQUEST') {
        throw statusError(
            `This calendar part is not an invitation (method ${invitation.method || 'none'}); only a REQUEST can be answered`,
            'NotAnInvitation',
            400
        );
    }
    const withOrganizer = invitation.events.find(event => event.organizer);
    if (!withOrganizer) {
        throw statusError('The invitation names no organizer to send the answer to', 'NoOrganizer', 400);
    }
    return withOrganizer.organizer;
}

/**
 * Builds the iCalendar REPLY answering an invitation (RFC 5546 3.2.3): every VEVENT of the
 * request, cut down to the properties a reply carries, with one ATTENDEE - the account - and its
 * answer. Time zone definitions the request carried are kept, since DTSTART may reference them.
 *
 * @param {string|Buffer} content - the request's iCalendar text
 * @param {Object} opts
 * @param {string} opts.status - accepted, tentative or declined
 * @param {string} opts.address - the address answering
 * @param {string} [opts.name] - its display name
 * @param {string} [opts.comment] - a note to the organizer
 * @param {string} [opts.uid] - answer only the events with this UID (a part can hold several)
 * @param {Date} [opts.now] - DTSTAMP, for tests
 * @returns {string} iCalendar text
 */
function buildReply(content, opts) {
    const answer = RSVP_ANSWERS[opts.status];
    if (!answer) {
        throw statusError(`Unknown answer "${opts.status}"`, 'InvalidStatus', 400);
    }
    if (!opts.address) {
        throw statusError('No address to answer from', 'NoAttendee', 400);
    }

    const source = parseICalendar(content);
    const reply = new ical.Component('vcalendar');
    reply.updatePropertyWithValue('prodid', '-//Postal Systems//EmailEngine//EN');
    reply.updatePropertyWithValue('version', '2.0');
    reply.updatePropertyWithValue('method', 'REPLY');

    for (const vtimezone of source.getAllSubcomponents('vtimezone')) {
        reply.addSubcomponent(new ical.Component(vtimezone.toJSON()));
    }

    const stamp = ical.Time.fromJSDate(opts.now || new Date(), true);
    const wanted = opts.address.toLowerCase();
    let answered = 0;

    for (const vevent of source.getAllSubcomponents('vevent')) {
        const uid = vevent.getFirstPropertyValue('uid');
        if (!uid || (opts.uid && uid !== opts.uid)) {
            continue;
        }

        const out = new ical.Component('vevent');
        for (const prop of vevent.getAllProperties()) {
            if (REPLY_PROPERTIES.has(prop.name)) {
                out.addProperty(new ical.Property(prop.toJSON()));
            }
        }
        out.updatePropertyWithValue('dtstamp', stamp);

        // The address as the organizer wrote it, since some organizer servers compare it literally
        const invited = vevent.getAllProperties('attendee').find(prop => calAddress(prop.getFirstValue()) === wanted);

        const attendee = new ical.Property('attendee');
        attendee.setValue(invited ? invited.getFirstValue() : `mailto:${opts.address}`);
        const name = opts.name || (invited && invited.getParameter('cn'));
        if (name) {
            attendee.setParameter('cn', String(name));
        }
        attendee.setParameter('partstat', answer.partstat);
        out.addProperty(attendee);

        if (opts.comment) {
            out.updatePropertyWithValue('comment', opts.comment);
        }

        reply.addSubcomponent(out);
        answered++;
    }

    if (!answered) {
        throw statusError('The invitation holds no event to answer', 'EventNotFound', 404);
    }

    return reply.toString();
}

/**
 * The subject of a reply email: "Accepted: Quarterly planning"
 * @param {string} status
 * @param {string} [title]
 * @returns {string}
 */
function replySubject(status, title) {
    return `${RSVP_ANSWERS[status].subject}: ${title || 'Invitation'}`;
}

/**
 * The plain text body of a reply email, for clients that do not read the calendar part
 * @param {string} status
 * @param {Object} opts - { name, address, title, comment }
 * @returns {string}
 */
function replyText(status, opts) {
    const who = opts.name || opts.address;
    const lines = [`${who} has ${RSVP_ANSWERS[status].verb} this invitation${opts.title ? `: ${opts.title}` : ''}.`];
    if (opts.comment) {
        lines.push('', opts.comment);
    }
    return lines.join('\n');
}

module.exports = {
    RSVP_ANSWERS,
    calAddress,
    parseInvitation: boundedICal(parseInvitation),
    assertAnswerable,
    buildReply: boundedICal(buildReply),
    replySubject,
    replyText
};
