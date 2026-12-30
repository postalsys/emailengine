'use strict';

// Invitations by email (iMIP, RFC 6047) for CalDAV servers that do not send them. iCloud,
// Fastmail, Nextcloud and SOGo schedule on the server (they announce calendar-auto-schedule);
// Radicale, Baikal and many hosters store what they are given and leave the emailing to the
// client. For those, EmailEngine sends what a calendar client would: a REQUEST to the attendees
// when the organizer creates or changes a meeting, a CANCEL when it goes away, a REPLY to the
// organizer when the account answers. Every message goes through the account's submit queue, so it
// shows in the outbox and fires the usual sent and failed webhooks.

const ical = require('ical.js');
const { calAddress } = require('../../calendar/invitation');
const { parseICalendar, boundedICal } = require('../../utils/icalendar');

// What is not ours to email to people outside the mailbox
const PRIVATE_PROPERTIES = ['x-emailengine-metadata'];

/**
 * The resource as an iTIP message: the method set, private properties stripped, and for a
 * cancellation the status and sequence moved on
 * @param {string} text - the stored iCalendar
 * @param {string} method - REQUEST or CANCEL
 * @param {Object} [opts] - { recurrence: compact original start, to cancel one occurrence }
 * @returns {{text: string, title: string|null, attendees: Object[]}}
 */
function itipMessage(text, method, opts = {}) {
    const comp = parseICalendar(String(text));
    comp.updatePropertyWithValue('method', method);
    let title = null;
    const attendees = new Map();

    for (const vevent of comp.getAllSubcomponents('vevent')) {
        for (const name of PRIVATE_PROPERTIES) {
            vevent.removeAllProperties(name);
        }
        for (const valarm of vevent.getAllSubcomponents('valarm')) {
            vevent.removeSubcomponent(valarm);
        }
        title = title || vevent.getFirstPropertyValue('summary') || null;
        for (const prop of vevent.getAllProperties('attendee')) {
            const address = calAddress(prop.getFirstValue());
            if (address && !attendees.has(address)) {
                attendees.set(address, Object.assign({ address }, prop.getParameter('cn') ? { name: String(prop.getParameter('cn')) } : {}));
            }
        }
        if (method === 'CANCEL') {
            vevent.updatePropertyWithValue('status', 'CANCELLED');
            vevent.updatePropertyWithValue('sequence', (Number(vevent.getFirstPropertyValue('sequence')) || 0) + 1);
        }
    }

    if (opts.recurrence) {
        // a cancelled occurrence is told with the series' properties and its RECURRENCE-ID
        const master = comp.getAllSubcomponents('vevent').find(entry => !entry.getFirstProperty('recurrence-id'));
        for (const vevent of comp.getAllSubcomponents('vevent')) {
            if (vevent !== master) {
                comp.removeSubcomponent(vevent);
            }
        }
        if (master) {
            for (const name of ['rrule', 'exdate', 'rdate']) {
                master.removeAllProperties(name);
            }
            const r = opts.recurrence;
            const value =
                r.length === 8
                    ? `${r.slice(0, 4)}-${r.slice(4, 6)}-${r.slice(6, 8)}`
                    : `${r.slice(0, 4)}-${r.slice(4, 6)}-${r.slice(6, 8)}T${r.slice(9, 11)}:${r.slice(11, 13)}:${r.slice(13, 15)}Z`;
            const time = r.length === 8 ? ical.Time.fromDateString(value) : ical.Time.fromDateTimeString(value);
            master.updatePropertyWithValue('recurrence-id', time);
        }
    }

    return { text: comp.toString(), title, attendees: [...attendees.values()] };
}

const SUBJECTS = {
    REQUEST: { created: 'Invitation', updated: 'Updated invitation' },
    CANCEL: { created: 'Cancelled', updated: 'Cancelled' }
};

/**
 * The submit data of an invitation email from the organizer to the attendees
 * @param {Object} opts - { method, text, title, attendees, ownAddresses, update, from }
 * @returns {Object|null} null when there is nobody to tell
 */
function organizerMessage(opts) {
    const own = new Set((opts.ownAddresses || []).map(address => address.toLowerCase()));
    const to = opts.attendees.filter(attendee => !own.has(attendee.address));
    if (!to.length) {
        return null;
    }
    const kind = opts.update ? 'updated' : 'created';
    const subject = `${SUBJECTS[opts.method][kind]}: ${opts.title || 'Event'}`;
    const text = opts.method === 'CANCEL' ? `This event was cancelled: ${opts.title || 'Event'}.` : `You are invited: ${opts.title || 'Event'}.`;
    return {
        to,
        subject,
        text,
        icalEvent: { method: opts.method, filename: 'invite.ics', content: opts.text }
    };
}

module.exports = { itipMessage: boundedICal(itipMessage), organizerMessage };
