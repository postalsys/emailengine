'use strict';

// The calendar event EmailEngine reports from an iCalendar attachment (text/calendar or
// application/ics). Shared by the IMAP sync (lib/email-client/imap/mailbox.js) and the API
// clients (lib/email-client/base-client.js), which used to carry two copies of this parse.
//
// A DTSTART or DTEND carrying a TZID is resolved against the VTIMEZONE embedded in the same
// VCALENDAR (ical.js 2.x; 1.x read such a value as floating, in the server's own zone), so the
// ISO timestamps are the instant the invite means wherever EmailEngine happens to run.

const { withinNotifyAttachmentSize } = require('./notify-attachments');
const ical = require('ical.js');
const { filterEmptyObjectValues } = require('./utils/filter-empty');
const { parseICalendar, boundedICal, MAX_ICAL_TIME } = require('./utils/icalendar');
const { createBudget } = require('./utils/deadline');

const CALENDAR_CONTENT_TYPES = ['text/calendar', 'application/ics'];

// text/calendar before application/ics: when an invite arrives as both, the first attachment
// seen for an event UID is the one reported, and text/calendar is the part the sending client
// marked as the calendar payload
function sortCalendarAttachments(a, b) {
    if (a.contentType !== b.contentType) {
        if (a.contentType === 'text/calendar') {
            return -1;
        }
        if (b.contentType === 'text/calendar') {
            return 1;
        }
    }
    return a.contentType.localeCompare(b.contentType);
}

/**
 * Reads the first VEVENT of an iCalendar document
 *
 * @param {string|Buffer} content - iCalendar text
 * @returns {object|null} The event fields, or null when the document holds no VEVENT with a UID
 * @throws When the content is not parseable iCalendar data
 */
function parseCalendarEvent(content) {
    const comp = parseICalendar(content);

    const vevent = comp.getFirstSubcomponent('vevent');
    if (!vevent) {
        return null;
    }

    // REQUEST, CANCEL, REPLY and so on
    const methodProp = comp.getFirstProperty('method');

    const event = new ical.Event(vevent);
    if (!event.uid) {
        return null;
    }

    let timezone;
    const vtz = comp.getFirstSubcomponent('vtimezone');
    if (vtz) {
        const tz = new ical.Timezone(vtz);
        timezone = tz && tz.tzid;
    }

    let startDate = event.startDate && event.startDate.toJSDate();
    // Without a DTEND the end is a copy of the start, and with neither the getter throws. A
    // cancellation may carry no DTSTART at all (RFC 5546 3.2.5), so the end is only read when
    // there is something to answer it from
    let endDate = startDate || vevent.hasProperty('dtend') ? event.endDate && event.endDate.toJSDate() : null;

    return {
        eventId: event.uid,
        method: methodProp ? methodProp.getFirstValue() : null,
        summary: event.summary || null,
        description: event.description || null,
        timezone: timezone || null,
        startDate: startDate ? startDate.toISOString() : null,
        endDate: endDate ? endDate.toISOString() : null,
        organizer: event.organizer && typeof event.organizer === 'string' ? event.organizer : null
    };
}

// The largest calendar file read for the webhook. Any sender can attach one, and it was loaded,
// parsed and copied into the payload whole: a real invite is a few kilobytes.
const MAX_CALENDAR_SIZE = 1024 * 1024;

const boundedParse = boundedICal(parseCalendarEvent);

/**
 * The calendar events of a new message, for the messageNew webhook (`notifyCalendarEvents`).
 * Shared by the IMAP mailbox and the Gmail API and Graph clients, which differ only in how an
 * attachment's content is loaded. text/calendar is read before application/ics, an event seen in
 * both is listed once, and an event without a file name gets invite.ics or event.ics
 * @param {Object[]} attachments - The message's attachments
 * @param {Function} load - async (attachment) => void, sets attachment.content (base64) when it can
 * @param {Object} logger
 * @returns {Promise<Object[]|undefined>} The events, or undefined when there are none
 */
async function collectCalendarEvents(attachments, load, logger) {
    const events = new Map();
    // for all parts together: the sender decides how many there are
    const budget = createBudget(MAX_ICAL_TIME);

    for (const attachment of [...(attachments || [])].sort(sortCalendarAttachments)) {
        if (!CALENDAR_CONTENT_TYPES.includes(attachment.contentType) || !withinNotifyAttachmentSize(attachment, MAX_CALENDAR_SIZE)) {
            continue;
        }
        if (!attachment.content) {
            await load(attachment);
        }
        // a part without a reported size is measured once loaded
        if (!attachment.content || !withinNotifyAttachmentSize(attachment, MAX_CALENDAR_SIZE)) {
            continue;
        }

        const contentBuf = Buffer.from(attachment.content, 'base64');
        let event;
        try {
            event = budget.run(() => boundedParse(contentBuf));
        } catch (err) {
            logger.warn({ msg: 'Failed to parse calendar event', attachment: Object.assign({}, attachment, { content: `${contentBuf.length} bytes` }), err });
            continue;
        }
        if (!event) {
            continue;
        }

        if (events.has(event.eventId)) {
            const existing = events.get(event.eventId);
            if (attachment.filename && !existing.filename) {
                existing.filename = attachment.filename;
            }
            continue;
        }

        events.set(
            event.eventId,
            filterEmptyObjectValues({
                eventId: event.eventId,
                attachment: attachment.id,
                method: attachment.method || event.method || null,

                summary: event.summary,
                description: event.description,
                timezone: event.timezone,
                startDate: event.startDate,
                endDate: event.endDate,
                organizer: event.organizer,

                filename: attachment.filename,
                contentType: attachment.contentType,
                encoding: 'base64',
                content: attachment.content
            })
        );
    }

    if (!events.size) {
        return undefined;
    }

    return Array.from(events.values()).map(calendarEvent => {
        if (!calendarEvent.filename) {
            const method = calendarEvent.method && calendarEvent.method.toUpperCase();
            calendarEvent.filename = method === 'CANCEL' || method === 'REQUEST' ? 'invite.ics' : 'event.ics';
        }
        return calendarEvent;
    });
}

module.exports = {
    MAX_CALENDAR_SIZE,
    CALENDAR_CONTENT_TYPES,
    sortCalendarAttachments,
    parseCalendarEvent: boundedParse,
    collectCalendarEvents
};
