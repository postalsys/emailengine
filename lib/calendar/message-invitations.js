'use strict';

// The meeting invitations carried by one stored message: which of its parts are calendar data,
// what they say, which attendee is the account, and the reply that answers one. Used by the
// invitation routes; the messageNew webhook keeps its own lighter summary (lib/calendar-event.js).

const { CALENDAR_CONTENT_TYPES, MAX_CALENDAR_SIZE, sortCalendarAttachments } = require('../calendar-event');
const { withinNotifyAttachmentSize } = require('../notify-attachments');
const { readCapped } = require('../utils/read-capped');
const { statusError } = require('../utils/status-error');
const { parseInvitation, assertAnswerable, buildReply, replySubject, replyText } = require('./invitation');

/**
 * The calendar parts of a message, in the order they are reported: text/calendar first. Measured
 * the way the messageNew webhook measures them, so a part is in both or in neither
 * @param {Object[]} attachments - the message's attachment list
 * @returns {Object[]}
 */
function calendarParts(attachments) {
    return (attachments || [])
        .filter(
            attachment => attachment && CALENDAR_CONTENT_TYPES.includes(attachment.contentType) && withinNotifyAttachmentSize(attachment, MAX_CALENDAR_SIZE)
        )
        .sort(sortCalendarAttachments);
}

/**
 * The addresses that stand for the account in an invitation, in order of preference: its own
 * address, then the addresses the message was delivered to, which covers an invitation sent to an
 * alias
 * @param {Object} accountData
 * @param {Object} messageData
 * @returns {string[]} lowercased
 */
function ownAddresses(accountData, messageData) {
    const addresses = [];
    if (accountData && accountData.email) {
        addresses.push(accountData.email);
    }
    for (const key of ['to', 'cc']) {
        for (const entry of (messageData && messageData[key]) || []) {
            if (entry && entry.address) {
                addresses.push(entry.address);
            }
        }
    }
    return addresses.map(address => address.trim().toLowerCase());
}

/**
 * The account's own attendee entry in an invitation. The account address wins over a recipient
 * address, so a message also sent to a colleague does not answer for the colleague
 * @param {Object} invitation - from parseInvitation()
 * @param {Object} accountData
 * @param {Object} messageData
 * @returns {Object|null}
 */
function ownAttendeeOf(invitation, accountData, messageData) {
    const attendees = invitation.events.flatMap(event => event.attendees);
    for (const address of ownAddresses(accountData, messageData)) {
        const found = attendees.find(attendee => attendee.address === address);
        if (found) {
            return found;
        }
    }
    return null;
}

// The key two copies of one invitation share (the text/calendar alternative and the .ics file)
function invitationKey(invitation) {
    return invitation.events.map(event => `${event.uid}/${event.recurrenceId ? JSON.stringify(event.recurrenceId) : ''}`).join(' ');
}

/**
 * Loads and parses the calendar parts of a message. The parts are downloaded at once rather than
 * one after the other: each is a round trip to the mail server
 *
 * @param {Object} accountObject - an Account
 * @param {string} message - message id
 * @param {Object} [opts]
 * @param {string} [opts.attachment] - load only this part
 * @param {boolean} [opts.includeContent] - keep each part's iCalendar text, for building a reply
 * @param {Object} [opts.logger]
 * @returns {Promise<{messageData: Object, accountData: Object, invitations: Object[]}>} each
 *   invitation is { attachment, filename, contentType, method, events, attendee[, content] }
 */
async function loadMessageInvitations(accountObject, message, opts = {}) {
    const accountData = await accountObject.loadAccountData();
    const messageData = await accountObject.getMessage(message, {});

    const parts = calendarParts(messageData.attachments).filter(part => !opts.attachment || part.id === opts.attachment);
    const contents = await Promise.all(parts.map(async part => readCapped(await accountObject.getAttachment(part.id), MAX_CALENDAR_SIZE)));

    const invitations = [];
    const seen = new Set();

    parts.forEach((part, i) => {
        if (!contents[i]) {
            return;
        }

        let invitation;
        try {
            invitation = parseInvitation(contents[i]);
        } catch (err) {
            if (opts.logger) {
                opts.logger.warn({ msg: 'Failed to parse calendar part', account: accountObject.account, message, attachment: part.id, err });
            }
            return;
        }

        // An invitation is usually sent twice, as the text/calendar alternative and as an .ics
        // file; the first copy (text/calendar) is the one reported
        if (!invitation || seen.has(invitationKey(invitation))) {
            return;
        }
        seen.add(invitationKey(invitation));

        invitations.push({
            attachment: part.id,
            filename: part.filename || null,
            contentType: part.contentType,
            // the content type parameter is what the sender declared; the file's own METHOD is
            // what a calendar client acts on, so it wins when both are there
            method: invitation.method || (part.method ? String(part.method).toUpperCase() : null),
            events: invitation.events,
            attendee: ownAttendeeOf(invitation, accountData, messageData),
            ...(opts.includeContent && { content: contents[i].toString() })
        });
    });

    return { messageData, accountData, invitations };
}

/**
 * Which invitation of a message a request answers: the named calendar part, or the first
 * invitation (holding the UID, when one is given). A REQUEST comes before anything else, so a
 * message carrying an old cancellation next to the new invitation answers the invitation
 * @param {Object[]} invitations
 * @param {Object} payload - { attachment, uid }
 * @returns {Object|null}
 */
function pickInvitation(invitations, payload) {
    let candidates = invitations;
    if (payload.attachment) {
        candidates = candidates.filter(invitation => invitation.attachment === payload.attachment);
    }
    if (payload.uid) {
        candidates = candidates.filter(invitation => invitation.events.some(event => event.uid === payload.uid));
    }
    return candidates.find(invitation => invitation.method === 'REQUEST') || candidates[0] || null;
}

/**
 * The reply that answers an invitation of a message, as submit data: an email to the organizer,
 * threaded under the invitation, carrying the iCalendar REPLY as its calendar part.
 *
 * `icalEvent` is a nodemailer MailComposer option. It reaches the composer because the structured
 * submit data is handed to MailComposer as it is (buildComposerOptions() in lib/get-raw-email.js);
 * test/get-raw-email-ical-test.js pins that, since the public submit schema does not offer it.
 *
 * @param {Object[]} invitations - from loadMessageInvitations() with includeContent
 * @param {Object} accountData
 * @param {Object} request - { message, status, comment, uid, attachment }
 * @returns {{data: Object, result: Object}} the submit data, and the fields the response reports
 */
function prepareRsvp(invitations, accountData, request) {
    const invitation = pickInvitation(invitations, request);
    if (!invitation) {
        throw statusError('No matching meeting invitation was found in this message', 'InvitationNotFound', 404);
    }

    const organizer = assertAnswerable(invitation);
    const { status, comment } = request;
    const address = (invitation.attendee && invitation.attendee.address) || accountData.email;
    const name = (invitation.attendee && invitation.attendee.name) || accountData.name || undefined;
    // pickInvitation() made sure a requested UID is in this invitation
    const event = invitation.events.find(entry => entry.uid === (request.uid || invitation.events[0].uid));

    const content = buildReply(invitation.content, { status, address, name, comment, uid: event.uid });

    return {
        // the invitation itself, for a calendar that stores it with the answer
        invitationContent: invitation.content,
        // of the event being answered: a part can hold meetings of several people
        eventOrganizer: (event.organizer && event.organizer.address) || null,
        data: {
            reference: { message: request.message, action: 'reply' },
            to: [organizer],
            subject: replySubject(status, event.title),
            text: replyText(status, { name, address, title: event.title, comment }),
            icalEvent: { method: 'REPLY', filename: 'reply.ics', content }
        },
        result: {
            uid: event.uid,
            status,
            attendee: address,
            organizer: organizer.address
        }
    };
}

module.exports = {
    calendarParts,
    ownAddresses,
    ownAttendeeOf,
    loadMessageInvitations,
    pickInvitation,
    prepareRsvp
};
