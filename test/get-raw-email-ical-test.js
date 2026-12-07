'use strict';

// The meeting invitation reply (lib/calendar/message-invitations.js prepareRsvp()) hands nodemailer's
// `icalEvent` option to the submit pipeline, which the public submit schema does not offer. It
// reaches MailComposer only because buildComposerOptions() passes the structured submit data on as
// it is, so a change that filtered that data down to known keys would send every RSVP without its
// calendar part, and the organizer's calendar would never see the answer. This pins the passthrough.

const test = require('node:test');
const assert = require('node:assert').strict;

const { getRawEmail } = require('../lib/get-raw-email');

const REPLY = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'METHOD:REPLY', 'BEGIN:VEVENT', 'UID:x@example.com', 'END:VEVENT', 'END:VCALENDAR'].join('\r\n');

test('an icalEvent in the submit data becomes the calendar part of the message', async () => {
    const { raw } = await getRawEmail(
        {
            from: { address: 'bob@example.com' },
            to: [{ address: 'ann@example.com' }],
            subject: 'Accepted: Planning',
            text: 'Bob has accepted this invitation.',
            icalEvent: { method: 'REPLY', filename: 'reply.ics', content: REPLY }
        },
        null
    );

    const source = raw.toString();
    assert.match(source, /Content-Type: text\/calendar; charset=utf-8; method=REPLY/);
    assert.match(source, /METHOD:REPLY/);
    assert.match(source, /Content-Type: multipart\/alternative/, 'the calendar part is an alternative of the text, as iMIP clients expect');
});
