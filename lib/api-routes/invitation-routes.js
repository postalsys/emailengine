'use strict';

// Meeting invitations received by email: read the ones a message carries and answer them.
//
// Works the same on every backend. The answer is an iMIP reply (RFC 6047) queued through the
// ordinary submit pipeline, so it shows up in the outbox, fires messageSent or messageFailed, is
// filed in Sent, and threads under the invitation. What it does not do is change the account's own
// calendar: that copy is the provider's, and only a calendar API with calendar access can answer
// it, which is why the response says `calendarUpdated: false`.

const { redis } = require('../db');
const { Account } = require('../account');
const getSecret = require('../get-secret');
const Joi = require('joi');
const { failAction } = require('../tools');
const { handleError } = require('./route-helpers');
const { IMPACT } = require('./operation-impact');
const BEHAVIOR = require('./behavior-notes');
const { accountIdSchema, messageIdSchema, apiResponses, headerTimeoutSchema, idempotencyKeySchema } = require('../schemas');
const { loadMessageInvitations, prepareRsvp } = require('../calendar/message-invitations');
const { RSVP_ANSWERS } = require('../calendar/invitation');
const { pimFeatureEnabled } = require('../pim/feature');

const MAX_COMMENT_LENGTH = 2000;

const calendarTimeSchema = Joi.object({
    dateTime: Joi.string().isoDate().example('2027-01-12T07:00:00.000Z').description('The instant, in UTC. Absent for an all-day boundary'),
    date: Joi.string().example('2027-01-12').description('The calendar date of an all-day boundary. Absent for a timed one'),
    timeZone: Joi.string().example('Europe/Tallinn').description('The time zone the organizer wrote the time in, when it named one')
})
    .description('A start, end or occurrence time')
    .label('InvitationTime');

const participantSchema = Joi.object({
    address: Joi.string().example('ann@example.com').description('Address, lowercased'),
    name: Joi.string().example('Ann Example').description('Display name, when given')
}).label('InvitationParticipant');

const attendeeSchema = participantSchema
    .keys({
        role: Joi.string().example('req-participant').description('Role in lowercase: req-participant, opt-participant, non-participant or chair'),
        status: Joi.string().example('needs-action').description('Answer in lowercase: needs-action, accepted, tentative, declined or delegated'),
        rsvp: Joi.boolean().example(true).description('Whether the organizer asked for an answer')
    })
    .label('InvitationAttendee');

const invitationEventSchema = Joi.object({
    uid: Joi.string().example('040000008200E00074C5B7101A82E008').description('The event UID, shared by every copy of the event'),
    sequence: Joi.number().integer().example(2).description('Revision number. A higher one supersedes an earlier invitation for the same UID'),
    status: Joi.string().allow(null).example('confirmed').description('Event status in lowercase, when given'),
    title: Joi.string().allow(null).example('Quarterly planning'),
    description: Joi.string().allow(null).example('Agenda in the shared document'),
    location: Joi.string().allow(null).example('Room 4.12'),
    start: calendarTimeSchema.allow(null),
    end: calendarTimeSchema.allow(null),
    allDay: Joi.boolean().example(false),
    recurrence: Joi.array().items(Joi.string().example('RRULE:FREQ=WEEKLY;BYDAY=TU')).description('Recurrence rules of a series').label('InvitationRecurrence'),
    recurrenceId: calendarTimeSchema
        .allow(null)
        .description('Set when the event is one occurrence of a series: its original start')
        .label('InvitationOccurrence'),
    organizer: participantSchema.allow(null),
    attendees: Joi.array().items(attendeeSchema).label('InvitationAttendees')
})
    .unknown()
    .label('InvitationEvent');

const invitationSchema = Joi.object({
    attachment: Joi.string().example('AAAAAQAABRYyLjI').description('Id of the calendar part, for downloading the raw iCalendar file'),
    filename: Joi.string().allow(null).example('invite.ics'),
    contentType: Joi.string().example('text/calendar'),
    method: Joi.string()
        .allow(null)
        .example('REQUEST')
        .description('iTIP method: REQUEST is an invitation or an update, CANCEL a cancellation, REPLY an attendee answer, PUBLISH a plain event'),
    attendee: attendeeSchema
        .allow(null)
        .description("The account's own entry among the attendees, when one matches the account or the message's recipients")
        .label('InvitationOwnAttendee'),
    events: Joi.array().items(invitationEventSchema).label('InvitationEvents')
})
    .unknown()
    .label('Invitation');

function accountObjectFor(request, call) {
    return getSecret().then(
        secret =>
            new Account({
                redis,
                account: request.params.account,
                call,
                secret,
                timeout: request.headers['x-ee-timeout']
            })
    );
}

function registerListInvitations(server, args) {
    const { call, CORS_CONFIG } = args;

    server.route({
        method: 'GET',
        path: '/v1/account/{account}/message/{message}/invitations',

        async handler(request) {
            try {
                const accountObject = await accountObjectFor(request, call);
                const { invitations } = await loadMessageInvitations(accountObject, request.params.message, { logger: request.logger });
                return { invitations };
            } catch (err) {
                handleError(request, err);
            }
        },

        options: {
            description: 'List meeting invitations in a message',
            notes: 'Reads the calendar parts (text/calendar and .ics files) of a message and returns what they say: the method, every event with its times, organizer and attendees, and which attendee is the account. A message without calendar data returns an empty list.',
            tags: ['api', 'Message'],

            plugins: {
                mcp: {
                    name: 'get_message_invitations',
                    title: 'Get meeting invitations',
                    description:
                        "Read the meeting invitations a message carries: method (REQUEST invitation, CANCEL cancellation, REPLY answer), title, times, location, organizer, attendees and the account's own attendee entry. Use it before respond_to_invitation."
                },
                openapi: {
                    responses: apiResponses('Returns the invitations in the message, an empty list when it has none.', 400, 401, 403, 404, 429, 500, 503)
                }
            },

            auth: {
                strategy: 'api-token',
                mode: 'required'
            },
            cors: CORS_CONFIG,

            validate: {
                options: {
                    stripUnknown: false,
                    abortEarly: false,
                    convert: true
                },
                failAction,

                params: Joi.object({
                    account: accountIdSchema.required(),
                    message: messageIdSchema.required()
                })
            },

            response: {
                schema: Joi.object({
                    invitations: Joi.array().items(invitationSchema).label('InvitationList')
                }).label('MessageInvitationsResponse'),
                failAction: 'log'
            }
        }
    });
}

/**
 * Answers an invitation through the account's calendar, when calendar and contacts support is on
 * and the account has calendar access. Any failure leaves the answer to the email reply
 * @returns {Promise<{calendarUpdated: boolean, emailed: boolean}|null>}
 */
async function answerThroughCalendar(accountObject, request, result, invitationContent) {
    if (!pimFeatureEnabled) {
        return null;
    }
    try {
        return await accountObject.pimCall('respondToInvitation', {
            uid: result.uid,
            status: request.payload.status,
            comment: request.payload.comment,
            content: Buffer.from(invitationContent || '').toString('base64')
        });
    } catch (err) {
        request.logger.info({ msg: 'Answering the invitation by email only', account: request.params.account, code: err.code, err: err.message });
        return null;
    }
}

function registerRespondToInvitation(server, args) {
    const { call, CORS_CONFIG } = args;

    server.route({
        method: 'POST',
        path: '/v1/account/{account}/message/{message}/rsvp',

        async handler(request) {
            try {
                const accountObject = await accountObjectFor(request, call);
                const { accountData, invitations } = await loadMessageInvitations(accountObject, request.params.message, {
                    attachment: request.payload.attachment,
                    includeContent: true,
                    logger: request.logger
                });

                const { data, result, invitationContent } = prepareRsvp(
                    invitations,
                    accountData,
                    Object.assign({ message: request.params.message }, request.payload)
                );

                // With calendar access the calendar answers, so the account's own copy and the
                // organizer stay in step; the email reply is what is left without it
                const viaCalendar = await answerThroughCalendar(accountObject, request, result, invitationContent);
                if (viaCalendar && viaCalendar.emailed) {
                    return Object.assign(result, { calendarUpdated: true });
                }

                const queued = await accountObject.queueMessage(data, {
                    source: 'api',
                    idempotencyKey: request.headers['idempotency-key']
                });

                return Object.assign(result, {
                    queueId: queued.queueId,
                    messageId: queued.messageId,
                    sendAt: queued.sendAt,
                    calendarUpdated: !!(viaCalendar && viaCalendar.calendarUpdated)
                });
            } catch (err) {
                handleError(request, err);
            }
        },

        options: {
            description: 'Answer a meeting invitation',
            notes: [
                'Accepts, tentatively accepts or declines an invitation the message carries. When the account has calendar access the answer is given in its calendar, which tells the organizer, and `calendarUpdated` is true. Otherwise an iCalendar REPLY is emailed to the organizer from the account, queued like any other message and threaded under the invitation, and `calendarUpdated` is false.',
                BEHAVIOR.QUEUED_DELIVERY,
                BEHAVIOR.SENT_FOLDER_UPLOAD
            ],
            tags: ['api', 'Submit'],

            plugins: {
                mcp: {
                    name: 'respond_to_invitation',
                    title: 'Answer a meeting invitation',
                    description:
                        'Accept, tentatively accept or decline a meeting invitation received in a message - this emails the organizer, so confirm with the user first. ' +
                        'Read it with get_message_invitations before answering. The answer is queued like any sent message.'
                },
                openapi: {
                    'x-ee-impact': IMPACT.SENDS,
                    'x-ee-behavior': [BEHAVIOR.QUEUED_DELIVERY, BEHAVIOR.SENT_FOLDER_UPLOAD],
                    responses: apiResponses(
                        'Returns the queue ID of the reply. Delivery happens asynchronously - a 200 means queued, not sent.',
                        400,
                        401,
                        403,
                        404,
                        429,
                        500,
                        503
                    )
                }
            },

            auth: {
                strategy: 'api-token',
                mode: 'required'
            },
            cors: CORS_CONFIG,

            validate: {
                options: {
                    stripUnknown: false,
                    abortEarly: false,
                    convert: true
                },
                failAction,

                params: Joi.object({
                    account: accountIdSchema.required(),
                    message: messageIdSchema.required()
                }),

                headers: Joi.object({
                    'x-ee-timeout': headerTimeoutSchema,
                    'idempotency-key': idempotencyKeySchema
                }).unknown(),

                payload: Joi.object({
                    status: Joi.string()
                        .valid(...Object.keys(RSVP_ANSWERS))
                        .required()
                        .example('accepted')
                        .description('The answer')
                        .label('RsvpStatus'),
                    comment: Joi.string()
                        .trim()
                        .empty('')
                        .max(MAX_COMMENT_LENGTH)
                        .example('I will join remotely')
                        .description('A note to the organizer, included in the reply'),
                    uid: Joi.string()
                        .max(1024)
                        .example('040000008200E00074C5B7101A82E008')
                        .description('Answer the event with this UID, when the message carries several'),
                    attachment: Joi.string()
                        .max(256)
                        .example('AAAAAQAABRYyLjI')
                        .description('Answer the invitation in this calendar part, when the message carries several')
                }).label('RsvpRequest')
            },

            response: {
                schema: Joi.object({
                    uid: Joi.string().example('040000008200E00074C5B7101A82E008').description('UID of the event answered'),
                    status: Joi.string().example('accepted').description('The answer sent'),
                    attendee: Joi.string().example('bob@example.com').description('The attendee address the answer was given for'),
                    organizer: Joi.string().example('ann@example.com').description('Where the reply was sent'),
                    queueId: Joi.string().example('1869c5692565f756b33').description('Outbox queue ID of the reply, when it was emailed from the account'),
                    messageId: Joi.string().example('<a2184d08-a470-fec6-a493-fa211a3756e9@example.com>').description('Message-ID of the reply'),
                    sendAt: Joi.date().example('2021-07-08T07:06:34.336Z').description('When the reply is sent'),
                    calendarUpdated: Joi.boolean()
                        .example(false)
                        .description("Whether the account's own calendar copy was updated. False when the answer went out by email only")
                }).label('RsvpResponse'),
                failAction: 'log'
            }
        }
    });
}

module.exports = async args => {
    registerListInvitations(args.server, args);
    registerRespondToInvitation(args.server, args);
};
