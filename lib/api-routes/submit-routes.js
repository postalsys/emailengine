'use strict';

const Joi = require('joi');
const Boom = require('@hapi/boom');
const { redis } = require('../db');
const { Account } = require('../account');
const getSecret = require('../get-secret');
const { failAction } = require('../tools');
const { handleError, assertNoNetworkOverride } = require('./route-helpers');
const BEHAVIOR = require('./behavior-notes');
const { IMPACT } = require('./operation-impact');
const { FIELD_USAGE } = require('../field-usage');
const { MAX_MAIL_MERGE_ENTRIES, MAX_DELIVERY_ATTEMPTS } = require('../consts');
const {
    messageReferenceSchema,
    documentStoreSchema,
    fromAddressSchema,
    addressSchema,
    mailboxAddressSchema,
    idempotencyKeySchema,
    headerTimeoutSchema,
    accountIdSchema,
    messageIdSchema,
    templateSchemas,
    settingsSchema,
    ipSchema,
    threadIdSchema,
    apiResponses,
    ENUM_DESCRIPTIONS,
    MAX_MESSAGE_ATTACHMENTS,
    apiBoolean,
    submitOtpSchema
} = require('../schemas');

// Schema fragments shared between the message submit and the draft submit routes. Joi schemas
// are immutable, so per-route variants are derived with .description()/.label() where needed.
const submitHeadersSchema = Joi.object({
    'x-ee-timeout': headerTimeoutSchema,
    'idempotency-key': idempotencyKeySchema
}).unknown();

const sendAtSchema = Joi.date().iso().example('2021-07-08T07:06:34.336Z').description('Send message at specified time');

// The instance-wide `deliveryAttempts` setting it overrides is held to the same bound when it is used. The
// retry backoff is exponential and uncapped, so an arbitrarily large value kept a failing message
// and its Redis records in the queue indefinitely; a negative one was accepted as well.
const deliveryAttemptsSchema = Joi.number()
    .integer()
    .min(0)
    .max(MAX_DELIVERY_ATTEMPTS)
    .example(10)
    .description('How many delivery attempts to make until message is considered as failed');

const gatewaySchema = Joi.string().max(256).example('example').description('Optional SMTP gateway ID for message routing').label('MessageGateway');

const dsnSchema = Joi.object({
    id: Joi.string()
        .trim()
        .empty('')
        .max(256)
        .example('order-4815-notify')
        .description('The envelope identifier that would be included in the response (ENVID)'),
    return: Joi.string()
        .trim()
        .empty('')
        .valid('headers', 'full')
        .required()
        .description('Specifies if only headers or the entire body of the message should be included in the response (RET)')
        .label('DsnReturn'),
    notify: Joi.array()
        .single()
        .items(Joi.string().valid('never', 'success', 'failure', 'delay').meta({ enumDescriptions: ENUM_DESCRIPTIONS.dsnNotify }).label('NotifyEntry'))
        .example(['failure', 'delay'])
        .description('Defines the conditions under which a DSN response should be sent')
        .label('DsnNotify'),
    recipient: mailboxAddressSchema.trim().empty('').example('bounces@example.com').description('The email address the DSN should be sent (ORCPT)')
}).description('Request DSN notifications');

// Refused for a token that carries a `permissions` record, see assertNoNetworkOverride() - the
// override decides where a session carrying the account's SMTP credentials connects, so it is not
// something a narrowed credential may set. Said in the description because the alternative is a 403
// that reads as a permission bug.
const proxySchema = settingsSchema.proxyUrl.description(
    'Optional proxy URL to use when connecting to the SMTP server. A token with restricted permissions can not set this - it redirects a session that carries the account credentials'
);

const localAddressSchema = ipSchema.description('Optional local IP address to bind to when connecting to the SMTP server');

const idempotencyResponseSchema = Joi.object({
    key: idempotencyKeySchema.example('submit-12345').description('Idempotency key from the request').label('ResponseIdempotencyKey'),
    status: Joi.string()
        .valid('MISS', 'HIT')
        .example('MISS')
        .description('Whether this response was produced now or replayed from the idempotency cache')
        .meta({ enumDescriptions: ENUM_DESCRIPTIONS.idempotencyStatus })
        .label('ResponseIdempotencyStatus')
})
    .description('Idempotency info, present when an Idempotency-Key header was used. A dry run ignores the header')
    .label('ResponseIdempotency');

/**
 * Refuses an otp with useStructuredFormat, whose JSON Graph send would drop the OTP-Token header
 *
 * @param {Object} request - the Hapi request
 */
function assertOtpFormat(request) {
    const payload = request.payload || {};
    if (request.query.useStructuredFormat && (payload.otp || (payload.mailMerge || []).some(entry => entry && entry.otp))) {
        throw Boom.badRequest('A one-time passcode (otp) can not be sent with useStructuredFormat');
    }
}

function buildSubmitMessagePayloadSchema(MAX_ATTACHMENT_SIZE) {
    return Joi.object({
        reference: messageReferenceSchema,

        envelope: Joi.object({
            from: mailboxAddressSchema.allow('').example('sender@example.com'),
            to: Joi.array().items(mailboxAddressSchema.required().example('recipient@example.com')).single().label('SmtpEnvelopeTo')
        })
            .description('An optional object specifying the SMTP envelope used during email transmission')
            .meta({ usage: FIELD_USAGE.messageEnvelope })
            .label('SMTPEnvelope')
            .when('mailMerge', {
                is: Joi.exist().not(false, null),
                then: Joi.forbidden('y')
            }),

        raw: Joi.string()
            .base64()
            .max(MAX_ATTACHMENT_SIZE)
            .example('TUlNRS1WZXJzaW9uOiAxLjANClN1YmplY3Q6IGhlbGxvIHdvcmxkDQoNCkhlbGxvIQ0K')
            .description('A Base64-encoded email message in RFC 822 format')
            .meta({ usage: FIELD_USAGE.messageRaw })
            .label('RFC822Raw')
            .when('mailMerge', {
                is: Joi.exist().not(false, null),
                then: Joi.forbidden('y')
            }),

        from: fromAddressSchema,

        replyTo: Joi.array()
            .items(addressSchema.label('ReplyToAddress'))
            .single()
            .example([{ name: 'From Me', address: 'sender@example.com' }])
            .description('List of Reply-To addresses')
            .label('ReplyTo'),

        to: Joi.array()
            .items(addressSchema.label('ToAddress'))
            .single()
            .example([{ address: 'recipient@example.com' }])
            .description('List of recipient addresses')
            .label('ToAddressList')
            .when('mailMerge', {
                is: Joi.exist().not(false, null),
                then: Joi.forbidden('y')
            }),

        cc: Joi.array()
            .items(addressSchema.label('CcAddress'))
            .single()
            .description('List of CC addresses')
            .label('CcAddressList')
            .when('mailMerge', {
                is: Joi.exist().not(false, null),
                then: Joi.forbidden('y')
            }),

        bcc: Joi.array()
            .items(addressSchema.label('BccAddress'))
            .single()
            .description('List of BCC addresses')
            .label('BccAddressList')
            .when('mailMerge', {
                is: Joi.exist().not(false, null),
                then: Joi.forbidden('y')
            }),

        subject: templateSchemas.subject,
        text: templateSchemas.text,
        html: templateSchemas.html,
        previewText: templateSchemas.previewText,

        template: Joi.string().max(256).example('example').description('Stored template ID to load the email content from'),

        render: Joi.object({
            format: Joi.string()
                .valid('html', 'markdown')
                .default('html')
                .description('Markup language the template is written in')
                .meta({ enumDescriptions: ENUM_DESCRIPTIONS.renderFormat })
                .label('RenderFormat'),
            params: Joi.object()
                .label('RenderValues')
                .example({ firstName: 'Nyan', orderId: '4815' })
                .description('An object of variables for the template renderer')
        })
            .allow(false)
            .description('Template rendering options. Set to `false` to send the template as-is, without rendering it.')
            .when('mailMerge', {
                is: Joi.exist().not(false, null),
                then: Joi.forbidden('y')
            })
            .label('TemplateRender'),

        mailMerge: Joi.array()
            .items(
                Joi.object({
                    to: addressSchema.label('ToAddress').required(),
                    messageId: Joi.string().max(996).example('<test123@example.com>').description('Message ID'),
                    params: Joi.object()
                        .label('RenderValues')
                        .example({ firstName: 'Nyan', orderId: '4815' })
                        .description('An object of variables for the template renderer'),
                    sendAt: Joi.date()
                        .iso()
                        .example('2021-07-08T07:06:34.336Z')
                        .description('Send message at specified time. Overrides message level `sendAt` value.'),
                    otp: submitOtpSchema.description('One-time passcode for this recipient. Overrides message level `otp` value.').label('MailMergeOtp')
                }).label('MailMergeListEntry')
            )
            .min(1)
            .max(MAX_MAIL_MERGE_ENTRIES)
            .description(`Mail merge options. A separate email is generated for each recipient, up to ${MAX_MAIL_MERGE_ENTRIES} per request`)
            .meta({ usage: FIELD_USAGE.mailMerge })
            .label('MailMergeList'),

        attachments: Joi.array()
            .items(
                Joi.object({
                    filename: Joi.string().max(256).example('transparent.gif'),
                    content: Joi.string()
                        .base64()
                        .max(MAX_ATTACHMENT_SIZE)
                        .required()
                        .example('R0lGODlhAQABAIAAAP///wAAACwAAAAAAQABAAACAkQBADs=')
                        .description('Base64 formatted attachment file')
                        .when('reference', {
                            is: Joi.exist().not(false, null),
                            then: Joi.forbidden(),
                            otherwise: Joi.required()
                        }),

                    contentType: Joi.string().lowercase().max(256).example('image/gif'),
                    contentDisposition: Joi.string().lowercase().valid('inline', 'attachment').label('AttachmentContentDisposition'),
                    cid: Joi.string().max(256).example('unique-image-id@localhost').description('Content-ID value for embedded images'),
                    encoding: Joi.string().valid('base64').default('base64').label('AttachmentEncoding'),

                    reference: Joi.string()
                        .base64({ paddingRequired: false, urlSafe: true })
                        .max(256)
                        .allow(false, null)
                        .example('AAAAAQAACnAcde')
                        .description('References an existing attachment by its ID instead of providing new attachment content')
                        .meta({ usage: FIELD_USAGE.attachmentReference })
                        .label('AttachmentReference')
                }).label('SubmitAttachment')
            )
            .max(MAX_MESSAGE_ATTACHMENTS)
            .description('List of attachments')
            .label('SubmitAttachmentList'),

        messageId: Joi.string().max(996).example('<test123@example.com>').description('Message ID'),
        headers: Joi.object().label('CustomHeaders').description('Custom Headers').unknown().example({
            'X-My-Custom-Header': 'Custom header value'
        }),

        otp: submitOtpSchema,

        trackingEnabled: Joi.boolean().example(false).description('Should EmailEngine track clicks and opens for this message').meta({ swaggerHidden: true }),

        trackOpens: Joi.boolean().example(false).description('Should EmailEngine track opens for this message'),
        trackClicks: Joi.boolean().example(false).description('Should EmailEngine track clicks for this message'),

        copy: Joi.boolean()
            .allow(null)
            .example(null)
            .description("If set then either copies the message to the Sent Mail folder or not. If not set then uses the account's default setting")
            .meta({ usage: FIELD_USAGE.messageCopy }),

        sentMailPath: Joi.string()
            .empty('')
            .max(1024)
            .example('Sent Mail')
            .description("Upload sent message to this folder. By default the account's Sent Mail folder is used."),

        locale: Joi.string()
            .empty('')
            .max(100)
            .example('fr')
            .description(
                'Language of the text EmailEngine adds to the message, such as the "On ... wrote:" line and the forwarded message headers of `reference.inline`. A language tag like "sv" or "pt-BR"; only the language part is used, and a language without a translation is written in English. Defaults to the locale of the account, then to the locale setting of the instance'
            )
            .label('MessageLocale'),
        tz: Joi.string()
            .empty('')
            .max(100)
            .example('Europe/Tallinn')
            .description(
                'Time zone of the dates EmailEngine writes into the message, such as the date of the quoted message with `reference.inline`. Defaults to the time zone of the account, then to the timezone setting of the instance'
            ),

        sendAt: sendAtSchema,
        deliveryAttempts: deliveryAttemptsSchema,
        gateway: gatewaySchema,

        listId: Joi.string()
            .hostname()
            .example('test-list')
            .description('List ID for Mail Merge. Must use a subdomain name format. Lists are registered ad-hoc, so a new identifier defines a new list.')
            .label('ListID')
            .when('mailMerge', {
                is: Joi.exist().not(false, null),
                then: Joi.optional(),
                otherwise: Joi.forbidden()
            }),

        dsn: dsnSchema.label('DSN'),

        baseUrl: Joi.string()
            .trim()
            .empty('')
            .max(1024)
            .uri({
                scheme: ['http', 'https'],
                allowRelative: false
            })
            .example('https://customer123.myservice.com')
            .description('Optional base URL for trackers. This URL must point to your EmailEngine instance.'),

        proxy: proxySchema,
        localAddress: localAddressSchema,

        dryRun: apiBoolean()
            .default(false)
            .description(
                'If true, then EmailEngine does not send the email and returns an RFC822 formatted email file. Tracking information is not added to the email.'
            )
            .label('Preview')
    })
        .oxor('raw', 'html')
        .oxor('raw', 'text')
        .oxor('raw', 'text')
        .oxor('raw', 'attachments')
        .label('SubmitMessage')
        .example({
            to: [
                {
                    name: 'Nyan Cat',
                    address: 'nyan.cat@example.com'
                }
            ],
            subject: 'What a wonderful message!',
            text: 'Hello from myself!',
            html: '<p>Hello from myself!</p>',
            attachments: [
                {
                    filename: 'transparent.gif',
                    content: 'R0lGODlhAQABAIAAAP///wAAACwAAAAAAQABAAACAkQBADs=',
                    contentType: 'image/gif'
                }
            ]
        });
}

function buildSubmitMessageResponseSchema() {
    return Joi.object({
        response: Joi.string().example('Queued for delivery'),
        messageId: Joi.string()
            .example('<a2184d08-a470-fec6-a493-fa211a3756e9@example.com>')
            .description('Message-ID header value. Not present for bulk messages.'),
        queueId: Joi.string().example('d41f0423195f271f').description('Queue identifier for scheduled email. Not present for bulk messages.'),
        sendAt: Joi.date().example('2021-07-08T07:06:34.336Z').description('Scheduled send time'),

        reference: Joi.object({
            message: Joi.string()
                .base64({ paddingRequired: false, urlSafe: true })
                .max(256)
                .example('AAAAAQAACnA')
                .description('Referenced message ID. Not present when only a thread ID was referenced'),
            threadId: threadIdSchema.description('Referenced thread ID (Gmail API accounts only)').label('SubmitResponseReferenceThreadId'),
            success: Joi.boolean().example(true).description('Was the referenced message processed successfully').label('ResponseReferenceSuccess'),
            error: Joi.string().example('Referenced message was not found').description('An error message if referenced message processing failed')
        })
            .description('Reference info if referencing was requested')
            .label('SubmitResponseReference'),

        preview: Joi.string()
            .base64()
            .example('Q29udGVudC1UeXBlOiBtdWx0aX...')
            .description('Base64 encoded RFC822 email if a preview was requested. Not returned for mail-merge submissions.')
            .label('ResponsePreview'),

        idempotency: idempotencyResponseSchema,

        mailMerge: Joi.array()
            .items(
                Joi.object({
                    success: Joi.boolean().example(true).description('Was the message queued successfully').label('ResponseReferenceSuccess'),
                    to: addressSchema.label('ToAddressSingle'),
                    messageId: Joi.string().max(996).example('<test123@example.com>').description('Message ID'),
                    queueId: Joi.string().example('d41f0423195f271f').description('Queue identifier for the scheduled email'),
                    sendAt: Joi.date().iso().example('2021-07-08T07:06:34.336Z').description('Scheduled send time for this recipient'),
                    error: Joi.string().example('Failed to queue message').description('Error message if queueing failed for this recipient'),
                    code: Joi.string().example('EENVELOPE').description('Error code if queueing failed for this recipient'),
                    statusCode: Joi.number().integer().allow(null).example(500).description('Error status code if queueing failed for this recipient'),
                    skipped: Joi.object({
                        reason: Joi.string().example('unsubscribe').description('Why this message was skipped'),
                        listId: Joi.string().example('test-list')
                    })
                        .description('Info about skipped message. If this value is set, then the message was not sent')
                        .label('SkippedMessageInfo')
                })
                    .label('BulkResponseEntry')
                    .example({
                        success: true,
                        to: {
                            name: 'Andris 2',
                            address: 'andris@ethereal.email'
                        },
                        messageId: '<19b9c433-d428-f6d8-1d00-d666ebcadfc4@ekiri.ee>',
                        queueId: '1812477338914c8372a',
                        sendAt: '2021-07-08T07:06:34.336Z'
                    })
                    .unknown()
            )
            .label('BulkResponseList')
            .description('Bulk message responses')
    }).label('SubmitMessageResponse');
}

function registerSubmitMessage(server, args) {
    const { call, CORS_CONFIG, MAX_ATTACHMENT_SIZE, MAX_BODY_SIZE, MAX_PAYLOAD_TIMEOUT } = args;

    server.route({
        method: 'POST',
        path: '/v1/account/{account}/submit',

        async handler(request) {
            let accountObject = new Account({
                redis,
                account: request.params.account,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout']
            });

            try {
                assertNoNetworkOverride(request);
                assertOtpFormat(request);

                // The token's own send rules (reply-only, the send quota) ran before this, in
                // lib/api-routes/send-guard.js
                return await accountObject.queueMessage(request.payload, {
                    source: 'api',
                    idempotencyKey: request.headers['idempotency-key'],
                    useStructuredFormat: request.query.useStructuredFormat
                });
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            payload: {
                maxBytes: MAX_BODY_SIZE,
                timeout: MAX_PAYLOAD_TIMEOUT
            },

            description: 'Submit message for delivery',
            notes: [
                'Submit message for delivery. If reference message ID is provided then EmailEngine adds all headers and flags required for a reply/forward automatically.',
                BEHAVIOR.QUEUED_DELIVERY,
                BEHAVIOR.SENT_FOLDER_UPLOAD
            ],
            tags: ['api', 'Submit'],

            plugins: {
                mcp: {
                    name: 'send_message',
                    title: 'Send message',
                    description:
                        'Send an email from the account to real recipients - confirm with the user before calling this. Takes structured fields (to, subject, text, html). ' +
                        'To answer or pass on a message the user is looking at, set `reference.message` to its id and `reference.action` to reply, reply-all or forward, ' +
                        'and write only the new text: the subject, the recipients (for a reply) and the threading headers come from the referenced message. ' +
                        'Add `reference.inline` to quote the original under it, and `reference.forwardAttachments` to carry its attachments along when forwarding. ' +
                        'Delivery is queued; the response carries the queue id for get_outbox.',
                    // An allowlist, not a deny list. The submit payload is the widest one in the
                    // API and it grows; with `omit` a field added here later would join the
                    // agent-facing schema by default, which fails open on the one tool that
                    // reaches people outside the mailbox.
                    //
                    // What is kept is the message an agent composes: who it goes to, what it
                    // says, what it answers, what it carries and when it leaves. What is not is a
                    // decision the operator made when they connected the account - routing,
                    // tracking, bounce handling, whether the sent copy is filed - plus every way
                    // around the structured fields (`raw` replaces the whole message, `envelope`
                    // overrides the SMTP conversation, `headers`/`messageId` set headers
                    // EmailEngine derives) and `mailMerge`, which would turn one call into a bulk
                    // send to a recipient list - not what "confirm before sending" protects
                    // against. An agent that should mail several people calls the tool several
                    // times, where each send is visible as a send.
                    keep: [
                        'account',
                        'reference',
                        'from',
                        'replyTo',
                        'to',
                        'cc',
                        'bcc',
                        'subject',
                        'text',
                        'html',
                        'template',
                        'render',
                        'attachments',
                        'sendAt'
                    ]
                },
                openapi: {
                    'x-ee-impact': IMPACT.SENDS,
                    'x-ee-behavior': [BEHAVIOR.QUEUED_DELIVERY, BEHAVIOR.SENT_FOLDER_UPLOAD],
                    responses: apiResponses(
                        'Returns the queue ID the message was accepted under. Delivery happens asynchronously - a 200 means queued, not sent.',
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
                    account: accountIdSchema.required()
                }),

                query: Joi.object({
                    documentStore: documentStoreSchema,
                    useStructuredFormat: apiBoolean()
                        .default(false)
                        .description('For MS Graph accounts: send as structured JSON instead of raw MIME')
                        .meta({ usage: FIELD_USAGE.useStructuredFormat })
                }).label('SubmitQuery'),

                headers: submitHeadersSchema,

                payload: buildSubmitMessagePayloadSchema(MAX_ATTACHMENT_SIZE)
            },

            response: {
                schema: buildSubmitMessageResponseSchema(),
                failAction: 'log'
            }
        }
    });
}

function registerSubmitDraft(server, args) {
    const { call, CORS_CONFIG } = args;

    server.route({
        method: 'POST',
        path: '/v1/account/{account}/message/{message}/submit',

        async handler(request) {
            let accountObject = new Account({
                redis,
                account: request.params.account,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout']
            });

            try {
                assertNoNetworkOverride(request);

                // A reply-only token was refused before this (lib/api-routes/send-guard.js)
                return await accountObject.queueMessage(request.payload || {}, {
                    source: 'api',
                    idempotencyKey: request.headers['idempotency-key'],
                    draft: { message: request.params.message }
                });
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Submit a stored draft for delivery',
            notes: [
                'Sends an existing draft message. The message must be a draft: stored in the Drafts folder or flagged as a draft (IMAP), carrying the DRAFT label (Gmail), or a draft message (MS Graph). Gmail and MS Graph accounts use the native draft-send call of the provider, which also files the message into the Sent Mail folder and removes the draft. For IMAP accounts the draft is downloaded, sent over SMTP, copied to the Sent Mail folder (unless disabled), and then removed from the Drafts folder.',
                BEHAVIOR.QUEUED_DELIVERY,
                BEHAVIOR.SENT_FOLDER_UPLOAD
            ],
            tags: ['api', 'Submit'],

            plugins: {
                mcp: {
                    name: 'send_draft',
                    title: 'Send draft',
                    description:
                        'Send a draft that is already stored in the account, by its message id - confirm with the user before calling this. ' +
                        'This is the second half of a review workflow: create_draft stores the message in the Drafts folder and returns its id, the user looks it over (get_message reads it back), ' +
                        'and send_draft then sends that same draft as it is. The draft carries its own recipients, subject and content, so nothing else is needed. ' +
                        'The message has to be a draft: in the Drafts folder or flagged \\Draft. Once sent it is removed from Drafts and, unless the account is set not to keep copies, filed in Sent. ' +
                        'Delivery is queued; the response carries the queue id for get_outbox.',
                    // The draft and nothing else. Every field of the payload is an override of a
                    // decision the operator made when connecting the account (the SMTP envelope,
                    // the gateway, DSN, whether and where the sent copy is filed, how often
                    // delivery is retried) or a network override (`proxy`, `localAddress`). An
                    // allowlist for the reason send_message keeps one: a field added to the route
                    // later must not join the agent-facing schema by default.
                    keep: ['account', 'message']
                },
                openapi: {
                    'x-ee-impact': IMPACT.SENDS,
                    'x-ee-behavior': [BEHAVIOR.QUEUED_DELIVERY, BEHAVIOR.SENT_FOLDER_UPLOAD],

                    // Every property of this payload is an optional override, so a snippet
                    // synthesized from the schema shows an envelope, a DSN block and a proxy
                    // as if they were the request. The draft already carries its recipients
                    // and content; the call that matters is the empty one. Hand-written
                    // samples lead the tab strip on the reference page and reach every other
                    // consumer of /swagger.json through the standard extension.
                    'x-codeSamples': [
                        {
                            lang: 'bash',
                            label: 'Minimal',
                            source: [
                                `curl -X POST "$EMAILENGINE_URL/v1/account/example/message/AAAAAQAACnA/submit" \\`,
                                `    -H "Authorization: Bearer $EMAILENGINE_TOKEN" \\`,
                                `    -H "Content-Type: application/json" \\`,
                                `    -d '{}'`
                            ].join('\n')
                        }
                    ],

                    responses: apiResponses(
                        'Returns the queue ID the stored draft was accepted under. Delivery happens asynchronously - a 200 means queued, not sent.',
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
                    message: messageIdSchema.required().description('Message ID of the draft')
                }),

                headers: submitHeadersSchema,

                payload: Joi.object({
                    envelope: Joi.object({
                        from: mailboxAddressSchema.allow('').example('sender@example.com'),
                        to: Joi.array().items(mailboxAddressSchema.required().example('recipient@example.com')).single().label('DraftSmtpEnvelopeTo')
                    })
                        .description(
                            'An optional object specifying the SMTP envelope used during email transmission. Only used when the message is delivered over SMTP'
                        )
                        .meta({ usage: FIELD_USAGE.messageEnvelope })
                        .label('DraftSMTPEnvelope'),

                    copy: Joi.boolean()
                        .allow(null)
                        .example(null)
                        .description("If set then either copies the message to the Sent Mail folder or not. If not set then uses the account's default setting")
                        .meta({ usage: FIELD_USAGE.messageCopy }),

                    sentMailPath: Joi.string()
                        .empty('')
                        .max(1024)
                        .example('Sent Mail')
                        .description("Upload sent message to this folder. By default the account's Sent Mail folder is used. Only applies to SMTP deliveries."),

                    sendAt: sendAtSchema,
                    deliveryAttempts: deliveryAttemptsSchema,
                    gateway: gatewaySchema,

                    dsn: dsnSchema.description('Request DSN notifications. Only used when the message is delivered over SMTP.').label('DraftDSN'),

                    proxy: proxySchema,
                    localAddress: localAddressSchema
                })
                    .allow(null)
                    .label('SubmitDraft')
            },

            response: {
                schema: Joi.object({
                    response: Joi.string().example('Queued for delivery'),
                    messageId: Joi.string().example('<a2184d08-a470-fec6-a493-fa211a3756e9@example.com>').description('Message-ID header value'),
                    queueId: Joi.string().example('d41f0423195f271f').description('Queue identifier for scheduled email'),
                    sendAt: Joi.date().example('2021-07-08T07:06:34.336Z').description('Scheduled send time'),

                    idempotency: idempotencyResponseSchema
                }).label('SubmitDraftResponse'),
                failAction: 'log'
            }
        }
    });
}

async function init(args) {
    const { server } = args;

    registerSubmitMessage(server, args);
    registerSubmitDraft(server, args);
}

module.exports = init;
module.exports.assertOtpFormat = assertOtpFormat;
