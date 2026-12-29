'use strict';

const { redis } = require('../db');
const { Account, THREAD_MAX_MESSAGES } = require('../account');
const getSecret = require('../get-secret');
const Joi = require('joi');
const { failAction } = require('../tools');
const { handleError, assertCredentialAllows } = require('./route-helpers');
const { ACTION, GROUP } = require('./permission-map');
const BEHAVIOR = require('./behavior-notes');
const { IMPACT } = require('./operation-impact');
const { FIELD_USAGE } = require('../field-usage');
const { MCP_MAX_PAGE_SIZE } = require('../consts');
const { presentListing } = require('../message-compact');

// What the Markdown body holds, said once because both body tools carry it. An agent that only
// needs what the sender wrote this time asks for newContentOnly, which on a long thread drops most
// of the tokens.
const MARKDOWN_BODY_NOTE =
    'Quoted reply and forward history shows as > quote blocks; set newContentOnly to get only what the sender wrote this time, ' +
    'without the quoted history, signatures and disclaimers (removed says what was taken out).';

// The body budgets of the two MCP tools that return a message body, in bytes of the Markdown the
// agent is given (the tools' `bodyCap`, applied by lib/mcp/tools.js at a line boundary, with
// hasMore set when it cut). They are set at a quarter and a half of MAX_TOOL_RESULT_BYTES, so the
// rest of a get_message result fits beside the body and a body never reaches that truncation,
// which costs the caller a JSON fragment it cannot parse. test/mcp-tools-test.js asserts the
// margin and the ordering.
//
// Read as tokens: get_message inlines about 8k of them so that reading one message is one call
// rather than two, and get_message_text returns twice that when the body did not fit.
const MCP_MESSAGE_BODY_MAX_BYTES = 32 * 1024;
const MCP_MESSAGE_TEXT_MAX_BYTES = 64 * 1024;

// How much of each text part the two tools fetch to make the Markdown from: the route's own
// maxBytes tops out at a gigabyte, which is not a number to put in front of a model. Markdown is a
// fraction of the HTML it comes from (about a tenth for real mail), so the fetch is several times
// the budget above, enough for a newsletter to fill it. Each fetch is sanitized and converted in
// full on a shared worker, so get_message, which agents call for every message they read, fetches
// a quarter of what get_message_text does: a body that does not fit is what get_message_text is for.
const MCP_MESSAGE_SOURCE_MAX_BYTES = 256 * 1024;
const MCP_MESSAGE_TEXT_SOURCE_MAX_BYTES = 1024 * 1024;

const {
    accountIdSchema,
    messageIdSchema,
    messageDetailsSchema,
    messageListSchema,
    messageEntrySchema,
    documentStoreSchema,
    newContentOnlySchema,
    removedContentSchema,
    requireRenderedBody,
    searchSchema,
    messageUpdateSchema,
    addressSchema,
    fromAddressSchema,
    messageReferenceSchema,
    emailIdSchema,
    threadIdSchema,
    requestThreadIdSchema,
    apiResponses,
    ENUM_DESCRIPTIONS,
    MAX_MESSAGE_ATTACHMENTS,
    apiBoolean
} = require('../schemas');

const listMessageFolderPathDescription =
    'Mailbox folder path. Can use special use labels like "\\Sent". The special value "\\All" covers the whole account: every Gmail API and MS Graph API account, and IMAP accounts whose server has an All Mail folder (Gmail and some others). An IMAP account without one answers 404 and has to be read one folder at a time.';

// The short form of a listing, see lib/message-compact.js. The MCP tools always ask for it
const compactListingSchema = apiBoolean()
    .default(false)
    .description(
        'Return each message in a short form: id, emailId, threadId, path, date, subject, from, to, cc, flags, labels, preview and hasAttachments. The attachment list and the text part ids are left out; the message endpoint has them. Smaller pages for clients that only need to pick a message, and for Gmail API accounts about a third of the quota cost'
    )
    .label('CompactListing');

// The worker gets `compact` too, so that it can ask the provider for less
async function listingOf(accountObject, method, query) {
    return presentListing(await accountObject[method](query), query.compact);
}

// One entry of the array branch below. The operation's own example is a boolean for flags,
// so the array branch has nothing to inherit from and its entries used to document
// themselves as "string" - see the example coverage assertion in test/api-reference-test.js.
const UPDATE_OP_ENTRY_EXAMPLE = {
    flags: '\\Seen',
    labels: 'Label_971539351003152516'
};

// Response field for a flag or label update operation. IMAP accounts return a boolean (whether
// the operation succeeded), API-based accounts echo the requested values as an array.
// The `failed` member of a bulk response: the messages the server refused after retries. The
// labels are public type names in the OpenAPI document, so the prefix is the operation's.
const bulkFailedSchema = prefix =>
    Joi.object({
        emailIds: Joi.array()
            .items(emailIdSchema)
            .description('List of emailId values the server refused after retries (MS Graph API accounts only)')
            .label(`${prefix}FailedEmailIds`)
    })
        .label(`${prefix}Failed`)
        .description('Present when some messages could not be processed (MS Graph API accounts only)');

const updateOpResultSchema = (op, noun, entryLabel, example, label) =>
    Joi.alternatives()
        .try(Joi.boolean(), Joi.array().items(Joi.string().label(entryLabel).example(UPDATE_OP_ENTRY_EXAMPLE[noun])))
        .example(example)
        .description(`Did the ${op} operation succeed (boolean, IMAP accounts) or the requested ${noun} (array, API-based accounts)`)
        .label(label);

// Source-to-target ID map for messages that were moved to another folder. Only the IMAP backend
// provides this info.
const idMapSchema = Joi.array()
    .items(Joi.array().length(2).items(Joi.string().max(256).required().description('Message ID')).label('IdMapTuple'))
    .example([['AAAAAQAACnA', 'AAAAAwAAAD4']])
    .description('An optional map of source and target ID values, if the server provided this info (IMAP accounts only)')
    .label('IdMapArray');

function registerGetMessageSource(server, args) {
    const { call, CORS_CONFIG } = args;

    // GET /v1/account/{account}/message/{message}/source - Download raw message
    server.route({
        method: 'GET',
        path: '/v1/account/{account}/message/{message}/source',

        async handler(request, h) {
            let accountObject = new Account({
                redis,
                account: request.params.account,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout']
            });

            try {
                const response = await accountObject.getRawMessage(request.params.message);
                return h.response(response);
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Download raw message',
            notes: 'Streams the raw RFC 822 source of the message as the server stores it, headers and MIME parts included.',
            tags: ['api', 'Message'],

            auth: {
                strategy: 'api-token',
                mode: 'required'
            },
            cors: CORS_CONFIG,

            plugins: {
                mcp: {
                    name: 'get_message_source',
                    title: 'Get raw message source',
                    description:
                        'Download the raw RFC 822 source of one message, headers and MIME parts included, returned inline as a base64 resource. Use get_message for the parsed message; this is for inspecting headers such as authentication results, or forwarding the original. Fails above 1 MB.',
                    binary: true,
                    resourceUriTemplate: 'emailengine://account/{account}/message/{message}/source'
                },
                openapi: {
                    produces: ['message/rfc822'],
                    responses: apiResponses('Returns the raw RFC822 message source.', 400, 401, 403, 404, 429, 500, 503)
                }
            },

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
                }).label('RawMessageRequest')
            }
        }
    });
}

function registerGetMessage(server, args) {
    const { call, CORS_CONFIG } = args;

    // GET /v1/account/{account}/message/{message} - Get message information
    server.route({
        method: 'GET',
        path: '/v1/account/{account}/message/{message}',

        async handler(request) {
            let accountObject = new Account({
                redis,
                account: request.params.account,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout']
            });

            try {
                // The route resolves to read/message, and marking the message seen is a write
                if (request.query.markAsSeen) {
                    assertCredentialAllows(request, { action: ACTION.WRITE, group: GROUP.MESSAGE }, 'mark a message as seen');
                }

                // detectBounce is not a query option: it is what this route asks of the client, and
                // the internal fetches (a reply's reference, the sync path) do not pay for it
                let options = Object.assign({}, request.query, { detectBounce: true });
                return await accountObject.getMessage(request.params.message, options);
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Get message information',
            notes: 'Returns details of a specific message. By default text content is not included, use textType value to force retrieving text',
            tags: ['api', 'Message'],

            plugins: {
                mcp: {
                    name: 'get_message',
                    title: 'Get message',
                    description:
                        'Get one message: subject, addresses, date, flags, attachment list and the body. The body arrives in text.markdown as Markdown made from the sanitized HTML (or from the plaintext part when the message carries no HTML one): links, lists and tables are kept, hidden text and tracking images are left out, and inline images are ![alt](cid:...) references to attachments. ' +
                        `It is capped at ${MCP_MESSAGE_BODY_MAX_BYTES} bytes - text.hasMore true means more of it is available from get_message_text. ` +
                        MARKDOWN_BODY_NOTE,
                    // The rendering knobs are not the calling model's to choose. One canonical
                    // body shape is what an agent can reason about, and Markdown made from the
                    // web-safe HTML is the one that exists for every message at a fraction of the
                    // tokens. Attached images are never inlined into it (applyWebSafeHtmlOptions()
                    // keeps the `cid:` references, which name the attachments get_attachment can
                    // fetch). newContentOnly stays offered: whether the quoted history matters is
                    // the agent's call.
                    omit: ['textType', 'webSafeHtml', 'preProcessHtml', 'embedAttachedImages', 'maxBytes'],
                    force: { textType: 'markdown', maxBytes: MCP_MESSAGE_SOURCE_MAX_BYTES },
                    bodyCap: MCP_MESSAGE_BODY_MAX_BYTES
                },
                openapi: {
                    responses: apiResponses(
                        'Returns the message envelope and structure. Text content is only included when requested.',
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

                query: Joi.object({
                    maxBytes: Joi.number()
                        .integer()
                        .min(0)
                        .max(1024 * 1024 * 1024)
                        .example(5 * 1025 * 1024)
                        .description('Max length of text content'),
                    textType: Joi.string()
                        .lowercase()
                        .valid('html', 'plain', '*', 'markdown')
                        .example('*')
                        .description(
                            'Which text content to return, use * for all. By default text content is not returned. Use markdown for one Markdown rendering of the body (text.markdown), made from the web-safe HTML, in place of the text parts'
                        )
                        .meta({ usage: FIELD_USAGE.markdownTextType })
                        .label('MessageTextType'),

                    webSafeHtml: apiBoolean()
                        .default(false)
                        .description('Shorthand option to fetch and preprocess HTML and inline images')
                        .meta({ usage: FIELD_USAGE.webSafeHtml })
                        .label('WebSafeHtml'),

                    // Deliberately no default: applyWebSafeHtmlOptions() has to tell "not asked
                    // for" from an explicit false, because an explicit false is what overrides
                    // the webSafeHtml shorthand. It resolves the tri-state to a boolean, so no
                    // consumer downstream sees the undefined.
                    embedAttachedImages: apiBoolean()
                        .description('If true, then fetches attached images and embeds these in the HTML as data URIs. Not set means false')
                        .meta({ usage: FIELD_USAGE.embedAttachedImages })
                        .label('EmbedImages'),

                    preProcessHtml: apiBoolean().default(false).description('If true, then pre-processes HTML for compatibility').label('PreProcess'),

                    markAsSeen: apiBoolean()
                        .default(false)
                        .description('If true, then marks unseen email as seen while returning the message')
                        .label('MarkAsSeen'),

                    newContentOnly: newContentOnlySchema,

                    documentStore: documentStoreSchema
                }).custom(requireRenderedBody, 'newContentOnly needs a rendered body'),

                params: Joi.object({
                    account: accountIdSchema.required(),
                    message: messageIdSchema.required()
                })
            },

            response: {
                schema: messageDetailsSchema,
                failAction: 'log'
            }
        }
    });
}

function registerUploadMessage(server, args) {
    const { call, CORS_CONFIG, MAX_ATTACHMENT_SIZE, MAX_BODY_SIZE, MAX_PAYLOAD_TIMEOUT } = args;

    // POST /v1/account/{account}/message - Upload message
    server.route({
        method: 'POST',
        path: '/v1/account/{account}/message',

        async handler(request) {
            let accountObject = new Account({
                redis,
                account: request.params.account,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout']
            });

            try {
                return await accountObject.uploadMessage(request.payload);
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            payload: {
                maxBytes: MAX_BODY_SIZE,
                timeout: MAX_PAYLOAD_TIMEOUT
            },

            description: 'Upload message',
            notes: [
                'Upload a message structure, compile it into an EML file and store it into selected mailbox.',
                BEHAVIOR.UPLOAD_DRAFTS_ONLY_GRAPH,
                BEHAVIOR.UPLOAD_IGNORES_FLAGS_GMAIL
            ],
            tags: ['api', 'Message'],

            plugins: {
                mcp: {
                    name: 'create_draft',
                    title: 'Create draft',
                    description:
                        'Store a new message in a folder, typically a draft in the Drafts folder. Takes structured fields (from, to, subject, text, html). ' +
                        'It takes the same `reference` block as send_message, so a reply or a forward can be drafted for the user to look over first. ' +
                        'Nothing is sent: once the user has reviewed the draft, send_draft sends it by the id this returns. send_message sends a new message directly.',
                    // An allowlist for the same reason send_message uses one: the composed message
                    // is a small stable set, the route's payload is not, and a field added later
                    // should not join an agent-facing schema by default. Left out are `raw` (which
                    // replaces the structured fields this tool is made of), `messageId`/`headers`
                    // (headers EmailEngine derives), `internalDate` (backdates the stored copy)
                    // and `locale`/`tz` (rendering detail).
                    keep: ['account', 'path', 'flags', 'reference', 'from', 'to', 'cc', 'bcc', 'subject', 'text', 'html', 'attachments']
                },
                openapi: {
                    'x-ee-behavior': [BEHAVIOR.UPLOAD_DRAFTS_ONLY_GRAPH, BEHAVIOR.UPLOAD_IGNORES_FLAGS_GMAIL],
                    responses: apiResponses('Returns the uploaded message with the identifiers the provider assigned to it.', 400, 401, 403, 404, 429, 500, 503)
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

                payload: Joi.object({
                    path: Joi.string().required().example('INBOX').description('Target mailbox folder path'),

                    flags: Joi.array().items(Joi.string().max(128)).example(['\\Seen', '\\Draft']).default([]).description('Message flags').label('Flags'),
                    internalDate: Joi.date().iso().example('2021-07-08T07:06:34.336Z').description('Sets the internal date for this message'),

                    reference: messageReferenceSchema,

                    raw: Joi.string()
                        .base64()
                        .max(MAX_ATTACHMENT_SIZE)
                        .example('TUlNRS1WZXJzaW9uOiAxLjANClN1YmplY3Q6IGhlbGxvIHdvcmxkDQoNCkhlbGxvIQ0K')
                        .description('A Base64-encoded email message in RFC 822 format')
                        .meta({ usage: FIELD_USAGE.messageRaw })
                        .label('RFC822Raw'),

                    from: fromAddressSchema,

                    to: Joi.array()
                        .items(addressSchema)
                        .single()
                        .description('List of addresses')
                        .example([{ address: 'recipient@example.com' }])
                        .label('UploadToAddressList'),

                    cc: Joi.array().items(addressSchema).single().description('List of addresses').label('UploadAddressList'),

                    bcc: Joi.array().items(addressSchema).single().description('List of addresses').label('UploadAddressList'),

                    subject: Joi.string()
                        .allow('')
                        .max(10 * 1024)
                        .example('What a wonderful message')
                        .description('Message subject'),

                    text: Joi.string().max(MAX_ATTACHMENT_SIZE).example('Hello from myself!').description('Message Text'),

                    html: Joi.string().max(MAX_ATTACHMENT_SIZE).example('<p>Hello from myself!</p>').description('Message HTML'),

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
                                contentDisposition: Joi.string()
                                    .lowercase()
                                    .valid('inline', 'attachment')
                                    .meta({ enumDescriptions: ENUM_DESCRIPTIONS.messageUploadDisposition })
                                    .label('MsgUploadContentDisposition'),
                                cid: Joi.string().max(256).example('unique-image-id@localhost').description('Content-ID value for embedded images'),
                                encoding: Joi.string().valid('base64').default('base64').label('MsgUploadEncoding'),

                                reference: Joi.string()
                                    .base64({ paddingRequired: false, urlSafe: true })
                                    .max(256)
                                    .allow(false, null)
                                    .example('AAAAAQAACnAcde')
                                    .description('References an existing attachment by its ID instead of providing new attachment content')
                                    .meta({ usage: FIELD_USAGE.attachmentReference })
                                    .label('MsgUploadReference')
                            }).label('UploadAttachment')
                        )
                        .max(MAX_MESSAGE_ATTACHMENTS)
                        .description('List of attachments')
                        .label('UploadAttachmentList'),

                    messageId: Joi.string().max(996).example('<test123@example.com>').description('Message ID'),
                    headers: Joi.object().label('CustomHeaders').description('Custom Headers').unknown().example({
                        'X-My-Custom-Header': 'Custom header value'
                    }),

                    locale: Joi.string().empty('').max(100).example('fr').description('Optional locale'),
                    tz: Joi.string().empty('').max(100).example('Europe/Tallinn').description('Optional timezone')
                }).label('MessageUpload')
            },

            response: {
                schema: Joi.object({
                    id: Joi.string()
                        .example('AAAAAgAACrI')
                        .description(
                            'Unique identifier for the message. NB! This and other fields might not be present if server did not provide enough information'
                        )
                        .label('MessageAppendId'),
                    path: Joi.string().example('INBOX').description('Folder this message was uploaded to').label('MessageAppendPath'),
                    uid: Joi.number().integer().example(12345).description('UID of uploaded message (IMAP accounts only)'),
                    uidValidity: Joi.string()
                        .example('12345')
                        .description('UIDVALIDITY of the target folder. Numeric value cast as string. IMAP accounts only.'),
                    seq: Joi.number().integer().example(12345).description('Sequence number of uploaded message (IMAP accounts only)'),

                    messageId: Joi.string().max(996).example('<test123@example.com>').description('Message ID'),

                    reference: Joi.object({
                        message: Joi.string()
                            .base64({ paddingRequired: false, urlSafe: true })
                            .max(256)
                            .example('AAAAAQAACnA')
                            .description('Referenced message ID. Not present when only a thread ID was referenced'),
                        threadId: threadIdSchema.description('Referenced thread ID (Gmail API accounts only)').label('ResponseReferenceThreadId'),
                        success: Joi.boolean().example(true).description('Was the referenced message processed').label('ResponseReferenceSuccess'),
                        error: Joi.string().example('Referenced message was not found').description('An error message if referenced message processing failed')
                    })
                        .description('Reference info if referencing was requested')
                        .label('ResponseReference')
                }).label('MessageUploadResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerUpdateMessage(server, args) {
    const { call, CORS_CONFIG } = args;

    // PUT /v1/account/{account}/message/{message} - Update message
    server.route({
        method: 'PUT',
        path: '/v1/account/{account}/message/{message}',

        async handler(request) {
            let accountObject = new Account({
                redis,
                account: request.params.account,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout']
            });

            try {
                return await accountObject.updateMessage(request.params.message, request.payload);
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Update message',
            notes: ['Update message information. Mainly this means changing message flag values', BEHAVIOR.NO_LABEL_SET_ON_GMAIL],
            tags: ['api', 'Message'],

            plugins: {
                mcp: {
                    name: 'update_message',
                    title: 'Update message flags',
                    description: 'Update the flags or labels of one message, e.g. add \\Seen to mark it read or \\Flagged to star it.'
                },
                openapi: {
                    'x-ee-behavior': [BEHAVIOR.NO_LABEL_SET_ON_GMAIL],
                    responses: apiResponses('Returns which flag and label changes were applied.', 400, 401, 403, 404, 429, 500, 503)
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

                payload: messageUpdateSchema
            },
            response: {
                schema: Joi.object({
                    flags: Joi.object({
                        add: updateOpResultSchema('add', 'flags', 'FlagEntry', true, 'FlagAddResult'),
                        delete: updateOpResultSchema('delete', 'flags', 'FlagEntry', false, 'FlagDeleteResult'),
                        set: updateOpResultSchema('set', 'flags', 'FlagEntry', true, 'FlagSetResult'),
                        result: Joi.array()
                            .items(Joi.string().label('FlagEntry'))
                            .example(['\\Seen'])
                            .description('Resulting flag set after the update (Gmail API and MS Graph API accounts only)')
                            .label('FlagResultList')
                    }).label('FlagUpdateResponse'),
                    labels: Joi.object({
                        add: updateOpResultSchema('add', 'labels', 'LabelEntry', ['Label1', 'Label2'], 'LabelAddResult'),
                        delete: updateOpResultSchema('delete', 'labels', 'LabelEntry', ['Label3'], 'LabelDeleteResult'),
                        set: updateOpResultSchema('set', 'labels', 'LabelEntry', ['Label1'], 'LabelSetResult'),
                        result: Joi.array()
                            .items(Joi.string().label('LabelEntry'))
                            .example(['Label1'])
                            .description('Resulting label set after the update (Gmail API and MS Graph API accounts only)')
                            .label('LabelResultList')
                    }).label('LabelUpdateResponse')
                }).label('MessageUpdateResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerUpdateMessages(server, args) {
    const { call, CORS_CONFIG } = args;

    // PUT /v1/account/{account}/messages - Update multiple messages
    server.route({
        method: 'PUT',
        path: '/v1/account/{account}/messages',

        async handler(request) {
            let accountObject = new Account({
                redis,
                account: request.params.account,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout']
            });

            try {
                return await accountObject.updateMessages(request.query.path, request.payload.search, request.payload.update);
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Update messages',
            notes: ['Update message information for matching emails', BEHAVIOR.NO_LABEL_SET_ON_GMAIL],
            tags: ['api', 'Multi Message Actions'],

            plugins: {
                mcp: {
                    name: 'update_messages',
                    title: 'Update matching messages',
                    description:
                        'Change the flags or labels of every message in one folder that matches a search, in one call - for example mark all unread mail from one sender as read. ' +
                        'Run search_messages with the same folder and criteria first to see which messages match, then pass those criteria here. ' +
                        'For one message, or a few whose ids are known, use update_message instead.'
                },
                openapi: {
                    'x-ee-behavior': [BEHAVIOR.NO_LABEL_SET_ON_GMAIL],
                    responses: apiResponses('Returns which flag and label changes were applied to the matching messages.', 400, 401, 403, 404, 429, 500, 503)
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
                    path: Joi.string().empty('').required().example('INBOX').description(listMessageFolderPathDescription)
                }).label('MessagesUpdateQuery'),

                payload: Joi.object({
                    search: searchSchema,
                    update: messageUpdateSchema
                }).label('MessagesUpdateRequest')
            },
            response: {
                schema: Joi.object({
                    flags: Joi.object({
                        add: updateOpResultSchema('add', 'flags', 'BulkFlagEntry', true, 'BulkFlagAddResult'),
                        delete: updateOpResultSchema('delete', 'flags', 'BulkFlagEntry', false, 'BulkFlagDeleteResult'),
                        set: updateOpResultSchema('set', 'flags', 'BulkFlagEntry', true, 'BulkFlagSetResult')
                    }).label('BulkFlagUpdateResponse'),
                    labels: Joi.object({
                        add: updateOpResultSchema('add', 'labels', 'BulkLabelEntry', ['Label1', 'Label2'], 'BulkLabelAddResult'),
                        delete: updateOpResultSchema('delete', 'labels', 'BulkLabelEntry', ['Label3'], 'BulkLabelDeleteResult'),
                        set: updateOpResultSchema('set', 'labels', 'BulkLabelEntry', ['Label1'], 'BulkLabelSetResult')
                    }).label('BulkLabelUpdateResponse'),
                    failed: bulkFailedSchema('BulkUpdate'),
                    emailIds: Joi.array()
                        .items(emailIdSchema)
                        .description('List of updated email IDs (Gmail API and MS Graph API accounts only)')
                        .label('BulkUpdatedEmailIds')
                }).label('BulkMessageUpdateResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerMoveMessage(server, args) {
    const { call, CORS_CONFIG } = args;

    // PUT /v1/account/{account}/message/{message}/move - Move a message
    server.route({
        method: 'PUT',
        path: '/v1/account/{account}/message/{message}/move',

        async handler(request) {
            let accountObject = new Account({
                redis,
                account: request.params.account,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout']
            });

            try {
                let sourceOption = null;
                if (request.payload.source) {
                    sourceOption = { path: request.payload.source };
                }
                return await accountObject.moveMessage(request.params.message, { path: request.payload.path }, { source: sourceOption });
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Move a message to a specified folder',
            notes: 'Moves a message to another folder of the same account. When the server reports it, the response carries the ID the message has in the target folder, which can differ from the one it had.',
            tags: ['api', 'Message'],

            plugins: {
                mcp: {
                    name: 'move_message',
                    title: 'Move message',
                    description: 'Move one message to another folder. The target folder path comes from list_mailboxes.'
                },
                openapi: {
                    responses: apiResponses('Returns the message identifiers in the target folder.', 400, 401, 403, 404, 429, 500, 503)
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

                payload: Joi.object({
                    path: Joi.string().required().example('INBOX').description('Destination mailbox folder path'),
                    source: Joi.string()
                        .example('INBOX')
                        .description('Source mailbox folder path (Gmail API only). Needed to remove the label from the message.')
                })
                    .example({ path: 'Target/Folder' })
                    .label('MessageMove')
            },

            response: {
                schema: Joi.object({
                    path: Joi.string().required().example('INBOX').description('Destination mailbox folder path'),
                    id: Joi.string().max(256).example('AAAAAQAACnA').description('ID of the moved message. Only included if the server provides it.'),
                    uid: Joi.number()
                        .integer()
                        .example(12345)
                        .description('UID of the moved message, applies only to IMAP accounts. Only included if the server provides it.')
                }).label('MessageMoveResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerMoveMessages(server, args) {
    const { call, CORS_CONFIG } = args;

    // PUT /v1/account/{account}/messages/move - Move multiple messages
    server.route({
        method: 'PUT',
        path: '/v1/account/{account}/messages/move',

        async handler(request) {
            let accountObject = new Account({
                redis,
                account: request.params.account,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout']
            });

            try {
                return await accountObject.moveMessages(request.query.path, request.payload.search, { path: request.payload.path });
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Move messages',
            notes: 'Move messages matching to a search query to another folder',
            tags: ['api', 'Multi Message Actions'],

            plugins: {
                mcp: {
                    name: 'move_messages',
                    title: 'Move matching messages',
                    description:
                        'Move every message in one folder that matches a search to another folder, in one call. `source` is the folder searched and `path` the folder the messages go to, both paths from list_mailboxes. ' +
                        'Run search_messages on the source folder with the same criteria first to see which messages match, then pass those criteria here. ' +
                        'For one message, or a few whose ids are known, use move_message instead.',
                    // The route reads the folder to search from the query and the target from the
                    // payload, both as `path`. The target keeps the name move_message gives it, and
                    // the folder searched takes the name move_message gives its own source folder.
                    rename: { query: { path: 'source' } }
                },
                openapi: {
                    responses: apiResponses('Returns the number of messages moved.', 400, 401, 403, 404, 429, 500, 503)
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
                    path: Joi.string().empty('').required().example('INBOX').description(listMessageFolderPathDescription)
                }).label('MessagesMoveQuery'),

                payload: Joi.object({
                    search: searchSchema,
                    path: Joi.string().required().example('INBOX').description('Target mailbox folder path')
                }).label('MessagesMoveRequest')
            },

            response: {
                schema: Joi.object({
                    path: Joi.string().required().example('INBOX').description('Target mailbox folder path'),

                    idMap: idMapSchema,

                    emailIds: Joi.array()
                        .items(emailIdSchema)
                        .allow(null)
                        .description(
                            'An optional list of emailId values, if the server supports unique email IDs (Gmail API and MS Graph API accounts only). Null when no messages matched the search (Gmail API)'
                        )
                        .label('MovedEmailIdsArray'),
                    failed: bulkFailedSchema('BulkMove')
                }).label('MessagesMoveResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerDeleteMessage(server, args) {
    const { call, CORS_CONFIG } = args;

    // DELETE /v1/account/{account}/message/{message} - Delete message
    server.route({
        method: 'DELETE',
        path: '/v1/account/{account}/message/{message}',

        async handler(request) {
            let accountObject = new Account({
                redis,
                account: request.params.account,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout']
            });

            try {
                return await accountObject.deleteMessage(request.params.message, request.query.force);
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Delete message',
            notes: ['Move message to Trash or delete it if already in Trash', BEHAVIOR.GMAIL_DELETE_IS_TRASH],
            tags: ['api', 'Message'],

            plugins: {
                mcp: {
                    name: 'delete_message',
                    title: 'Delete message',
                    description: 'Delete one message. It is moved to Trash when possible, and deleted permanently when it already is in Trash.'
                },
                openapi: {
                    'x-ee-impact': IMPACT.DESTRUCTIVE,
                    'x-ee-behavior': [BEHAVIOR.GMAIL_DELETE_IS_TRASH],
                    responses: apiResponses('Returns whether the message was moved to Trash or permanently deleted.', 400, 401, 403, 404, 429, 500, 503)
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

                query: Joi.object({
                    force: apiBoolean()
                        .default(false)
                        .description('Delete message even if not in Trash. Not supported for Gmail API accounts.')
                        .label('ForceDelete')
                }).label('MessageDeleteQuery'),

                params: Joi.object({
                    account: accountIdSchema.required(),
                    message: messageIdSchema.required()
                }).label('MessageDelete')
            },
            response: {
                schema: Joi.object({
                    deleted: Joi.boolean()
                        .example(false)
                        .description(
                            'Was the message deleted permanently. IMAP accounts return false when the message was moved to Trash, Gmail API and MS Graph API accounts return true also for moves to Trash'
                        ),
                    moved: Joi.object({
                        destination: Joi.string()
                            .example('Trash')
                            .description('Trash folder path. Can be missing if the server did not provide the destination folder')
                            .label('TrashPath'),
                        message: Joi.string()
                            .example('AAAAAwAAAWg')
                            .description('Message ID in Trash. Can be missing if the server did not provide the new message ID')
                            .label('TrashMessageId')
                    })
                        .description('Present if message was moved to Trash')
                        .label('MessageMovedToTrash')
                }).label('MessageDeleteResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerDeleteMessages(server, args) {
    const { call, CORS_CONFIG } = args;

    // PUT /v1/account/{account}/messages/delete - Delete multiple messages
    server.route({
        method: 'PUT',
        path: '/v1/account/{account}/messages/delete',

        async handler(request) {
            let accountObject = new Account({
                redis,
                account: request.params.account,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout']
            });

            try {
                return await accountObject.deleteMessages(request.query.path, request.payload.search, request.query.force);
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Delete messages',
            notes: ['Move messages to Trash or delete these if already in Trash', BEHAVIOR.GMAIL_DELETE_IS_TRASH],
            tags: ['api', 'Multi Message Actions'],

            plugins: {
                mcp: {
                    name: 'delete_messages',
                    title: 'Delete matching messages',
                    description:
                        'Delete every message in one folder that matches a search, in one call - confirm with the user before calling this. Messages are moved to Trash, and deleted permanently when the folder already is Trash. ' +
                        'Run search_messages with the same folder and criteria first to see which messages match, and pass exactly those criteria here. ' +
                        'For one message, or a few whose ids are known, use delete_message instead.'
                },
                openapi: {
                    'x-ee-impact': IMPACT.DESTRUCTIVE,
                    'x-ee-behavior': [BEHAVIOR.GMAIL_DELETE_IS_TRASH],
                    responses: apiResponses('Returns the number of messages deleted.', 400, 401, 403, 404, 429, 500, 503)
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
                    path: Joi.string().empty('').required().example('INBOX').description(listMessageFolderPathDescription),
                    force: apiBoolean()
                        .default(false)
                        .description('Delete messages even if not in Trash. Not supported for Gmail API accounts (messages are always moved to Trash)')
                        .label('ForceDelete')
                }).label('MessagesDeleteQuery'),

                payload: Joi.object({
                    search: searchSchema
                }).label('MessagesDeleteRequest')
            },

            response: {
                schema: Joi.object({
                    deleted: Joi.boolean()
                        .example(false)
                        .description(
                            'Was the delete action executed. IMAP accounts return false when messages were moved to Trash, Gmail API and MS Graph API accounts return true also for moves to Trash'
                        ),
                    moved: Joi.object({
                        destination: Joi.string().required().example('Trash').description('Trash folder path').label('TrashPath'),

                        idMap: idMapSchema,

                        emailIds: Joi.array()
                            .items(emailIdSchema)
                            .description(
                                'An optional list of emailId values, if the server supports unique email IDs (Gmail API and MS Graph API accounts only)'
                            )
                            .label('TrashedEmailIdsArray')
                    })
                        .label('MessagesMovedToTrash')
                        .description('Value is present if messages were moved to Trash'),
                    deletedMessages: Joi.object({
                        emailIds: Joi.array()
                            .items(emailIdSchema)
                            .description('List of emailId values of the permanently deleted messages')
                            .label('DeletedEmailIdsArray')
                    })
                        .label('MessagesDeleted')
                        .description('Value is present if messages were deleted permanently (MS Graph API accounts only)'),
                    failed: bulkFailedSchema('BulkDelete')
                }).label('MessagesDeleteResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerListMessages(server, args) {
    const { call, CORS_CONFIG } = args;

    // GET /v1/account/{account}/messages - List messages in a folder
    server.route({
        method: 'GET',
        path: '/v1/account/{account}/messages',

        async handler(request) {
            let accountObject = new Account({
                redis,
                account: request.params.account,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout']
            });

            try {
                return await listingOf(accountObject, 'listMessages', request.query);
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'List messages in a folder',
            notes: 'Lists the messages of one folder, newest first, one page at a time. Each entry carries the envelope, flags and labels, not the message body; use the message endpoint for the content.',
            tags: ['api', 'Message'],

            plugins: {
                mcp: {
                    name: 'list_messages',
                    title: 'List messages',
                    description:
                        'List messages in one mailbox folder, newest first, paged, in a short form (get_message has the rest). The folder path comes from list_mailboxes; "\\All" lists the whole account where the account has an All Mail folder.',
                    bounds: { pageSize: MCP_MAX_PAGE_SIZE },
                    omit: ['compact'],
                    force: { compact: true },
                    agentListing: true
                },
                openapi: {
                    responses: apiResponses('Returns a page of messages from the folder, newest first.', 400, 401, 403, 404, 429, 500, 503)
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
                    account: accountIdSchema.required().label('AccountId')
                }),

                query: Joi.object({
                    path: Joi.string().required().example('INBOX').description(listMessageFolderPathDescription).label('SpecialPath'),

                    cursor: Joi.string()
                        .trim()
                        .empty('')
                        .max(1024 * 1024)
                        .example('imap_kcQIji3UobDDTxc')
                        .description('Paging cursor from `nextPageCursor` or `prevPageCursor` value')
                        .label('PageCursor'),
                    page: Joi.number()
                        .integer()
                        .min(0)
                        .max(1024 * 1024)
                        .default(0)
                        .example(0)
                        .description('Page number (zero-indexed, so use 0 for the first page). Only supported for IMAP accounts')
                        .meta({ usage: FIELD_USAGE.messagePage })
                        .label('PageNumber'),

                    pageSize: Joi.number()
                        .integer()
                        .min(1)
                        .max(1000)
                        .default(20)
                        .example(20)
                        .description('How many entries per page')
                        .meta({ usage: FIELD_USAGE.listingPageSize })
                        .label('PageSize'),
                    documentStore: documentStoreSchema,
                    compact: compactListingSchema
                }).label('MessageQuery')
            },

            response: {
                schema: messageListSchema,
                failAction: 'log'
            }
        }
    });
}

function registerSearchMessages(server, args) {
    const { call, CORS_CONFIG } = args;

    // POST /v1/account/{account}/search - Search for messages
    server.route({
        method: 'POST',
        path: '/v1/account/{account}/search',

        async handler(request) {
            let accountObject = new Account({
                redis,
                account: request.params.account,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout']
            });

            try {
                return await listingOf(accountObject, 'searchMessages', Object.assign(request.query, request.payload));
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Search for messages',
            notes: 'Filter messages from a mailbox folder by search options. Search is performed against one folder; the special path "\\All" searches the whole account where the account supports it (see `path`).',
            tags: ['api', 'Message'],

            plugins: {
                mcp: {
                    name: 'search_messages',
                    title: 'Search messages',
                    description:
                        'Search for messages using structured criteria (from, to, subject, body, date ranges, flags, threadId), newest first, in a short form (get_message has the rest). Searches the folder given as path; set path to "\\All" to search the whole account (every Gmail API and Microsoft Graph account, and IMAP accounts with an All Mail folder; other IMAP accounts answer 404 and are searched one folder at a time).',
                    bounds: { pageSize: MCP_MAX_PAGE_SIZE },
                    omit: ['compact'],
                    force: { compact: true },
                    agentListing: true
                },
                openapi: {
                    'x-ee-impact': IMPACT.READONLY,
                    responses: apiResponses('Returns a page of matching messages, newest first.', 400, 401, 403, 404, 422, 429, 500, 503)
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
                    path: Joi.string().required().example('INBOX').description(listMessageFolderPathDescription).label('Path'),

                    cursor: Joi.string()
                        .trim()
                        .empty('')
                        .max(1024 * 1024)
                        .example('imap_kcQIji3UobDDTxc')
                        .description('Paging cursor from `nextPageCursor` or `prevPageCursor` value')
                        .label('PageCursor'),
                    page: Joi.number()
                        .integer()
                        .min(0)
                        .max(1024 * 1024)
                        .default(0)
                        .example(0)
                        .description('Page number (zero-indexed, so use 0 for the first page). Only supported for IMAP accounts')
                        .meta({ usage: FIELD_USAGE.messagePage })
                        .label('PageNumber'),

                    pageSize: Joi.number()
                        .integer()
                        .min(1)
                        .max(1000)
                        .default(20)
                        .example(20)
                        .description('How many entries per page')
                        .meta({ usage: FIELD_USAGE.listingPageSize }),

                    useOutlookSearch: apiBoolean()
                        .description('MS Graph only. Use the $search parameter for search queries instead of $filter')
                        .meta({ usage: FIELD_USAGE.useOutlookSearch })
                        .label('useOutlookSearch')
                        .optional(),

                    documentStore: documentStoreSchema,
                    compact: compactListingSchema
                }),

                payload: Joi.object({
                    search: searchSchema
                })
                    .label('MessageSearchPayload')
                    .example({
                        search: {
                            unseen: true,
                            flagged: true,
                            from: 'nyan.cat@example.com',
                            body: 'Hello world',
                            subject: 'Hello world',
                            sentBefore: '2024-08-09',
                            sentSince: '2022-08-09',
                            emailId: '1278455344230334865',
                            threadId: '1266894439832287888',
                            header: {
                                'Message-ID': '<12345@example.com>'
                            },
                            gmailRaw: 'has:attachment in:unread',
                            labels: {
                                has: ['Important'],
                                not: ['Horizon']
                            }
                        }
                    })
            },

            response: {
                schema: messageListSchema,
                failAction: 'log'
            }
        }
    });
}

function registerGetThread(server, args) {
    const { call, CORS_CONFIG } = args;

    // GET /v1/account/{account}/thread/{thread} - The messages of one conversation
    server.route({
        method: 'GET',
        path: '/v1/account/{account}/thread/{thread}',

        async handler(request) {
            let accountObject = new Account({
                redis,
                account: request.params.account,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout']
            });

            try {
                const { path, limit, compact } = request.query;
                return presentListing(await accountObject.getThread(request.params.thread, { path, limit, compact }), compact);
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Get a conversation',
            notes: 'Lists the messages of one conversation, oldest first, by the `threadId` that message listings report. The whole account is searched where it has a whole-account view (Gmail API, MS Graph API, IMAP with an All Mail folder); other IMAP accounts are searched in their Inbox and Sent folders. Each entry carries the envelope, flags and labels, not the message body.',
            tags: ['api', 'Message'],

            plugins: {
                mcp: {
                    name: 'get_thread',
                    title: 'Get conversation',
                    description:
                        'Get every message of one conversation, oldest first, in a short form, by the threadId a listing or search reported. Use get_message for the content of the messages that matter.',
                    omit: ['compact'],
                    force: { compact: true },
                    agentListing: true
                },
                openapi: {
                    'x-ee-impact': IMPACT.READONLY,
                    responses: apiResponses('Returns the messages of the conversation, oldest first.', 400, 401, 403, 404, 429, 500, 503)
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
                    thread: requestThreadIdSchema.required()
                }),

                query: Joi.object({
                    path: Joi.string().empty('').example('INBOX').description('Search only this folder. Omit to search the whole account').label('ThreadPath'),
                    limit: Joi.number()
                        .integer()
                        .min(1)
                        .max(THREAD_MAX_MESSAGES)
                        .default(THREAD_MAX_MESSAGES)
                        .example(50)
                        .description('How many messages to return at most, the oldest first')
                        .label('ThreadLimit'),
                    compact: compactListingSchema
                })
            },

            response: {
                schema: Joi.object({
                    threadId: threadIdSchema,
                    total: Joi.number().integer().example(4).description('How many messages of the conversation were found').label('ThreadTotal'),
                    messages: Joi.array().items(messageEntrySchema).label('ThreadMessages')
                }).label('MessageThread'),
                failAction: 'log'
            }
        }
    });
}

function registerGetMessageText(server, args) {
    const { call, CORS_CONFIG, MAX_ATTACHMENT_SIZE } = args;

    // GET /v1/account/{account}/text/{text} - Retrieve message text
    server.route({
        method: 'GET',
        path: '/v1/account/{account}/text/{text}',

        async handler(request) {
            let accountObject = new Account({
                redis,
                account: request.params.account,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout']
            });

            try {
                return await accountObject.getText(request.params.text, request.query);
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Retrieve message text',
            notes: 'Returns the plain text and HTML content of a message by the text ID from the message details, decoded to UTF-8, or one rendering of the body: sanitized HTML (webSafeHtml) or Markdown (textType=markdown).',
            tags: ['api', 'Message'],

            plugins: {
                mcp: {
                    name: 'get_message_text',
                    title: 'Get message text',
                    description:
                        'Fetch the body of a message as Markdown in markdown, made from the sanitized HTML (or from the plaintext part when the message carries no HTML one). The text id comes from the text.id field of get_message. ' +
                        `It is capped at ${MCP_MESSAGE_TEXT_MAX_BYTES} bytes - hasMore true means the body is longer than that. ` +
                        MARKDOWN_BODY_NOTE,
                    // Same single body shape get_message returns, for the same reason
                    omit: ['textType', 'webSafeHtml', 'maxBytes'],
                    force: { textType: 'markdown', maxBytes: MCP_MESSAGE_TEXT_SOURCE_MAX_BYTES },
                    bodyCap: MCP_MESSAGE_TEXT_MAX_BYTES
                },
                openapi: {
                    responses: apiResponses('Returns the message text content in the requested formats.', 400, 401, 403, 404, 429, 500, 503)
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

                query: Joi.object({
                    maxBytes: Joi.number()
                        .integer()
                        .min(0)
                        .max(1024 * 1024 * 1024)
                        .example(MAX_ATTACHMENT_SIZE)
                        .description('Max length of text content'),
                    textType: Joi.string()
                        .lowercase()
                        .valid('html', 'plain', '*', 'markdown')
                        .default('*')
                        .example('*')
                        .description(
                            'Which text content to return, use * for all. By default all contents are returned. Use markdown for one Markdown rendering of the body (markdown), made from the web-safe HTML, in place of the text parts'
                        )
                        .meta({ usage: FIELD_USAGE.markdownTextType })
                        .label('TextSearchTextType'),

                    webSafeHtml: apiBoolean()
                        .default(false)
                        .description('If true, then returns a single sanitized HTML rendering of the body instead of the raw text parts')
                        .meta({ usage: FIELD_USAGE.webSafeText })
                        .label('WebSafeText'),

                    newContentOnly: newContentOnlySchema,

                    documentStore: documentStoreSchema
                }).custom(requireRenderedBody, 'newContentOnly needs a rendered body'),

                params: Joi.object({
                    account: accountIdSchema.required(),
                    text: Joi.string()
                        .base64({ paddingRequired: false, urlSafe: true })
                        .max(10 * 1024)
                        .required()
                        .example('AAAAAQAACnAcdfaaN')
                        .description('Message text ID')
                }).label('Text')
            },

            response: {
                schema: Joi.object({
                    plain: Joi.string().example('Hello world').description('Plaintext content. Not returned when webSafeHtml was requested'),
                    html: Joi.string().example('<p>Hello world</p>').description('HTML content'),
                    webSafe: Joi.boolean()
                        .example(true)
                        .description('Whether the HTML content has been processed into a web-safe version (set when webSafeHtml was requested)'),
                    markdown: Joi.string()
                        .example('Hello **world**')
                        .description('Markdown rendering of the body, made from the web-safe HTML (set when textType=markdown was requested)'),
                    removed: removedContentSchema,
                    hasMore: Joi.boolean()
                        .example(false)
                        .description(
                            'Whether the returned text was capped by maxBytes. On an IMAP account the cap also decides how much is downloaded; ' +
                                'on a Gmail API or MS Graph account the provider returns the whole text in one response and the cap decides how much of it is passed on'
                        )
                }).label('TextResponse'),
                failAction: 'log'
            }
        }
    });
}

function registerGetAttachment(server, args) {
    const { call, CORS_CONFIG } = args;

    // GET /v1/account/{account}/attachment/{attachment} - Download attachment
    server.route({
        method: 'GET',
        path: '/v1/account/{account}/attachment/{attachment}',

        async handler(request) {
            let accountObject = new Account({
                redis,
                account: request.params.account,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout']
            });

            try {
                return await accountObject.getAttachment(request.params.attachment);
            } catch (err) {
                handleError(request, err);
            }
        },
        options: {
            description: 'Download attachment',
            notes: 'Fetches attachment file as a binary stream',
            tags: ['api', 'Message'],

            auth: {
                strategy: 'api-token',
                mode: 'required'
            },
            cors: CORS_CONFIG,

            plugins: {
                mcp: {
                    name: 'get_attachment',
                    title: 'Get attachment',
                    description:
                        'Download one attachment, returned inline as a base64 resource. The attachment id comes from the attachments list of get_message. Fails above 1 MB - larger files have to be fetched over the REST API.',
                    binary: true,
                    resourceUriTemplate: 'emailengine://account/{account}/attachment/{attachment}'
                },
                openapi: {
                    produces: ['application/octet-stream'],
                    responses: apiResponses('Returns the attachment content as a binary stream.', 400, 401, 403, 404, 429, 500, 503)
                }
            },

            validate: {
                options: {
                    stripUnknown: false,
                    abortEarly: false,
                    convert: true
                },
                failAction,

                params: Joi.object({
                    account: accountIdSchema.required(),
                    attachment: Joi.string()
                        .base64({ paddingRequired: false, urlSafe: true })
                        .max(2 * 1024)
                        .required()
                        .example('AAAAAQAACnAcde')
                        .description('Attachment ID')
                })
            }
        }
    });
}

async function init(args) {
    const { server } = args;

    registerGetMessageSource(server, args);
    registerGetMessage(server, args);
    registerUploadMessage(server, args);
    registerUpdateMessage(server, args);
    registerUpdateMessages(server, args);
    registerMoveMessage(server, args);
    registerMoveMessages(server, args);
    registerDeleteMessage(server, args);
    registerDeleteMessages(server, args);
    registerListMessages(server, args);
    registerSearchMessages(server, args);
    registerGetThread(server, args);
    registerGetMessageText(server, args);
    registerGetAttachment(server, args);
}

module.exports = init;
