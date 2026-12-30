'use strict';

// The per-token send restrictions: `restrictions.replyOnly` and `restrictions.sendRateLimit` on
// an access token record (lib/schemas.js tokenRestrictionsSchema).
//
// Both are about what a credential may SEND, which the permission model cannot express: a grant
// is per route and never looks at the payload, so "may send, but only answers" and "may send,
// but not a thousand messages an hour" are decided here. Every API route that sends mail (its
// declared impact is IMPACT.SENDS) goes through enforceSendRestrictions() from one route
// extension (lib/api-routes/send-guard.js), after the payload is validated; MCP tool calls are
// injected requests with the caller's own token, so they pass the same extension. The SMTP
// server calls smtpLoginRefusal() at login and reserveSendQuota() per message.
//
// The decisions are pure. The only I/O, the quota counter, comes in through `reserve` and `peek`
// (default reserveWindowQuota() and peekWindowQuota() from lib/rate-limit.js, loaded lazily so a
// test of the rules needs no Redis).

const Boom = require('@hapi/boom');

const REPLY_ACTIONS = new Set(['reply', 'reply-all']);

// Payload fields a reply-only token may not set. Everything that names a recipient (the
// envelope is where the SMTP recipients actually come from), brings in content other than the
// new text (attachments, a stored template, a raw message), or turns one call into many (mail
// merge). Custom headers are refused as a whole: nodemailer normalizes a header name before using
// it (whitespace, control characters and colons are dropped, so "Bcc " and "B\tcc" both become a
// real Bcc that reaches the envelope), and a list of names to refuse would always be one spelling
// short. A reply needs no custom header.
const REPLY_ONLY_REFUSED_FIELDS = ['to', 'cc', 'bcc', 'replyTo', 'envelope', 'headers', 'attachments', 'mailMerge', 'template', 'raw'];

// The one sending route whose payload is a message a reply-only token may send, if it is a reply.
// Every other sending route (a stored draft, the delivery test) sends something that is not a
// reply to a stored message and is refused to such a token outright.
const REPLY_PAYLOAD_ROUTES = new Set(['POST /v1/account/{account}/submit']);

const SEND_QUOTA_PREFIX = 'send:';

// A value the caller actually set. An empty list or string sets nothing, and refusing it would
// only punish a client that sends every field with an empty default
function isSet(value) {
    if (value === undefined || value === null || value === false || value === '') {
        return false;
    }
    if (Array.isArray(value)) {
        return value.length > 0;
    }
    if (value && typeof value === 'object' && !(value instanceof Date)) {
        return Object.keys(value).length > 0;
    }
    return true;
}

function replyOnlyRefusal(field, detail) {
    return { field, message: `This token can only send replies to stored messages: ${detail}` };
}

/**
 * Why a submit payload is not a plain reply, or null when it is one.
 *
 * A reply here is new text (subject, text, html, from and the sending options are free) answering
 * a stored message the referenced message decides the recipients and threading of.
 *
 * @param {Object} payload - the validated submit payload
 * @returns {{field: String, message: String}|null}
 */
function replyOnlyViolation(payload) {
    payload = payload || {};

    for (const field of REPLY_ONLY_REFUSED_FIELDS) {
        if (isSet(payload[field])) {
            return replyOnlyRefusal(field, `"${field}" is not allowed. The recipients come from the referenced message.`);
        }
    }

    const reference = payload.reference;
    if (!reference || !reference.message) {
        return replyOnlyRefusal(
            'reference.message',
            'set "reference.message" to the id of the message being answered and "reference.action" to "reply" or "reply-all".'
        );
    }

    if (!REPLY_ACTIONS.has(reference.action || 'reply')) {
        return replyOnlyRefusal('reference.action', `"reference.action" has to be "reply" or "reply-all", not "${reference.action}".`);
    }

    if (reference.forwardAttachments) {
        return replyOnlyRefusal('reference.forwardAttachments', '"reference.forwardAttachments" is not allowed.');
    }

    // Without the referenced message there is nothing to take the recipients from
    if (reference.ignoreMissing) {
        return replyOnlyRefusal('reference.ignoreMissing', '"reference.ignoreMissing" is not allowed, the referenced message has to exist.');
    }

    return null;
}

/**
 * How many messages a submit payload sends: one per mail merge entry, none for a dry run.
 *
 * @param {Object} payload - the validated submit payload
 * @returns {Number}
 */
function messageCount(payload) {
    if (!payload) {
        return 1;
    }
    if (payload.dryRun) {
        return 0;
    }
    return Array.isArray(payload.mailMerge) ? payload.mailMerge.length : 1;
}

/**
 * A window length in words: "hour", "2 hours", "90 seconds". For "20 messages per hour" rather
 * than "per 3600 seconds".
 *
 * @param {Number} seconds
 * @returns {String}
 */
function describeWindow(seconds) {
    const units = [
        [86400, 'day'],
        [3600, 'hour'],
        [60, 'minute']
    ];
    for (const [size, name] of units) {
        if (seconds === size) {
            return name;
        }
        if (seconds % size === 0) {
            return `${seconds / size} ${name}s`;
        }
    }
    return seconds === 1 ? 'second' : `${seconds} seconds`;
}

/**
 * The sentence the 429 carries, and the one the MCP instructions use.
 *
 * @param {{maxMessages: Number, timeWindow: Number}} limit
 * @returns {String} for example "20 messages per hour"
 */
function describeSendLimit(limit) {
    return `${limit.maxMessages} ${limit.maxMessages === 1 ? 'message' : 'messages'} per ${describeWindow(limit.timeWindow)}`;
}

function hasSendLimit(restrictions) {
    const limit = restrictions && restrictions.sendRateLimit;
    return !!(limit && limit.maxMessages > 0 && limit.timeWindow > 0);
}

const noRelease = async () => {};

/**
 * Whether a failed submission may still have queued its message. A command timeout (504) only
 * ends the caller's wait: the account's worker keeps running the command. Its units stay spent.
 *
 * @param {Object} result - an error, a Boom error or a hapi response
 * @returns {Boolean}
 */
function queueingOutcomeUnknown(result) {
    const statusCode = result && (result.isBoom ? result.output.statusCode : result.statusCode);
    return statusCode === 504 || !!(result && result.code === 'Timeout');
}

/**
 * Whether queueing was refused for a reason that sending the same message again does not change: a client
 * error, apart from the ones that pass with time (a timeout, a conflict, a lock, a rate limit)
 *
 * @param {Object} err
 * @returns {Boolean}
 */
function isPermanentRefusal(err) {
    const statusCode = (err && (err.isBoom ? err.output.statusCode : err.statusCode)) || 0;
    return statusCode >= 400 && statusCode < 500 && ![408, 409, 423, 425, 429].includes(statusCode);
}

/**
 * Reserves `count` messages of the token's send quota, or throws a 429 when they do not fit.
 *
 * @param {Object} opts
 * @param {String} opts.tokenId - the token record's id
 * @param {Object} [opts.restrictions] - the token record's restrictions
 * @param {Number} opts.count - messages about to be submitted
 * @param {Function} [opts.reserve] - async (key, count, allowed, windowSize) => { success, ttl, release }
 * @returns {Promise<Function>} release(), which gives the reservation back when the submission
 *   it was made for did not happen
 */
async function reserveSendQuota({ tokenId, restrictions, count, reserve }) {
    if (!hasSendLimit(restrictions) || !tokenId || !(count > 0)) {
        return noRelease;
    }

    const limit = restrictions.sendRateLimit;
    reserve = reserve || require('./rate-limit').reserveWindowQuota;

    const result = await reserve(`${SEND_QUOTA_PREFIX}${tokenId}`, count, limit.maxMessages, limit.timeWindow);
    if (result.success) {
        return result.release || noRelease;
    }

    throw sendLimitError(limit, count, result.ttl);
}

// The 429 a spent send quota answers with, shared by the reservation and the MCP pre-check
function sendLimitError(limit, count, ttlSeconds) {
    const ttl = Math.max(Math.ceil(ttlSeconds || 0), 1);
    const error = Boom.tooManyRequests(
        count > limit.maxMessages
            ? `Send limit exceeded: this token may submit ${describeSendLimit(limit)}, and this request would send ${count}`
            : `Send limit reached: this token may submit ${describeSendLimit(limit)}. Try again in ${ttl} seconds`
    );
    error.output.payload.code = 'SendRateLimited';
    error.output.payload.ttl = ttl;
    error.output.headers['Retry-After'] = ttl;
    return error;
}

function hasSendRestrictions(restrictions) {
    return !!(restrictions && (restrictions.replyOnly || hasSendLimit(restrictions)));
}

// The reply-only verdict for one send: the payload rules on the route that takes a reply, a plain
// refusal on every other sending route
function replyOnlyRefusalFor(routeKey, payload) {
    if (REPLY_PAYLOAD_ROUTES.has(routeKey)) {
        return replyOnlyViolation(payload);
    }
    return replyOnlyRefusal(
        'message',
        'this request does not send a reply to a stored message. Use send_message (POST /v1/account/{account}/submit) with reference.message.'
    );
}

function assertReplyOnly(restrictions, routeKey, payload) {
    if (!restrictions.replyOnly) {
        return;
    }
    const refusal = replyOnlyRefusalFor(routeKey, payload);
    if (refusal) {
        const error = Boom.forbidden(refusal.message);
        error.output.payload.code = 'ReplyOnly';
        error.output.payload.field = refusal.field;
        throw error;
    }
}

// Messages a request sends: the submit payload counts its mail merge entries, any other sending
// route sends one
function requestMessageCount(routeKey, payload) {
    return REPLY_PAYLOAD_ROUTES.has(routeKey) ? messageCount(payload) : 1;
}

/**
 * Applies a token's send restrictions to one sending request. Call after the payload has been
 * validated and before anything is queued.
 *
 * @param {Object} opts
 * @param {Object} [opts.tokenData] - the token record (request.auth.artifacts)
 * @param {String} opts.routeKey - "METHOD /path" of the sending route
 * @param {Object} [opts.payload] - the validated payload
 * @param {Function} [opts.reserve] - quota counter, see reserveSendQuota()
 * @returns {Promise<Function>} release(), to call when the request then fails
 */
async function enforceSendRestrictions({ tokenData, routeKey, payload, reserve }) {
    const restrictions = tokenData && tokenData.restrictions;
    if (!hasSendRestrictions(restrictions)) {
        return noRelease;
    }
    payload = payload || {};
    assertReplyOnly(restrictions, routeKey, payload);
    return await reserveSendQuota({ tokenId: tokenData.id, restrictions, count: requestMessageCount(routeKey, payload), reserve });
}

/**
 * The same verdict without spending anything: the reply-only rules, and whether the send would
 * still fit the quota as it stands. For the MCP send confirmation, so a person is not asked to
 * approve a send that would then be refused. Throws the refusal enforceSendRestrictions() would.
 *
 * @param {Object} opts - as enforceSendRestrictions(), with `peek` in place of `reserve`
 * @param {Function} [opts.peek] - async (key, windowSize) => { count, ttl }
 */
async function precheckSendRestrictions({ tokenData, routeKey, payload, peek }) {
    const restrictions = tokenData && tokenData.restrictions;
    if (!hasSendRestrictions(restrictions)) {
        return;
    }
    payload = payload || {};
    assertReplyOnly(restrictions, routeKey, payload);

    const count = requestMessageCount(routeKey, payload);
    if (!hasSendLimit(restrictions) || !tokenData.id || !(count > 0)) {
        return;
    }
    const limit = restrictions.sendRateLimit;
    peek = peek || require('./rate-limit').peekWindowQuota;
    const used = await peek(`${SEND_QUOTA_PREFIX}${tokenData.id}`, limit.timeWindow);
    if (used.count + count > limit.maxMessages) {
        throw sendLimitError(limit, count, used.ttl);
    }
}

/**
 * Why a token may not log in to the SMTP server, or null. A submission over SMTP carries its
 * own recipients and content, which a reply-only token is not allowed to choose.
 *
 * @param {Object} [restrictions] - the token record's restrictions
 * @returns {String|null}
 */
function smtpLoginRefusal(restrictions) {
    if (restrictions && restrictions.replyOnly) {
        return 'Access denied, this token can only send replies through the API';
    }
    return null;
}

// The surfaces a reply-only token can not log in to. SMTP submits mail with recipients of its own;
// the IMAP proxy can APPEND a message with any From and Cc, which a reply-all could then answer.
const REPLY_ONLY_REFUSED_SURFACES = new Set(['smtp', 'imap-proxy']);

/**
 * Why a token may not log in to a protocol surface, or null.
 *
 * @param {String} scope - the surface's scope ("smtp", "imap-proxy")
 * @param {Object} [restrictions] - the token record's restrictions
 * @returns {String|null}
 */
function surfaceLoginRefusal(scope, restrictions) {
    return REPLY_ONLY_REFUSED_SURFACES.has(scope) ? smtpLoginRefusal(restrictions) : null;
}

// Routes that store a message. A reply takes its recipients from the message it answers, so a
// reply-only token that could store one (with a From and Cc of its choosing) and then reply-all
// to it would choose its recipients after all. Replying needs no stored message of its own.
const REPLY_ONLY_REFUSED_WRITES = new Set(['POST /v1/account/{account}/message']);

// Calendar writes that email people, although their grant is a calendar write. Creating an event
// tells the attendees it names. The others tell people named in the stored event or in the
// imported document, so they count whatever the payload says. `notify` is not looked at: a CalDAV
// server that schedules by itself emails the attendees of whatever is stored, notify=none or not.
const EVENT_ROUTE = '/v1/account/{account}/calendar/{calendar}/event';
const CREATE_EVENT_ROUTE = `POST ${EVENT_ROUTE}`;
const NOTIFYING_ROUTES = new Set([
    `POST ${EVENT_ROUTE}/import`,
    `PUT ${EVENT_ROUTE}/{event}`,
    `DELETE ${EVENT_ROUTE}/{event}`,
    `POST ${EVENT_ROUTE}/{event}/rsvp`,
    // a changed attachment is a changed event to such a server
    `POST ${EVENT_ROUTE}/{event}/attachments`,
    `DELETE ${EVENT_ROUTE}/{event}/attachment/{attachment}`
]);

function notifiesPeople(routeKey, payload) {
    return NOTIFYING_ROUTES.has(routeKey) || (routeKey === CREATE_EVENT_ROUTE && isSet(payload && payload.attendees));
}

/**
 * Applies the send restrictions to a calendar write that emails people: refused to a reply-only
 * token, one message against the send limit of any other.
 *
 * @param {Object} opts - as enforceSendRestrictions()
 * @returns {Promise<Function>} release(), to call when the request then fails
 */
async function enforceNotifyRestrictions({ tokenData, routeKey, payload, reserve }) {
    const restrictions = tokenData && tokenData.restrictions;
    if (!hasSendRestrictions(restrictions) || !notifiesPeople(routeKey, payload)) {
        return noRelease;
    }
    if (restrictions.replyOnly) {
        const error = Boom.forbidden('This token can only send replies to stored messages: calendar changes that can email other people are not allowed');
        error.output.payload.code = 'ReplyOnly';
        throw error;
    }
    return await reserveSendQuota({ tokenId: tokenData.id, restrictions, count: 1, reserve });
}

/**
 * Refuses a request that stores a message when the token is reply-only.
 *
 * @param {Object} [tokenData] - the token record (request.auth.artifacts)
 * @param {String} routeKey - "METHOD /path"
 */
/**
 * Whether reply-only refuses a route outright, whatever the payload: the routes that store a
 * message, and every sending route other than the submit route a reply goes through. The MCP
 * catalog leaves these out for a reply-only credential, so it is not offered a tool it can never call.
 *
 * @param {String} routeKey - "METHOD /path"
 * @param {Boolean} sends - whether the route sends mail
 * @returns {Boolean}
 */
function replyOnlyRefusesRoute(routeKey, sends) {
    return REPLY_ONLY_REFUSED_WRITES.has(routeKey) || NOTIFYING_ROUTES.has(routeKey) || (sends && !REPLY_PAYLOAD_ROUTES.has(routeKey));
}

// Routes that put a queued message back in line for delivery: a retry of one that failed for good,
// or one sent now instead of at its scheduled time. Each delivers a message, so each counts one
// against the send limit. Reply-only has nothing to check: the message keeps the recipients and
// content it was queued with.
const REQUEUE_ROUTES = new Set([
    'POST /v1/outbox/{queueId}/retry',
    'POST /v1/outbox/{queueId}/promote',
    'POST /v1/account/{account}/outbox/{queueId}/retry',
    'POST /v1/account/{account}/outbox/{queueId}/promote'
]);

/**
 * Counts a re-queue against the token's send limit.
 *
 * @param {Object} opts
 * @param {Object} [opts.tokenData] - the token record (request.auth.artifacts)
 * @param {String} opts.routeKey - "METHOD /path"
 * @param {Function} [opts.reserve] - quota counter, see reserveSendQuota()
 * @returns {Promise<Function>} release(), to call when the request then fails
 */
async function enforceRequeueLimit({ tokenData, routeKey, reserve }) {
    if (!REQUEUE_ROUTES.has(routeKey) || !tokenData) {
        return noRelease;
    }
    return await reserveSendQuota({ tokenId: tokenData.id, restrictions: tokenData.restrictions, count: 1, reserve });
}

function assertReplyOnlyWrite(tokenData, routeKey) {
    if (!REPLY_ONLY_REFUSED_WRITES.has(routeKey) || !tokenData || !tokenData.restrictions || !tokenData.restrictions.replyOnly) {
        return;
    }
    const error = Boom.forbidden(
        'This token can only send replies, and a reply-only token can not store messages: a stored message could name the recipients of a reply to it'
    );
    error.output.payload.code = 'ReplyOnly';
    throw error;
}

/**
 * Why a scope list and restrictions can not go together on one token, or null. A reply-only
 * token can not log in to the SMTP server (see smtpLoginRefusal()), so a token holding both
 * the SMTP scope (named, or through `*`) and reply-only is refused when it is minted.
 *
 * @param {Array<String>} [scopes]
 * @param {Object} [restrictions]
 * @returns {String|null}
 */
function replyOnlyScopeConflict(scopes, restrictions) {
    if (!restrictions || !restrictions.replyOnly) {
        return null;
    }
    // An absent scope list is every scope
    if (!Array.isArray(scopes) || scopes.includes('*') || scopes.includes('smtp')) {
        return 'A reply-only token can not use the SMTP scope: submitting over SMTP sets its own recipients. Remove the smtp scope or turn reply-only off';
    }
    if (scopes.includes('imap-proxy')) {
        return 'A reply-only token can not use the IMAP proxy scope: a message stored over IMAP could name the recipients of a reply to it. Remove the imap-proxy scope or turn reply-only off';
    }
    return null;
}

/**
 * The sentence the MCP instructions add for a credential with send restrictions, or null.
 *
 * @param {Object} [restrictions]
 * @returns {String|null}
 */
function sendRestrictionsInstruction(restrictions) {
    const parts = [];
    if (restrictions && restrictions.replyOnly) {
        parts.push(
            'can only reply to stored messages (send_message with reference.message and reference.action "reply" or "reply-all"; no recipients, custom headers, attachments, forwarding or send_draft)'
        );
    }
    if (hasSendLimit(restrictions)) {
        parts.push(`may send at most ${describeSendLimit(restrictions.sendRateLimit)}; over that a send fails with 429 until the window passes`);
    }
    if (!parts.length) {
        return null;
    }
    return `This credential ${parts.join(', and ')}.`;
}

module.exports = {
    enforceNotifyRestrictions,
    notifiesPeople,
    NOTIFYING_ROUTES,
    CREATE_EVENT_ROUTE,
    enforceRequeueLimit,
    queueingOutcomeUnknown,
    isPermanentRefusal,
    REQUEUE_ROUTES,
    replyOnlyRefusesRoute,
    surfaceLoginRefusal,
    assertReplyOnlyWrite,
    replyOnlyViolation,
    messageCount,
    describeWindow,
    describeSendLimit,
    precheckSendRestrictions,
    hasSendLimit,
    reserveSendQuota,
    enforceSendRestrictions,
    smtpLoginRefusal,
    replyOnlyScopeConflict,
    sendRestrictionsInstruction,
    REPLY_ONLY_REFUSED_FIELDS,
    REPLY_PAYLOAD_ROUTES,
    SEND_QUOTA_PREFIX
};
