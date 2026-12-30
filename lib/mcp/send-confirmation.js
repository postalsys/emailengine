'use strict';

// Send confirmation through MCP elicitation: before a tool that sends email runs, the client is
// asked to show the person a confirmation form, and the send happens only on the retry that
// carries their acceptance.
//
// Only where it can work without session state, which on this endpoint means the 2026-07-28
// revision: its multi round-trip requests (MRTR) let a tools/call answer with an
// InputRequiredResult (resultType "input_required") carrying an elicitation/create input request
// and an opaque requestState, and the client retries the same call with a new JSON-RPC id, the
// person's answer in params.inputResponses and the state echoed back. The legacy revisions only
// had server-initiated requests over a session-bound stream, which a sessionless endpoint cannot
// correlate, so they never get one. And only for a client that declares the elicitation
// capability (form mode) in that request's _meta: the spec forbids sending an input request the
// client has not declared, and a client that cannot show the form keeps the old behavior.
//
// The requestState is attacker-controlled input, so it is HMAC-signed and binds the credential
// that asked, the tool, a digest of its arguments and a short expiry: a state cannot be moved to
// another token, another tool or other arguments. Each state carries a nonce the caller consumes
// once (Redis SET NX in lib/api-routes/mcp-routes.js), so one acceptance sends one message.
//
// The decisions (needsConfirmation, confirmationRequest, readConfirmation) are pure apart from the
// clock and the random nonce, both injectable, with the secret passed in; confirmSend() is the one
// function lib/api-routes/mcp-routes.js calls, and wires them to the service secret and Redis.

const { duration } = require('../duration-overrides');
const crypto = require('crypto');
const { ACTION, routeKey } = require('../api-routes/permission-map');
const { stableStringify } = require('../utils/stable-stringify');
const { precheckSendRestrictions } = require('../send-restrictions');
const { REDIS_PREFIX } = require('../consts');

const META_CLIENT_CAPABILITIES = 'io.modelcontextprotocol/clientCapabilities';

// The key of our one input request inside inputRequests / inputResponses
const INPUT_KEY = 'confirm_send';

// How long a confirmation prompt stays answerable. A person reading a form, not a machine retry
const STATE_TTL_MS = duration('mcpSendConfirmationTtl');

// Bounds of the single values in the text. The text as a whole is never cut: what does not fit is counted
const MAX_NAME_LENGTH = 40;
const MAX_LINE_LENGTH = 200;
const MAX_LISTED = 20;

// A value from the agent or from a received message, on one line and without invisible characters
function oneLine(value, max) {
    const text = String(value)
        .replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/gu, ' ')
        .trim();
    return text.length > max ? `${text.slice(0, max - 3)}...` : text;
}

// A registry entry carries its name in its wire definition
function toolName(tool) {
    return (tool.definition && tool.definition.name) || tool.name;
}

function isPlainObject(value) {
    return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Whether a tools/call has to be confirmed by the person before it runs.
 *
 * @param {Object} opts
 * @param {String} opts.era - 'modern' (2026-07-28) or 'legacy'
 * @param {Object} [opts.params] - the tools/call params, for their _meta
 * @param {Object} opts.tool - the registry entry
 * @returns {Boolean}
 */
function needsConfirmation({ era, params, tool }) {
    if (era !== 'modern' || !tool || !tool.grant || tool.grant.action !== ACTION.SEND) {
        return false;
    }
    const meta = params && isPlainObject(params._meta) ? params._meta : {};
    const capabilities = isPlainObject(meta[META_CLIENT_CAPABILITIES]) ? meta[META_CLIENT_CAPABILITIES] : {};
    const elicitation = capabilities.elicitation;
    if (!isPlainObject(elicitation)) {
        return false;
    }
    // An empty object declares form mode, for backwards compatibility; otherwise form has to be named
    return !Object.keys(elicitation).length || isPlainObject(elicitation.form);
}

// Key order does not change what a call does, so it must not change the digest either (the
// shared stableStringify sorts keys)
function argumentsDigest(args) {
    return crypto
        .createHash('sha256')
        .update(stableStringify(args || {}))
        .digest('base64url');
}

// Lazily, so the pure functions above can be tested without loading lib/tools.js and its Redis
const tools = () => require('../tools');

function sign(secret, body) {
    const t = tools();
    return t.signServiceData(String(secret), body, t.SIGNING_PURPOSE.MCP_CONFIRM);
}

function encodeState(secret, payload) {
    const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
    return `${body}.${sign(secret, body)}`;
}

function decodeState(secret, state) {
    if (typeof state !== 'string' || state.length > 4096) {
        return null;
    }
    const [body, signature, extra] = state.split('.');
    if (!body || !signature || extra !== undefined) {
        return null;
    }
    if (!tools().constantTimeEqual(sign(secret, body), signature)) {
        return null;
    }
    try {
        const payload = JSON.parse(Buffer.from(body, 'base64url').toString());
        return isPlainObject(payload) ? payload : null;
    } catch (err) {
        return null;
    }
}

function listed(items) {
    const shown = items.slice(0, MAX_LISTED).join(', ');
    return items.length > MAX_LISTED ? `${shown} and ${items.length - MAX_LISTED} more` : shown;
}

// An address list as one line, the address before the name, because the name can be any text
function describeAddresses(value) {
    const items = []
        .concat(value || [])
        .map(entry => (typeof entry === 'string' ? { address: entry } : entry))
        .filter(entry => isPlainObject(entry) && entry.address)
        .map(entry => oneLine(entry.address, 254) + (entry.name ? ` (${oneLine(entry.name, MAX_NAME_LENGTH)})` : ''));
    return items.length > 1 ? `${items.length} recipients: ${listed(items)}` : items.join('');
}

function describeMessage(message) {
    const lines = [];
    const add = (label, text) => text && lines.push(`${label}: ${text}`);
    // Bcc first, nobody else on the message sees it
    add('Bcc', describeAddresses(message.bcc));
    add('To', describeAddresses(message.to));
    add('Cc', describeAddresses(message.cc));
    add('Replies go to', describeAddresses(message.replyTo));
    add('Subject', message.subject && oneLine(message.subject, MAX_LINE_LENGTH));
    const attachments = [].concat(message.attachments || []);
    add('Attachments', attachments.length && `${attachments.length}: ${listed(attachments.map(entry => oneLine((entry && entry.filename) || 'unnamed', 80)))}`);
    add('Template', message.template && oneLine(message.template, MAX_LINE_LENGTH));
    add('Send at', message.sendAt && oneLine(message.sendAt, 40));
    const body = typeof message.text === 'string' ? message.text : message.html;
    add(typeof message.text === 'string' ? 'Text' : 'HTML', typeof body === 'string' && oneLine(body, MAX_LINE_LENGTH));
    if (typeof message.text === 'string' && message.html) {
        lines.push('It also has an HTML version that is not shown here.');
    }
    return lines;
}

/**
 * The sentence the person is asked to confirm.
 *
 * @param {Object} tool - the registry entry
 * @param {Object} args - the tool arguments as the agent sent them
 * @param {String} [boundAccount] - the account a bound credential acts on
 * @param {Object} [replyRecipients] - { to, cc } the reply will have, arguments included
 * @param {Object} [draft] - the stored draft a send_draft call sends
 * @returns {String}
 */
function describeSend(tool, args, boundAccount, replyRecipients, draft) {
    args = isPlainObject(args) ? args : {};
    const name = toolName(tool);
    const account = args.account || boundAccount;
    const lines = [`An AI agent wants to send email${account ? ` from account "${oneLine(account, 256)}"` : ''} (${name}).`];
    const reference = isPlainObject(args.reference) ? args.reference : null;

    if (name === 'respond_to_invitation') {
        lines.push(`It answers the invitation in message ${oneLine(args.message, 256)} with "${oneLine(args.status, 40)}" and tells the organizer.`);
        if (args.comment) {
            lines.push(`Comment: ${oneLine(args.comment, MAX_LINE_LENGTH)}`);
        }
    } else if (args.message && !reference && !args.to) {
        lines.push(`It sends the stored draft ${oneLine(args.message, 256)} as it is.`);
        lines.push(...(draft ? describeMessage(draft) : ['The draft could not be read, so its recipients and content are not known here.']));
    } else {
        if (reference && reference.message) {
            const action = reference.action || 'reply';
            lines.push(
                `${action === 'forward' ? 'Forwards' : action === 'reply-all' ? 'Replies to everyone on' : 'Replies to'} message ${oneLine(reference.message, 256)}.`
            );
            if (reference.inline || reference.forwardAttachments) {
                const parts = [reference.inline && 'text', reference.forwardAttachments && 'attachments'].filter(Boolean);
                lines.push(`It includes the ${parts.join(' and the ')} of that message.`);
            }
            if (action !== 'forward' && !replyRecipients) {
                lines.push('That message could not be read, so the recipients taken from it are not listed here.');
            }
        }
        // The merged lists, also when the arguments set the same field
        lines.push(...describeMessage(Object.assign({}, args, replyRecipients || {})));
    }

    if (Array.isArray(args.mailMerge) && args.mailMerge.length) {
        lines.push(`Mail merge: ${args.mailMerge.length} separate ${args.mailMerge.length === 1 ? 'message' : 'messages'}.`);
    }

    lines.push('Send it?');
    return lines.join('\n');
}

/**
 * The InputRequiredResult that asks the person to confirm a send.
 *
 * @param {Object} opts
 * @param {Object} opts.tool - the registry entry
 * @param {Object} opts.args - the tool arguments
 * @param {String} opts.principal - who is asking (the token id)
 * @param {String} opts.secret - the HMAC key
 * @param {String} [opts.boundAccount]
 * @param {Number} [opts.now]
 * @param {String} [opts.nonce]
 * @returns {Object} the tools/call result
 */
function confirmationRequest({ tool, args, principal, secret, boundAccount, replyRecipients, draft, now, nonce }) {
    now = now || Date.now();
    const requestState = encodeState(secret, {
        v: 1,
        p: String(principal),
        t: toolName(tool),
        d: argumentsDigest(args),
        e: now + STATE_TTL_MS,
        n: nonce || crypto.randomBytes(16).toString('base64url')
    });

    return {
        resultType: 'input_required',
        inputRequests: {
            [INPUT_KEY]: {
                method: 'elicitation/create',
                params: {
                    mode: 'form',
                    message: describeSend(tool, args, boundAccount, replyRecipients, draft),
                    requestedSchema: {
                        type: 'object',
                        properties: {
                            confirm: {
                                type: 'boolean',
                                title: 'Send this email',
                                description: 'Tick to send the email described above. Leave it unticked, or decline, to cancel the send.',
                                default: false
                            }
                        },
                        required: ['confirm']
                    }
                }
            }
        },
        requestState
    };
}

/**
 * What the retry of a confirmed tools/call carries.
 *
 * @param {Object} opts
 * @param {Object} [opts.params] - the tools/call params (requestState, inputResponses)
 * @param {Object} opts.tool
 * @param {Object} opts.args
 * @param {String} opts.principal
 * @param {String} opts.secret
 * @param {Number} [opts.now]
 * @returns {{status: ('ask'|'confirmed'|'declined'|'invalid'), nonce: (String|undefined), ttl: (Number|undefined), reason: (String|undefined)}}
 *   ask: no answer yet, send the prompt (again); invalid: the state does not verify for this call
 */
function readConfirmation({ params, tool, args, principal, secret, now }) {
    now = now || Date.now();
    params = isPlainObject(params) ? params : {};

    if (params.requestState === undefined) {
        return { status: 'ask' };
    }

    const state = decodeState(secret, params.requestState);
    if (!state || state.v !== 1) {
        return { status: 'invalid', reason: 'The confirmation state does not verify' };
    }
    if (state.p !== String(principal) || state.t !== toolName(tool)) {
        return { status: 'invalid', reason: 'The confirmation was issued for another call' };
    }
    if (state.d !== argumentsDigest(args)) {
        return { status: 'invalid', reason: 'The tool arguments changed after the confirmation was requested' };
    }
    if (!(Number(state.e) > now)) {
        return { status: 'invalid', reason: 'The confirmation expired' };
    }

    const responses = isPlainObject(params.inputResponses) ? params.inputResponses : {};
    const response = isPlainObject(responses[INPUT_KEY]) ? responses[INPUT_KEY] : null;
    if (!response) {
        // A retry without the answer: ask again rather than fail
        return { status: 'ask' };
    }

    const ttl = Math.max(Math.ceil((Number(state.e) - now) / 1000), 1);
    if (response.action === 'accept' && isPlainObject(response.content) && response.content.confirm === true) {
        return { status: 'confirmed', nonce: String(state.n), ttl };
    }
    return { status: 'declined' };
}

// The payload a tool call becomes on its route, as lib/mcp/tools.js callTool() builds it
function toolPayload(tool, args) {
    const effective = Object.assign({}, args, tool.forcedValues);
    const sources = tool.forcedSources || tool.sources || new Map();
    const payload = {};
    for (const [key, sourceName] of sources) {
        if (sourceName === 'payload' && effective[key] !== undefined) {
            payload[(tool.wireNames && tool.wireNames.get(key)) || key] = effective[key];
        }
    }
    return payload;
}

// A refusal as the tool result the injected request would have produced
function refusalResult(err) {
    return { content: [{ type: 'text', text: JSON.stringify(err.output.payload) }], isError: true };
}

/**
 * Who a reply goes to: worked out from the message it answers, the same way the send itself
 * does it (applyReferenceRecipients()), so the person approves the recipients the reply will
 * have. Read with the caller's own credential. Null when there is no reply or the lookup fails:
 * the confirmation then says what it can without them.
 *
 * @returns {Promise<{to: (Array|undefined), cc: (Array|undefined)}|null>}
 */
async function replyRecipientsFor({ request, args, boundAccount }) {
    const reference = isPlainObject(args.reference) ? args.reference : null;
    const account = args.account || boundAccount;
    if (!reference || !reference.message || reference.action === 'forward' || !account || !request.server) {
        return null;
    }
    try {
        const { apiInject } = require('./inject');
        const base = `/v1/account/${encodeURIComponent(account)}`;
        const [message, accountData] = await Promise.all([
            apiInject({ server: request.server, request, method: 'get', url: `${base}/message/${encodeURIComponent(reference.message)}` }),
            apiInject({ server: request.server, request, method: 'get', url: base })
        ]);
        if (message.statusCode >= 400 || !message.result) {
            return null;
        }
        const ownAddress =
            args.from && args.from.address ? args.from.address : accountData.statusCode < 400 && accountData.result ? accountData.result.email : null;
        const data = { from: ownAddress ? { address: ownAddress } : undefined, reference: { action: reference.action || 'reply' }, to: args.to, cc: args.cc };
        require('../email-client/base-client').applyReferenceRecipients(data, message.result);
        return { to: data.to || undefined, cc: data.cc || undefined };
    } catch (err) {
        return null;
    }
}

// The stored draft a send_draft call sends, read with the caller's own credential
async function draftFor({ request, tool, args, boundAccount }) {
    const account = args.account || boundAccount;
    if (toolName(tool) !== 'send_draft' || !args.message || !account || !request.server) {
        return null;
    }
    try {
        const { apiInject } = require('./inject');
        const url = `/v1/account/${encodeURIComponent(account)}/message/${encodeURIComponent(args.message)}?textType=*&maxBytes=1024`;
        const res = await apiInject({ server: request.server, request, method: 'get', url });
        if (res.statusCode >= 400 || !res.result) {
            return null;
        }
        const { plain, html } = res.result.text || {};
        return Object.assign({}, res.result, { text: plain || undefined, html });
    } catch (err) {
        return null;
    }
}

// One acceptance sends one message: the nonce is remembered until its state would have expired
async function consumeNonce(redis, nonce, ttl) {
    return (await redis.set(`${REDIS_PREFIX}mcp:confirm:${nonce}`, '1', 'EX', ttl, 'NX')) === 'OK';
}

/**
 * The send confirmation step of a tools/call. Resolves to the result to answer with instead of
 * running the tool - the confirmation request, the refusal when the person declined, or the
 * refusal a send restriction would have answered with - or to null when the tool may run.
 *
 * A send the token's restrictions would refuse is refused here, before the person is asked: a
 * confirmation for something that then fails only teaches the person to click through.
 *
 * @param {Object} opts
 * @param {Object} opts.tool - the registry entry
 * @param {Object} [opts.args] - the tool arguments
 * @param {Object} [opts.call] - { era, params } from the protocol layer
 * @param {Object} opts.request - the /mcp request, for the credential
 * @param {String} [opts.boundAccount]
 * @returns {Promise<Object|null>}
 */
async function confirmSend({ tool, args, call, request, boundAccount }) {
    if (!call || !needsConfirmation({ era: call.era, params: call.params, tool })) {
        return null;
    }

    const tokenData = request.auth && request.auth.artifacts;
    const principal = (tokenData && tokenData.id) || 'anonymous';
    args = args || {};

    const { rpcFailure, ERROR_CODES } = require('./protocol');
    const secret = await tools().getServiceSecret();

    const answer = readConfirmation({ params: call.params, tool, args, principal, secret });
    switch (answer.status) {
        case 'confirmed':
            if (!(await consumeNonce(require('../db').redis, answer.nonce, answer.ttl))) {
                throw rpcFailure(ERROR_CODES.INVALID_PARAMS, 'This confirmation was already used. Call the tool again to ask for a new one');
            }
            return null;
        case 'declined':
            return {
                content: [{ type: 'text', text: 'The user declined to send this email. Nothing was sent; do not retry unless the user asks for it.' }],
                isError: true
            };
        case 'invalid':
            throw rpcFailure(ERROR_CODES.INVALID_PARAMS, `${answer.reason}. Call the tool again without requestState to ask for a new confirmation`);
        default:
            try {
                await precheckSendRestrictions({ tokenData, routeKey: routeKey(tool.method, tool.path), payload: toolPayload(tool, args) });
            } catch (err) {
                if (err.isBoom) {
                    return refusalResult(err);
                }
                throw err;
            }
            return confirmationRequest({
                tool,
                args,
                principal,
                secret,
                boundAccount,
                replyRecipients: await replyRecipientsFor({ request, args, boundAccount }),
                draft: await draftFor({ request, tool, args, boundAccount })
            });
    }
}

module.exports = {
    confirmSend,
    toolPayload,
    needsConfirmation,
    confirmationRequest,
    readConfirmation,
    describeSend,
    replyRecipientsFor,
    argumentsDigest,
    INPUT_KEY,
    STATE_TTL_MS,
    META_CLIENT_CAPABILITIES
};
