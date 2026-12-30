'use strict';

const { accountDataKey } = require('../redis-keys');
const { threadId: workerThreadId } = require('worker_threads');
const crypto = require('crypto');
const logger = require('../logger');
const settings = require('../settings');
const { publishRevocation } = require('../revocation-events');
const msgpack = require('../msgpack');
const { templates } = require('../templates');
const { Gateway } = require('../gateway');
const os = require('os');
const punycode = require('punycode.js');
const { inlineHtml, inlineText, textToHtml } = require('@postalsys/email-text-tools');
const { htmlToText } = require('../utils/html-to-text');
const { renderNotifyBodies } = require('../web-safe-html');
const { randomUUID: uuid } = require('crypto');
const { addTrackers } = require('../add-trackers');
const { getRawEmail } = require('../get-raw-email');
const { refusedAddresses } = require('../refused-addresses');
const { getTemplate } = require('@postalsys/templates');
const { deepEqual } = require('assert');
const { FEEDBACK_REPORT_TYPE, ORIGINAL_MESSAGE_TYPES } = require('../arf-detect');
const {
    isFailedDelivery,
    embedInlineImages,
    markWebSafe,
    notifyNewMessage,
    setHiddenContent,
    runArrivalChecks,
    runLlmSummary
} = require('./new-message-steps');
const { createTransaction } = require('../redis-operations');
const { ACCOUNT_STATES } = require('../account/account-state');
const { credentialErrorStatus, isTransientCredentialError, resolveAuthServerCredentials } = require('./credential-errors');
const { isTransientRedisError } = require('../utils/redis-errors');
const { minTokenValidity } = require('./imap/session-expiry');
const { parseMessage } = require('../parse-message');
const libmime = require('libmime');
const { bounceDetect, applyDeliveryReport, PARSER_OPTIONS: DSN_PARSER_OPTIONS } = require('../bounce-detect');
const { collectCalendarEvents, CALENDAR_CONTENT_TYPES } = require('../calendar-event');
const { llmPreProcess, summaryFetchHeaders, summaryProvider } = require('../llm-pre-process');
const { notificationHeaderFields, narrowHeaders } = require('../utils/header-map');
const { statusError } = require('../utils/status-error');
const { getMessageOtp, notifyHeadersIncludeOtp, OTP_FETCH_HEADERS } = require('../otp');
const { mapConcurrent } = require('../utils/map-concurrent');
const { createBudget } = require('../utils/deadline');
const { oauth2Apps } = require('../oauth2-apps');
const { pimFeatureEnabled } = require('../pim/feature');
const { Account } = require('../account');
const { isAccountHeld } = require('../account-hold');
const { removeBcc } = require('../get-raw-email');
const {
    applyTemplate,
    SmtpConfigBuilder,
    NetworkRoutingBuilder,
    NotificationBuilder,
    ProviderMessageIdHandler,
    SmtpErrorBuilder,
    SentMailCopyDecider
} = require('./message-builder');
const { NotificationHandler, postMetrics } = require('./notification-handler');
const { sendWithDeadline } = require('./smtp-pool-manager');
const { submitPenaltyKey, SUBMIT_PENALTY_MS } = require('../submit-penalty');
const { setPenalty } = require('../queue-job-actions');
const { isPermanentDeliveryError } = require('../delivery-error');

// Import various utility functions and constants
const {
    buildUnsubscribeUrl,
    getServiceSecret,
    convertDataUrisToAttachments,
    genBaseBoundary,
    getDuration,
    getByteSize,
    readEnvValue,
    emitChangeEvent,
    getDateBuckets,
    useAuthServerForOAuth2,
    collectCidReferences
} = require('../tools');
const { REDACTED_LOG_KEYS } = require('../logger-consts');
const { loadNotifyAttachments, API_ATTACHMENT_CONCURRENCY } = require('../notify-attachments');
const { TRACKING_SETTINGS, needsTrackingSettings, resolveTracking } = require('../utils/tracking-settings');

// Import application constants
const {
    AUTH_ERROR_NOTIFY,
    AUTH_SUCCESS_NOTIFY,
    ACCOUNT_INITIALIZED_NOTIFY,
    REDIS_PREFIX,
    DEFAULT_DELIVERY_ATTEMPTS,
    MAX_DELIVERY_ATTEMPTS,
    MIME_BOUNDARY_PREFIX,
    DEFAULT_DOWNLOAD_CHUNK_SIZE,
    MAX_INLINE_ATTACHMENT_SIZE,
    MAIL_MERGE_CONCURRENCY,
    TEMPLATE_RENDER_TIME,
    TEMPLATE_RENDER_TIME_PER_ENTRY,
    MAX_RENDERED_LENGTH,
    MAX_REFERENCED_CONTENT_SIZE,
    DEFAULT_MAX_IMAP_AUTH_FAILURE_TIME,
    AUTH_FAILURE_DISABLED_FIELD,
    LAST_ERROR_EVENT_FIELD,
    AUTH_FAILURE_DISABLED_DESCRIPTION,
    EMAIL_DELIVERY_ERROR_NOTIFY,
    EMAIL_SENT_NOTIFY,
    CHANGE_EVENT_RETRY_DELAYS,
    NEW_MESSAGE_SETTINGS,
    IDEMPOTENCY_WINDOW
} = require('../consts');
const { buildRetentionPolicy } = require('../queue-retention');
const { getFailedJobRetention } = require('../env-setting-overrides');
const outbox = require('../outbox');
const { readImapData } = require('../account/imap-data');
const { ReconnectBackoff } = require('./reconnect-backoff');

// Configure download chunk size from environment or use default
const DOWNLOAD_CHUNK_SIZE = getByteSize(readEnvValue('EENGINE_CHUNK_SIZE')) || DEFAULT_DOWNLOAD_CHUNK_SIZE;

// Configure maximum time to wait before disabling IMAP on authentication failures
const MAX_IMAP_AUTH_FAILURE_TIME = getDuration(readEnvValue('EENGINE_MAX_IMAP_AUTH_FAILURE_TIME')) || DEFAULT_MAX_IMAP_AUTH_FAILURE_TIME;

// The time all templates of one submission may take to render
const createRenderBudget = entries => createBudget(TEMPLATE_RENDER_TIME + (entries - 1) * TEMPLATE_RENDER_TIME_PER_ENTRY, { each: TEMPLATE_RENDER_TIME });

// Error fields that can carry a stored credential: left out of the account log, like the application log
const UNLOGGED_ERROR_FIELDS = new Set(REDACTED_LOG_KEYS.filter(key => /^err\.\w+$/.test(key)).map(key => key.slice('err.'.length)));

// Map to track pending idempotency operations to prevent duplicate processing
const pendingIdempotencyOperations = new Map();

/**
 * Keeps only the address entries a message can actually be delivered to.
 *
 * An address entry may carry a display name and no address at all: RFC 9051 7.5.2 group
 * markers look like that, and so does a server that answered FETCH ENVELOPE after failing
 * to parse a malformed address header. A group name is not a mailbox, so such an entry has
 * to be dropped here rather than travel on as a recipient with an empty address.
 *
 * @param {Object[]|Object} list - Address entries, or the single entry the `from` field holds
 * @returns {Object[]} Entries carrying an address
 */
function addressableEntries(list) {
    return [].concat(list || []).filter(entry => entry && entry.address);
}

/**
 * The entries of a received message that a reply can be sent to. An address that can not be used is
 * left out, so that a reply-all does not fail for one bad entry of the thread. The recipients of the
 * request are not filtered this way: getRawEmail() refuses those.
 *
 * @param {Object[]|Object} list - Address entries of the referenced message
 * @returns {Object[]} Usable entries
 */
function replyableEntries(list) {
    return addressableEntries(list).filter(entry => !refusedAddresses(entry).length);
}

/**
 * Fills in the recipients of a reply or reply-all from the message being answered.
 *
 * Shared by prepareRawMessage() and queueMessageEntry(), which used to carry byte-identical
 * copies of this. `data` is updated in place, and `data.to` is always a list. Falling back
 * to the sender used to assign the bare `from` entry instead, and getRawEmail() maps over
 * the address fields when building the envelope for a structured submission, so a reply to
 * a message carrying no Reply-To threw "data[key]?.map is not a function" on that path.
 *
 * @param {Object} data - Submission payload, updated in place
 * @param {Object} referencedMessage - The message being replied to
 */
function applyReferenceRecipients(data, referencedMessage) {
    // Answer the address the message nominates, falling back to whoever sent it
    let replyTo = replyableEntries(referencedMessage.replyTo);
    let answerTo = replyTo.length ? replyTo : replyableEntries(referencedMessage.from);

    if (!data.to && data.reference.action === 'reply') {
        data.to = answerTo.length ? answerTo : false;
    }

    if (data.reference.action !== 'reply-all') {
        return;
    }

    // answerTo is already a fresh list, so the pushes below cannot reach referencedMessage
    let envelope = {
        to: answerTo,
        cc: [],
        bcc: []
    };

    // Deduplicate recipients
    let addressesSeen = new Set([].concat(data.from?.address || []).concat(envelope.to.map(addr => addr.address)));
    for (let rcpt of ['to', 'cc', 'bcc']) {
        // A reply-all addresses the people visible on the conversation, so the referenced
        // message contributes its To and Cc but never its Bcc. A Bcc header is normally
        // stripped before transmission, so one that survived is either an artefact of how
        // a copy was filed or, on a message someone else sent us, a header they chose to
        // leave in. Either way nobody on the thread saw it. Copying it put a recipient of
        // the sender's choosing into the reply envelope, and removeBcc() strips the header
        // on the way out, so the sent copy recorded nothing about where the reply went.
        let referenced = rcpt === 'bcc' ? [] : replyableEntries(referencedMessage[rcpt]);

        for (let addr of referenced.concat(addressableEntries(data[rcpt]))) {
            if (addressesSeen.has(addr.address)) {
                continue;
            }
            addressesSeen.add(addr.address);
            envelope[rcpt].push(addr);
        }

        if (envelope[rcpt].length) {
            data[rcpt] = envelope[rcpt];
        }
    }
}

// Message-ids kept in an outgoing References header besides the thread root, so a long thread
// does not grow the header without bound
const MAX_REFERENCES_TAIL = 20;

/**
 * Builds the References header of a reply or forward (RFC 5322 3.6.4): the parent's References,
 * or its In-Reply-To when it has none, followed by the parent's own Message-ID last. JWZ-style
 * threading reads the last entry as the direct parent, so the order carries meaning. A repeated
 * id keeps its last position, and a long chain is cut to the thread root plus the most recent
 * MAX_REFERENCES_TAIL entries
 * @param {Object} referencedMessage - The message being replied to or forwarded
 * @returns {string[]} Message-ids in angle brackets, in header order
 */
function buildReferences(referencedMessage) {
    const split = value =>
        []
            .concat(value || [])
            .flatMap(line => (typeof line === 'string' ? line.split(/\s+/) : []))
            .map(ref => ref.trim())
            .filter(ref => ref)
            .map(ref => {
                // Ensure proper Message-ID format
                if (!/^</.test(ref)) {
                    ref = '<' + ref;
                }
                if (!/>$/.test(ref)) {
                    ref = ref + '>';
                }
                return ref;
            });

    let chain = split(referencedMessage.headers && referencedMessage.headers.references);
    if (!chain.length) {
        chain = split(referencedMessage.inReplyTo);
    }
    chain = chain.concat(split(referencedMessage.messageId));

    // Walked from the end, so the last occurrence of a repeated id is the one kept, and pushed
    // then reversed once: the sender controls the length of this header, and an unshift per
    // entry made the dedupe quadratic
    let seen = new Set();
    let references = [];
    for (let i = chain.length - 1; i >= 0; i--) {
        if (!seen.has(chain[i])) {
            seen.add(chain[i]);
            references.push(chain[i]);
        }
    }
    references.reverse();

    if (references.length > MAX_REFERENCES_TAIL + 1) {
        references = [references[0]].concat(references.slice(-MAX_REFERENCES_TAIL));
    }

    return references;
}

// Finds the attachments of a referenced message whose content id the given HTML links to
function findReferencedCidAttachments(html, attachments) {
    let cidAttachments = [];
    let cidReferences = collectCidReferences(html);
    for (let attachment of attachments || []) {
        if (attachment.contentId && cidReferences.has(attachment.contentId.replace(/^<|>$/g, ''))) {
            cidAttachments.push(attachment);
        }
    }
    return cidAttachments;
}

/**
 * Sets the References header of a reply or forward, and In-Reply-To for a reply
 * @param {Object} data - Message data, updated in place
 * @param {Object} referencedMessage - The message being replied to or forwarded
 */
function applyReferenceHeaders(data, referencedMessage) {
    // Build references header chain
    let references = buildReferences(referencedMessage);
    if (references.length) {
        setHeader(data, 'references', references.join(' '));
    }

    // Set In-Reply-To header for replies
    if (['reply', 'reply-all'].includes(data.reference.action) && referencedMessage.messageId) {
        setHeader(data, 'in-reply-to', referencedMessage.messageId);
    }
}

/**
 * An account that can not work because of the account it delegates to, as opposed to a failure to
 * look it up. The IMAP worker stores it as the account's error (reportDelegationFailure())
 * @param {string} message - Error message
 * @param {string} code - Error code
 * @param {number} [statusCode] - HTTP status for an API request that runs into it
 * @returns {Error}
 */
function delegationError(message, code, statusCode) {
    return Object.assign(statusError(message, code, statusCode), { delegationFailed: true });
}

/**
 * Sets a custom header of a message, replacing the caller's own value whatever its letter case:
 * `References` beside `references` would be written as two headers, and RFC 5322 allows one
 * @param {Object} data - Message data, updated in place
 * @param {string} name - Header name
 * @param {string} value - Header value
 */
function setHeader(data, name, value) {
    let headers = Object.entries(data.headers || {}).filter(([key]) => key.toLowerCase() !== name.toLowerCase());
    data.headers = Object.fromEntries(headers.concat([[name, value]]));
}

/**
 * The flag delivering a reply or forward sets on the referenced message: $Forwarded for a forward,
 * \\Answered for a reply. A forward is not an answer, so it does not set \\Answered
 * @param {string} action - reply, reply-all or forward
 * @returns {string}
 */
function referenceFlag(action) {
    return action === 'forward' ? '$Forwarded' : '\\Answered';
}

/**
 * Whether delivering a reply or forward has to flag the referenced message: only when it does not
 * carry the flag of this action yet, so forwarding a message that was answered still marks it forwarded
 * @param {string} action - reply, reply-all or forward
 * @param {string[]} [flags] - Flags of the referenced message
 * @returns {boolean}
 */
function needsReferenceFlagUpdate(action, flags) {
    return !(flags || []).includes(referenceFlag(action));
}

/**
 * Subject of a reply or forward: the referenced subject, prefixed with Re: or Fwd: unless it already has one
 * @param {string} [action] - reply, reply-all or forward
 * @param {string} subject - Subject of the referenced message
 * @returns {string}
 */
function referenceSubject(action, subject) {
    let prefix;
    switch (action) {
        case 'reply':
        case 'reply-all':
            if (!/^Re:/i.test(subject)) {
                prefix = 'Re';
            }
            break;
        case 'forward':
            if (!/^Fwd:/i.test(subject)) {
                prefix = 'Fwd';
            }
            break;
    }
    return `${prefix ? prefix + ': ' : ''}${subject}`;
}

/**
 * Attachments of the referenced message to carry over: all of them for a forward that asks for
 * it, otherwise the ones the quoted html shows inline
 * @param {Object} reference - The reference of the message data
 * @param {Object} referencedMessage - The message being replied to or forwarded
 * @param {Object[]} cidAttachments - Attachments the quoted html links to
 * @returns {Object[]|undefined} A non-empty list, or nothing when there is nothing to carry over
 */
function selectReferenceAttachments(reference, referencedMessage, cidAttachments) {
    if (reference.action === 'forward' && reference.forwardAttachments && referencedMessage.attachments && referencedMessage.attachments.length) {
        // download all
        return referencedMessage.attachments;
    }
    if (cidAttachments.length) {
        // download referenced attachments
        return cidAttachments;
    }
}

/**
 * The composer options a message to upload is built with, set again after the reference and
 * attachment handling had their turn with `data`
 * @param {Object} data - Message data, updated in place
 */
function finalizeComposeOptions(data) {
    data.disableUrlAccess = true;
    data.disableFileAccess = true;
    data.boundaryPrefix = MIME_BOUNDARY_PREFIX;
    data.baseBoundary = genBaseBoundary();
    data.newline = '\r\n';

    if (data.internalDate && !data.date) {
        // Update Date: header as well
        data.date = new Date(data.internalDate);
    }
}

/**
 * The context the template fields of a queued message are rendered with
 * @param {Object} data - Message data
 * @param {Object} accountData - Account data
 * @param {string|null} baseUrl - Service URL
 * @returns {Object} Template context
 */
function buildTemplateContext(data, accountData, baseUrl) {
    return {
        params: (data.render && data.render.params) || {},
        account: {
            name: accountData.name,
            email: accountData.email
        },
        service: {
            url: baseUrl
        }
    };
}

/**
 * The domain a List-ID is built on: the host of the service URL, or the host name of the
 * machine when the URL names none
 * @param {string} baseUrl - Service URL
 * @returns {string} Lowercase domain
 */
function listBaseDomain(baseUrl) {
    let baseDomain;
    try {
        baseDomain = (new URL(baseUrl).hostname || '').toLowerCase().trim();
    } catch (err) {
        // ignore error
    }
    return baseDomain || (os.hostname() || '').toLowerCase().trim() || 'localhost';
}

/**
 * The domain of the sender address in its ASCII form, for a generated Message-ID
 * @param {string} [address] - Sender address
 * @param {string} fallback - Domain to use when there is no sender address
 * @returns {string} Domain
 */
function senderDomain(address, fallback) {
    let fromDomain = (address || '').split('@').pop().trim().toLowerCase() || fallback;
    try {
        fromDomain = punycode.toASCII(fromDomain);
    } catch (err) {
        // ignore
    }
    return fromDomain;
}

/**
 * The reference part of a queue or dry run response: whether the referenced message was found
 * and the thread id the message was asked to join
 * @param {Object} [reference] - The reference of the request
 * @param {Object} [referencedMessage] - The referenced message, when it was found
 * @returns {Object|undefined} Reference response, or nothing when the request referenced neither
 */
function buildReferenceResponse(reference, referencedMessage) {
    if (!reference || (!reference.message && !reference.threadId)) {
        return undefined;
    }

    let response = {};
    if (reference.message) {
        response.message = reference.message;
        response.success = referencedMessage ? true : false;
        if (!referencedMessage) {
            response.error = 'Referenced message was not found';
        }
    }
    if (reference.threadId) {
        response.threadId = reference.threadId;
    }
    return response;
}

/**
 * A 401 that survives renewing the access token is the provider refusing the account's
 * credential. Left as it is it reaches the API caller as a 401, which reads as their own
 * EmailEngine token being rejected, so it is reported as a coded 403 the way a failed token
 * renewal (OauthRenewError) is. The raw exchange stays on err.oauthRequest for the logs
 * @param {Error} err - Error raised by the OAuth2 request layer
 * @returns {Error} The same error, marked when it was a 401
 */
function markRejectedAccessToken(err) {
    if (err && err.oauthRequest && err.oauthRequest.status === 401) {
        err.code = 'OAuthTokenRejected';
        err.statusCode = 403;
    }
    return err;
}

/**
 * A cached token the provider now rejects (revoked or invalidated on their side) is renewed
 * so the caller can repeat the request once. A token fresh from the token endpoint is not
 * renewed again - the rejection is then about the grant, not about a stale copy. Shared by
 * the retry loops of the Gmail API and Graph transports
 * @param {Object} context - Client the request was made for (logger, account, invalidateAccessToken)
 * @param {Error} err - Error raised by the OAuth2 request layer
 * @param {Object} tokenData - Token the failed request used ({ accessToken, cached })
 * @param {boolean} tokenRenewed - Whether the request already renewed its token once
 * @returns {Promise<boolean>} True when the token was invalidated and the request should be repeated
 */
async function renewRejectedAccessToken(context, err, tokenData, tokenRenewed) {
    if (err.oauthRequest?.status !== 401 || !tokenData.cached || tokenRenewed) {
        return false;
    }
    context.logger.warn({ msg: 'Cached access token was rejected, renewing it', account: context.account });
    await context.invalidateAccessToken();
    return true;
}

// Everything an error run stores. One list, because clearing a subset leaves an account that has
// recovered still carrying the counters the auth-failure safety net reads, and the list has already
// grown once - LAST_ERROR_EVENT_FIELD was added after the other three
const ERROR_STATE_FIELDS = Object.freeze(['lastErrorState', LAST_ERROR_EVENT_FIELD, 'lastError:errorCount', 'lastError:first']);

/**
 * Reads a stored `lastErrorState`. `isSet` says whether it describes an error that actually
 * happened: an empty object is what a cleared-but-rewritten state looks like, and a value that
 * will not parse still counts as a run that happened even though nothing can be read off it
 * @param {String} storedState - Raw JSON read from the account hash
 * @returns {Object} { parsed, isSet }
 */
function parseErrorState(storedState) {
    if (!storedState) {
        return { parsed: null, isSet: false };
    }
    try {
        const parsed = JSON.parse(storedState);
        return { parsed, isSet: !!parsed && (typeof parsed !== 'object' || !!Object.keys(parsed).length) };
    } catch (err) {
        return { parsed: null, isSet: true };
    }
}

/**
 * Check if an error is a transient error that should be retried
 * @param {Error} err - The error to check
 * @returns {boolean} True if the error is transient
 */
function isTransientError(err) {
    if (!err) {
        return false;
    }

    // Check for specific OAuth2 request failures (like Gmail 500 errors)
    if (err.oauthRequest) {
        const status = err.oauthRequest.status;
        // 500, 502, 503, 504 are transient server errors
        if (status >= 500 && status < 600) {
            return true;
        }
    }

    // Check for network errors
    if (err.code === 'ETIMEDOUT' || err.code === 'ECONNRESET' || err.code === 'ENOTFOUND' || err.code === 'EAI_AGAIN') {
        return true;
    }

    // Check for specific error codes that indicate temporary issues
    if (err.statusCode >= 500 && err.statusCode < 600) {
        return true;
    }

    return false;
}

/**
 * Retry a function with exponential backoff for transient errors
 * @param {Function} fn - Async function to retry
 * @param {Object} options - Retry options
 * @returns {Promise} Result of the function
 */
async function retryOnTransientError(fn, options = {}) {
    const maxAttempts = options.maxAttempts || 3;
    const baseDelay = options.baseDelay || 1000; // 1 second
    const logger = options.logger;

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        try {
            return await fn();
        } catch (err) {
            const isLastAttempt = attempt === maxAttempts;
            const isTransient = isTransientError(err);

            if (isTransient && !isLastAttempt) {
                const delay = baseDelay * Math.pow(2, attempt - 1); // Exponential backoff
                if (logger) {
                    logger.warn({
                        msg: 'Transient error occurred, retrying',
                        attempt,
                        maxAttempts,
                        delay,
                        err,
                        statusCode: err.statusCode || err.oauthRequest?.status
                    });
                }
                await new Promise(resolve => setTimeout(resolve, delay));
            } else {
                // Either non-transient error or last attempt - rethrow
                throw err;
            }
        }
    }
}

/**
 * The next attempt of a deferred change, and how long to wait before it
 * @param {Object} event - A deferred change
 * @returns {{next: Object, delay: number|undefined}} delay is undefined once the attempts are used up
 */
function nextChangeAttempt(event) {
    const attempt = (event.attempt || 0) + 1;
    return { next: Object.assign({}, event, { attempt }), delay: CHANGE_EVENT_RETRY_DELAYS[attempt - 1] };
}

/**
 * Base class for email client implementations
 * Provides common functionality for IMAP/SMTP operations
 * Subclasses should implement protocol-specific behavior
 */
class BaseClient {
    constructor(account, options) {
        this.account = account;
        this.options = options || {};

        // Generate unique connection ID for tracking
        this.cid = this.getRandomId();

        this.runIndex = this.options.runIndex;

        // Core service dependencies
        this.accountObject = this.options.accountObject;
        this.accountLogger = this.options.accountLogger;
        this.redis = this.options.redis;

        // Message queue connections
        this.notifyQueue = this.options.notifyQueue;
        this.submitQueue = this.options.submitQueue;

        // Inter-process communication handler
        this.call = this.options.call;

        this.logger = this.getLogger();

        this.secret = this.options.secret;

        // Track sub-connections (e.g., for IMAP IDLE)
        this.subconnections = [];

        // Set by the API clients: a failed init() is scheduled again by the worker through
        // scheduleInitRetry(). IMAPClient reconnects with its own backoff instead
        this.retriesInit = false;

        // Read by notifyAuthenticationSuccess(). Deliberately not persisted: a worker restart
        // re-arming it costs at most one extra event for an account that never manages to connect,
        // while a new account hash field would have to guess what every existing account had
        // already been told
        this.authSuccessNotified = false;

        // Deferred change retries of the API clients, see deferFailedChangeEvent(). deferredDueAt is
        // when the earliest one is due: undefined until Redis has been asked (so changes deferred
        // before a restart are found), null when none is waiting
        this.deferredDueAt = undefined;
        this.deferredRetryTimer = null;
        // Bumped by cancelDeferredRetryTimer(), so a Redis read already in flight does not
        // overwrite the "ask Redis again" it asked for
        this.deferredEpoch = 0;
        // The deferred change being retried right now, see processDueDeferredEvents()
        this.activeLease = null;

        // Initialize notification handler for webhook and event delivery
        this.notificationHandler = new NotificationHandler({
            account: this.account,
            logger: this.logger
        });
    }

    // Stub methods to be implemented by subclasses

    async init() {
        return null;
    }

    /**
     * Calendar and contacts of the account (lib/pim/service.js), created on first use
     */
    pimService() {
        if (!this.pim) {
            const { PimService } = require('../pim/service');
            this.pim = new PimService(this);
        }
        return this.pim;
    }

    /**
     * Runs one calendar or contacts operation, the target of the `pimCall` RPC command
     * @param {string} op - an operation of lib/pim/service.js OPS
     * @param {Object} args
     */
    async pimCall(op, args) {
        return this.pimService().call(op, args);
    }

    /**
     * Starts the calendar and contacts sync rounds the account has enabled, once the connection is up
     */
    startPim() {
        if (!pimFeatureEnabled) {
            return;
        }
        const service = this.pimService();
        service.closed = false;
        service.start().catch(err => this.logger.error({ msg: 'Failed to start calendar and contacts sync', err }));
    }

    /**
     * Hands a new message carrying calendar data to calendar sync, which applies meeting replies,
     * updates and cancellations to a CalDAV calendar whose server does not schedule. Never throws:
     * a calendar that could not be updated must not stop the message's own processing
     * @param {Object} messageInfo
     * @param {Function} loadAttachment - async (attachment) => void, sets attachment.content
     */
    async pimIncomingMessage(messageInfo, loadAttachment) {
        if (!pimFeatureEnabled || !(messageInfo.attachments || []).some(attachment => CALENDAR_CONTENT_TYPES.includes(attachment.contentType))) {
            return;
        }
        try {
            await this.pimService().handleIncomingMessage(messageInfo, loadAttachment);
        } catch (err) {
            this.logger.warn({ msg: 'Failed to apply a meeting message to the calendar', err });
        }
    }

    /**
     * Removes everything a provider keeps for the account ahead of its deletion: the client's own
     * (releaseRemoteResources()) and the calendar and contacts push subscriptions. Never throws
     * @returns {Promise<boolean>} True when something was removed
     */
    async releaseAllRemoteResources() {
        const [released, releasedPush] = await Promise.all([
            this.releaseRemoteResources(),
            pimFeatureEnabled
                ? this.pimService()
                      .releasePush()
                      .catch(err => {
                          this.logger.warn({ msg: 'Failed to remove calendar and contacts push subscriptions', err });
                          return false;
                      })
                : false
        ]);
        return released || releasedPush;
    }

    /**
     * Stops the sync rounds, when the connection is closed or replaced
     */
    stopPim() {
        if (this.pim) {
            this.pim.close();
        }
    }

    close() {
        return null;
    }

    async syncMailboxes() {
        return null;
    }

    async delete() {
        return null;
    }

    /**
     * Stops syncing for an account flush. The Gmail API and Graph clients hold no connection, so
     * pausing is closing them: timers stop and nothing more is processed until resume()
     */
    async pause() {
        await this.close();
        return true;
    }

    /**
     * Starts syncing again after a flush. Not awaited, the way IMAPClient.resume() is not: the
     * caller is an RPC with a timeout, and init() can take a token refresh and a subscription
     */
    async resume() {
        this.resumeAfterFlush().catch(err => this.logger.error({ msg: 'Resuming failed', action: 'resume', account: this.account, err }));
        return true;
    }

    /**
     * What resume() starts. A client that has more to do after a flush than reconnect overrides it
     */
    async resumeAfterFlush() {
        return await this.reconnect();
    }

    async reconnect() {
        return null;
    }

    /**
     * The account's connection state, for the connection counts behind /metrics and the
     * dashboard. Answered from memory: the client is the only writer of the stored state after the
     * account is created, so the stored value is this one. The Gmail API and Graph clients used to
     * read it back from Redis instead, one HGET per account every second, one account at a time
     * @returns {Promise<string>}
     */
    async currentState() {
        return this.state || 'disconnected';
    }

    /**
     * Removes what the provider keeps on the account's behalf (a Graph subscription, a Gmail Pub/Sub
     * watch). Called while the account record still exists, because the request needs the
     * account's token: once the record is unlinked there is no token left to make it with
     * @returns {Promise<boolean>} True when something was removed
     */
    async releaseRemoteResources() {
        return false;
    }

    async getQuota() {
        return false;
    }

    /**
     * Schedules another init() attempt after one failed on something other than a refused
     * credential. IMAPClient.init() reconnects with its own backoff, but a Gmail API or Graph
     * client whose token endpoint or profile request failed on the network used to stay
     * 'connecting' until someone reconnected it by hand. The delay grows through a backoff
     * that resetInitRetry() clears once an attempt succeeds, init()/close()/delete() cancel a
     * pending attempt, and a client closed in the meantime is left alone when the timer fires.
     * The timer never keeps the worker alive on its own
     * @param {Function} retry - Runs the next attempt
     */
    scheduleInitRetry(retry) {
        if (this.closed) {
            return;
        }

        this.initRetryBackoff = this.initRetryBackoff || new ReconnectBackoff({ baseDelay: 2000, maxDelay: 30000, jitter: 1000 });
        const delay = this.initRetryBackoff.nextDelay();
        this.logger.info({
            msg: 'Scheduling account initialization retry',
            account: this.account,
            delay: Math.round(delay),
            attempt: this.initRetryBackoff.attempts
        });

        clearTimeout(this.initRetryTimer);
        this.initRetryTimer = setTimeout(() => {
            if (this.closed) {
                return;
            }
            retry();
        }, delay);
        this.initRetryTimer.unref();
    }

    /**
     * Schedules a retry for a mailbox change the API clients failed to process. Gmail and Graph
     * answer 5xx and time out often enough that dropping the change on the first failure lost a
     * messageNew webhook every few hours on a busy instance, with nothing left to recover it
     * from. Only a failure of the service is retried (the same line the credential paths draw);
     * anything else would fail the same way again. Giving up on new messages or on a recovery pass
     * emits a syncWarning, the only record left that they were never announced
     * @param {Object} event - JSON-serializable change; for `created`, `message` is the message id
     *   or an object carrying `id`
     * @param {Error} err - Why it failed
     */
    async deferFailedChangeEvent(event, err) {
        const { next: nextAttempt, delay } = nextChangeAttempt(event);
        const messageIds = event.type === 'created' ? [typeof event.message === 'string' ? event.message : event.message?.id] : undefined;
        const logEntry = { account: this.account, eventType: event.type, messageIds, attempt: nextAttempt.attempt, err };

        // A step Redis refused for now (OOM, LOADING, a failover) is deferred like a failure of the
        // service, since the deferral itself may still get past it
        if (delay && (isTransientCredentialError(err) || isTransientRedisError(err))) {
            const dueTime = Date.now() + delay;
            // The change being retried right now is already stored as this attempt (its lease),
            // so moving that entry is the deferral
            const lease = this.activeLease?.event === event ? this.activeLease : null;
            try {
                if (lease?.member) {
                    await this.accountObject.rescheduleChangeEvent(lease.member, dueTime);
                    lease.deferred = true;
                } else {
                    await this.accountObject.deferChangeEvent(nextAttempt, dueTime);
                }
                // undefined (unknown, Redis is asked on the next run) stays unknown: something
                // stored earlier may be due before this
                if (this.deferredDueAt === null || dueTime < this.deferredDueAt) {
                    this.deferredDueAt = dueTime;
                }
                this.logger.warn({ msg: 'Failed to process mailbox change, retrying later', delay, ...logEntry });
                return;
            } catch (deferErr) {
                this.logger.error({ msg: 'Failed to defer mailbox change', deferErr, ...logEntry });
            }
        }

        this.logger.error({ msg: 'Failed to process mailbox change, giving up', ...logEntry });
        if (messageIds?.length) {
            await emitChangeEvent(this.logger, this.account, 'syncWarning', {
                type: 'changeSkipped',
                message: 'New messages could not be fetched, no messageNew webhook was sent for them',
                messageIds
            });
        } else if (event.type === 'missedRecovery') {
            await emitChangeEvent(this.logger, this.account, 'syncWarning', {
                type: 'missedRecoveryFailed',
                message: 'Missed change notifications could not be recovered, new messages may not have been announced'
            });
        }
    }

    /**
     * Runs `handler` for each deferred change that is due. Costs no Redis round trip while nothing
     * is known to be waiting.
     *
     * Before the handler runs, the stored change is swapped for its next attempt, due when that
     * attempt would be (a lease). A worker that dies while handling it finds it again only then
     * and one attempt further along, so a change that kills the worker runs out of attempts
     * instead of taking the worker down on every restart. Deferring the change again moves the
     * lease (see deferFailedChangeEvent()); otherwise the lease is dropped once the handler is done
     * @param {Function} handler - async (event) => void; it defers a failure itself through
     *   deferFailedChangeEvent() with the event it was given, and anything it throws is deferred
     *   the same way
     */
    async processDueDeferredEvents(handler) {
        if (this.deferredDueAt === null || this.deferredDueAt > Date.now()) {
            return;
        }

        const epoch = this.deferredEpoch;
        const { due, next } = await this.accountObject.listDueChangeEvents();
        if (epoch === this.deferredEpoch) {
            this.deferredDueAt = next;
        }

        try {
            for (const { event, member } of due) {
                const lease = nextChangeAttempt(event);
                this.activeLease = {
                    event,
                    member: await this.accountObject.leaseChangeEvent(member, lease.delay ? lease.next : null, Date.now() + (lease.delay || 0)),
                    deferred: false
                };

                try {
                    await handler(event);
                } catch (err) {
                    await this.deferFailedChangeEvent(event, err);
                }

                if (this.activeLease.member && !this.activeLease.deferred) {
                    await this.accountObject.completeChangeEvent(this.activeLease.member);
                }
                this.activeLease = null;
            }
        } catch (err) {
            this.activeLease = null;
            // the rest of the batch is still stored, make the next run ask Redis again
            this.deferredDueAt = undefined;
            throw err;
        }
    }

    /**
     * Arms a timer for the earliest deferred change, called after every processing run. When the
     * due time is unknown (a run failed to read Redis), it checks again in a minute rather than
     * leaving what was deferred to wait for the next notification
     */
    scheduleDeferredRetryTimer() {
        clearTimeout(this.deferredRetryTimer);
        const dueAt = this.deferredDueAt === undefined ? Date.now() + CHANGE_EVENT_RETRY_DELAYS[0] : this.deferredDueAt;
        if (this.closed || !dueAt) {
            return;
        }

        this.deferredRetryTimer = setTimeout(() => this.retryDeferredEvents(), dueAt - Date.now());
        this.deferredRetryTimer.unref();
    }

    /**
     * Runs the client's usual change processing, which picks up the deferred changes that are due
     */
    retryDeferredEvents() {
        this.triggerSync();
    }

    // Also forgets the due time, so the next run asks Redis again
    cancelDeferredRetryTimer() {
        clearTimeout(this.deferredRetryTimer);
        this.deferredDueAt = undefined;
        this.deferredEpoch++;
    }

    /**
     * Drops a pending init() retry, if any
     */
    cancelInitRetry() {
        clearTimeout(this.initRetryTimer);
    }

    /**
     * Starts the retry delays over after init() succeeded
     */
    resetInitRetry() {
        if (this.initRetryBackoff) {
            this.initRetryBackoff.reset();
        }
    }

    /**
     * Generates a random 20-character ID for connection tracking
     * @returns {string} Random ID string
     */
    getRandomId() {
        let rid = BigInt('0x' + crypto.randomBytes(13).toString('hex')).toString(36);
        if (rid.length < 20) {
            rid = '0'.repeat(20 - rid.length) + rid;
        } else if (rid.length > 20) {
            rid = rid.substring(0, 20);
        }
        return rid;
    }

    /**
     * Normalizes an IMAP-style flag update request (add/delete/set) into plain add/delete
     * flag lists. If `set` is present then it replaces the state of the flags the backend
     * supports and add/delete are ignored, matching the IMAP backend behavior.
     * @param {Object} [flags] - Flag update request ({ add, delete, set })
     * @param {string[]} supportedFlags - Flags the backend can represent
     * @returns {Object} Normalized flag lists ({ add: string[], delete: string[] })
     */
    normalizeFlagUpdates(flags, supportedFlags) {
        if (flags?.set) {
            // If set exists then ignore add/delete calls
            let setFlags = [].concat(flags.set);
            let addFlags = [];
            let deleteFlags = [];
            for (let flag of supportedFlags) {
                if (setFlags.includes(flag)) {
                    addFlags.push(flag);
                } else {
                    deleteFlags.push(flag);
                }
            }
            return { add: addFlags, delete: deleteFlags };
        }

        return { add: [].concat(flags?.add || []), delete: [].concat(flags?.delete || []) };
    }

    // Redis key generators for different data types

    getAccountKey() {
        return accountDataKey(this.account);
    }

    getMailboxListKey() {
        return `${REDIS_PREFIX}ial:${this.account}`;
    }

    getMailboxHashKey() {
        return `${REDIS_PREFIX}iah:${this.account}`;
    }

    getSeenMessagesKey() {
        return `${REDIS_PREFIX}iar:s:${this.account}`;
    }

    /**
     * Decides `isBounce` and `relatedMessageId` for fetched message details from the message
     * content, the way processNew() decides them for the messageNew webhook. Nothing is stored:
     * only a message in the Inbox that looks like a bounce is downloaded, and a delivery or delay
     * report is not a bounce, as on the arrival path. A failure is logged and leaves the fields
     * unset rather than failing the fetch
     * @param {Object} messageData - Formatted message details (with `messageSpecialUse` decided), updated in place
     * @param {Function} [getContent] - Supplies the raw message; the IMAP fetch downloads under the lock it already holds
     */
    async detectBounce(messageData, getContent = () => this.getRawMessage(messageData.id)) {
        if (messageData.messageSpecialUse !== '\\Inbox' || !this.looksLikeABounce(messageData)) {
            return;
        }

        // The report parser annotates the object it is given, and deliveryReport is not part of
        // the details response, so it gets the log fields instead of the message
        let logContext = { id: messageData.id, uid: messageData.uid, messageId: messageData.messageId };
        let content;
        try {
            content = await getContent();
            if (!content) {
                return;
            }

            let parsed = await parseMessage(content, DSN_PARSER_OPTIONS);
            if (applyDeliveryReport(parsed, logContext, this.logger)) {
                return;
            }

            let bounce = await bounceDetect({ parsed });
            if (isFailedDelivery(bounce)) {
                messageData.isBounce = true;
                messageData.relatedMessageId = bounce.messageId;
            }
        } catch (err) {
            // A parser failure leaves an IMAP download unconsumed, and its lock is released only once the stream ends
            if (typeof content?.destroy === 'function') {
                content.destroy();
            }
            this.logger.error(Object.assign({ msg: 'Failed to detect bounce', err }, logContext));
        }
    }

    /**
     * The answer every client gives for a text or attachment identifier it can not decode, built in
     * one place so the three agree on it
     * @returns {Error} Coded 400
     */
    invalidIdError() {
        let error = new Error('Invalid identifier');
        error.info = {
            response: 'The provided identifier can not be decoded'
        };
        error.code = 'InvalidId';
        error.statusCode = 400;
        return error;
    }

    /**
     * Decodes a base64url msgpack identifier the API clients hand out for text and
     * attachment references. A truncated or foreign value used to surface as a RangeError,
     * or as a TypeError from destructuring a non-array, which the API reported as a 500
     * @param {string} encoded - Identifier from the request
     * @param {Function} isValid - Receives the decoded array, returns whether it has the expected shape
     * @returns {Array} Decoded parts
     */
    unpackApiId(encoded, isValid) {
        let parts;
        try {
            parts = msgpack.decode(Buffer.from((encoded || '').toString(), 'base64url'));
        } catch (err) {
            parts = null;
        }

        if (!Array.isArray(parts) || !isValid(parts)) {
            throw this.invalidIdError();
        }

        return parts;
    }

    /**
     * Builds the canonical 404 error for a mailbox path that does not exist on the account
     * @param {string} path - Requested mailbox path
     * @returns {Error} Error object with code and statusCode set
     */
    unknownPathError(path) {
        let error = new Error('Unknown path');
        error.info = {
            response: `Mailbox doesn't exist: ${path}`
        };
        error.code = 'NotFound';
        error.statusCode = 404;
        return error;
    }

    getLogKey() {
        // this format ensures that the key is deleted when user is removed
        return `${REDIS_PREFIX}iam:${this.account}:g`;
    }

    /**
     * Creates a logger instance that logs to both main logger and account logger
     * @returns {Object} Synthetic logger that duplicates logs to account storage
     */
    getLogger() {
        this.mainLogger =
            this.options.logger ||
            logger.child({
                component: 'connection-client',
                account: this.account,
                cid: this.cid
            });

        let syntheticLogger = {};
        let levels = ['trace', 'debug', 'info', 'warn', 'error', 'fatal'];

        // Create wrapper methods for each log level
        for (let level of levels) {
            syntheticLogger[level] = (...args) => {
                // Log to main logger
                this.mainLogger[level](...args);

                // Also log to account-specific logger if enabled
                if (this.accountLogger.enabled && args && args[0] && typeof args[0] === 'object') {
                    let entry = Object.assign({ level, t: Date.now(), cid: this.cid }, args[0]);

                    // Serialize error objects properly
                    if (entry.err && typeof entry.err === 'object') {
                        let err = entry.err;
                        entry.err = {
                            stack: err.stack
                        };
                        // enumerable error fields
                        Object.keys(err)
                            .filter(key => !UNLOGGED_ERROR_FIELDS.has(key))
                            .forEach(key => {
                                entry.err[key] = err[key];
                            });
                    }

                    this.accountLogger.log(entry);
                }
            };
        }

        syntheticLogger.child = opts => this.mainLogger.child(opts);

        return syntheticLogger;
    }

    /**
     * Updates the connection state in Redis and tracks state changes
     * Sends notification on first successful connection
     */
    async setStateVal() {
        const txn = createTransaction(this.redis, { logger: this.logger });
        txn.add('hSetExists', this.getAccountKey(), 'state', this.state);
        txn.add('hSetBigger', this.getAccountKey(), 'runIndex', this.runIndex.toString());
        txn.add('hget', this.getAccountKey(), `state:count:${this.state}`);
        txn.add('hIncrbyExists', this.getAccountKey(), `state:count:${this.state}`, 1);
        txn.add('hget', this.getAccountKey(), 'state');

        const values = await txn.execOrThrow();
        const prevVal = values[2];
        const incrVal = values[3];
        const stateVal = values[4];

        // Detect first successful connection
        if (stateVal === 'connected' && incrVal === 1 && prevVal === '0') {
            // first connected event!
            await this.notify(false, ACCOUNT_INITIALIZED_NOTIFY, {
                initialized: true
            });
        }
    }

    /**
     * Drops everything an error run stored. Used by every recovery route: a completed login, and
     * the Graph client's change subscription starting to work again. One implementation, so the set
     * of fields cannot grow a second idea of itself.
     *
     * The delete is conditional, and `expected` is required for it: only the caller knows which
     * failure it judged, and between reading that failure and getting here it can have been
     * replaced by an unrelated one (see lib/lua/h-del-if-equals.lua).
     *
     * @param {String|null} expected - The raw `lastErrorState` the caller read, null when there
     *   was none. The delete is skipped when the field no longer holds it
     * @returns {Promise<boolean>} Whether the fields were dropped
     */
    async clearStoredErrorState(expected) {
        return !!(await this.redis.hDelIfEquals(this.getAccountKey(), 'lastErrorState', expected || '', ...ERROR_STATE_FIELDS));
    }

    /**
     * Whether a stored error run is one only the code that reported it may lift. A login clears
     * every failure that stood between the account and a session, which is every failure a client
     * stores by default - so this says no. A reporter whose failure a login says nothing about
     * overrides it and keeps its own report standing (the Graph client's change subscription is
     * one: a tenant that disabled the Exchange Online service principal keeps refreshing tokens
     * and logging in perfectly while no subscription can be created).
     * @param {Object} parsedState - The stored `lastErrorState`, parsed; null when there is none
     * @returns {boolean} True when only the code that reported it may clear it
     */
    isSelfClearedErrorState(parsedState) {
        return false;
    }

    /**
     * Reports a completed login: decides whether it is worth an `authenticationSuccess` webhook,
     * clears the error state the previous attempt left behind, and sends the notification.
     *
     * Reading and clearing the error state is one step on purpose. The IMAP client used to read it
     * on login and clear it only once a full folder sync had completed, so an account that
     * authenticates but never manages to sync re-read the same stale error on every reconnect and
     * announced itself again each time.
     *
     * Call this BEFORE the account state is flipped to `connected`. The first-login test reads the
     * connected-session counter that setStateVal() raises, and the Graph client used to read it
     * afterwards - so an Outlook account never announced its first login at all.
     *
     * @param {String} user - Username the login used, for the webhook payload
     * @returns {Promise<boolean>} Whether the notification was sent
     */
    async notifyAuthenticationSuccess(user) {
        const accountKey = this.getAccountKey();

        let storedState;
        let storedEvent;
        let prevConnectedCount;
        let parsedState;

        try {
            // Read what the previous attempt left behind, then drop the run it describes. A run
            // this login did not get past stays where it is, for the code that reported it to
            // lift. The delete is otherwise conditional on the value just read, so a failure
            // written since is left for whoever wrote it rather than taken along
            [storedState, storedEvent, prevConnectedCount] = await this.redis.hmget(
                accountKey,
                'lastErrorState',
                LAST_ERROR_EVENT_FIELD,
                'state:count:connected'
            );

            parsedState = parseErrorState(storedState);

            if (!this.isSelfClearedErrorState(parsedState.parsed)) {
                await this.clearStoredErrorState(storedState);
            }
        } catch (err) {
            // Saying nothing is the quiet answer: a webhook that is not sent can be read off the
            // account state, one that is sent twice cannot be taken back
            this.logger.error({ msg: 'Failed to consume the stored error state', account: this.account, err });
            return false;
        }

        // What had been failing, or null when the account was not in an error state. An error state
        // written before the event field existed carries no marker; read it as an authentication
        // failure, which is how every recovery used to be reported
        const errorEvent = parsedState.isSet ? storedEvent || AUTH_ERROR_NOTIFY : null;

        // A string zero means the account has been initialized but not yet connected. The counter
        // is only raised once the account reaches `connected`, which for an IMAP account means a
        // completed folder sync - so it stays at zero for an account that logs in but cannot sync,
        // and the instance flag is what keeps that from announcing a first login every time round
        const isInitial = prevConnectedCount === '0' && !this.authSuccessNotified;

        // Announce a recovery only when authentication was what had been failing. `connectError`
        // stores the same error state, and reporting a name-resolution blip as
        // `authenticationSuccess` is both wrong and, on an account that keeps flapping, one more
        // webhook per cycle
        if (!isInitial && errorEvent !== AUTH_ERROR_NOTIFY) {
            this.logger.info({ msg: 'Successful login with a previous active session', account: this.account, prevActive: true, errorEvent });
            return false;
        }

        this.authSuccessNotified = true;
        this.logger.info({ msg: 'Successful login without a previous active session', account: this.account, isInitial, prevActive: false });
        await this.notify(false, AUTH_SUCCESS_NOTIFY, { user });
        return true;
    }

    /**
     * Fetches this account's credentials from the operator's external authentication server. See
     * resolveAuthServerCredentials() in ./credential-errors for what it reports and why
     * @param {String} target - Protocol the credentials are for ('imap', 'smtp' or 'api')
     * @param {Object} ctx - What to report the failure on (a subconnection reports on itself)
     * @returns {Promise<Object>} Resolved credentials
     */
    async resolveAuthServerCredentials(target, ctx) {
        return await resolveAuthServerCredentials(this.account, target, ctx || this);
    }

    /**
     * Reports a failed OAuth2 token refresh for an API-backed account. Both API clients call this
     * from getTokenData(); the IMAP path reports its own through loadOAuth2LoginCredentials().
     *
     * @param {Error} err - The ETokenRefresh failure
     * @param {String} provider - Provider name for the metrics label
     * @returns {Promise<void>}
     */
    async reportTokenRefreshFailure(err, provider) {
        const statusCode = String(err.statusCode || 0);
        postMetrics({ account: this.account }, this.logger, 'oauth2TokenRefresh', 'inc', { status: 'failure', provider, statusCode });

        if (isTransientCredentialError(err)) {
            // The endpoint is unavailable, it has not refused the refresh token. Left unflagged and
            // unannounced so the caller retries instead of parking the account and webhooking an
            // authentication failure that the next attempt contradicts
            this.logger.warn({ msg: 'Token endpoint is unavailable', account: this.account, statusCode, err });
            return;
        }

        // The same details the IMAP path reports for a failed renewal (OauthRenewError): the
        // message names the provider's error, and tokenRequest carries the reason (userFlag)
        await this.flagAuthenticationFailure(err, 'TokenGenerationError', { response: err.message, tokenRequest: err.tokenRequest });
    }

    /**
     * Puts an API-backed account into `authenticationError` for a refused credential, marks the
     * error so the worker does not retry it, and announces it once. Shared by the token refresh
     * (reportTokenRefreshFailure()) and the profile probe of init() (probeApiAuth()), which only
     * differ in what they report as the server response code and the details.
     *
     * @param {Error} err - The refusal
     * @param {String} serverResponseCode - Reported in the authenticationError webhook
     * @param {Object} [details] - `response` and `tokenRequest` to report instead of the API response
     * @returns {Promise<void>}
     */
    async flagAuthenticationFailure(err, serverResponseCode, details) {
        this.state = ACCOUNT_STATES.AUTHENTICATION_ERROR;
        err.authenticationFailed = true;

        if (!err.errorNotified) {
            err.errorNotified = true;
            const data = details
                ? { response: details.response, serverResponseCode }
                : { response: err.oauthRequest?.response?.error?.message || err.response, serverResponseCode };
            if (details?.tokenRequest) {
                data.tokenRequest = details.tokenRequest;
            }
            // stores the error and then the state, see setErrorState()
            await this.notify(false, AUTH_ERROR_NOTIFY, data);
        } else {
            await this.setStateVal();
        }
    }

    /**
     * First steps of an API client's init(), after the caller has set `connecting` and stopped its
     * own timers: stores the state, loads the account and stops when the auth-failure safety net
     * switched the account off. That check comes before any credential work, because the work that
     * keeps failing for a parked account is the token refresh.
     *
     * @returns {Promise<Boolean>} False when the account must not connect (it is left `unset`)
     */
    async beginApiInit() {
        await this.setStateVal();

        await this.getAccount();

        // The auth-failure safety net switches an account off by setting `imap.disabled`, and
        // an API-backed account reaches it the same way an IMAP one does - its failures run
        // through the same setErrorState()
        if (await this.isSyncDisabled()) {
            this.logger.info({ msg: 'Skipped connection setup', account: this.account, reason: 'disabled' });
            this.state = 'unset';
            await this.setStateVal();
            return false;
        }

        return true;
    }

    /**
     * Whether an API account holds the scope to send but not to read, logged for diagnostics. The
     * client maps the granted scopes to `{ hasSendScope, hasReadScope }` in its checkScopes()
     *
     * @param {Object} accountData - Loaded account data
     * @returns {Boolean} True for a send-only account
     */
    computeSendOnly(accountData) {
        const scopes = accountData.oauth2?.accessToken?.scope || accountData.oauth2?.scope || [];
        const { hasSendScope, hasReadScope } = this.checkScopes(scopes);
        const isSendOnly = hasSendScope && !hasReadScope;

        this.logger.debug({
            msg: 'Account scopes loaded',
            account: this.account,
            scopes,
            hasSendScope,
            hasReadScope,
            isSendOnly
        });

        return isSendOnly;
    }

    /**
     * Runs the request init() verifies the credential with. A refusal is an authentication error;
     * a transient failure is rethrown unflagged, so the worker retries init() instead of reporting
     * an authentication error only re-authorization could clear.
     *
     * @param {Function} requestFn - Performs the profile request
     * @returns {Promise<*>} The response
     */
    async probeApiAuth(requestFn) {
        try {
            return await requestFn();
        } catch (err) {
            if (!isTransientCredentialError(err)) {
                await this.flagAuthenticationFailure(err, 'ApiRequestError');
            }
            throw err;
        }
    }

    /**
     * The partial OAuth2 update that stores a changed login. Merges into the loaded `auth` object
     * itself, as init() always did, so the account data in hand already carries the new user.
     *
     * @param {Object} auth - The loaded `oauth2.auth` object, if any
     * @param {String} user - The new username
     * @returns {Object} Value for `updates.oauth2`
     */
    oauthUserUpdate(auth, user) {
        return {
            partial: true,
            auth: Object.assign(auth || {}, { user })
        };
    }

    /**
     * Last steps of an API client's init(): announces a first login or a recovery, then flips the
     * account to `connected`. The announcement has to come first, see notifyAuthenticationSuccess()
     * (the Graph client used to run it after the flip and never announced a first login at all).
     *
     * @param {String} user - Username the login used, for the webhook payload
     * @returns {Promise<void>}
     */
    async finishApiInit(user) {
        await this.notifyAuthenticationSuccess(user);

        this.state = 'connected';
        await this.setStateVal();

        await emitChangeEvent(this.logger, this.account, 'state', this.state);
    }

    /**
     * Sets error state and manages error tracking/notifications
     * Implements logic to disable IMAP after repeated authentication failures
     *
     * The return value drives whether the caller sends a webhook. That is normally "is this a new
     * error", so a run of identical failures is reported once - but it is also true when this call
     * is the one that switches the account off, which is not a new error and still has to be heard.
     *
     * @param {string} event - Error event type
     * @param {Object} data - Error details
     * @returns {boolean} Whether the caller should notify
     */
    async setErrorState(event, data) {
        // Retrieve previous error state for comparison
        let prevLastErrorState = await this.redis.hget(this.getAccountKey(), 'lastErrorState');
        if (prevLastErrorState) {
            try {
                prevLastErrorState = JSON.parse(prevLastErrorState);
            } catch (err) {
                // ignore
            }
        }

        let shouldNotify = true;

        // Store current error state. The event is recorded beside it rather than inside it: `data`
        // is the webhook payload and a published response shape, and notifyAuthenticationSuccess()
        // needs to know whether the run that is ending was an authentication failure or a
        // connection one.
        // The repeat check below compares stored forms: JSON drops a key whose value is undefined
        // (serverResponseCode, for a response with no bracketed code) and deepEqual() counts it
        const storedState = JSON.stringify(data);
        const stateTxn = createTransaction(this.redis, { logger: this.logger });
        stateTxn.add('hSetExists', this.getAccountKey(), 'lastErrorState', storedState);
        stateTxn.add('hSetExists', this.getAccountKey(), LAST_ERROR_EVENT_FIELD, event);
        // Throws rather than reporting the failure in a return value nobody reads: an error that
        // was not stored is one the next login announces a recovery from, one the repeat check
        // below cannot suppress, and one the auth-failure safety net never counts towards a park
        await stateTxn.execOrThrow();

        // The state only after the error it reports: a client that reads the account between the
        // two writes would otherwise see the error state without the error, or with the previous one
        this.state = event;
        await this.setStateVal();

        await emitChangeEvent(this.logger, this.account, 'state', event, { error: data });

        // Check if this is a repeat of the same error
        if (data && Object.keys(data).length && prevLastErrorState) {
            // we have an error object, let's see if the error hasn't changed

            if (data.serverResponseCode && data.serverResponseCode === prevLastErrorState.serverResponseCode) {
                // error code did not change, assume it is the same error
                shouldNotify = false;
            } else {
                try {
                    deepEqual(JSON.parse(storedState), prevLastErrorState);
                    // nothing changed
                    shouldNotify = false;
                } catch (err) {
                    // seems different
                }
            }
        }

        // Track error occurrences
        if (shouldNotify) {
            const txn = createTransaction(this.redis, { logger: this.logger });
            txn.add('hSetExists', this.getAccountKey(), 'lastError:errorCount', 1);
            txn.add('hSetExists', this.getAccountKey(), 'lastError:first', new Date().toISOString());
            const { error } = await txn.exec();
            if (error) {
                // Not fatal - the caller still reports the error - but the timestamp is what the
                // auth-failure park measures its three days from, so a lost write is worth saying
                this.logger.error({ msg: 'Redis error while resetting error state counters', error });
            }
        } else {
            let errorCount;
            let firstError;

            const txn = createTransaction(this.redis, { logger: this.logger });
            txn.add('hIncrbyExists', this.getAccountKey(), 'lastError:errorCount', 1);
            txn.add('hget', this.getAccountKey(), 'lastError:first');
            const { error, values } = await txn.exec();

            if (!error) {
                errorCount = values[0] || 0;
                const fe = values[1];
                if (fe) {
                    const parsedDate = new Date(fe);
                    if (parsedDate.toString() !== 'Invalid Date') {
                        firstError = parsedDate;
                    }
                }
            } else {
                this.logger.error({ msg: 'Redis error while checking error state counters', error });
            }

            // Handle repeated authentication errors by disabling IMAP
            switch (event) {
                case 'authenticationError':
                    if (errorCount > 0 && firstError && Date.now() - firstError.getTime() > MAX_IMAP_AUTH_FAILURE_TIME) {
                        const disabled = await this.disableAfterAuthFailures({ event, firstError, errorCount, data });
                        if (disabled) {
                            // Report it. This branch only runs for a repeat of an error the caller
                            // has already been told about, and would normally suppress the webhook
                            // as unchanged - but an account going offline until a human
                            // re-authenticates it is the one thing here an operator has to hear
                            // about, and until now it happened in silence.
                            shouldNotify = true;
                        }
                    }
                    break;
            }
        }

        return shouldNotify;
    }

    /**
     * Whether mail sync has been switched off for this account, by the operator or by the
     * auth-failure safety net in setErrorState().
     *
     * Reads the flag straight out of Redis rather than through loadAccountData(), so a client can
     * ask before it does any credential work. That ordering is the point: an account is switched
     * off precisely because that work keeps failing, and for an OAuth2 account the failing work is
     * a token refresh against the provider.
     *
     * @returns {Promise<Boolean>} True when the account must not connect
     */
    async isSyncDisabled() {
        // An unreadable blob is not a disable; readImapData() stays noisy about it and the
        // connection proceeds.
        const { imapData } = await readImapData(this.redis, this.getAccountKey(), this.logger);
        return !!(imapData && imapData.disabled);
    }

    /**
     * Stops an account retrying after it has failed authentication for longer than
     * MAX_IMAP_AUTH_FAILURE_TIME, until someone re-authenticates it.
     *
     * `imap.disabled` is the flag every gate in the codebase already reads, so an OAuth2 account -
     * which has no `imap` configuration of its own, because getImapConfig() builds its connection
     * from the provider table instead - gets one written holding nothing but the flag. Both kinds
     * of account then take the identical path through the connection gates and the admin UI's
     * disabled-account handling. Writing it cannot disturb an OAuth2 connection config:
     * getImapConfig() branches on `oauth2` first and only reads `accountData.imap` for password
     * accounts.
     *
     * Before this, the whole block was gated on an `imap` blob already being present. OAuth2
     * accounts never have one, so on a deployment that is mostly Gmail and Microsoft the documented
     * three-day safety net was a silent no-op: an account whose refresh token had been revoked kept
     * asking for a new one forever.
     *
     * @param {Object} opts
     * @param {String} opts.event - The error event that tripped the threshold
     * @param {Date} opts.firstError - When the current run of failures started
     * @param {Number} opts.errorCount - How many failures have been counted since
     * @param {Object} opts.data - Error payload for the account's stored error state
     * @returns {Promise<Boolean>} True when this call is what disabled the account
     */
    async disableAfterAuthFailures({ event, firstError, errorCount, data }) {
        const accountKey = this.getAccountKey();

        let { imapData, invalid } = await readImapData(this.redis, accountKey, this.logger);
        if (invalid) {
            // Leave an unreadable configuration alone rather than replacing it with a bare flag.
            return false;
        }

        if (!imapData) {
            // No IMAP configuration: an OAuth2 account. Only synthesize the flag when there is an
            // OAuth2 credential for the failures to be about, so an account still being created
            // cannot be marked disabled on its way in.
            const oauth2Info = await this.redis.hget(accountKey, 'oauth2');
            if (!oauth2Info) {
                return false;
            }

            let oauth2Data;
            try {
                oauth2Data = JSON.parse(oauth2Info);
            } catch (err) {
                // an unreadable credential is not a delegation
            }

            if (oauth2Data?.auth?.delegatedUser && oauth2Data?.auth?.delegatedAccount) {
                // A delegated account (an Outlook shared mailbox, say) has no credential of its
                // own: the failures counted here are those of the account it borrows the token
                // from, and re-authorizing that account would lift nothing here. Leave the park to
                // the account that owns the credential, where re-authorization is the fix.
                this.logger.debug({
                    msg: 'Skipped disabling a delegated account after authentication failures',
                    account: this.account,
                    delegatedAccount: oauth2Data.auth.delegatedAccount
                });
                return false;
            }

            imapData = {};
        }

        if (imapData.disabled) {
            return false;
        }

        imapData.disabled = true;

        // Disable IMAP and reset error counters
        const disableTxn = createTransaction(this.redis, { logger: this.logger });
        disableTxn.add('hSetExists', accountKey, 'imap', JSON.stringify(imapData));
        // Records that this disable is ours, not the operator's send-only switch. Account
        // re-registration and re-authorization lift the flag only when this marker is present,
        // so re-authorizing a deliberately send-only account never starts syncing its mailbox.
        disableTxn.add('hSetExists', accountKey, AUTH_FAILURE_DISABLED_FIELD, new Date().toISOString());
        disableTxn.add('hdel', accountKey, 'lastError:errorCount', 'lastError:first');
        disableTxn.add(
            'hSetExists',
            accountKey,
            'lastErrorState',
            JSON.stringify({
                description: AUTH_FAILURE_DISABLED_DESCRIPTION,
                response: data.response
            })
        );
        const { error } = await disableTxn.exec();

        if (error) {
            // exec() reports a command-level failure in `error` rather than throwing it, so an
            // unchecked call would announce a park that was never stored: the caller sends the
            // "account was switched off" notification, the connection is torn down, and the flag
            // the connection gates read is still absent, so the account reconnects and keeps
            // hammering the provider. Say nothing happened and let the next failure retry, the same
            // way clearAuthFailureDisable() treats a failed lift.
            this.logger.error({ msg: 'Failed to disable IMAP for account', account: this.account, err: error });
            return false;
        }

        // Proxied IMAP sessions of the account end now rather than at their next periodic re-check
        await publishRevocation({ type: 'account', account: this.account });

        this.logger.warn({
            msg: AUTH_FAILURE_DISABLED_DESCRIPTION,
            errorEvent: event,
            firstError: firstError.toISOString(),
            timeThreshold: MAX_IMAP_AUTH_FAILURE_TIME,
            errorCount
        });

        // Close the connection after disabling. Nothing awaits this, and for the Gmail API and
        // Graph clients close() is async and writes the account state, so a rejection here would
        // otherwise reach the global handler and take the whole worker down with it.
        setImmediate(async () => {
            try {
                await this.close();
            } catch (err) {
                this.logger.error({ msg: 'Failed to close the connection of a disabled account', account: this.account, err });
            }
        });

        return true;
    }

    /**
     * Sends notifications for various email events through webhooks and queues
     * Handles error state tracking for connection/auth errors before delegating
     * to the notification handler for actual delivery
     * @param {Object} mailbox - Mailbox information
     * @param {string} event - Event type constant
     * @param {Object} data - Event data payload
     * @param {Object} extraOpts - Additional options
     */
    async notify(mailbox, event, data) {
        // Handle error state tracking for connection/auth errors
        // This is BaseClient-specific logic that must run before notification
        switch (event) {
            case 'connectError':
            case 'authenticationError': {
                let shouldNotify = await this.setErrorState(event, data);

                if (!shouldNotify) {
                    // do not send a webhook as nothing really changed
                    return;
                }
                break;
            }
        }

        // Delegate to notification handler for webhook delivery
        await this.notificationHandler.notify(mailbox, event, data);
    }

    /**
     * Loads OAuth2 credentials for login, handling token refresh if needed
     * @param {Object} accountObject - Account instance
     * @param {Object} accountData - Account configuration data
     * @param {Object} ctx - Context object (usually 'this')
     * @param {string} target - Target service ('imap' or 'smtp')
     * @returns {Object} OAuth2 credentials including the access token and its `expires` (unknown, so
     *   absent, when an authentication server supplied the token)
     */
    async loadOAuth2LoginCredentials(accountObject, accountData, ctx, target) {
        const now = Date.now();
        const oauth2User = accountData.oauth2.auth.delegatedUser || accountData.oauth2.auth.user;
        let accessToken;

        // Load OAuth2 app configuration
        const oauth2App = await oauth2Apps.get(accountData.oauth2.provider);
        if (!oauth2App) {
            let error = new Error('Missing or disabled OAuth2 app');
            error.code = 'AppNotFound';
            throw error;
        }

        // Verify app is configured for IMAP
        if (oauth2App.baseScopes && oauth2App.baseScopes !== 'imap') {
            let error = new Error('Invalid base scopes for references OAuth2 application');
            error.code = 'InvalidBaseScopes';
            throw error;
        }

        // An external authentication server owns this account's tokens, so EmailEngine must ask for
        // one instead of renewing from a stored refresh token (it has none). The app is still
        // resolved above, because the caller needs it for the provider's host and port.
        if (await useAuthServerForOAuth2(accountData.oauth2, ctx.logger, { account: accountObject.account, target })) {
            // Bound to accountObject rather than to this client: a shared mailbox opened through a
            // delegated account draws its token from the delegating account's record
            let authData = await resolveAuthServerCredentials(accountObject.account, target, ctx);

            // The auth server owns the credentials, but a shared mailbox is still addressed by
            // the configured delegatedUser - same precedence as the stored-token path above.
            return {
                oauth2User: accountData.oauth2.auth.delegatedUser || authData.user,
                accessToken: authData.accessToken,
                oauth2App
            };
        }

        // Check if the token needs a refresh. Usually it has to be valid for 30 more seconds, but an
        // IMAP session on a provider that ends it when the token expires lives exactly as long as the
        // token it logs in with, so such a login asks for more (see session-expiry.js)
        const minValidity = minTokenValidity(oauth2App.provider, target);
        if (!accountData.oauth2.accessToken || !accountData.oauth2.expires || accountData.oauth2.expires < new Date(now + minValidity)) {
            // renew access token
            try {
                accountData = await accountObject.renewAccessToken(
                    {
                        logger: this.logger,
                        logRaw: this.options.logRaw
                    },
                    { minValidity }
                );
                accessToken = accountData.oauth2.accessToken;
            } catch (err) {
                // A token endpoint that could not be reached, or that answered 429 or a 5xx, has not
                // refused the refresh token. Microsoft and Google both throttle and fail this
                // endpoint often enough that treating it as an authentication failure produced a
                // steady stream of authenticationError / authenticationSuccess pairs and parked
                // otherwise healthy accounts
                if (isTransientCredentialError(err)) {
                    ctx.logger.warn({
                        msg: 'Network error during OAuth2 token refresh',
                        account: accountObject.account,
                        code: err.code,
                        status: credentialErrorStatus(err) || undefined,
                        err
                    });
                    // Do not mark as authenticationFailed, let the caller handle as a connection error
                    throw err;
                }

                err.authenticationFailed = true;
                let notifyData = {
                    response: err.message,
                    serverResponseCode: 'OauthRenewError'
                };
                if (err.tokenRequest) {
                    notifyData.tokenRequest = err.tokenRequest;
                }
                await ctx.notify(false, AUTH_ERROR_NOTIFY, notifyData);
                ctx.logger.warn({
                    msg: 'Failed to renew OAuth2 access token',
                    account: accountObject.account,
                    err
                });
                ctx.state = ACCOUNT_STATES.AUTHENTICATION_ERROR;
                throw err;
            }
        } else {
            // Use cached token
            this.logger.debug({
                msg: 'Using cached OAuth2 access token',
                action: 'ensureAccessToken',
                target,
                user: accountData.oauth2.auth.user,
                expires: accountData.oauth2.expires,
                scopes: accountData.oauth2.scope,
                oauth2App: accountData.oauth2.provider
            });
            accessToken = accountData.oauth2.accessToken;
        }
        return { oauth2User, accessToken, oauth2App, expires: accountData.oauth2.expires };
    }

    /**
     * Resolves the current access token through the subclass getTokenData()
     * @returns {Promise<string>} Access token
     */
    async getToken() {
        return (await this.getTokenData()).accessToken;
    }

    /**
     * Expires the stored access token so the next getToken() renews it. Used when the
     * provider rejects a token that is still within its recorded lifetime. A delegated
     * (shared mailbox) account holds the credential, so the token is expired there
     */
    async invalidateAccessToken() {
        await (this.delegatedAccountObject || this.accountObject).invalidateAccessToken();
    }

    /**
     * Resolves delegated account chain for OAuth2 authentication
     * Follows delegation chain up to 20 hops, detecting loops
     * @param {Object} accountData - Initial account data
     * @returns {Object} Final delegated account data
     */
    async getDelegatedAccount(accountData) {
        let providerAccountData = accountData;
        let seenAccounts = new Set([accountData.account]);
        const hopsAllowed = 20;

        // Follow delegation chain. Each hop is built from the account the previous hop resolved
        // to - building it from the original account reloaded the first hop on every pass, so a
        // valid A->B->C chain was reported as a loop
        for (let hop = 0; hop < hopsAllowed; hop++) {
            const nextAccount = providerAccountData.oauth2.auth.delegatedAccount;

            // Detect delegation loops
            if (seenAccounts.has(nextAccount)) {
                throw delegationError('Delegation looping detected', 'DelegationLoop');
            }
            seenAccounts.add(nextAccount);

            // Load delegated account if not cached
            if (!this.delegatedAccountObject || this.delegatedAccountObject.account !== nextAccount) {
                this.delegatedAccountObject = new Account({
                    account: nextAccount,
                    redis: this.accountObject.redis,
                    call: this.accountObject.call,
                    secret: this.accountObject.secret,
                    timeout: this.accountObject.timeout
                });
            }
            let delegatedAccountData;
            try {
                delegatedAccountData = await this.delegatedAccountObject.loadAccountData();
            } catch (err) {
                if (err.output?.statusCode === 404) {
                    // said about the delegated account by name: the plain 404 reads as this account missing
                    throw delegationError(`Delegated account was not found: ${nextAccount}`, 'DelegatedAccountNotFound', 404);
                }
                throw err;
            }

            // A paused account is not signed in for, here either: renewing its token could end the one
            // another server still uses for it
            if (await isAccountHeld(this.accountObject.redis, nextAccount)) {
                throw delegationError(`Delegated account is paused: ${nextAccount}`, 'DelegatedAccountPaused', 503);
            }

            // Check if this account also delegates to another
            if (!(delegatedAccountData.oauth2?.auth?.delegatedUser && delegatedAccountData.oauth2.auth.delegatedAccount)) {
                return delegatedAccountData;
            }
            providerAccountData = delegatedAccountData;
        }

        throw delegationError('Too many delegation hops', 'DelegationTooDeep');
    }

    /**
     * Loads OAuth2 credentials handling delegated accounts
     * @param {Object} accountData - Account configuration
     * @param {Object} ctx - Context object
     * @param {string} target - Target service ('imap' or 'smtp')
     * @returns {Object} OAuth2 credentials
     */
    async loadOAuth2AccountCredentials(accountData, ctx, target) {
        let oauthCredentials;

        // Handle delegated accounts (shared mailboxes)
        if (accountData.oauth2.auth.delegatedUser && accountData.oauth2.auth.delegatedAccount) {
            const delegatedAccountData = await this.getDelegatedAccount(accountData);
            oauthCredentials = await this.loadOAuth2LoginCredentials(this.delegatedAccountObject, delegatedAccountData, ctx, target);
            if (target !== 'smtp') {
                // Use delegated user for IMAP
                oauthCredentials.oauth2User = accountData.oauth2.auth.delegatedUser || oauthCredentials.oauth2User;
            }
        } else {
            // Direct OAuth2 authentication
            oauthCredentials = await this.loadOAuth2LoginCredentials(this.accountObject, accountData, ctx, target);
            if (accountData.oauth2.auth.delegatedUser && target === 'smtp') {
                // override SMTP username, do not use the shared user
                oauthCredentials.oauth2User = accountData.oauth2.auth.user;
            }
        }

        return oauthCredentials;
    }

    /**
     * Checks and manages idempotency for operations to prevent duplicates
     * Uses Redis to track operation status across workers
     * @param {string} objName - Object type name for namespacing
     * @param {string} idempotencyKey - Unique key for the operation
     * @returns {Object|null} Idempotency data if exists
     */
    async checkIdempotencyKey(objName, idempotencyKey) {
        if (!idempotencyKey) {
            return null;
        }

        // The account id is percent-encoded so the separator cannot occur in it: `a/b` + `c` and
        // `a` + `b/c` used to be the same key, and the cached dry-run preview of one leaked to the other
        const idempotencyKeyName = objName ? `${encodeURIComponent(objName)}/${idempotencyKey}` : idempotencyKey;

        // check last 24-48 hours, so probably will return 2 keys, at rare cases 1
        const { bucketKeys } = getDateBuckets(IDEMPOTENCY_WINDOW);

        // Use custom Redis command to check idempotency atomically
        let idempotencyResultStr = await this.redis.eeGetIdempotency(
            `${REDIS_PREFIX}idempotency:bucket:`,
            idempotencyKeyName,
            this.runIndex,
            workerThreadId,
            bucketKeys.join(',')
        );

        let idempotencyData;
        try {
            idempotencyData = JSON.parse(idempotencyResultStr);
            idempotencyData.idempotencyKey = idempotencyKey;
            idempotencyData.idempotencyKeyName = idempotencyKeyName;
        } catch (err) {
            this.logger.error({ msg: 'Failed to parse idempotency data', idempotencyKey, cachedValue: idempotencyResultStr, err });
        }

        // Track pending operations to handle concurrent requests
        if (idempotencyData?.status === 'new') {
            if (pendingIdempotencyOperations.has(idempotencyKeyName)) {
                let error = new Error('Cancelling pending operation');
                for (let promise of pendingIdempotencyOperations.get(idempotencyKeyName)) {
                    promise.reject(error);
                }
                pendingIdempotencyOperations.delete(idempotencyKeyName);
            }
            pendingIdempotencyOperations.set(idempotencyKeyName, []);
        }

        // use existing response
        switch (idempotencyData?.status) {
            case 'completed':
                // Return cached result
                idempotencyData.returnValue = Object.assign({}, idempotencyData.result, {
                    idempotency: { key: idempotencyData.idempotencyKey, status: 'HIT' }
                });
                break;
            case 'pending': {
                // Wait for operation to complete
                let queueResult = await new Promise((resolve, reject) => {
                    if (!pendingIdempotencyOperations.has(idempotencyData.idempotencyKeyName)) {
                        pendingIdempotencyOperations.set(idempotencyData.idempotencyKeyName, []);
                    }
                    pendingIdempotencyOperations.get(idempotencyData.idempotencyKeyName).push({ resolve, reject });
                });
                idempotencyData.returnValue = Object.assign({}, queueResult, { idempotency: { key: idempotencyData.idempotencyKey, status: 'HIT' } });
                break;
            }
        }

        return idempotencyData || null;
    }

    /**
     * Updates idempotency cache with operation result
     * @param {Object} idempotencyData - Idempotency tracking data
     * @param {Object} result - Operation result to cache
     */
    async updateIdempotencyData(idempotencyData, result) {
        if (idempotencyData?.bucketKey && idempotencyData?.idempotencyKeyName) {
            // update status and result
            try {
                await this.redis.hset(
                    idempotencyData?.bucketKey,
                    idempotencyData.idempotencyKeyName,
                    JSON.stringify({
                        status: 'completed',
                        runIndex: idempotencyData.runIndex,
                        threadId: idempotencyData.threadId,
                        result
                    })
                );
            } catch (err) {
                this.logger.error({
                    msg: 'Failed to update idempotency data',
                    idempotencyKey: idempotencyData.idempotencyKey,
                    err
                });
            }

            // Resolve any waiting promises
            for (let promise of pendingIdempotencyOperations.get(idempotencyData.idempotencyKeyName)) {
                promise.resolve(result);
            }
            pendingIdempotencyOperations.delete(idempotencyData.idempotencyKeyName);
        }
    }

    /**
     * Clears idempotency data on operation failure
     * @param {Object} idempotencyData - Idempotency tracking data
     * @param {Error} error - Error that caused the failure
     */
    async clearIdempotencyData(idempotencyData, error) {
        if (idempotencyData?.status === 'new' && idempotencyData?.bucketKey && idempotencyData?.idempotencyKeyName) {
            // delete failed attempt information
            try {
                await this.redis.hdel(idempotencyData?.bucketKey, idempotencyData.idempotencyKeyName);
            } catch (err) {
                this.logger.error({
                    msg: 'Failed to clear idempotency data',
                    idempotencyKey: idempotencyData.idempotencyKey,
                    err
                });
            }

            // Reject any waiting promises
            if (pendingIdempotencyOperations.has(idempotencyData.idempotencyKeyName)) {
                for (let promise of pendingIdempotencyOperations.get(idempotencyData.idempotencyKeyName)) {
                    promise.reject(error);
                }
                pendingIdempotencyOperations.delete(idempotencyData.idempotencyKeyName);
            }
        }
    }

    /**
     * Queues a message for sending with idempotency support
     * @param {Object} data - Message data
     * @param {Object} meta - Metadata
     * @param {Object} connectionOptions - Connection options
     * @returns {Object} Queue result
     */
    async queueMessage(data, meta, connectionOptions) {
        let idempotencyData;

        // Check for duplicate operations. A dry run queues nothing, and its result holds the whole message
        if (meta.idempotencyKey && !data.dryRun) {
            idempotencyData = await this.checkIdempotencyKey(`mq/${this.account}`, meta.idempotencyKey);
            if (idempotencyData?.returnValue) {
                return idempotencyData?.returnValue;
            }
        }

        let queueResult;
        try {
            queueResult = await this.queueMessageHandler(data, meta, connectionOptions);
            await this.updateIdempotencyData(idempotencyData, queueResult);
        } catch (err) {
            await this.clearIdempotencyData(idempotencyData, err);
            throw err;
        }

        if (idempotencyData?.status === 'new') {
            return Object.assign({}, queueResult, { idempotency: { key: idempotencyData.idempotencyKey, status: 'MISS' } });
        }

        return queueResult;
    }

    /**
     * Main handler for queuing messages for delivery
     * Processes templates, handles mail merge, and schedules delivery
     * @param {Object} data - Message data
     * @param {Object} meta - Metadata
     * @param {Object} connectionOptions - Connection options
     * @returns {Object} Queue result or mail merge results
     */
    async queueMessageHandler(data, meta, connectionOptions) {
        let accountData = await this.accountObject.loadAccountData();

        // Submitting a stored draft skips content processing - the message body already exists.
        // The draft path owns its own gateway load and SMTP-capability check (the effective
        // gateway is only known after the draft's X-EE-* headers have been parsed)
        if (meta && meta.draft) {
            return this.queueDraftEntry(data, meta, accountData, connectionOptions);
        }

        // Load gateway configuration if specified
        let gatewayData;
        let gatewayObject;
        if (data.gateway) {
            gatewayObject = new Gateway({ gateway: data.gateway, redis: this.redis, secret: this.secret });
            // The message was asked to go through this gateway, so it must not fall through to
            // the account's own SMTP server: a missing gateway throws GatewayNotFound (404)
            gatewayData = await gatewayObject.loadGatewayData();
        }

        // Verify SMTP capability
        if (!accountData.smtp && !accountData.oauth2 && !gatewayData) {
            // can not make connection
            let err = new Error('SMTP configuration not found');
            err.code = 'SMTPUnavailable';
            err.statusCode = 404;
            throw err;
        }

        let licenseInfo = await this.call({ cmd: 'license' });

        // Configure message defaults
        data.disableFileAccess = true;
        data.disableUrlAccess = true;
        data.boundaryPrefix = MIME_BOUNDARY_PREFIX;
        data.baseBoundary = genBaseBoundary();

        // convert data uri images to attachments
        convertDataUrisToAttachments(data);

        // Process template if specified
        if (data.template) {
            let templateData = await templates.get(data.template);
            if (!templateData || (templateData.account && templateData.account !== accountData.account)) {
                let err = new Error(`Requested template was not found [${data.template}]`);
                err.code = 'TemplateNotFound';
                err.statusCode = 404;
                throw err;
            }

            applyTemplate(data, templateData);
        }

        // Handle single message or mail merge
        if (!data.mailMerge || !data.mailMerge.length) {
            return this.queueMessageEntry(data, meta, licenseInfo, connectionOptions);
        }

        // Process mail merge batch
        let mailMergeList = data.mailMerge;
        delete data.mailMerge;
        delete data.messageId;
        delete data.to;

        // Queued a few at a time rather than all at once: every entry is a copy of the message,
        // attachments included, and a long list queued in parallel held every copy in memory and
        // every Redis write in flight together
        const renderBudget = createRenderBudget(mailMergeList.length);
        let queueEntry = async mailMergeEntry => {
            let messageCopy = structuredClone(data);
            if (messageCopy.sendAt) {
                // date values do not survive JSON based copying
                messageCopy.sendAt = new Date(messageCopy.sendAt);
            }

            messageCopy.to = [mailMergeEntry.to];

            // Apply recipient-specific overrides
            for (let key of ['messageId', 'sendAt', 'otp']) {
                if (mailMergeEntry[key]) {
                    messageCopy[key] = mailMergeEntry[key];
                }
            }

            // Apply recipient-specific template parameters
            if (mailMergeEntry.params) {
                messageCopy.render = messageCopy.render || {};
                messageCopy.render.params = mailMergeEntry.params;
            }

            return await this.queueMessageEntry(messageCopy, meta, licenseInfo, connectionOptions, renderBudget);
        };

        // every entry is attempted and reports its own outcome, so the pool never stops early
        let results = await mapConcurrent(mailMergeList, MAIL_MERGE_CONCURRENCY, async mailMergeEntry => {
            try {
                const value = await queueEntry(mailMergeEntry);
                // the response of a merge carries no previews, so a finished entry must not keep its copy
                delete value.preview;
                return { status: 'fulfilled', value };
            } catch (reason) {
                return { status: 'rejected', reason };
            }
        });

        let response = {
            mailMerge: []
        };
        for (let i = 0; i < mailMergeList.length; i++) {
            let mailMergeEntry = mailMergeList[i];
            let resultEntry = results[i];

            let result = Object.assign(
                {
                    success: resultEntry.status === 'fulfilled',
                    to: mailMergeEntry.to
                },
                resultEntry.status === 'fulfilled'
                    ? resultEntry.value.responseValue || {
                          messageId: resultEntry.value.messageId,
                          queueId: resultEntry.value.queueId,
                          sendAt: resultEntry.value.sendAt
                      }
                    : {
                          error: (resultEntry.reason && resultEntry.reason.message) || resultEntry.status,
                          code: (resultEntry.reason && resultEntry.reason.code) || 'SubmitFail',
                          statusCode: (resultEntry.reason && Number(resultEntry.reason.statusCode)) || null
                      }
            );

            response.mailMerge.push(result);
        }

        return response;
    }

    // placeholder - to be implemented by subclasses
    async checkIMAPConnection() {
        return true;
    }

    /**
     * Refuses a reply or forward on a send-only account, which has no mailbox to read the
     * referenced message from
     * @param {Object} data - Message data
     * @param {Object} accountData - Account data
     * @throws {Error} ReferenceNotSupported (400)
     */
    async assertReferenceAllowed(data, accountData) {
        if (!data.reference || !data.reference.message || !data.reference.action) {
            return;
        }

        let app;
        if (accountData.oauth2 && accountData.oauth2.provider) {
            try {
                app = await this.accountObject.getOauth2App();
            } catch (err) {
                // ignore
            }
        }

        if (this.accountObject.isSendOnlyAccount(accountData, app)) {
            let err = new Error('Reference actions (reply, forward) are not supported for send-only accounts');
            err.code = 'ReferenceNotSupported';
            err.statusCode = 400;
            throw err;
        }
    }

    /**
     * Locale and time zone for the quoted content of a reply or forward: the request's, then the
     * account's, then the instance setting. Both are removed from `data`, they are not message fields
     * @param {Object} data - Message data, updated in place
     * @param {Object} accountData - Account data
     * @returns {Object} { locale, tz }
     */
    async resolveInlineOptions(data, accountData) {
        let inlineOptions = {
            locale: data.locale || accountData.locale || (await settings.get('locale')),
            tz: data.tz || accountData.tz || (await settings.get('timezone'))
        };

        delete data.locale;
        delete data.tz;

        return inlineOptions;
    }

    /**
     * Fetches the message a reply or forward refers to, retrying transient failures
     * @param {Object} data - Message data with `reference.message` set
     * @param {Object} connectionOptions - Connection options
     * @returns {Object|null} The referenced message, or nothing when it is missing and `ignoreMissing` is set
     * @throws {Error} ReferenceNotFound (404) when it is missing otherwise, or the fetch error itself
     */
    async fetchReferencedMessage(data, connectionOptions) {
        let referencedMessage;

        // Fetch from IMAP/API with retry logic for transient errors
        let extendedData = data.reference.inline || data.reference.forwardAttachments;

        try {
            referencedMessage = await retryOnTransientError(
                async () =>
                    await this.getMessage(
                        data.reference.message,
                        {
                            fields: !extendedData
                                ? {
                                      uid: true,
                                      flags: true,
                                      envelope: true,
                                      headers: ['references']
                                  }
                                : false,
                            textType: extendedData ? '*' : false
                        },
                        connectionOptions
                    ),
                {
                    maxAttempts: 3,
                    baseDelay: 1000,
                    logger: this.logger
                }
            );
        } catch (err) {
            // Check if this is a transient error that exhausted retries
            const isTransient = isTransientError(err);

            if (isTransient && data.reference.ignoreMissing) {
                // Transient error but ignoreMissing is true - log and continue without reference
                this.logger.warn({
                    msg: 'Failed to fetch referenced message due to transient error, continuing without reference',
                    messageId: data.reference.message,
                    err,
                    statusCode: err.statusCode || (err.oauthRequest && err.oauthRequest.status)
                });
                referencedMessage = null;
            } else if (!isTransient && err.statusCode === 404) {
                // Permanent 404 error - the check below respects ignoreMissing
                referencedMessage = null;
            } else {
                // Either transient error with ignoreMissing=false, or other permanent error
                throw err;
            }
        }

        if (!referencedMessage && !data.reference.ignoreMissing) {
            let error = new Error('Referenced message was not found');
            error.code = 'ReferenceNotFound';
            error.statusCode = 404;
            throw error;
        }

        return referencedMessage;
    }

    /**
     * Resolves the message a reply or forward refers to and applies it to the new message: threading
     * headers, subject, quoted content, recipients and the attachments to carry over. Shared by
     * prepareRawMessage() (upload) and queueMessageEntry() (delivery), which differ only in the options.
     * @param {Object} data - Message data with `reference.message` set, updated in place
     * @param {Object} inlineOptions - { locale, tz } for the quoted content
     * @param {Object} connectionOptions - Connection options
     * @param {Object} [opts]
     * @param {boolean} [opts.checkConnection] - Check the IMAP connection before fetching
     * @param {boolean} [opts.trackUpdate] - Set `reference.update` when the referenced message lacks the flag the delivery sets
     * @param {boolean} [opts.copyThreadId] - Copy the referenced thread id to `reference.threadId` unless the caller set one
     * @returns {Object|null} The referenced message
     */
    async resolveReference(data, inlineOptions, connectionOptions, opts) {
        opts = opts || {};

        if (opts.checkConnection) {
            this.checkIMAPConnection(connectionOptions);
        }

        let referencedMessage = await this.fetchReferencedMessage(data, connectionOptions);
        if (!referencedMessage) {
            return referencedMessage;
        }

        // Verify Message-ID if specified
        if (data.reference.messageId && data.reference.messageId !== referencedMessage.messageId) {
            let err = new Error('The referenced message was found, but its Message-ID does not match the expected value');
            err.code = 'MessageNotFound';
            err.statusCode = 404;
            throw err;
        }

        applyReferenceHeaders(data, referencedMessage);

        // Check if we need to update flags on referenced message
        if (opts.trackUpdate && needsReferenceFlagUpdate(data.reference.action, referencedMessage.flags)) {
            data.reference.update = true;
        }

        // Preserve thread ID, but let a caller-supplied threadId win
        if (opts.copyThreadId && !data.reference.threadId && referencedMessage.threadId) {
            data.reference.threadId = referencedMessage.threadId;
        }

        // Generate subject with appropriate prefix
        if (!data.subject && referencedMessage.subject) {
            data.subject = referenceSubject(data.reference.action, referencedMessage.subject);
        }

        // Process inline content for replies/forwards
        let cidAttachments = data.reference.inline ? this.applyInlineReference(data, referencedMessage, inlineOptions) : [];

        // Set the recipients of a reply or reply-all
        applyReferenceRecipients(data, referencedMessage);

        // Download and attach referenced attachments
        let attachmentsToDownload = selectReferenceAttachments(data.reference, referencedMessage, cidAttachments);
        if (attachmentsToDownload) {
            await this.attachReferencedAttachments(data, attachmentsToDownload, connectionOptions);
        }

        return referencedMessage;
    }

    /**
     * Quotes the referenced message in the html and text content of a reply or forward
     * @param {Object} data - Message data, updated in place
     * @param {Object} referencedMessage - The message being quoted, fetched with its text
     * @param {Object} inlineOptions - { locale, tz }
     * @returns {Object[]} Attachments of the referenced message that the quoted html shows inline
     */
    applyInlineReference(data, referencedMessage, inlineOptions) {
        let cidAttachments = [];

        let inlineMessageData = {
            text: referencedMessage.text && referencedMessage.text.plain,
            html: referencedMessage.text && referencedMessage.text.html
        };

        for (let key of ['from', 'to', 'cc', 'bcc', 'date', 'subject']) {
            inlineMessageData[key] = referencedMessage[key];
        }

        // The caller's own content, before the quote is added to either part
        let ownText = typeof data.text === 'string' ? data.text : '';
        let ownHtml = (data.html || '').toString();

        // The original goes into the html part when it has html of its own, or when the caller writes
        // html: an original with a text part alone is quoted there from its text, as it is in the text
        // part. A message sent as text alone stays text alone.
        if (inlineMessageData.html || (inlineMessageData.text && ownHtml.trim())) {
            // Find inline attachments referenced in HTML
            if (inlineMessageData.html) {
                cidAttachments = findReferencedCidAttachments(inlineMessageData.html, referencedMessage.attachments);
            }

            try {
                let html = data.html;
                if (!(html || '').toString().trim() && data.text) {
                    html = textToHtml(data.text); // convert text to html
                }

                data.html = inlineHtml(data.reference.action, html, inlineMessageData, inlineOptions);
            } catch (err) {
                this.logger.error({ msg: 'Failed to generate inline HTML content', err });
            }
        }

        // The quote goes into the text part whatever the caller wrote. Without text of its own the
        // part is built from the caller's html, or carries the quote alone (a forward is often sent
        // with no note): quoting only a non-empty text left such a message with no text part, or,
        // on the draft upload path, a text part missing the note its html carried.
        if (!ownText.trim() && ownHtml.trim()) {
            ownText = htmlToText(ownHtml, this.logger);
        }

        try {
            data.text = inlineText(data.reference.action, ownText, inlineMessageData, inlineOptions);
        } catch (err) {
            this.logger.error({ msg: 'Failed to generate inline text content', err });
        }

        return cidAttachments;
    }

    /**
     * Loads one attachment a message carries over by reference. All of them together may hold
     * MAX_REFERENCED_CONTENT_SIZE bytes: the request names them in a few characters each. A download over
     * IMAP stops at the limit; an API answers with the whole file, which is checked afterwards
     * @param {Object} data - Message data, for what it already holds
     * @param {string} attachmentId
     * @param {string|null} cachedContent - The content as base64, when it was fetched already
     * @param {Object} connectionOptions
     * @returns {Promise<Buffer|undefined>}
     */
    async loadReferencedContent(data, attachmentId, cachedContent, connectionOptions) {
        const used = (data.attachments || []).reduce((sum, entry) => sum + (Buffer.isBuffer(entry.content) ? entry.content.length : 0), 0);
        const left = Math.max(MAX_REFERENCED_CONTENT_SIZE - used, 0);
        const options = { chunkSize: Math.max(DOWNLOAD_CHUNK_SIZE, 2 * 1024 * 1024), contentOnly: true, maxBytes: left + 1 };
        const content = cachedContent ? Buffer.from(cachedContent, 'base64') : await this.getAttachmentContent(attachmentId, options, connectionOptions);
        if (content && content.length > left) {
            throw statusError('The referenced attachments are too large', 'ReferencedContentTooLarge', 400);
        }
        return content;
    }

    /**
     * Adds attachments of the referenced message to the new message, from the cached content when
     * the fetch carried it and downloaded otherwise. One that downloads empty is skipped
     * @param {Object} data - Message data, updated in place
     * @param {Object[]} attachments - Attachment entries of the referenced message
     * @param {Object} connectionOptions - Connection options
     */
    async attachReferencedAttachments(data, attachments, connectionOptions) {
        this.checkIMAPConnection(connectionOptions);

        this.logger.debug({
            msg: 'Fetching attachments from the referenced email',
            attachments: attachments.map(a => ({ id: a.id, hasContent: !!a.content }))
        });

        // fetch and add attachments to the message
        if (!data.attachments) {
            data.attachments = [];
        }
        for (let attachment of attachments) {
            if (attachment.content) {
                this.logger.trace({ msg: 'Using cached email content', attachment: attachment.id });
            }
            let content = await this.loadReferencedContent(data, attachment.id, attachment.content, connectionOptions);
            if (!content) {
                // skip missing?
                continue;
            }
            data.attachments.push({
                filename: attachment.filename,
                content,
                contentType: attachment.contentType,
                contentDisposition: attachment.inline ? 'inline' : 'attachment',
                cid: attachment.contentId || null
            });
        }
    }

    /**
     * Downloads the content of every attachment the request refers to by attachment id
     * @param {Object} data - Message data, its attachments updated in place
     * @param {Object} connectionOptions - Connection options
     * @throws {Error} ReferenceNotFound (404) when a referenced attachment is gone
     */
    async resolveAttachmentReferences(data, connectionOptions) {
        for (let attachment of data.attachments || []) {
            if (attachment.reference && !attachment.content) {
                this.checkIMAPConnection(connectionOptions);

                let content = await this.loadReferencedContent(data, attachment.reference, null, connectionOptions);

                if (!content) {
                    let error = new Error('Referenced attachment was not found');
                    error.code = 'ReferenceNotFound';
                    error.statusCode = 404;
                    throw error;
                }

                attachment.content = content;
            }
        }
    }

    /**
     * Prepares raw email message for sending/storing
     * Handles references, inline content, and attachments
     * @param {Object} data - Message data
     * @param {Object} options - Processing options
     * @param {Object} connectionOptions - Connection options
     * @returns {Object} Raw message and metadata
     */
    async prepareRawMessage(data, options, connectionOptions) {
        options = options || {};

        // Configure message defaults
        data.disableFileAccess = true;
        data.disableUrlAccess = true;
        data.boundaryPrefix = MIME_BOUNDARY_PREFIX;
        data.baseBoundary = genBaseBoundary();

        // convert data uri images to attachments
        convertDataUrisToAttachments(data);

        let accountData = await this.accountObject.loadAccountData();

        // Check if send-only account is trying to use reference.action
        await this.assertReferenceAllowed(data, accountData);

        // Set default from address for reference actions
        if (!data.from && data.reference?.action) {
            data.from = {
                name: accountData.name,
                address: accountData.email
            };
        }

        // Configure locale and timezone for inline content
        let inlineOptions = await this.resolveInlineOptions(data, accountData);

        let referencedMessage;

        // Resolve reference and update reference/in-reply-to headers
        if (data.reference && data.reference.message) {
            referencedMessage = await this.resolveReference(data, inlineOptions, connectionOptions);
        }

        // resolve referenced attachments
        await this.resolveAttachmentReferences(data, connectionOptions);

        // Final message configuration
        finalizeComposeOptions(data);

        // Generate raw MIME message
        let { raw, emailObject, messageId } = await getRawEmail(data, null, options);

        return { raw, emailObject, messageId, referencedMessage };
    }

    /**
     * Processes a single message for queuing
     * Handles templates, references, tracking, and scheduling
     * @param {Object} data - Message data
     * @param {Object} meta - Metadata
     * @param {Object} licenseInfo - License information
     * @param {Object} connectionOptions - Connection options
     * @param {Object} [renderBudget] - The time budget shared by the entries of a mail merge
     * @returns {Object} Queue result
     */
    async queueMessageEntry(data, meta, licenseInfo, connectionOptions, renderBudget = createRenderBudget(1)) {
        let accountData = await this.accountObject.loadAccountData();

        // Configure message defaults
        data.disableFileAccess = true;
        data.disableUrlAccess = true;
        data.boundaryPrefix = MIME_BOUNDARY_PREFIX;
        data.baseBoundary = genBaseBoundary();

        let baseUrl = data.baseUrl || (await settings.get('serviceUrl')) || null;

        let context = buildTemplateContext(data, accountData, baseUrl);

        // Set default from address
        if (!data.from) {
            data.from = {
                name: accountData.name,
                address: accountData.email,
                _default: true
            };
        }

        // The steps below update data in place, in this order: the list headers set the
        // Message-ID the unsubscribe URL signs and the recipient the templates render, and the
        // text part is derived from the rendered html
        let skipped = await this.applyListHeaders(data, accountData, baseUrl, context);
        if (skipped) {
            return skipped;
        }

        this.renderTemplateFields(data, context, renderBudget);

        // Configure locale and timezone for inline content
        let inlineOptions = await this.resolveInlineOptions(data, accountData);

        // Generate plain text from HTML if needed
        if (data.html && !data.text) {
            data.text = htmlToText(data.html, this.logger);
        }

        let referencedMessage;

        // Resolve reference and update reference/in-reply-to headers
        if (data.reference && data.reference.message) {
            referencedMessage = await this.resolveReference(data, inlineOptions, connectionOptions, {
                checkConnection: true,
                trackUpdate: true,
                copyThreadId: true
            });
        }

        // resolve referenced attachments by ID
        await this.resolveAttachmentReferences(data, connectionOptions);

        // Generate raw MIME message
        let { raw, hasBcc, envelope, subject, messageId, sendAt, deliveryAttempts, trackClicks, trackOpens, trackingEnabled, gateway } = await getRawEmail(
            data,
            licenseInfo,
            { forDelivery: true }
        );

        // Handle dry run mode
        if (data.dryRun) {
            let response = {
                response: 'Dry run',
                messageId
            };

            let referenceResponse = buildReferenceResponse(data.reference, referencedMessage);
            if (referenceResponse) {
                response.reference = referenceResponse;
            }

            response.preview = raw.toString('base64');

            return response;
        }

        // Checked once a reply has its recipients from the referenced message and a raw message has
        // been parsed for its own. Queued, it could only fail
        if (!envelope.to?.length) {
            throw statusError('Message has no recipients', 'NoRecipients', 400);
        }

        // Load gateway configuration if specified
        let gatewayData;
        if (gateway) {
            let gatewayObject = new Gateway({ gateway, redis: this.redis, secret: this.secret });
            // never fall through to the account's own SMTP server when a gateway was requested:
            // a missing gateway throws GatewayNotFound (404)
            gatewayData = await gatewayObject.loadGatewayData();
        }

        // Verify SMTP capability
        if (!accountData.smtp && !accountData.oauth2 && !gatewayData) {
            // can not make connection
            let err = new Error('SMTP configuration not found');
            err.code = 'SMTPUnavailable';
            err.statusCode = 404;
            throw err;
        }

        raw = await this.applyTracking(raw, accountData, messageId, baseUrl, { trackingEnabled, trackClicks, trackOpens });

        // Store the message in the queue and schedule the submit job
        let response = await this.pushMessageToQueue({ data, meta, raw, hasBcc, envelope, messageId, subject, sendAt, deliveryAttempts, gatewayData });

        let referenceResponse = buildReferenceResponse(data.reference, referencedMessage);
        if (referenceResponse) {
            response.reference = referenceResponse;
        }

        return response;
    }

    /**
     * Adds the List-ID and one-click unsubscribe headers to a message sent to a single list
     * recipient, generating its Message-ID first because the unsubscribe URL signs it. Updates
     * `data.headers`, `data.messageId` and `context.rcpt` in place
     * @param {Object} data - Message data
     * @param {Object} accountData - Account data
     * @param {string|null} baseUrl - Service URL the unsubscribe link points at
     * @param {Object} context - Template context
     * @returns {Object|null} The skipped response when the recipient has unsubscribed from the list
     */
    async applyListHeaders(data, accountData, baseUrl, context) {
        if (!baseUrl || !data.listId || !data.to || data.to.length !== 1 || !data.to[0].address) {
            return null;
        }

        // check if not already blocked
        let blockData;

        try {
            blockData = await this.redis.hget(`${REDIS_PREFIX}lists:unsub:entries:${data.listId}`, data.to[0].address.toLowerCase().trim());
            blockData = JSON.parse(blockData);
        } catch (err) {
            blockData = false;
        }

        // Skip if recipient has unsubscribed
        if (blockData) {
            return {
                responseValue: {
                    skipped: {
                        reason: blockData.reason,
                        listId: data.listId
                    }
                }
            };
        }

        // Generate List headers
        let baseDomain = listBaseDomain(baseUrl);

        const serviceSecret = await getServiceSecret();

        let fromDomain = senderDomain(data.from && data.from.address, baseDomain);

        setHeader(data, 'List-ID', `<${data.listId}.${baseDomain}>`);

        if (!data.messageId) {
            data.messageId = `<${uuid()}@${fromDomain}>`;
        }

        // Create signed unsubscribe URL
        let unsubscribeUrl = buildUnsubscribeUrl(serviceSecret, baseUrl, {
            account: accountData.account,
            list: data.listId,
            recipient: data.to[0].address,
            messageId: data.messageId
        });

        context.rcpt = Object.assign({}, data.to[0], { unsubscribeUrl });

        // Add RFC 8058 compliant unsubscribe headers
        setHeader(data, 'List-Unsubscribe', `<${context.rcpt.unsubscribeUrl}>`);
        setHeader(data, 'List-Unsubscribe-Post', 'List-Unsubscribe=One-Click');

        return null;
    }

    /**
     * Renders the template fields of a message that asked for rendering or is a list message,
     * then drops the render options
     * @param {Object} data - Message data, updated in place
     * @param {Object} context - Template context
     */
    renderTemplateFields(data, context, budget) {
        if (data.render || data.listId) {
            for (let key of ['subject', 'html', 'text', 'previewText']) {
                data[key] = this.render(data[key], context, key, data.render && data.render.format, budget);
            }
        }

        delete data.render;
    }

    /**
     * Adds open and click tracking to a queued message. What the message itself does not decide
     * comes from one read of the instance settings
     * @param {Buffer} raw - Raw RFC822 message
     * @param {Object} accountData - Account data
     * @param {string} messageId - Message-ID header value
     * @param {string|null} baseUrl - Service URL the trackers point at
     * @param {Object} messageTracking - trackingEnabled, trackClicks and trackOpens of the message
     * @returns {Buffer} The message, with trackers when any apply
     */
    async applyTracking(raw, accountData, messageId, baseUrl, messageTracking) {
        const { trackClicks, trackOpens } = resolveTracking(
            messageTracking,
            needsTrackingSettings(messageTracking) ? await settings.getMulti(...TRACKING_SETTINGS) : undefined
        );

        // Add tracking pixels and link tracking
        if (raw && (trackClicks || trackOpens) && baseUrl) {
            raw = await addTrackers(raw, accountData.account, messageId, baseUrl, {
                trackClicks,
                trackOpens
            });
        }

        return raw;
    }

    /**
     * Stores an outbound message in the delivery queue and schedules the submit job
     * @param {Object} params
     * @param {Object} params.data - Message data (copy, sentMailPath, feedbackKey, dsn, proxy, localAddress, reference)
     * @param {Object} params.meta - Metadata for the queue job
     * @param {Buffer} params.raw - Raw RFC822 message
     * @param {boolean} params.hasBcc - Whether the raw message carries a Bcc header
     * @param {Object} params.envelope - SMTP envelope
     * @param {string} params.messageId - Message-ID header value
     * @param {string} params.subject - Message subject for queue listings
     * @param {Date} [params.sendAt] - Scheduled send time
     * @param {number} [params.deliveryAttempts] - Delivery attempt count override
     * @param {Object} [params.gatewayData] - Loaded gateway data
     * @param {Object} [params.draft] - Draft reference if the queued message is a stored draft
     * @returns {Object} Base queue response
     */
    async pushMessageToQueue({ data, meta, raw, hasBcc, envelope, messageId, subject, sendAt, deliveryAttempts, gatewayData, draft }) {
        let now = new Date();

        //queue for later

        // Use timestamp in the ID to make sure that jobs are ordered by send time
        let timeBuf = Buffer.allocUnsafe(8);

        timeBuf.writeBigInt64BE(BigInt((sendAt && sendAt.getTime()) || Date.now()), 0);

        let queueId = Buffer.concat([timeBuf.subarray(2), crypto.randomBytes(4)])
            .toString('hex')
            .substring(1); // first char is always 0

        // Serialize message data for storage
        let msgEntry = msgpack.encode({
            queueId,
            gateway: gatewayData && gatewayData.gateway,
            hasBcc,
            envelope,
            messageId,
            reference: data.reference || {},
            draft: draft || null,
            sendAt: (sendAt && sendAt.getTime()) || false,
            created: now.getTime(),
            copy: data.copy,
            sentMailPath: data.sentMailPath,
            feedbackKey: data.feedbackKey || null,
            dsn: data.dsn || null,
            proxy: data.proxy || null,
            localAddress: data.localAddress || null,
            // read by the Graph client, which gets this entry and not the job
            useStructuredFormat: !!(meta && meta.useStructuredFormat),
            raw
        });

        // Retention and retry settings, read together
        const [queueSettings, failedRetention] = await Promise.all([settings.getMulti('queueKeep', 'deliveryAttempts'), getFailedJobRetention()]);
        let queueKeep = queueSettings.queueKeep ?? true;
        let defaultDeliveryAttempts = queueSettings.deliveryAttempts;
        if (typeof defaultDeliveryAttempts !== 'number') {
            defaultDeliveryAttempts = DEFAULT_DELIVERY_ATTEMPTS;
        }
        // The setting itself takes any number: refusing one would stop an instance that has it in its
        // prepared settings from starting
        defaultDeliveryAttempts = Math.min(defaultDeliveryAttempts, MAX_DELIVERY_ATTEMPTS);

        // Prepare job data for queue
        let jobData = Object.assign({}, meta || {}, {
            account: this.account,
            queueId,
            gateway: (gatewayData && gatewayData.gateway) || null,
            messageId,
            envelope,
            subject,
            proxy: data.proxy,
            localAddress: data.localAddress,
            created: now.getTime()
        });

        // Configure queue job options
        let queueName = 'queued';
        let jobOpts = {
            jobId: queueId,
            ...buildRetentionPolicy(queueKeep, failedRetention),
            attempts: typeof deliveryAttempts === 'number' ? deliveryAttempts : defaultDeliveryAttempts,
            backoff: {
                type: 'exponential',
                delay: 5000,
                jitter: 0.2 // 20% randomization to prevent thundering herd
            }
        };

        // Schedule delayed sending
        if (sendAt && sendAt > now) {
            queueName = 'delayed';
            jobOpts.delay = sendAt.getTime() - now.getTime();
        }

        // The content and the job that points to it, written together, see outbox.enqueue()
        const job = await outbox.enqueue({
            redis: this.redis,
            queue: this.submitQueue,
            account: this.account,
            queueId,
            content: msgEntry,
            name: queueName,
            data: jobData,
            opts: jobOpts,
            logger: this.logger
        });

        try {
            await job.updateProgress({
                status: 'queued'
            });
        } catch (err) {
            // ignore
        }

        this.logger.info({ msg: 'Message queued for delivery', envelope, messageId, sendAt: (sendAt || now).toISOString(), queueId, job: job.id });

        return {
            response: 'Queued for delivery',
            messageId,
            sendAt: (sendAt || now).toISOString(),
            queueId
        };
    }

    /**
     * Queues an existing draft message for delivery. The draft is resolved through the
     * backend-specific resolveDraftForSubmit(), its raw content is stored in the queue entry
     * (used by the SMTP and gateway delivery paths), and a draft reference travels along so
     * the delivery step can use the provider's native draft-send call and clean up the draft.
     * @param {Object} data - Submit options ({ envelope, sendAt, ... })
     * @param {Object} meta - Metadata carrying the draft marker ({ draft: { message } })
     * @param {Object} accountData - Already loaded account data
     * @param {Object} connectionOptions - Connection options
     * @returns {Object} Queue response
     */
    async queueDraftEntry(data, meta, accountData, connectionOptions) {
        let licenseInfo = await this.call({ cmd: 'license' });

        let { raw: draftRaw, draft, threadId } = await this.resolveDraftForSubmit(meta.draft.message, connectionOptions);

        if (threadId) {
            // Keep the sent copy in the draft's thread (Gmail API accounts)
            data.reference = { threadId };
        }

        // Run the draft through the same raw-message normalization as raw API submissions:
        // consumes X-EE control headers, applies the envelope override, backfills Message-ID
        // and Date, detects Bcc and derives the SMTP envelope from the headers
        let { raw, hasBcc, envelope, subject, messageId, sendAt, deliveryAttempts, gateway } = await getRawEmail(
            {
                raw: draftRaw,
                envelope: data.envelope,
                sendAt: data.sendAt,
                deliveryAttempts: data.deliveryAttempts,
                gateway: data.gateway
            },
            licenseInfo,
            { forDelivery: true }
        );

        if (!envelope.to || !envelope.to.length) {
            let err = new Error('Draft message has no recipients');
            err.code = 'DraftHasNoRecipients';
            err.statusCode = 400;
            throw err;
        }

        // Load gateway configuration if specified
        let gatewayData;
        if (gateway) {
            let gatewayObject = new Gateway({ gateway, redis: this.redis, secret: this.secret });
            // never fall through to the account's own SMTP server when a gateway was requested:
            // a missing gateway throws GatewayNotFound (404)
            gatewayData = await gatewayObject.loadGatewayData();
        }

        // Verify SMTP capability
        if (!accountData.smtp && !accountData.oauth2 && !gatewayData) {
            // can not make connection
            let err = new Error('SMTP configuration not found');
            err.code = 'SMTPUnavailable';
            err.statusCode = 404;
            throw err;
        }

        return await this.pushMessageToQueue({ data, meta, raw, hasBcc, envelope, messageId, subject, sendAt, deliveryAttempts, gatewayData, draft });
    }

    /**
     * Resolves a stored draft message for sending. Implemented by subclasses.
     * Must verify that the message exists and is a draft, and return its raw content
     * together with the draft reference that is stored in the queue entry. May also
     * report the thread the draft belongs to (Gmail).
     * @param {string} id - API message id of the draft
     * @param {Object} connectionOptions - Connection options
     * @returns {Object} { raw: Buffer, draft: { message [, draftId] }, threadId? }
     */
    async resolveDraftForSubmit() {
        let err = new Error('Draft submission not supported for this account type');
        err.code = 'UnsupportedOperation';
        err.statusCode = 400;
        throw err;
    }

    /**
     * Renders template strings with context data
     * @param {string} template - Template string
     * @param {Object} data - Context data
     * @param {string} key - Template key (subject, text, html, previewText)
     * @param {string} renderFormat - Override format for rendering
     * @returns {string} Rendered template
     */
    render(template, data, key, renderFormat, budget = createRenderBudget(1)) {
        let format;

        // Determine format based on key
        switch (key) {
            case 'subject':
            case 'text': {
                format = 'plain';
                break;
            }

            case 'html': {
                format = renderFormat ? renderFormat : 'html';
                break;
            }

            case 'previewText':
            default: {
                format = 'html';
                break;
            }
        }

        try {
            const rendered = budget.run(() => getTemplate({ format, template })(data));
            if (typeof rendered === 'string' && rendered.length > MAX_RENDERED_LENGTH) {
                throw Object.assign(new Error('The rendered text is too long'), { code: 'TemplateTooLarge' });
            }
            return rendered;
        } catch (err) {
            this.logger.error({ msg: 'Failed to render template', templateKey: key, err });
            let error = new Error(`Failed rendering ${key} template`);
            error.code = err.code || 'SubmitFail';
            error.statusCode = 422;
            throw error;
        }
    }

    /**
     * Detects if a message is an auto-reply based on headers and subject
     * @param {Object} messageData - Message data
     * @returns {boolean} True if message appears to be an auto-reply
     */
    isAutoreply(messageData) {
        // Check subject patterns - these are strong autoreply indicators
        // Note: "Automatic reply:" and "Auto reply:" (with space) are common variants
        // "Out of the Office" is also valid (with "the")
        if (/^(auto(matic)?\s*(reply|response)|Out of(?: the)? Office|OOF:|OOO:)/i.test(messageData.subject)) {
            return true;
        }

        // Weaker subject patterns require inReplyTo as confirmation
        if (/^auto:/i.test(messageData.subject) && messageData.inReplyTo) {
            return true;
        }

        if (!messageData.headers) {
            return false;
        }

        // Check Precedence header
        if (messageData.headers.precedence && messageData.headers.precedence.some(e => /auto[_-]?reply/.test(e))) {
            return true;
        }

        // Check Auto-Submitted header (RFC 3834)
        if (messageData.headers['auto-submitted'] && messageData.headers['auto-submitted'].some(e => /auto[_-]?replied/.test(e))) {
            return true;
        }

        // Check X-Auto-Response-Suppress header (Microsoft Exchange)
        // Values like "All", "OOF", "AutoReply" indicate this is an autoreply
        if (messageData.headers['x-auto-response-suppress'] && messageData.headers['x-auto-response-suppress'].length) {
            return true;
        }

        // Check various vendor-specific headers
        for (let headerKey of ['x-autoresponder', 'x-autorespond', 'x-autoreply']) {
            if (messageData.headers[headerKey] && messageData.headers[headerKey].length) {
                return true;
            }
        }

        return false;
    }

    /**
     * The tail both API clients run on a formatted message: the auto-reply check, then the
     * OTP-Token. The providers differ in the first step and the difference is kept on purpose:
     * Gmail checks every message (the subject alone can mark an auto-reply), MS Graph only a
     * message fetched with its headers
     * @param {Object} message - Formatted message, updated in place
     * @param {boolean} autoReplyNeedsHeaders - Skip the auto-reply check for a message without headers
     */
    finalizeApiMessage(message, autoReplyNeedsHeaders) {
        if ((message.headers || !autoReplyNeedsHeaders) && this.isAutoreply(message)) {
            message.isAutoReply = true;
        }

        const otp = getMessageOtp(message.headers, this.summaryProvider());
        if (otp) {
            message.otp = otp;
        }
    }

    /**
     * Gets message fetch options based on settings
     * @returns {Object} Fetch options for IMAP message retrieval
     */
    // The provider behind this client, for the AI summary's authentication trust rule: the Gmail
    // and Outlook API clients each set their type, and nothing else is reachable through an API
    summaryProvider() {
        return summaryProvider({ isGmail: this.type === 'gmail', isOutlook: this.type === 'outlook' });
    }

    async getMessageFetchOptions() {
        let messageFetchOptions = {};

        const fetchSettings = await settings.getMulti('notifyText', 'notifyTextSize', 'notifyHeaders');

        // Configure text content fetching
        if (fetchSettings.notifyText) {
            messageFetchOptions.textType = '*';

            if (fetchSettings.notifyTextSize) {
                messageFetchOptions.maxBytes = fetchSettings.notifyTextSize;
            }
        }

        // Configure header fetching
        let notifyHeaders = fetchSettings.notifyHeaders || [];
        if (notifyHeaders.length) {
            messageFetchOptions.headers = notifyHeaders.includes('*') ? true : notifyHeaders.length ? notifyHeaders : false;
        }

        // Also request the headers this path needs for its own processing, and the summary's
        // while summaries are on. Skipped when the setting already asks for every header
        if (messageFetchOptions.headers !== true) {
            const summaryHeaders = (await llmPreProcess.getPreProcessHandler()) ? summaryFetchHeaders(this.summaryProvider()) : [];
            const otpHeaders = notifyHeadersIncludeOtp(notifyHeaders) ? OTP_FETCH_HEADERS : [];
            messageFetchOptions.fetchHeaders = notificationHeaderFields(messageFetchOptions.headers, summaryHeaders.concat(otpHeaders));
        }

        return messageFetchOptions;
    }

    /**
     * Embeds the images the web-safe copy of a new message (made by renderNotifyBodies())
     * references by Content-ID. An attachment notifyAttachments already loaded is embedded as is;
     * anything downloaded here is capped at the inline image size
     * @param {Object} messageData - The new message, changed in place
     */
    async buildWebSafeHtml(messageData) {
        if (messageData.text.html && messageData.attachments) {
            let attachmentList = new Map();
            let cidReferences = collectCidReferences(messageData.text.html);

            for (let attachment of messageData.attachments) {
                let contentId = attachment.contentId && attachment.contentId.replace(/^<|>$/g, '');
                if (!contentId || !cidReferences.has(contentId)) {
                    continue;
                }

                if (!attachment.content && !(attachment.encodedSize && attachment.encodedSize > MAX_INLINE_ATTACHMENT_SIZE)) {
                    try {
                        attachment.content = (await this.getAttachment(attachment.id))?.data?.toString('base64');
                    } catch (err) {
                        this.logger.error({ msg: 'Failed to load attachment content', attachment, err });
                    }
                }

                attachmentList.set(contentId, {
                    attachment,
                    content: attachment.content || null
                });
            }

            embedInlineImages(messageData.text, attachmentList);
        }

        markWebSafe(messageData.text);
    }

    /**
     * Main processor for new messages
     * Handles bounce detection, complaint processing, attachments,
     * calendar events, and AI-powered features
     * @param {Object} messageData - Message data
     * @param {Object} options - Processing options
     */
    async processNew(messageData, options) {
        let requestedHeaders = options.headers;

        const { bounceNotifyInfo, complaintNotifyInfo } = await runArrivalChecks(messageData, {
            detector: this,
            loadComplaintPart: async attachment => setHiddenContent(attachment, (await this.getAttachment(attachment.id))?.data?.toString()),
            fetchSource: () => this.getRawMessage(messageData.id),
            call: this.call,
            logger: this.logger
        });

        // The settings the rest of this pass reads, in one round trip instead of one each
        const newMessageSettings = await settings.getMulti(...NEW_MESSAGE_SETTINGS);
        const { notifyAttachments, notifyAttachmentSize, notifyCalendarEvents } = newMessageSettings;

        const loadAttachment = async attachment => {
            try {
                attachment.content = (await this.getAttachment(attachment.id))?.data?.toString('base64');
            } catch (err) {
                this.logger.error({ msg: 'Failed to load attachment content', attachment, err });
            }
        };

        // Download attachment content if configured
        if (notifyAttachments) {
            await loadNotifyAttachments(messageData.attachments, notifyAttachmentSize, loadAttachment, API_ATTACHMENT_CONCURRENCY);
        }

        // Fetch and process calendar events if needed
        if (notifyCalendarEvents) {
            const calendarEvents = await collectCalendarEvents(messageData.attachments, loadAttachment, this.logger);
            if (calendarEvents) {
                messageData.calendarEvents = calendarEvents;
            }
        }

        await runLlmSummary(messageData, this.account, () => ({
            call: this.call,
            redis: this.redis,
            account: this.account,
            provider: this.summaryProvider(),
            logger: this.logger
        }));

        if (await renderNotifyBodies(messageData, newMessageSettings)) {
            await this.buildWebSafeHtml(messageData);
        }

        // Narrow the headers to what the caller asked for. This runs last: the checks and the AI
        // summary above read headers fetched for them (see notificationHeaderFields()) that the
        // published payload may not carry
        if (options.headers) {
            narrowHeaders(messageData, requestedHeaders);
        }

        let path = messageData.path || this.path;
        let specialUse = messageData.path ? messageData.messageSpecialUse : this.listingEntry.specialUse;

        if (messageData.path) {
            // unset path from the message level
            messageData.path = undefined;
        }

        await notifyNewMessage(this.notify.bind(this), { path, specialUse }, messageData, { bounceNotifyInfo, complaintNotifyInfo });
    }

    /**
     * Checks if a newly arrived message might be an abuse complaint: one in the Inbox that looks
     * like one
     * @param {Object} messageData - Message data
     * @returns {boolean} True if message might be a complaint
     */
    mightBeAComplaint(messageData) {
        if (messageData.messageSpecialUse !== '\\Inbox') {
            return false;
        }

        return this.looksLikeAComplaint(messageData);
    }

    /**
     * Checks if a message looks like an abuse complaint from its attachment types, sender and
     * subject, without regard to the folder: an ARF feedback report, or one of the shapes the
     * feedback loops that send no report part use
     * @param {Object} messageData - Message data
     * @returns {boolean} True if the message has the shape of a complaint
     */
    looksLikeAComplaint(messageData) {
        let hasEmbeddedMessage = false;
        for (let attachment of messageData.attachments || []) {
            // Direct ARF indicator
            if (attachment.contentType === FEEDBACK_REPORT_TYPE) {
                return true;
            }

            if (ORIGINAL_MESSAGE_TYPES.includes(attachment.contentType)) {
                hasEmbeddedMessage = true;
            }
        }

        let fromAddress = (messageData.from && messageData.from.address) || '';

        // Hotmail/Microsoft complaint pattern (may not have parsed attachments)
        if (fromAddress === 'staff@hotmail.com' && /complaint/i.test(messageData.subject)) {
            return true;
        }

        // Generic feedback loop sender patterns
        if (
            /^(feedbackloop|fbl|complaints|abuse)@/i.test(fromAddress) &&
            (hasEmbeddedMessage || /abuse|complaint|feedback|report/i.test(messageData.subject))
        ) {
            return true;
        }

        // ARF-style subject patterns with embedded message
        if (hasEmbeddedMessage && /abuse report|feedback report|spam report/i.test(messageData.subject)) {
            return true;
        }

        return false;
    }

    /**
     * Checks if a newly arrived message is a delivery status notification: one in the Inbox that
     * looks like one
     * @param {Object} messageData - Message data
     * @returns {boolean} True if message is a DSN
     */
    mightBeDSNResponse(messageData) {
        if (messageData.messageSpecialUse !== '\\Inbox') {
            return false;
        }

        return this.looksLikeDSNResponse(messageData);
    }

    /**
     * Checks if a message is a delivery status notification from its Content-Type header, without
     * regard to the folder: a multipart/report of type delivery-status
     * @param {Object} messageData - Message data
     * @returns {boolean} True if the message is a DSN
     */
    looksLikeDSNResponse(messageData) {
        if (messageData.headers && messageData.headers['content-type'] && messageData.headers['content-type'].length) {
            let parsedContentType = libmime.parseHeaderValue(messageData.headers['content-type'].at(-1));
            if (
                parsedContentType &&
                parsedContentType.value &&
                parsedContentType.value.toLowerCase().trim() === 'multipart/report' &&
                // parameter values are case-insensitive for this one (RFC 6522)
                String(parsedContentType.params['report-type'] || '')
                    .toLowerCase()
                    .trim() === 'delivery-status'
            ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Checks if a newly arrived message might be a bounce: one in the Inbox or Junk folder that
     * was not already read as a delivery report, and that looks like a bounce
     * @param {Object} messageData - Message data
     * @returns {boolean} True if message might be a bounce
     */
    mightBeABounce(messageData) {
        if (!['\\Inbox', '\\Junk'].includes(messageData.messageSpecialUse)) {
            return false;
        }

        if (messageData.deliveryReport) {
            // already processed
            return false;
        }

        return this.looksLikeABounce(messageData);
    }

    /**
     * Checks if a message looks like a bounce from its sender, subject and attachment types,
     * without regard to the folder
     * @param {Object} messageData - Message data
     * @returns {boolean} True if the message has the shape of a bounce
     */
    looksLikeABounce(messageData) {
        let name = (messageData.from && messageData.from.name) || '';
        let address = (messageData.from && messageData.from.address) || '';

        // Common bounce sender names
        if (/Mail Delivery System|Mail Delivery Subsystem|Internet Mail Delivery|Mailer[- ]?Daemon|NDR Administrator/i.test(name)) {
            return true;
        }

        // Common bounce addresses (including mailer-daemon without @)
        // Note: Some MTAs use "mailerdaemon" without hyphen (e.g., ZoneMTA)
        if (/mailer-?daemon@|postmaster@|^mailer-?daemon$/i.test(address)) {
            return true;
        }

        // Exchange-style bounce
        if (/^Undeliverable:/.test(messageData.subject) && messageData.headers?.['auto-submitted']) {
            return true;
        }

        // Check for delivery-status attachment with undeliverable subject
        let hasDeliveryStatus = false;
        let hasOriginalMessage = false;
        for (let attachment of messageData.attachments || []) {
            if (attachment.contentType === 'message/delivery-status') {
                hasDeliveryStatus = true;
            }
            if (attachment.contentType === 'message/rfc822') {
                hasOriginalMessage = true;
            }
        }

        if (hasDeliveryStatus && /Undeliver(able|ed)/i.test(messageData.subject)) {
            return true;
        }

        // Has delivery-status attachment (strong indicator)
        if (hasDeliveryStatus) {
            return true;
        }

        // Has original message attachment with bounce-like subject
        if (hasOriginalMessage && /Undeliver|Failed|Returned|Failure|Error/i.test(messageData.subject)) {
            return true;
        }

        // Additional subject patterns for various bounce formats
        // Includes Japanese carrier patterns and generic NDR subjects
        if (
            /^Undeliverable\s+Message$|Mail delivery failed|Delivery Status Notification|Returned mail|Failure Notice|error sending your mail/i.test(
                messageData.subject
            )
        ) {
            return true;
        }

        return false;
    }

    /**
     * Submits a message for SMTP delivery
     * Handles authentication, connection pooling, and error tracking
     * @param {Object} data - Message data with raw content and metadata
     * @returns {Object} Delivery result with response and messageId
     */
    async submitMessage(data) {
        const accountData = await this.accountObject.loadAccountData();

        // Verify SMTP capability
        if (!accountData.smtp && !accountData.oauth2 && !data.gateway) {
            const err = new Error('SMTP configuration not found');
            err.code = 'SMTPUnavailable';
            err.statusCode = 404;
            throw err;
        }

        const jobData = data.job;

        // Verify job still exists
        const submitJobEntry = await this.submitQueue.getJob(jobData.id);
        if (!submitJobEntry) {
            this.logger.error({ msg: 'Submit job was not found', job: jobData.id });
            return false;
        }

        let smtpContext;
        try {
            smtpContext = await this.buildSmtpContext(accountData, data);
        } catch (err) {
            // A token that could not be renewed or an authentication server that did not answer is a
            // failed delivery attempt like any other. There are no connection settings to name yet
            await this.handleSubmitError(err, { smtpSettings: {}, networkRouting: null, data, jobData, queueId: data.queueId, envelope: data.envelope });
            throw err;
        }

        const info = await this.sendOnce(submitJobEntry, data, smtpContext);

        // The server has accepted the message, so nothing from here on may throw: a failure is a
        // bookkeeping failure, and rethrowing it would make the submit worker deliver it again.
        // Every step below catches its own errors
        await this.recordSubmitSuccess(info, submitJobEntry, data, smtpContext);

        await this.runPostSendActions(data, accountData, smtpContext);

        return { response: info.response, messageId: info.messageId };
    }

    /**
     * Resolves the SMTP settings a submission is sent with: the gateway, the connection, the
     * authentication and the network route
     * @param {Object} accountData - Account data
     * @param {Object} data - Submission data
     * @returns {Object} smtpSettings, networkRouting, gatewayData and gatewayObject
     */
    async buildSmtpContext(accountData, data) {
        // Build SMTP configuration using SmtpConfigBuilder
        const smtpConfigBuilder = new SmtpConfigBuilder({
            redis: this.redis,
            secret: this.secret,
            logger: this.logger,
            account: this.account
        });

        // Load gateway if specified
        const { gatewayData, gatewayObject } = await smtpConfigBuilder.loadGateway(data.gateway, data.messageId);

        // Build connection configuration
        const smtpConnectionConfig = await smtpConfigBuilder.buildConnectionConfig({
            gatewayData,
            accountData,
            loadOAuth2Credentials: this.loadOAuth2AccountCredentials.bind(this),
            context: this
        });

        // Resolve auth server credentials if configured
        const smtpAuth = await smtpConfigBuilder.resolveAuthServer(smtpConnectionConfig);

        // Build complete SMTP settings
        const smtpSettings = await smtpConfigBuilder.buildSmtpSettings({
            smtpConnectionConfig,
            smtpAuth,
            accountData,
            data
        });

        // Build network routing info for notifications
        const networkRouting = NetworkRoutingBuilder.build(smtpSettings, data);

        return { smtpSettings, networkRouting, gatewayData, gatewayObject };
    }

    /**
     * Sends a submission once through the pooled transport, within the deadline. A failed send is
     * recorded (status, feedback key, delivery error webhook) and rethrown, and a send that ran
     * into the deadline penalises the account
     * @param {Object} submitJobEntry - The BullMQ job of the submission
     * @param {Object} data - Submission data
     * @param {Object} smtpContext - What buildSmtpContext() resolved
     * @returns {Object} sendMail() info
     */
    async sendOnce(submitJobEntry, data, smtpContext) {
        const { smtpSettings, networkRouting, gatewayData, gatewayObject } = smtpContext;
        const { raw, hasBcc, envelope, messageId, queueId, job: jobData } = data;

        try {
            // Update job progress
            try {
                await submitJobEntry.updateProgress({ status: 'smtp-starting' });
            } catch (err) {
                // ignore
            }

            // Send the message, through the pooled transport for these settings, within the deadline
            return await sendWithDeadline(smtpSettings, {
                envelope,
                messageId,
                raw: !hasBcc ? raw : await removeBcc(raw),
                dsn: data.dsn || null
            });
        } catch (err) {
            if (err.deadlineExceeded) {
                // The account's next messages wait instead of each holding the queue as long
                await setPenalty(this.redis, submitPenaltyKey(this.account), SUBMIT_PENALTY_MS);
            }
            await this.handleSubmitError(err, {
                smtpSettings,
                networkRouting,
                gatewayData,
                gatewayObject,
                data,
                jobData,
                queueId,
                envelope
            });
            throw err;
        }
    }

    /**
     * Records a send the server accepted: the EHLO response, the job progress, the messageSent
     * webhook and the account's SMTP status. Each step catches its own errors, because the
     * message is already delivered
     * @param {Object} info - sendMail() info, its messageId replaced by the provider's own when it reported one
     * @param {Object} submitJobEntry - The BullMQ job of the submission
     * @param {Object} data - Submission data
     * @param {Object} smtpContext - What buildSmtpContext() resolved
     */
    async recordSubmitSuccess(info, submitJobEntry, data, smtpContext) {
        const { networkRouting } = smtpContext;
        const { envelope, messageId, queueId } = data;

        // Store EHLO response for debugging
        if (info.ehlo) {
            try {
                await this.redis.hSetExists(this.getAccountKey(), 'smtpServerEhlo', JSON.stringify(info.ehlo));
            } catch (err) {
                this.logger.error({ msg: 'Failed to store the SMTP server EHLO response', queueId, messageId, err });
            }
        }

        // Handle provider-specific message ID extraction
        const originalMessageId = ProviderMessageIdHandler.processResponse(info);

        // Update job progress
        try {
            await submitJobEntry.updateProgress({
                status: 'smtp-completed',
                response: info.response,
                messageId: info.messageId,
                originalMessageId
            });
        } catch (err) {
            // ignore
        }

        // Send success notification
        try {
            await this.notify(
                false,
                EMAIL_SENT_NOTIFY,
                NotificationBuilder.buildSuccessPayload({ info, originalMessageId, queueId, envelope, networkRouting })
            );
        } catch (err) {
            this.logger.error({ msg: 'Failed to queue the messageSent notification', queueId, messageId, err });
        }

        // Clear cached SMTP error
        try {
            await this.redis.hSetExists(this.getAccountKey(), 'smtpStatus', JSON.stringify({ created: Date.now(), status: 'ok', response: info.response }));
        } catch (err) {
            // ignore
        }
    }

    /**
     * The actions after a delivered submission: the Sent Mail copy, the draft cleanup, the flags
     * of the referenced message, the feedback key and the gateway stats. Each one catches its own
     * errors, because the message is already delivered
     * @param {Object} data - Submission data
     * @param {Object} accountData - Account data
     * @param {Object} smtpContext - What buildSmtpContext() resolved
     */
    async runPostSendActions(data, accountData, smtpContext) {
        const { gatewayData, gatewayObject } = smtpContext;
        const { raw, messageId, queueId, reference } = data;

        // Handle sent mail copy to folder
        const copyDeciderInputs = {
            accountData,
            data,
            isGmail: this.isGmail,
            isOutlook: this.isOutlook,
            gatewayData
        };
        const shouldCopy = SentMailCopyDecider.shouldCopy(copyDeciderInputs);

        const connectionOptions = { allowSecondary: true };

        const sentCopySucceeded = shouldCopy ? await this.uploadToSentFolder(raw, data, queueId, messageId, connectionOptions) : false;

        // Remove the submitted draft. Delete it permanently when a copy of the message
        // exists in the Sent Mail folder - either uploaded above, or filed by the provider
        // itself (Gmail and Outlook store SMTP-sent messages on their own, which is also
        // why the upload is suppressed for them). Otherwise move the draft to Trash so the
        // content is not lost
        if (data.draft) {
            await this.cleanupSubmittedDraft(data.draft, {
                permanent: sentCopySucceeded || SentMailCopyDecider.providerSavesSentCopy(copyDeciderInputs),
                queueId,
                messageId,
                connectionOptions
            });
        }

        // Update reference flags if needed
        if (reference && reference.update) {
            await this.updateReferenceFlags(reference, queueId, messageId, connectionOptions);
        }

        // Update feedback key if provided
        if (data.feedbackKey) {
            try {
                await this.updateFeedbackKey(data.feedbackKey, true);
            } catch (err) {
                this.logger.error({ msg: 'Failed to update the submission feedback key', queueId, messageId, err });
            }
        }

        // Update gateway usage stats
        if (gatewayData) {
            await this.updateGatewayStats(gatewayObject, queueId, messageId, reference);
        }
    }

    /**
     * Puts the primary IMAP connection back into IDLE after a command that took it out, such as
     * an APPEND. Only the primary connection idles, and only while a mailbox is selected. IDLE
     * waits for the connection to be free (whenFree), so it never lands between the commands of
     * a sync or another API call holding the mailbox lock
     * @param {Object} connectionClient - The IMAP client the command ran on
     */
    resumeIdle(connectionClient) {
        if (!this.imapClient || connectionClient !== this.imapClient || !this.imapClient.mailbox || this.imapClient.idling) {
            return;
        }
        // one wait per connection: another upload while it is pending would only add a second
        if (this.idleResumeFor === connectionClient) {
            return;
        }
        this.idleResumeFor = connectionClient;
        connectionClient
            .idle({ whenFree: true })
            .catch(err => {
                // a connection that closed while IDLE waited for it is reconnected by its close handler
                this.logger[err.code === 'NoConnection' ? 'debug' : 'warn']({ msg: 'IDLE error', err });
            })
            .finally(() => {
                if (this.idleResumeFor === connectionClient) {
                    this.idleResumeFor = null;
                }
            });
    }

    /**
     * Uploads sent message to the Sent folder via IMAP
     * @param {Buffer} raw - Raw message content
     * @param {Object} data - Message data
     * @param {string} queueId - Queue ID for logging
     * @param {string} messageId - Message ID for logging
     * @param {Object} connectionOptions - IMAP connection options
     * @returns {boolean} Whether the message was stored in the Sent folder
     */
    async uploadToSentFolder(raw, data, queueId, messageId, connectionOptions) {
        try {
            this.checkIMAPConnection(connectionOptions);

            const sentMailbox =
                data.sentMailPath && typeof data.sentMailPath === 'string' ? { path: data.sentMailPath } : await this.getSpecialUseMailbox('\\Sent');

            if (sentMailbox) {
                if (raw.buffer) {
                    raw = Buffer.from(raw);
                }

                const connectionClient = await this.getImapConnection(connectionOptions, 'submitMessage');
                await connectionClient.append(sentMailbox.path, raw, ['\\Seen']);
                this.resumeIdle(connectionClient);

                return true;
            }

            // A silent skip hid a listing regression for weeks (home.pl glued its LIST flags together, so Sent never made the listing)
            this.logger.warn({ msg: 'No Sent mailbox found, skipping the sent copy', queueId, messageId });
        } catch (err) {
            this.logger.error({ msg: 'Failed to upload Sent mail', queueId, messageId, err });
        }

        return false;
    }

    /**
     * Removes a draft message after it was successfully submitted. Failures are logged
     * only - the message has already been sent, so the job must not fail or retry.
     * @param {Object} draft - Draft reference from the queue entry ({ message })
     * @param {Object} options
     * @param {boolean} options.permanent - Delete permanently instead of moving to Trash
     * @param {string} options.queueId - Queue ID for logging
     * @param {string} options.messageId - Message ID for logging
     * @param {Object} options.connectionOptions - IMAP connection options
     */
    async cleanupSubmittedDraft(draft, { permanent, queueId, messageId, connectionOptions }) {
        try {
            await this.deleteMessage(draft.message, permanent, connectionOptions);
        } catch (err) {
            this.logger.error({ msg: 'Failed to remove submitted draft', queueId, messageId, draft: draft.message, err });
        }
    }

    /**
     * Updates flags on the referenced message (for replies/forwards)
     * @param {Object} reference - Reference message info
     * @param {string} queueId - Queue ID for logging
     * @param {string} messageId - Message ID for logging
     * @param {Object} connectionOptions - IMAP connection options
     */
    async updateReferenceFlags(reference, queueId, messageId, connectionOptions) {
        try {
            this.checkIMAPConnection(connectionOptions);
            await this.updateMessage(
                reference.message,
                {
                    flags: {
                        add: [referenceFlag(reference.action)]
                    }
                },
                connectionOptions
            );
        } catch (err) {
            this.logger.error({ msg: 'Failed to update reference flags', queueId, messageId, reference, err });
        }
    }

    /**
     * Updates feedback key with success/failure status
     * @param {string} feedbackKey - Redis key for feedback
     * @param {boolean} success - Whether the operation succeeded
     * @param {string} [errorMessage] - Error message if failed
     */
    async updateFeedbackKey(feedbackKey, success, errorMessage) {
        const feedbackTxn = createTransaction(this.redis, { logger: this.logger });
        feedbackTxn.add('hset', feedbackKey, 'success', success ? 'true' : 'false');
        if (!success && errorMessage) {
            feedbackTxn.add('hset', feedbackKey, 'error', errorMessage);
        }
        feedbackTxn.add('expire', feedbackKey, 1 * 60 * 60);
        await feedbackTxn.exec();
    }

    /**
     * Updates gateway usage statistics after successful send
     * @param {Object} gatewayObject - Gateway object
     * @param {string} queueId - Queue ID for logging
     * @param {string} messageId - Message ID for logging
     * @param {Object} reference - Reference message info
     */
    async updateGatewayStats(gatewayObject, queueId, messageId, reference) {
        try {
            await gatewayObject.update({
                lastError: null,
                lastUse: new Date(),
                deliveries: { inc: 1 }
            });
        } catch (err) {
            this.logger.error({
                msg: 'Failed to update gateway',
                queueId,
                messageId,
                reference,
                gateway: gatewayObject.gateway,
                err
            });
        }
    }

    /**
     * Handles errors during message submission
     * @param {Error} err - The error that occurred
     * @param {Object} context - Error handling context
     */
    async handleSubmitError(err, context) {
        // Every caller rethrows err once this returns, so nothing in here may throw instead of it:
        // a Redis failure replacing a permanent 550 was classified and retried as the Redis error
        try {
            await this.recordSubmitError(err, context);
        } catch (recordErr) {
            this.logger.error({ msg: 'Failed to record the delivery error', queueId: context.queueId, err: recordErr });
        }

        // Enhance error with additional context. The API clients report their send failures
        // through here as well, and those arrive with a statusCode and info of their own that
        // must survive - only an SMTP reply code overrides the status
        err.code = err.code || 'SubmitFail';
        err.statusCode = Number(err.responseCode) || err.statusCode || null;
        err.info = Object.assign({}, err.info, { networkRouting: context.networkRouting });
    }

    /**
     * Records a send failure: the account and gateway SMTP status, the feedback key and the
     * delivery error webhook. Each step is attempted even when an earlier one failed
     * @param {Error} err - The error that occurred
     * @param {Object} context - Error handling context
     */
    async recordSubmitError(err, context) {
        const { smtpSettings, networkRouting, gatewayData, gatewayObject, data, queueId, envelope } = context;

        // A permanent failure is not retried (the submit worker discards the job), so it reports no
        // next attempt: the job's own nextAttempt was set before the send and still names a retry
        // that will not happen, which hid the failure from the feedback key and the webhook
        const jobData = context.jobData && isPermanentDeliveryError(err) ? Object.assign({}, context.jobData, { nextAttempt: false }) : context.jobData;

        // Build SMTP status from error. Only an SMTP attempt has one to report: a provider API send
        // (Gmail, Graph) reaches here with no smtpSettings, and recording a status for it would
        // describe an SMTP server the message never touched
        const smtpStatus = smtpSettings ? SmtpErrorBuilder.buildStatus(err, smtpSettings, networkRouting) : null;

        if (smtpStatus) {
            // Store SMTP error for the account
            try {
                await this.redis.hSetExists(this.getAccountKey(), 'smtpStatus', JSON.stringify(smtpStatus));
            } catch (storeErr) {
                // ignore
            }

            // Update gateway error status
            if (gatewayData) {
                try {
                    await gatewayObject.update({ lastError: smtpStatus, lastUse: new Date() });
                } catch (updateErr) {
                    // ignore
                }
            }
        }

        // Update feedback key with failure status
        if (data.feedbackKey && !jobData.nextAttempt) {
            const errorMessage = (smtpStatus && smtpStatus.description) || 'Failed to send email';
            try {
                await this.updateFeedbackKey(data.feedbackKey, false, errorMessage);
            } catch (feedbackErr) {
                this.logger.error({ msg: 'Failed to update the submission feedback key', queueId, messageId: data.messageId, err: feedbackErr });
            }
        }

        // Send delivery error notification
        try {
            await this.notify(
                false,
                EMAIL_DELIVERY_ERROR_NOTIFY,
                NotificationBuilder.buildErrorPayload({
                    error: err,
                    queueId,
                    envelope,
                    messageId: data.messageId,
                    networkRouting,
                    jobData
                })
            );
        } catch (notifyErr) {
            this.logger.error({ msg: 'Failed to queue the delivery error notification', queueId, messageId: data.messageId, err: notifyErr });
        }
    }

    // stub - to be implemented by subclasses
    async listSignatures() {
        return { signatures: [], signaturesSupported: false };
    }
}

// Re-export postMetrics from notification-handler for backward compatibility
// applyReferenceRecipients is exported for tests: the methods that call it need a live
// account, a connection and a referenced message fetched from the server
module.exports = {
    BaseClient,
    metricsMeta: postMetrics,
    applyReferenceRecipients,
    buildReferences,
    buildReferenceResponse,
    listBaseDomain,
    senderDomain,
    markRejectedAccessToken,
    needsReferenceFlagUpdate,
    renewRejectedAccessToken
};
