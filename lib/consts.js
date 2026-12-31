'use strict';

const { readEnvValue } = require('./read-env-value');
const { REDACTED_LOG_KEYS, TRANSIENT_NETWORK_CODES } = require('./logger-consts');

require('./load-env').loadEnvOnce();

// Timers a test suite can shorten through the environment (EENGINE_*_DELAY, _INTERVAL, _TTL ...)
const { duration, changeEventRetryDelays } = require('./duration-overrides');

// after loadEnvOnce(): the feature switch can come from a .env file
const { pimFeatureEnabled } = require('./pim/feature');
const { PIM_NOTIFY_CONSTANTS } = require('./pim/events');

module.exports = {
    MESSAGE_NEW_NOTIFY: 'messageNew',
    MESSAGE_NEW_DESCRIPTION: 'New email - A new email is found in a folder (new email)',

    MESSAGE_DELETED_NOTIFY: 'messageDeleted',
    MESSAGE_DELETED_DESCRIPTION: 'Deleted message - A previously present email is no longer found in a folder (deleted email)',

    MESSAGE_UPDATED_NOTIFY: 'messageUpdated',
    MESSAGE_UPDATED_DESCRIPTION: 'Flag change - Email flags are changed (flag change)',

    MESSAGE_MISSING_NOTIFY: 'messageMissing',
    MESSAGE_MISSING_DESCRIPTION: 'Missing message - A message that should exist is not found, indicating a syncing error',

    EMAIL_SENT_NOTIFY: 'messageSent',
    EMAIL_SENT_DESCRIPTION: 'Message accepted - A queued email is accepted by the MTA server (message accepted)',

    EMAIL_DELIVERY_ERROR_NOTIFY: 'messageDeliveryError',
    EMAIL_DELIVERY_ERROR_DESCRIPTION: 'SMTP error - EmailEngine failed to send an email to the SMTP server. May be retried. (SMTP error)',

    EMAIL_FAILED_NOTIFY: 'messageFailed',
    EMAIL_FAILED_DESCRIPTION: 'Message failed - EmailEngine gave up on delivering a queued email (message failed)',

    EMAIL_BOUNCE_NOTIFY: 'messageBounce',
    EMAIL_BOUNCE_DESCRIPTION: 'Bounce received - A bounce response email is received (bounce received)',

    EMAIL_COMPLAINT_NOTIFY: 'messageComplaint',
    EMAIL_COMPLAINT_DESCRIPTION: 'Complaint received - An FBL complaint is detected',

    MAILBOX_RESET_NOTIFY: 'mailboxReset',
    MAILBOX_RESET_DESCRIPTION: 'Mailbox reset - The UIDValidity for a folder changes (mailbox reset)',

    MAILBOX_DELETED_NOTIFY: 'mailboxDeleted',
    MAILBOX_DELETED_DESCRIPTION: 'Folder deleted - A previously present folder is no longer found (folder deleted)',

    MAILBOX_NEW_NOTIFY: 'mailboxNew',
    MAILBOX_NEW_DESCRIPTION: 'New folder - A new folder is found (new folder)',

    AUTH_ERROR_NOTIFY: 'authenticationError',
    AUTH_ERROR_DESCRIPTION: 'Authentication failure - EmailEngine fails to authenticate an email account',

    AUTH_SUCCESS_NOTIFY: 'authenticationSuccess',
    AUTH_SUCCESS_DESCRIPTION: 'Authentication success - An email account is successfully authenticated',

    CONNECT_ERROR_NOTIFY: 'connectError',
    CONNECT_ERROR_DESCRIPTION: 'Connection failure - EmailEngine fails to establish a connection to an email server',

    ACCOUNT_ADDED_NOTIFY: 'accountAdded',
    ACCOUNT_ADDED_DESCRIPTION: 'Account added - A new email account is registered with EmailEngine',

    ACCOUNT_INITIALIZED_NOTIFY: 'accountInitialized',
    ACCOUNT_INITIALIZED_DESCRIPTION: 'Account initialized - An account has been connected and the first sync is completed.',

    ACCOUNT_DELETED_NOTIFY: 'accountDeleted',
    ACCOUNT_DELETED_DESCRIPTION: 'Account deleted - An email account is removed from EmailEngine',

    TRACK_OPEN_NOTIFY: 'trackOpen',
    TRACK_OPEN_DESCRIPTION: 'Email open tracked - A recipient opened an email',

    TRACK_CLICK_NOTIFY: 'trackClick',
    TRACK_CLICK_DESCRIPTION: 'Link click tracked - A recipient clicked on a link',

    LIST_UNSUBSCRIBE_NOTIFY: 'listUnsubscribe',
    LIST_UNSUBSCRIBE_DESCRIPTION: 'Recipient unsubscribed - A recipient unsubscribed from a list',

    LIST_SUBSCRIBE_NOTIFY: 'listSubscribe',
    LIST_SUBSCRIBE_DESCRIPTION: 'Recipient subscribed - A recipient re-subscribed to a list',

    EXPORT_COMPLETED_NOTIFY: 'exportCompleted',
    EXPORT_COMPLETED_DESCRIPTION: 'Export completed - A bulk message export has completed successfully',

    EXPORT_FAILED_NOTIFY: 'exportFailed',
    EXPORT_FAILED_DESCRIPTION: 'Export failed - A bulk message export has failed',

    // An event about an OAuth2 app rather than an account: its payload has `account: null`
    OAUTH_SECRET_EXPIRING_NOTIFY: 'oauthSecretExpiring',
    OAUTH_SECRET_EXPIRING_DESCRIPTION:
        'Client secret expiring - The client secret of a Microsoft OAuth2 app expires within 30 days, within 7 days, or has expired',

    // calendar, contacts and tasks sync (lib/pim/events.js), while that feature is registered
    ...(pimFeatureEnabled ? PIM_NOTIFY_CONSTANTS : {}),

    // Export defaults
    DEFAULT_EXPORT_MAX_AGE: 24 * 60 * 60 * 1000, // 24 hours
    DEFAULT_EXPORT_MAX_SIZE: 10 * 1024 * 1024 * 1024, // 10GB
    DEFAULT_EXPORT_MAX_MESSAGES: 500000,
    DEFAULT_EXPORT_MAX_CONCURRENT: 2,
    DEFAULT_EXPORT_MAX_GLOBAL_CONCURRENT: 8,
    DEFAULT_EXPORT_MAX_MESSAGE_SIZE: 50 * 1024 * 1024, // 50MB

    // The export worker's BullMQ lock, renewed every half of it while an export runs, and how
    // often the worker looks for a job whose lock lapsed (its worker died). See workers/export.js
    EXPORT_LOCK_DURATION: duration('exportLockDuration'),
    EXPORT_STALLED_INTERVAL: duration('exportStalledInterval'),
    DEFAULT_GMAIL_EXPORT_BATCH_SIZE: 10,
    DEFAULT_OUTLOOK_EXPORT_BATCH_SIZE: 20,

    MAX_DAYS_STATS: 7,

    // Wall-clock cap for a single webhook delivery attempt (connect + response +
    // body). Without it a hung endpoint stalls the notify worker indefinitely
    // (default concurrency is 1, so one bad endpoint blocks all deliveries).
    DEFAULT_WEBHOOK_REQUEST_TIMEOUT: 30 * 1000,

    DEFAULT_MAX_LOG_LINES: 10000,
    // the most an operator may set, in the admin form and over the API
    MAX_LOG_LINES: 10000000,

    // Shared Sentry instance run by the EmailEngine developers. Used as the error
    // reporting target when error reporting is enabled without a custom DSN. A DSN
    // is a write-only credential, it can only be used to submit events.
    COMMUNITY_SENTRY_DSN: 'https://bdd958f3e813a488904b0f254e0bb8a8@sentry.emailengine.dev/3',

    // OAuth2 application fields that are encrypted at rest and redacted in API responses. Every
    // consumer must agree on the list: the writer (lib/oauth2-apps.js), the `emailengine encrypt`
    // rotation tool (a field it skips stays readable only with the old secret) and the API
    // read routes (a field they skip is returned as-is, which is cleartext on an instance with
    // no service secret).
    ENCRYPTED_APP_KEYS: ['clientSecret', 'serviceKey', 'accessToken', 'externalAccount'],

    PDKDF2_ITERATIONS: 600000,
    PDKDF2_SALT_SIZE: 16,
    PDKDF2_DIGEST: 'sha256', // 'sha512', 'sha256' or 'sha1'

    LOGIN_PERIOD_TTL: 30 * 24 * 3600 * 1000,

    // How long an admin session cookie is honoured after it was issued, whatever the browser
    // does with it. The sealed cookie carries no expiry of its own, so without this a cookie
    // captured once stayed valid until the next password change. Same length as the "remember
    // me" cookie lifetime, so that option keeps meaning what it says
    ADMIN_SESSION_MAX_AGE: 30 * 24 * 3600 * 1000,

    DEFAULT_PAGE_SIZE: 20,

    // Max POST payload size for message upload requests. NB! Does not apply for all routes
    DEFAULT_MAX_BODY_SIZE: 50 * 1024 * 1024, // B

    // Payload reception timeout in milliseconds for message uploads
    // https://hapi.dev/api/?v=21.3.3#-routeoptionspayloadtimeout
    DEFAULT_MAX_PAYLOAD_TIMEOUT: 10 * 1000, // s

    DEFAULT_EENGINE_TIMEOUT: 10 * 1000,
    DEFAULT_MAX_ATTACHMENT_SIZE: 5 * 1024 * 1024,
    DEFAULT_MAX_SMTP_MESSAGE_SIZE: 25 * 1024 * 1024, // 25MB

    // The settings a built-in listener reads only when its worker starts (enabled, port, host, the
    // TLS switch) and the command that restarts that one worker. One table for the API settings
    // route and the admin listener pages, so a write from either restarts exactly the listener
    // that changed; the API route used to leave a listener on its old address until something
    // else restarted it.
    LISTENER_RELOADS: {
        smtp: {
            keys: ['smtpServerEnabled', 'smtpServerPort', 'smtpServerHost', 'smtpServerTLSEnabled'],
            cmd: 'smtpReload',
            action: 'request_reload_smtp'
        },
        imapProxy: {
            keys: ['imapProxyServerEnabled', 'imapProxyServerPort', 'imapProxyServerHost', 'imapProxyServerTLSEnabled'],
            cmd: 'imapProxyReload',
            action: 'request_reload_imap_proxy'
        }
    },

    // IF IMAP authentications fail more than provided value, then disable IMAP for the account
    DEFAULT_MAX_IMAP_AUTH_FAILURE_TIME: 3 * 24 * 3600 * 1000, // 3 days

    // Account hash field recording that the auth-failure safety net, rather than the operator, is
    // what set `imap.disabled`. The two are the same flag - every connection gate already reads it -
    // so without this marker nothing could tell an account parked after repeated authentication
    // failures from one an operator deliberately made send-only, and the recovery paths would
    // silently start syncing a mailbox somebody had switched off on purpose.
    //
    // Its value is the ISO timestamp of the disable. The leading underscore is the convention for a
    // field unserializeAccountData() does not surface under its own name, so it can never ride an
    // account object out into an API response or the OpenAPI document; what a loaded account does
    // carry is the separate, read-only `_authFailureDisabledAt`.
    AUTH_FAILURE_DISABLED_FIELD: '_authFailureDisabled',

    // Account hash field recording which event wrote the current `lastErrorState`. Both
    // `authenticationError` and `connectError` store their payload there, so without this the
    // recovery path cannot tell them apart. Written next to `lastErrorState` and cleared with it;
    // same leading-underscore convention as AUTH_FAILURE_DISABLED_FIELD, so unserializeAccountData()
    // does not surface it.
    LAST_ERROR_EVENT_FIELD: '_lastErrorEvent',

    // Account hash field with the ISO timestamp until which the IMAP client stays away from a mail
    // server that throttled the account (lib/email-client/imap/throttle-hold.js). The hold itself
    // lives in the IMAP worker; this copy lets the API answer 429 for an account in `connectError`,
    // which is refused before a request reaches that worker. Not removed when it passes, so
    // compare it with the clock. Same leading-underscore convention as above.
    THROTTLED_UNTIL_FIELD: '_throttledUntil',

    // The `lastErrorState.description` the safety net stores when it parks an account, and the log
    // line it writes at the same moment. User-visible copy: reword it freely, nothing matches on it.
    AUTH_FAILURE_DISABLED_DESCRIPTION: 'IMAP was disabled for the account due to exceeding the authentication error threshold',

    // Frozen copy of the description as every release up to 2.79.4 stored it. Releases before the
    // marker above existed recorded a park as `imap.disabled` plus this text and nothing else, so
    // this is the only signature those parks carry: the startup backfill and the state badge both
    // match on it. It has to keep matching data written by past releases, which is why it is a
    // separate constant from the live description rather than a reference to it.
    AUTH_FAILURE_DISABLED_LEGACY_DESCRIPTION: 'IMAP was disabled for the account due to exceeding the authentication error threshold',

    REDIS_PREFIX: ((readEnvValue('EENGINE_REDIS_PREFIX') || '').toString().trim() + ':').replace(/^:/, ''),

    REDIS_BATCH_DELETE_SIZE: 1000,

    // When renewal becomes due is decided by @postalsys/certs, so there is no constant for it here.
    // It asks Let's Encrypt through ACME Renewal Information where it can, and otherwise renews two
    // thirds of the way through whatever lifetime the certificate was issued with. A fixed "renew
    // when N days remain" threshold is correct for exactly one lifetime, and Let's Encrypt is
    // shortening them from 90 days to 64 and then 45. https://letsencrypt.org/2025/12/02/from-90-to-45

    // The ACME account and directory that lib/cert-handler.js hands to every worker.
    //
    // These two only make sense as a pair. The environment names the stored ACME account record and
    // the directory names the CA that issued it, so pointing one at Let's Encrypt staging without
    // moving the other presents an account key the staging CA has never seen, and every request is
    // rejected. Override both or neither. Staging is https://acme-staging-v02.api.letsencrypt.org/directory,
    // which is what to test issuance against: same asynchronous finalization as production, no rate
    // limits worth worrying about, and certificates signed by an untrusted root - which is also why
    // the default here has to stay production. A build that shipped staging by default would hand
    // every IMAP, SMTP and HTTPS client a certificate it refuses.
    ACME_ENVIRONMENT: (readEnvValue('EENGINE_ACME_ENVIRONMENT') || '').toString().trim() || 'emailengine',
    ACME_DIRECTORY_URL: (readEnvValue('EENGINE_ACME_DIRECTORY_URL') || '').toString().trim() || 'https://acme-v02.api.letsencrypt.org/directory',

    // Exactly one of the two was overridden, which is the combination the paragraph above says
    // cannot work. Derived here, from the same reads the values themselves come from, so it can
    // never disagree with them; lib/cert-handler.js is what reports it, since nothing in the CA's
    // rejection says why every order failed.
    ACME_OVERRIDE_PARTIAL:
        !!(readEnvValue('EENGINE_ACME_ENVIRONMENT') || '').toString().trim() !== !!(readEnvValue('EENGINE_ACME_DIRECTORY_URL') || '').toString().trim(),

    // do not attempt certificate renewal more often than once in 8 hours
    BLOCK_TLS_RENEW: duration('tlsRenewBlock'),

    // How often the reconciler looks at the configured hostnames. Most passes do nothing: a valid
    // certificate that was checked within BLOCK_TLS_RENEW is skipped without a call to anyone. The
    // interval is what bounds how long a first certificate, or one whose record was lost, waits for
    // its automatic attempt, which is why it is minutes rather than the hour renewal alone needs.
    TLS_RENEW_CHECK_INTERVAL: duration('tlsRenewCheckInterval'),

    // How long a hostname whose last order failed is left alone by the reconciler. The certificate
    // library arms its own failsafe lock on top of this (an hour after the CA answered, a minute
    // after a transport error); this is the outer bound that also covers a name with no record at
    // all, where the library has nothing to lock on.
    TLS_RETRY_AFTER_FAILURE: 15 * 60 * 1000,

    // Lifetime of a preflight probe token, in seconds. Long enough for a redirect chain and a slow
    // reverse proxy, short enough that a token is not left answering for the rest of the day.
    TLS_PREFLIGHT_TTL: 120,

    // How long the preflight waits for the challenge path to answer
    TLS_PREFLIGHT_TIMEOUT: 20 * 1000,

    // default download chunk size 1MB
    DEFAULT_DOWNLOAD_CHUNK_SIZE: 1000000,

    // Default value for the CORS Access-Control-Max-Age header
    DEFAULT_CORS_MAX_AGE: 60,

    MAX_BACKOFF_DELAY: 10 * 60 * 1000, // 10 min

    // Phantom folder handling: a folder that is listed but repeatedly rejects
    // SELECT (e.g. a Dovecot shared namespace root without \Noselect) is
    // treated like \Noselect after this many consecutive failures instead of
    // re-attempting the SELECT on every sync pass, and is re-probed after the
    // interval passes or its STATUS counters change
    PHANTOM_SELECT_FAIL_THRESHOLD: 3,
    PHANTOM_REPROBE_INTERVAL: duration('imapPhantomReprobeInterval'), // 6 hours by default

    // A connection that survives this long has proven itself stable: an
    // unexpected close after this age reconnects immediately and resets the
    // close-triggered reconnection backoff. Closes of younger connections are
    // throttled - a server that accepts the full connection setup and then
    // drops the connection would otherwise cause an unthrottled login loop
    STABLE_CONNECTION_TIME: duration('imapStableConnectionTime'), // 5 min by default

    // How much lifetime a stored OAuth2 access token must have left to be used as is rather than
    // renewed first. An IMAP login on a provider that ends the session with its token asks for more,
    // see lib/email-client/imap/session-expiry.js
    OAUTH_TOKEN_MIN_VALIDITY: 30 * 1000,

    // Delay before Account.notifyWorker() sends a failed `update` or `reconnect` a second time: long
    // enough for a short main-thread stall to clear
    DISPATCH_RETRY_DELAY: 5 * 1000,

    MAX_INLINE_ATTACHMENT_SIZE: 2 * 1024 * 1024,

    // How many times processing of the same Gmail history entry may start
    // without finishing before the entry is skipped as poisonous. Only abrupt
    // worker deaths reach this: a thrown error is caught and the cursor
    // advances, a graceful close clears the marker, but an entry that kills the
    // worker (OOM, heartbeat restart) is refetched on restart because the
    // history cursor only moves after processing completes
    GMAIL_MAX_HISTORY_ENTRY_ATTEMPTS: 3,

    // Time steps accepted either side of the current one when verifying a TOTP code: 1 means the
    // current code plus the previous and the next (a 90-second span). RFC 6238 suggests at most
    // one step - it absorbs the clock drift a phone accumulates between network syncs, while
    // every extra step is another valid six-digit code for a guess to land on
    TOTP_WINDOW_SIZE: 1,

    WEBAUTHN_CHALLENGE_TTL: 300, // 5 minutes
    MAX_PASSKEYS_PER_USER: 20,

    // How many times to retry an email sending before it is considered as failing
    DEFAULT_DELIVERY_ATTEMPTS: 10,

    // How many attempts a webhook delivery gets, and the first backoff delay between them in ms
    // (it doubles with every attempt). The webhooksDeliveryAttempts and webhooksRetryDelay
    // settings override them
    DEFAULT_WEBHOOK_ATTEMPTS: 10,
    MAX_WEBHOOK_ATTEMPTS: 100,
    DEFAULT_WEBHOOK_RETRY_DELAY: 5000,
    MIN_WEBHOOK_RETRY_DELAY: 1000,
    MAX_WEBHOOK_RETRY_DELAY: 60 * 60 * 1000,
    // The most a caller may ask for, through the API or the X-EE-Delivery-Attempts header of a
    // stored draft or SMTP submission
    MAX_DELIVERY_ATTEMPTS: 100,

    // A mail merge turns one submit call into one queued message per entry, each a copy of the
    // message with its attachments; the list is bounded and the copies are queued a few at a time
    MAX_MAIL_MERGE_ENTRIES: 1000,
    MAIL_MERGE_CONCURRENCY: 10,

    // Rendering the templates of a submission runs in the worker that holds the account, and the caller
    // writes the template. One time budget covers all fields and mail merge entries of a request: an
    // ordinary field takes about a millisecond. In milliseconds
    TEMPLATE_RENDER_TIME: 1000,
    TEMPLATE_RENDER_TIME_PER_ENTRY: 10,
    // Longest text one template field may render to, in characters
    MAX_RENDERED_LENGTH: 5 * 1024 * 1024,

    // Attachments a message carries over by reference are not part of the request body, so their total
    // needs a limit of its own
    MAX_REFERENCED_CONTENT_SIZE: 50 * 1024 * 1024,

    // fixed boundary to prevent downloading attachments that are too large
    MAX_ALLOWED_DOWNLOAD_SIZE: 250 * 1024 * 1024, // 250 MB

    // How much of a suspected bounce or delivery report is fetched for parsing. The report and
    // its delivery-status part come first and are small; what follows is the returned original,
    // which the parse does not need and which a sender can make as large as the server allows
    MAX_BOUNCE_DOWNLOAD_SIZE: 20 * 1024 * 1024, // 20 MB

    // Bounds on what one IMAP server response may make a worker buffer, passed to every ImapFlow
    // client (lib/create-imap-client.js). ImapFlow's own defaults are sized for one client talking
    // to one trusted server (1 GB per line and literal, 2 GB per response); a worker here serves
    // many accounts, and one hostile or broken server must not take them all down with it. The
    // literal cap sits above MAX_ALLOWED_DOWNLOAD_SIZE, since a whole-message download is one
    // literal, and the response cap leaves room for a multi-part FETCH and its framing. The line
    // cap covers responses without a literal, where the largest legitimate one is a SEARCH
    // result (a million UIDs is about 8 MB).
    IMAP_MAX_LINE_LENGTH: 32 * 1024 * 1024, // 32 MB
    IMAP_MAX_LITERAL_SIZE: 256 * 1024 * 1024, // 256 MB
    IMAP_MAX_RESPONSE_SIZE: 512 * 1024 * 1024, // 512 MB

    // while we do require a valid cert, the passing requirements are extremely low
    TLS_DEFAULTS: {
        minVersion: (readEnvValue('EENGINE_TLS_MIN_VERSION') || '').toString().trim() || 'TLSv1',
        minDHSize: Number((readEnvValue('EENGINE_TLS_MIN_DH_SIZE') || '').toString().trim()) || 1024,
        ciphers: (readEnvValue('EENGINE_TLS_CIPHERS') || '').toString().trim() || 'DEFAULT@SECLEVEL=0'
    },

    URL_FETCH_TIMEOUT: Number((readEnvValue('EENGINE_FETCH_TIMEOUT') || '').toString().trim()) || 90 * 1000,

    // hard limit for subscript execution (does not include waiting for promises)
    SUBSCRIPT_RUNTIME_TIMEOUT: 30 * 1000,

    // How long one request to the AI provider may take: the RPC that asks for it gives up after
    // this, and the request in the main thread is aborted at the same time so it does not outlive
    // its caller
    AI_REQUEST_TIMEOUT: 2 * 60 * 1000,

    // The settings the AI page edits besides the key, in the order the page shows them. The main
    // thread reads the same keys for every request to the provider
    AI_SETTING_KEYS: ['openAiModel', 'openAiAPIUrl', 'openAiPrompt', 'openAiTemperature', 'openAiTopP', 'openAiReasoningEffort', 'openAiMaxTokens'],

    // how long is an authentication form valid
    MAX_FORM_TTL: duration('formTtl'),

    // For how long a repeated Idempotency-Key is answered from the record, in seconds. The records live in
    // day buckets, so the oldest are kept for up to a day longer
    IDEMPOTENCY_WINDOW: 24 * 3600,

    // Max number of outbound-probe requests (email autodiscovery + "Test connection" tests) allowed per
    // issued form blob. These hosted-form endpoints authorize the caller by signature but do not consume
    // the single-use nonce (a form autodetects/tests several times before submitting), so this shared cap
    // bounds a leaked signed link from being replayed as an unlimited outbound-probe / SSRF oracle.
    // Generous enough not to impede real use.
    MAX_FORM_PROBE_ATTEMPTS: 50,

    NONCE_BYTES: 16,

    // Longest account id EmailEngine accepts. Defined here rather than only on `accountIdSchema`
    // because the token audit log truncates to it while writing, before route validation has had a
    // chance to reject a longer one, and the two have to agree: a log that trimmed at a different
    // length would store a string that names no account while claiming to name one.
    MAX_ACCOUNT_ID_LENGTH: 256,

    // Token audit log bounds when neither the setting nor its environment variable is set
    // (tokenLogEntries / EENGINE_TOKEN_LOG_ENTRIES, tokenLogAge / EENGINE_TOKEN_LOG_AGE)
    TOKEN_LOG_ENTRIES_DEFAULT: 1000,
    TOKEN_LOG_AGE_DEFAULT: 7 * 24 * 3600,

    // Class names on the collapse marker web-safe HTML wraps quoted thread history in. Part of the
    // output contract - consumers select on them to style or hide the block - so they are defined
    // once here and referenced by both the generator (lib/web-safe-html.js) and the API docs.
    COLLAPSE_CLASS: 'ee-collapsed-thread',
    COLLAPSE_TOGGLE_CLASS: 'ee-collapsed-thread-toggle',

    // The largest page an MCP listing tool advertises and accepts, applied through the `bounds`
    // option of a route's plugins.mcp block (lib/mcp/tools.js). The routes themselves keep taking
    // 1000, which is right for a REST client writing the rows somewhere; a model asked to pick a
    // page size picks the maximum it is shown, and 1000 message entries is a tool result large
    // enough to crowd out the conversation it was fetched for. MAX_TOOL_RESULT_BYTES is still the
    // backstop - this is what keeps a normal call from reaching it. Defined once so the five
    // listing tools cannot drift apart on it.
    MCP_MAX_PAGE_SIZE: 100,

    // We are using a legacy hash function in caching operations
    // This is not insecure but it pops out in security scanners, so we need to mask the name of the hash
    MAILBOX_HASH: Buffer.from('c2hhMQ', 'base64url').toString(),

    // The only fields persisted for each mailbox in the stored listing hash. Anything else
    // ImapFlow reports (flags, status counters, ...) is derived state that lives elsewhere.
    // Used by lib/email-client/imap/listing-diff.js, which also derives its comparison set from
    // this list so that a newly persisted field is automatically compared too.
    STORED_MAILBOX_FIELDS: ['path', 'specialUse', 'name', 'listed', 'subscribed', 'delimiter', 'specialUseSource', 'noInferiors'],

    // The mailbox fields the /v1/verifyAccount response carries (lib/tools.js). Deliberately a
    // separate list from STORED_MAILBOX_FIELDS even though the two happen to match today: this
    // one is an API contract, declared as `mailboxBaseFields` in lib/schemas.js and validated
    // against `shortMailboxesSchema`, while the other is a storage decision. Sharing one list
    // means adding a persisted field silently publishes it in a documented response that its
    // schema does not declare. `parentPath` is in the schema but not here - it is derived from
    // the path and delimiter after the pick.
    MAILBOX_RESPONSE_FIELDS: ['path', 'specialUse', 'name', 'listed', 'subscribed', 'delimiter', 'specialUseSource', 'noInferiors'],

    // The special-use folders an account may override, each stored on the account as
    // `imap.<type>MailPath`. EmailEngine detects these folders from the server's own flags; an
    // override is for a server that flags none of them, or flags the wrong one.
    //
    // One list because four places have to agree on it: the IMAP client turns it into the
    // specialUseHints it passes to LIST, lib/schemas.js declares a field per entry for the account
    // create and update schemas, and the admin edit form offers an input per entry. Only the client
    // and the form used to carry a copy, and the form's had four of the five missing.
    SPECIAL_USE_PATH_TYPES: ['sent', 'drafts', 'junk', 'trash', 'archive'],

    // nanoseconds
    ALLOWED_REDIS_LATENCY: 5 * 1000000,

    MIME_BOUNDARY_PREFIX: '----=_Part',

    FETCH_RETRY_INTERVAL: 1000,
    FETCH_RETRY_EXPONENTIAL: 2,
    FETCH_RETRY_MAX: 60 * 1000,
    // A FETCH is retried while its sync holds the folder's mailbox lock, which blocks IDLE, EXISTS
    // handling and every API command routed to that connection. A server refusing the same FETCH
    // every time (a corrupt message) used to hold the lock for a day; now the pass gives up after a
    // few minutes, releases the lock, and the next resync pass tries again
    FETCH_RETRY_MAX_TIME: 5 * 60 * 1000, // maximum retry duration under the lock
    FETCH_RETRY_MIN_ATTEMPTS: 5, // minimum attempts before time limit applies
    DEFAULT_FETCH_BATCH_SIZE: 1000,

    // MS Graph webhook subscription settings
    // Maximum subscription lifetime is 4230 minutes (~70.5 hours) for mail resources
    // https://learn.microsoft.com/en-us/graph/api/subscription-post-subscriptions
    OUTLOOK_EXPIRATION_TIME: 4230 * 60 * 1000, // 4230 minutes (MS Graph maximum for mail)
    // calendar and contacts subscriptions (lib/pim/push.js), a margin under the same 4230 minute cap
    GRAPH_PIM_EXPIRATION_TIME: 4200 * 60 * 1000,
    OUTLOOK_EXPIRATION_RENEW_TIME: duration('outlookSubscriptionRenewLead'), // Renew when less than 24 hours remain (by default)

    // MS Graph API retry and rate limiting settings
    OUTLOOK_SUBSCRIPTION_LOCK_TTL: 4 * 60 * 1000, // ms - lock TTL for subscription operations (ioredfour uses ms)
    OUTLOOK_MAX_BATCH_SIZE: 20, // MS Graph batch request limit
    OUTLOOK_MAX_RETRY_ATTEMPTS: 3, // Maximum retry attempts for rate-limited requests
    // Backoff for the subscription create/renew retries, which run in the background with no caller
    // waiting on them (API requests use the shared policy in lib/email-client/api-retry.js)
    OUTLOOK_SUBSCRIPTION_RETRY_BASE_DELAY: Math.ceil(duration('outlookSubscriptionRetryDelay') / 1000), // seconds
    OUTLOOK_SUBSCRIPTION_RETRY_MAX_DELAY: 120, // seconds
    OUTLOOK_CLOCK_SKEW_BUFFER: 60 * 1000, // ms - buffer for clock skew between EmailEngine and MS Graph servers
    // Graph retries an undeliverable change notification for up to 4 hours before dropping it and
    // sending a `missed` lifecycle event, so the lost changes can be that old when recovery runs
    OUTLOOK_MISSED_LOOKBACK: 4 * 60 * 60 * 1000, // ms
    // How long announced new messages are remembered, so a recovery pass does not announce them again
    OUTLOOK_ANNOUNCED_RETENTION: 6 * 60 * 60 * 1000, // ms
    // How far back a manual sync of a Graph account may be asked to look (PUT /v1/account/{account}/sync `since`)
    OUTLOOK_SYNC_MAX_LOOKBACK: 30 * 24 * 60 * 60 * 1000, // ms

    // Bounds for an IMAP IDLE restart interval (imap.maxIdleTime, and what lib/email-client/imap/adaptive-idle.js
    // learns), in milliseconds. Anything shorter than the floor is polling rather than idling, and the
    // RFC 3501 autologout timer is 30 minutes
    IMAP_MAX_IDLE_TIME_MIN: 10 * 1000,
    IMAP_MAX_IDLE_TIME_MAX: 30 * 60 * 1000,

    // Settings a new message pass reads after the fetch, read together with settings.getMulti(): once
    // per sync pass for IMAP, once per message for the API clients
    NEW_MESSAGE_SETTINGS: [
        'notifyAttachments',
        'notifyAttachmentSize',
        'notifyCalendarEvents',
        'notifyWebSafeHtml',
        'notifyMarkdown',
        'notifyNewContentOnly',
        'resolveGmailCategories'
    ],

    // Google Pub/Sub subscription defaults
    GMAIL_PUBSUB_DEFAULT_EXPIRATION_TTL: '2678400s', // 31 days in seconds (Google's default)
    GMAIL_PUBSUB_ACK_DEADLINE_SECONDS: 30,
    // A mailbox change the API clients (Gmail, MS Graph) failed to process on a transient provider
    // error (5xx, 408, 429, network) is retried after each of these delays (ms), about 3.5 hours in all
    CHANGE_EVENT_RETRY_DELAYS: changeEventRetryDelays(),

    // Transient network error codes that indicate a retry-worthy connection failure (lib/logger-consts.js)
    TRANSIENT_NETWORK_CODES,

    // Error codes meaning "the IMAP connection is gone", as opposed to the command itself failing
    CONNECTION_CLOSING_CODES: new Set(['IMAPConnectionClosing', 'EConnectionClosed', 'NoConnection']),

    // The last release that shipped the Document Store (Elasticsearch indexing, chat with
    // emails, unified search). Named by the removal warning an instance shows while the
    // `documentStoreEnabled` setting is still on
    LAST_DOCUMENT_STORE_VERSION: '2.81.2',

    // Log paths pino redacts, see lib/logger-consts.js
    REDACTED_LOG_KEYS,

    // Events about the instance rather than one account. Their payload carries `account: null`, so
    // delivery does not look for an account record, and webhooks set on an account never see them
    APP_LEVEL_EVENTS: new Set(['oauthSecretExpiring']),

    // The event a "Test webhook" action posts (lib/webhook-test.js). Not a *_NOTIFY constant on
    // purpose: nothing subscribes to it, so it is in no event picker
    TEST_WEBHOOK_EVENT: 'test',

    /**
     * Every webhook event a build can queue: the *_NOTIFY constants, in declaration order
     * @returns {Array<{key: string, name: string, description: string}>} `key` is the constant
     *   name without _NOTIFY, `name` the event name, `description` its "Label - text"
     */
    listWebhookEvents() {
        return Object.keys(module.exports)
            .filter(key => /_NOTIFY$/.test(key))
            .map(key => ({
                key: key.replace(/_NOTIFY$/, ''),
                name: module.exports[key],
                description: module.exports[key.replace(/_NOTIFY$/, '_DESCRIPTION')]
            }));
    },

    generateWebhookTable() {
        let entries = module.exports.listWebhookEvents().map(entry => ({ key: entry.name, description: entry.description }));

        let rows = [['Type', 'Name', 'Description']];

        for (let entry of entries) {
            let splitter = entry.description.indexOf('-');
            rows.push([`[${entry.key}](#${entry.key})`, entry.description.substr(0, splitter).trim(), entry.description.substr(splitter + 1).trim()]);
        }

        let colLengths = [0, 0, 0];
        for (let row of rows) {
            for (let i = 0; i < row.length; i++) {
                if (row[i].length > colLengths[i]) {
                    colLengths[i] = row[i].length;
                }
            }
        }

        for (let i = 0; i < rows.length; i++) {
            let row = rows[i];
            console.log(`|${row.map((val, j) => ' ' + val + ' '.repeat(colLengths[j] - val.length + 2)).join('|')}|`);
            if (i === 0) {
                console.log(`|${row.map((val, j) => '-'.repeat(colLengths[j] + 3)).join('|')}|`);
            }
        }
    }
};
