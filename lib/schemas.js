'use strict';

const net = require('net');
const { LISTENERS: TLS_LISTENERS, CERTIFICATE_ID_PATTERN: TLS_CERTIFICATE_ID_PATTERN } = require('./tls/listeners');

// The certificate a listener presents by default, as a setting per listener (lib/tls/listeners.js
// names the keys, lib/tls/catalog.js decides from the value)
const tlsCertificateChoice = listener =>
    Joi.string()
        .empty('')
        .allow(null)
        .pattern(TLS_CERTIFICATE_ID_PATTERN)
        .max(262)
        .example('auto')
        .description(
            `The certificate the ${listener.name} presents by default (to a client that names no host, and for every name the certificate covers). "auto" lets EmailEngine decide: the material from ${listener.envPrefix}* when it is set, otherwise the certificate for the Service URL hostname. Otherwise an id from the TLS Certificates page: "manual", "self-signed", "acme:<hostname>", or "env:api" / "env:smtp" / "env:imapProxy". A name the default does not cover is still served its own certificate`
        )
        .label('TlsCertificateChoice');
const Joi = require('joi');
const { fixedMessages } = require('./utils/joi-messages');
const { pimFeatureEnabled } = require('./pim/feature');
const { pimAppFields } = require('./pim/account-fields');
const { DEFAULT_MODEL: AI_DEFAULT_MODEL, DEFAULT_MAX_TOKENS: AI_DEFAULT_MAX_TOKENS, REASONING_EFFORTS } = require('@postalsys/email-ai-tools');

// The two spellings of a boolean flag. apiBoolean() is what JSON bodies and query strings
// carry ('1' and '0' included, because a query string has no booleans); formBoolean() adds the
// values a browser form posts for a checkbox ('on' when ticked, '' from a hidden companion
// input when not). Every boolean flag goes through one of them so the accepted spellings are
// defined once (test/api-boolean-flags-test.js checks that nothing bypasses them).
function apiBoolean() {
    return Joi.boolean().truthy('Y', 'true', '1').falsy('N', 'false', '0', 0);
}

function formBoolean() {
    return Joi.boolean().truthy('Y', 'true', '1', 'on').falsy('N', 'false', '0', 0, '');
}
const config = require('@zone-eu/wild-config');
const { getByteSize, readEnvValue } = require('./tools');
const {
    COLLAPSE_CLASS,
    MAX_ACCOUNT_ID_LENGTH,
    MAX_DELIVERY_ATTEMPTS,
    MAX_LOG_LINES,
    DEFAULT_WEBHOOK_ATTEMPTS,
    MAX_WEBHOOK_ATTEMPTS,
    DEFAULT_WEBHOOK_RETRY_DELAY,
    MIN_WEBHOOK_RETRY_DELAY,
    MAX_WEBHOOK_RETRY_DELAY,
    TOKEN_LOG_ENTRIES_DEFAULT,
    TOKEN_LOG_AGE_DEFAULT,
    IMAP_MAX_IDLE_TIME_MIN,
    IMAP_MAX_IDLE_TIME_MAX
} = require('./consts');
const {
    FAILED_JOB_RETENTION_AGE_DEFAULT,
    FAILED_JOB_RETENTION_COUNT_DEFAULT,
    DEFAULT_FAILED_CONTENT_RETENTION_COUNT,
    DEFAULT_FAILED_CONTENT_RETENTION_SIZE
} = require('./queue-retention');
const { PROVIDER_ID_SEGMENT } = require('./utils/provider-id');
const { deprecated, SCRIPT_ROUTES_REMOVAL_DATE } = require('./deprecations');
const { aiFilterSchema, normalizeAiFilter } = require('./ai-filter');
const { locales } = require('./translations');
const { OAUTH_PROVIDERS } = require('./oauth2-apps');
const { ACCOUNT_STATES } = require('./account/account-state');
const { ACCOUNT_KIND_VALUES, DOMAIN_FILTER_NOISE } = require('./account/listing-filters');
const { ENUM_DESCRIPTIONS } = require('./enum-descriptions');
const { validateConfig: validateExternalAccountConfig } = require('./oauth/external-account-config');

// Shared Joi custom validator for the gmailService external_account credential
// JSON. Rejects malformed configurations at save time (with an inline field
// error) instead of letting them fail opaquely on the first token refresh.
const externalAccountCustomValidator = (value, helpers) => {
    if (!value) {
        return value;
    }
    let parsed;
    try {
        parsed = JSON.parse(value);
    } catch (err) {
        return helpers.message('externalAccount is not valid JSON: ' + err.message);
    }
    try {
        validateExternalAccountConfig(parsed);
    } catch (err) {
        return helpers.message(err.message);
    }
    return value;
};

const RESYNC_DELAY = 15 * 60;

config.api = config.api || {
    port: 3000,
    host: '127.0.0.1',
    proxy: false
};

const DEFAULT_MAX_ATTACHMENT_SIZE = 5 * 1024 * 1024;
// readEnvValue() rather than process.env, so EENGINE_MAX_SIZE_FILE raises the schema's maximum and not
// only the listener limit that server.js and workers/api.js resolve the same variable for
const MAX_ATTACHMENT_SIZE = getByteSize(readEnvValue('EENGINE_MAX_SIZE') || config.api.maxSize) || DEFAULT_MAX_ATTACHMENT_SIZE;

const accountIdSchema = Joi.string().empty('').trim().max(MAX_ACCOUNT_ID_LENGTH).example('user123').description('Unique identifier for the email account');

// The message id path parameter, shared by every /message/{message} route so they all refuse the
// same input: EmailEngine ids are base64url, and an id that is not decodes to garbage the client
// code then fails on, which used to be a 500 on the routes that accepted any string
const messageIdSchema = Joi.string().base64({ paddingRequired: false, urlSafe: true }).max(256).example('AAAAAQAACnA').description('Message ID');

// Suppression list identifier, shared by the Blocklists API and the suppression-list admin UI
// so the two surfaces cannot drift on what a valid list ID is
const blocklistListIdSchema = Joi.string()
    .hostname()
    .example('test-list')
    .description('List ID. Must use a subdomain name format. Lists are registered ad-hoc, so a new identifier defines a new list.')
    .label('ListID')
    .required();

// The service-secret-signed blob (base64url `data` + its HMAC `sig`) carried by every hosted
// authentication-form page. Defined once so the security-relevant field definitions cannot drift across
// the auth:false hosted-form endpoints. Both fields required: every issuer signs unconditionally and every
// template renders the sig hidden input, so a request without one is always hand-crafted. NB: the tracking
// endpoints (/redirect, /open.gif, /unsubscribe in workers/api.js) intentionally keep `sig` OPTIONAL at the
// Joi layer - their handlers fail closed on a missing/bad signature, and /unsubscribe must not turn a
// missing-sig request into a Joi 400 (RFC 8058 one-click wants a benign non-throwing response) - so they do
// NOT use this fragment.
const signedFormBlobFields = {
    data: Joi.string().base64({ paddingRequired: false, urlSafe: true }).required(),
    sig: Joi.string().base64({ paddingRequired: false, urlSafe: true }).required()
};

// The last failed webhook delivery, of a webhook route or of an account's own webhook URL
const webhookErrorSchema = Joi.object({
    message: Joi.string().example('Request failed with status 500').description('Error message from the last failed delivery')
})
    .unknown()
    .allow(null)
    .description('Information about the last webhook delivery error. Null if no errors have been registered');

// All states that the account state field can expose over the API. In addition to the state
// machine states, 'disconnected' and 'paused' are client-level display states set by imap-client
const ACCOUNT_DISPLAY_STATES = [...Object.values(ACCOUNT_STATES), 'disconnected', 'paused'];

// The domain and kind filters of an account listing, shared by GET /v1/accounts and the admin
// accounts page. Both mean what lib/account/listing-filters.js says they mean.
const accountListingSchemas = {
    domain: Joi.string()
        .trim()
        .lowercase()
        // as pasted from an address: "@example.com", or with the root dot "example.com."
        .replace(DOMAIN_FILTER_NOISE, '')
        .empty('')
        .max(255)
        .pattern(/^[^\s@/]+$/, 'domain')
        .example('example.com')
        .description('Filter accounts by email domain. Matches the domain and its subdomains, so "example.com" also lists "eu.example.com"')
        .label('AccountDomain'),
    type: Joi.array()
        .items(
            Joi.string()
                .valid(...ACCOUNT_KIND_VALUES)
                .meta({ enumDescriptions: ENUM_DESCRIPTIONS.accountKind })
                .label('AccountKind')
        )
        .single()
        .example(['imap'])
        .description('Filter accounts by kind. Repeat the parameter to list several kinds')
        .label('AccountKinds')
};

const { ADDRESS_STRATEGIES } = require('./address-strategies');
const { ACTION, GRANTABLE_GROUPS, IMPLICIT_GROUPS } = require('./api-routes/permission-map');
const { FIELD_USAGE } = require('./field-usage');
const { parseHostEntry, MAX_TARGET_HOST_ENTRIES } = require('./webhook-route-policy');

// Attachments one JSON-built message may carry. Every attachment is a MIME node, and the MIME
// splitter that later re-reads the built message (Bcc removal at delivery, tracking rewrites)
// refuses more than 1000 nodes, so a message over that limit could be queued but never sent.
// Well below the splitter's limit, leaving room for the multipart and text nodes around them.
const MAX_MESSAGE_ATTACHMENTS = 500;

// Account identity as the API describes it. These live here rather than next to the routes that use
// them because they are derived from the OAuth2 provider list, and a copy in a test fixture would
// document a different set of providers than the server accepts.
const oauth2ProviderSchema = Joi.string()
    .valid(...Object.keys(OAUTH_PROVIDERS))
    .required()
    .example('gmail')
    .description('OAuth2 provider')
    .label('OAuth2Provider');

const accountTypeSchema = Joi.string()
    .valid(...['imap'].concat(Object.keys(OAUTH_PROVIDERS)).concat(['oauth2', 'delegated', 'sending', 'invalid']))
    .example('outlook')
    .description('How the account connects to its mailbox')
    .meta({ enumDescriptions: ENUM_DESCRIPTIONS.accountType })
    .required()
    .label('AccountType');

// Allowed configuration keys
const settingsSchema = {
    /* ──────────────  Webhooks  ────────────── */

    webhooksEnabled: apiBoolean().description('Enable or disable webhook delivery for all accounts'),

    webhooks: Joi.string()
        .uri({ scheme: ['http', 'https'], allowRelative: false })
        .allow('')
        .example('https://api.example.com/email/webhooks')
        .description('Target URL that will receive webhook notifications via POST requests'),

    webhookEvents: Joi.array()
        .items(Joi.string().max(256).example('messageNew').label('WebhookEventType'))
        .description('List of event types that will trigger webhook notifications')
        .label('WebhookEvents'),

    webhooksCustomHeaders: Joi.array()
        .items(
            Joi.object({
                key: Joi.string().trim().empty('').max(1024).required().example('Authorization'),
                value: Joi.string()
                    .trim()
                    .empty('')
                    .max(10 * 1024)
                    // not a pattern: its message quotes the value, which is usually a credential
                    .custom((value, helpers) =>
                        /[\0\r\n]/.test(value) ? helpers.message({ custom: '{{#label}} must not contain line breaks or NUL characters' }) : value
                    )
                    .default('')
                    .example('Bearer <token>')
            }).label('WebhooksCustomHeader')
        )
        .description(
            "Additional HTTP headers to include with webhook requests for authentication or tracking. The global list is sent to the global webhook URL only, an account-level list accompanies that account's deliveries"
        )
        .label('WebhooksCustomHeaders'),

    webhooksDeliveryAttempts: Joi.number()
        .integer()
        .empty('')
        .min(1)
        .max(MAX_WEBHOOK_ATTEMPTS)
        .allow(null)
        .example(DEFAULT_WEBHOOK_ATTEMPTS)
        .description(
            `How many attempts a webhook delivery gets, including the first, before it is given up on. Applies to events queued after the change. Default ${DEFAULT_WEBHOOK_ATTEMPTS}`
        ),

    webhooksRetryDelay: Joi.number()
        .integer()
        .empty('')
        .min(MIN_WEBHOOK_RETRY_DELAY)
        .max(MAX_WEBHOOK_RETRY_DELAY)
        .allow(null)
        .example(DEFAULT_WEBHOOK_RETRY_DELAY)
        .description(
            `Delay in milliseconds before the first retry of a failed webhook delivery. It doubles with every attempt after that. Applies to events queued after the change. Default ${DEFAULT_WEBHOOK_RETRY_DELAY}`
        ),

    webhookRouteTargetHosts: Joi.array()
        .items(
            Joi.string()
                .trim()
                .max(256)
                .custom((value, helpers) => (parseHostEntry(value) ? value : helpers.error('any.invalid')))
                .example('hooks.example.com')
                .label('WebhookRouteTargetHost')
        )
        .max(MAX_TARGET_HOST_ENTRIES)
        .unique()
        .example(['hooks.example.com', '*.example.net', 'crm.example.org:8443'])
        .description(
            'Hosts that a restricted token may target, over https only, with the webhook routes it creates or changes and with the global webhook target. An entry is a host, a host:port, or *.example.com for every subdomain. Empty means restricted tokens can not create routes or set the global target. Unrestricted tokens and the admin interface are not limited by it'
        )
        .label('WebhookRouteTargetHosts'),

    notifyHeaders: Joi.array()
        .items(Joi.string().trim().lowercase().max(256).example('List-ID').label('NotifyHeaderEntry'))
        .description('Message headers to include in webhooks. Listing OTP-Token also adds the otp field (the one-time passcode) to messageNew payloads')
        .label('NotifyHeaders'),

    /* ──────────────  URLs  ────────────── */

    serviceUrl: Joi.string()
        .uri({ scheme: ['http', 'https'], allowRelative: false })
        .allow('')
        .example('https://emailengine.example.com')
        .description('Base URL of this EmailEngine instance (used for generating public URLs, path component is ignored)')
        .label('ServiceURL'),

    notificationBaseUrl: Joi.string()
        .uri({ scheme: ['http', 'https'], allowRelative: false })
        .allow('', null)
        .example('https://emailengine.example.com/notifications')
        .description('Public callback URL for external OAuth providers. Falls back to serviceUrl if not set')
        .label('NotificationBaseUrl'),

    /* ──────────────  Tracking  ────────────── */

    trackSentMessages: deprecated(formBoolean(), 'trackSentMessages'),

    trackClicks: formBoolean().description('Rewrite links in outgoing HTML emails to track click-through rates'),

    trackOpens: formBoolean().description('Insert a tracking pixel in outgoing HTML emails to detect when messages are opened'),

    /* ──────────────  IMAP  ────────────── */

    imapIndexer: Joi.string()
        .empty('')
        .trim()
        .valid('full', 'fast')
        .example('full')
        .description('How much of a mailbox EmailEngine tracks on each sync')
        .meta({ enumDescriptions: ENUM_DESCRIPTIONS.imapIndexer, usage: FIELD_USAGE.imapIndexer })
        .label('ImapIndexer'),

    resolveGmailCategories: formBoolean().description('Detect the Gmail tab (Primary, Social, Promotions, etc.) of messages on IMAP connections'),

    ignoreMailCertErrors: formBoolean().description(
        'Allow connections to mail servers with self-signed or invalid TLS certificates (not recommended for production)'
    ),

    /* ──────────────  OpenAI  ────────────── */

    generateEmailSummary: formBoolean().description('Generate AI-powered summaries for incoming emails using OpenAI'),

    // The separate risk assessment call left in 2023. The key is still accepted and dropped so a
    // client that sends it keeps working
    generateRiskAssessment: deprecated(Joi.any().strip(), 'generateRiskAssessment'),

    openAiAPIKey: Joi.string().allow('').example('sk-…').description('Your OpenAI API key for AI features').label('OpenAiAPIKey'),
    openAiModel: Joi.string()
        .allow('')
        .example(AI_DEFAULT_MODEL)
        .description(`Model name for AI processing. Empty means the built-in default, ${AI_DEFAULT_MODEL}`)
        .label('OpenAiModel'),

    openAiAPIUrl: Joi.string()
        .uri({ scheme: ['http', 'https'], allowRelative: false })
        .allow('')
        .example('https://api.openai.com')
        .description('Base URL for the OpenAI API')
        .meta({ usage: FIELD_USAGE.openAiAPIUrl })
        .label('OpenAiAPIUrl'),

    openAiTemperature: Joi.number()
        .allow('')
        .min(0)
        .max(2)
        .example(0.8)
        .description('Controls randomness in AI responses (0 = deterministic, 2 = very creative). Not sent to a reasoning model while it reasons')
        .label('OpenAiTemperature'),

    openAiTopP: Joi.number()
        .allow('')
        .min(0)
        .max(1)
        .example(0.1)
        .description('Nucleus sampling parameter for AI text generation (0-1, lower = more focused). Not sent to a reasoning model while it reasons')
        .label('OpenAiTopP'),

    openAiReasoningEffort: Joi.string()
        .valid(...REASONING_EFFORTS)
        .allow('')
        .example('low')
        .description(
            'Reasoning effort for reasoning models such as GPT-5 and later. Empty sends "low" to those models and nothing to others. A value the model refuses is dropped'
        )
        .label('OpenAiReasoningEffort'),

    openAiMaxTokens: Joi.number()
        .allow('')
        .min(0)
        .example(AI_DEFAULT_MAX_TOKENS)
        .description(
            `Token budget for the prompt sent to the model, the instructions and the email together. The email text is cut to fit. Defaults to ${AI_DEFAULT_MAX_TOKENS}`
        )
        .label('OpenAiMaxTokens'),

    openAiPrompt: Joi.string()
        .allow('')
        .max(1024 * 1024)
        .example('Return a JSON object with the property "language", the ISO 639-1 code of the language the email is written in.')
        .description(
            'Instructions for the AI, sent as the system message ahead of the email. They say which JSON properties to return. Empty means the built-in instructions'
        )
        .label('OpenAiPrompt'),

    // Embeddings generation left with the Document Store in 2.82.0. The key is still accepted and
    // dropped so a client that sends it keeps working; storing it would only bump the AI settings
    // version for a value nothing reads
    openAiGenerateEmbeddings: deprecated(Joi.any().strip(), 'openAiGenerateEmbeddings'),

    /* ──────────────  Webhook Filters  ────────────── */

    inboxNewOnly: formBoolean().description('Trigger "messageNew" webhooks only for messages arriving in the Inbox folder'),

    /* ──────────────  Security  ────────────── */

    serviceSecret: Joi.string()
        .allow('')
        .example('verysecret')
        .description('HMAC secret for signing API requests and validating webhooks')
        .label('ServiceSecret'),

    authServer: Joi.string()
        .uri({ scheme: ['http', 'https'], allowRelative: false })
        .allow('')
        .example('https://api.example.com/email/auth')
        .description('External authentication service URL for retrieving mailbox credentials dynamically')
        .label('AuthServer'),

    // Off by default: browser support is still limited, the protocol is a draft standard, and a
    // bound session that cannot renew its credential is signed out (lib/dbsc)
    dbscEnabled: formBoolean()
        .example(false)
        .description(
            "Bind admin sessions to a key kept in the signed-in device's security hardware (Device Bound Session Credentials), in browsers that support it, so a copied session cookie stops working within minutes. Requires an https serviceUrl. Disabled by default"
        ),

    // Off by default: it adds a write to the hot path of every authenticated request, and most
    // instances will never read the result
    tokenAuditLog: formBoolean()
        .example(false)
        .description(
            'Record which requests each access token makes, readable at GET /v1/tokens/{token}/log. Disabled by default, and entries only exist from the point it is enabled'
        ),

    tokenLogEntries: Joi.number()
        .integer()
        .empty('')
        .min(1)
        .max(1000000)
        .allow(null)
        .example(TOKEN_LOG_ENTRIES_DEFAULT)
        .description(
            `Requests retained per access token in the audit log (default ${TOKEN_LOG_ENTRIES_DEFAULT}). A full log of typical entries is roughly 170KB of Redis per token. EENGINE_TOKEN_LOG_ENTRIES overrides it`
        ),

    tokenLogAge: Joi.number()
        .integer()
        .empty('')
        .min(1)
        .allow(null)
        .example(TOKEN_LOG_AGE_DEFAULT)
        .description(
            `How long a token's audit log survives its last use, in seconds (default ${TOKEN_LOG_AGE_DEFAULT}, 7 days). EENGINE_TOKEN_LOG_AGE overrides it`
        ),

    /* ──────────────  Proxy  ────────────── */

    proxyEnabled: formBoolean().description(
        'Route all outbound connections through a proxy server: IMAP and SMTP sessions as well as HTTP/HTTPS requests (Gmail API, Microsoft Graph, OAuth2 token exchange, webhooks, license validation) unless a dedicated HTTP proxy is configured'
    ),
    proxyUrl: Joi.string()
        .uri({ scheme: ['http', 'https', 'socks', 'socks4', 'socks4a', 'socks5'], allowRelative: false })
        .allow('')
        .example('socks5://proxy.example.com:1080')
        .description('Proxy server URL for outbound connections')
        .label('ProxyURL'),

    /* ──────────────  HTTP Proxy  ────────────── */

    httpProxyEnabled: formBoolean().description(
        'Route outbound HTTP/HTTPS requests (webhooks, OAuth2 token exchange, Gmail API and Microsoft Graph calls, license validation) through a dedicated proxy instead of the global proxy'
    ),
    httpProxyUrl: Joi.string()
        .uri({ scheme: ['http', 'https', 'socks', 'socks4', 'socks4a', 'socks5'], allowRelative: false })
        .allow('')
        .example('http://proxy.example.com:8080')
        .description('Dedicated proxy URL for outbound HTTP/HTTPS requests. When not set, HTTP/HTTPS requests use the global proxy')
        .label('HttpProxyURL'),

    /* ──────────────  SMTP  ────────────── */

    smtpEhloName: Joi.string()
        .hostname()
        .allow('', null)
        .example('relay.example.com')
        .description('Hostname to use in SMTP EHLO/HELO commands (defaults to system hostname)'),

    /* ──────────────  Webhook Payload  ────────────── */

    notifyText: formBoolean().description('Include plain text message content in webhook payloads'),
    notifyWebSafeHtml: formBoolean().description('Send sanitized HTML in webhooks, with quoted thread history folded into a collapsed block'),
    disableThreadCollapse: formBoolean()
        .allow(null)
        .description(
            'Stop web-safe HTML (in webhooks and in message responses that ask for it) from folding quoted thread history into a collapsed block. EENGINE_DISABLE_THREAD_COLLAPSE overrides it'
        ),
    notifyMarkdown: formBoolean().description(
        'Include a Markdown rendering of the message body (text.markdown) in messageNew webhooks, made from the web-safe HTML. Needs notifyText'
    ),
    notifyNewContentOnly: formBoolean().description(
        'Remove quoted thread history, signatures and disclaimers from the web-safe HTML and the Markdown in messageNew webhooks, and report what was removed in text.removed. The raw text and HTML parts are not changed. Needs notifyText'
    ),
    notifyTextSize: Joi.number().integer().min(0).example(1048576).description('Maximum size (in bytes) of text content to include in webhook payloads'),
    notifyAttachments: formBoolean().description('Include attachment data in webhook payloads'),
    notifyAttachmentSize: Joi.number().integer().min(0).example(5242880).description('Maximum size (in bytes) per attachment to include in webhook payloads'),
    notifyCalendarEvents: formBoolean().description('Include parsed calendar event data in webhook payloads'),

    /* ──────────────  Calendars and contacts  ────────────── */

    ...(pimFeatureEnabled
        ? {
              calendarSyncDefault: Joi.boolean()
                  .example(false)
                  .description('Sync calendars of a new account that does not say itself (its calendarSync). Default false'),
              contactSyncDefault: Joi.boolean()
                  .example(false)
                  .description('Sync contacts of a new account that does not say itself (its contactSync). Default false'),
              taskSyncDefault: Joi.boolean().example(false).description('Sync tasks of a new account that does not say itself (its taskSync). Default false'),
              calendarSyncInterval: Joi.number()
                  .integer()
                  .min(60)
                  .max(86400)
                  .example(300)
                  .description('Seconds between calendar sync rounds of an account whose calendars have no push notifications (default 300)'),
              contactSyncInterval: Joi.number()
                  .integer()
                  .min(60)
                  .max(86400)
                  .example(900)
                  .description('Seconds between contacts sync rounds (default 900). Google and CardDAV contacts have no push notifications'),
              pimIndexLimit: Joi.number()
                  .integer()
                  .min(100)
                  .max(10000000)
                  .example(50000)
                  .description(
                      'The most events, or contacts, the sync index of one account may hold (default 50000). Past it, that feature stops syncing for the account'
                  )
          }
        : {}),

    /* ──────────────  MCP  ────────────── */

    mcpEnabled: formBoolean()
        .example(false)
        .description(
            'Enable the MCP (Model Context Protocol) endpoint at /mcp, which lets AI agents work with the connected email accounts using access tokens. Disabled by default'
        ),

    mcpOAuthEnabled: formBoolean()
        .example(false)
        .description(
            'Enable the built-in OAuth2 authorization server for the MCP endpoint, used by MCP clients that cannot be configured with a static access token. Requires mcpEnabled and a configured serviceUrl. Disabled by default'
        ),

    /* ──────────────  Document Store (removed)  ────────────── */

    // The one Document Store setting still read after the removal: while it is on, the admin UI
    // and the startup log say where the feature went. Kept in the schema so an API-only
    // deployment can switch the notice off through POST /v1/settings
    documentStoreEnabled: deprecated(formBoolean(), 'documentStoreEnabled'),

    /* ──────────────  Logging  ────────────── */

    logs: Joi.object({
        all: apiBoolean().default(false).example(false).description('Enable detailed logging for all email accounts'),
        maxLogLines: Joi.number()
            .integer()
            .min(0)
            .max(MAX_LOG_LINES)
            .default(10000)
            .example(10000)
            .description('Maximum number of log entries to retain per account')
    }).label('LogSettings'),

    /* ──────────────  Error Reporting  ────────────── */

    sentryEnabled: formBoolean()
        .example(false)
        .description(
            'Send unhandled error reports to a Sentry server. Applied at runtime, no restart needed. Ignored when the SENTRY_DSN environment variable is set'
        ),

    sentryDsn: Joi.string()
        .uri({ scheme: ['http', 'https'], allowRelative: false })
        .allow('', null)
        .example('https://public-key@sentry.example.com/1')
        .description('Sentry DSN to send error reports to. If empty, reports go to the Sentry instance run by the EmailEngine developers')
        .label('SentryDsn'),

    /* ──────────────  Local Address Strategy  ────────────── */

    imapStrategy: Joi.string()
        .empty('')
        .valid(...ADDRESS_STRATEGIES.map(entry => entry.key))
        .description(
            'How the local IP address is picked for mailbox access when there are several: IMAP sessions, Gmail API and MS Graph requests, and the OAuth2 token requests of every account'
        )
        .meta({ enumDescriptions: ENUM_DESCRIPTIONS.addressStrategy })
        .label('ImapStrategy'),

    smtpStrategy: Joi.string()
        .empty('')
        .valid(...ADDRESS_STRATEGIES.map(entry => entry.key))
        .description('How the local IP address is picked for sending over SMTP when there are several')
        .meta({ enumDescriptions: ENUM_DESCRIPTIONS.addressStrategy })
        .label('SmtpStrategy'),

    localAddresses: Joi.array()
        .items(
            Joi.string()
                .ip({ version: ['ipv4', 'ipv6'], cidr: 'forbidden' })
                .example('198.51.100.24')
                .label('LocalAddressEntry')
        )
        .single()
        .description('List of local IP addresses to use for outbound connections (requires appropriate network configuration)')
        .label('LocalAddresses'),

    /* ──────────────  Built-in SMTP Server  ────────────── */

    smtpServerEnabled: formBoolean().description('Enable the built-in SMTP server for receiving emails'),
    smtpServerPort: Joi.number().integer().min(0).max(65535).empty('').example(2525).description('Port number for the built-in SMTP server'),
    smtpServerHost: Joi.string()
        .ip({ version: ['ipv4', 'ipv6'], cidr: 'forbidden' })
        .empty('')
        .example('0.0.0.0')
        .description('IP address to bind the SMTP server to (empty = all interfaces)'),
    smtpServerProxy: formBoolean().description(
        'Enable PROXY protocol support for the SMTP server. The PROXY header is accepted from any peer, so the port must only be reachable through the proxy'
    ),
    smtpServerAuthEnabled: formBoolean().description('Require SMTP authentication for incoming connections'),
    smtpServerPassword: Joi.string()
        .empty('')
        .allow(null)
        .max(1024)
        .example('verysecret')
        .description(
            'Password that signs in to any account over SMTP (null = no shared password, access tokens still work). See smtpServerAuthEnabled for turning authentication off'
        ),
    smtpServerTLSEnabled: formBoolean().description('Serve the SMTP submission server over implicit TLS. STARTTLS is never offered'),

    /* ──────────────  TLS Certificates  ────────────── */

    tlsProvisioning: Joi.string()
        .empty('')
        .valid('acme', 'manual', 'self-signed')
        .example('acme')
        .description(
            'Where the TLS certificate for the built-in listeners comes from: "acme" orders one from Let\'s Encrypt, "manual" uses the certificate uploaded through the admin UI, "self-signed" stops trying to get a real one'
        )
        .label('TlsProvisioning'),

    tlsHostnames: Joi.array()
        .items(
            Joi.string()
                .max(255)
                .lowercase()
                .pattern(/^[a-z0-9._:-]+$/i)
                // The colon is for a bare IPv6 literal. A host:port pasted out of a mail client's
                // settings is not a name a certificate can be issued for, and it used to be stored
                // as one: a permanently failing order, and a reachability check made against the
                // IMAPS port in plain HTTP.
                .custom((value, helpers) => (value.includes(':') && net.isIP(value) !== 6 ? helpers.message('{{#label}} must not include a port') : value))
                .example('smtp.example.com')
                .label('TlsHostnameEntry')
        )
        .single()
        .description(
            'Additional hostnames to hold certificates for, beyond the Service URL hostname. Each one is ordered separately and served over SNI, so a mail client connecting to smtp.example.com is offered a certificate for that name'
        )
        .label('TlsHostnames'),

    ...Object.fromEntries(TLS_LISTENERS.map(listener => [listener.settingKey, tlsCertificateChoice(listener)])),

    /* ──────────────  IMAP Proxy  ────────────── */

    imapProxyServerEnabled: formBoolean().description('Enable the IMAP proxy server'),
    imapProxyServerPort: Joi.number().integer().min(0).max(65535).empty('').example(9993).description('Port number for the IMAP proxy server'),
    imapProxyServerHost: Joi.string()
        .ip({ version: ['ipv4', 'ipv6'], cidr: 'forbidden' })
        .empty('')
        .example('0.0.0.0')
        .description('IP address to bind the IMAP proxy to (empty = all interfaces)'),
    imapProxyServerProxy: formBoolean().description(
        'Enable PROXY protocol support for the IMAP proxy. The PROXY header is accepted from any peer, so the port must only be reachable through the proxy'
    ),
    imapProxyServerPassword: Joi.string()
        .empty('')
        .allow(null)
        .max(1024)
        .example('verysecret')
        .description('Password that signs in to any account over the IMAP proxy (null = no shared password, access tokens still work)'),
    imapProxyServerTLSEnabled: formBoolean().description('Enable TLS support for the IMAP proxy'),

    /* ──────────────  Queue & Delivery  ────────────── */

    queueKeep: Joi.number().integer().empty('').min(0).example(50).description('Number of completed and failed queue entries to retain for debugging'),

    queueKeepFailed: Joi.number()
        .integer()
        .empty('')
        .min(1)
        .allow(null)
        .example(FAILED_JOB_RETENTION_COUNT_DEFAULT)
        .description(
            `Failed queue entries retained per queue, at least (default ${FAILED_JOB_RETENTION_COUNT_DEFAULT}); a higher queueKeep raises it. EENGINE_QUEUE_KEEP_FAILED overrides it`
        ),

    queueKeepFailedAge: Joi.number()
        .integer()
        .empty('')
        .min(1)
        .allow(null)
        .example(FAILED_JOB_RETENTION_AGE_DEFAULT)
        .description(
            `How long failed queue entries are retained, in seconds (default ${FAILED_JOB_RETENTION_AGE_DEFAULT}, 7 days). EENGINE_QUEUE_KEEP_FAILED_AGE overrides it`
        ),

    queueKeepFailedContent: Joi.number()
        .integer()
        .empty('')
        .min(0)
        .allow(null)
        .example(DEFAULT_FAILED_CONTENT_RETENTION_COUNT)
        .description(
            `How many of the most recent failed messages keep their content so they can be retried (default ${DEFAULT_FAILED_CONTENT_RETENTION_COUNT}, 0 keeps none). EENGINE_QUEUE_KEEP_FAILED_CONTENT overrides it`
        ),

    queueKeepFailedContentSize: Joi.number()
        .integer()
        .empty('')
        .min(0)
        .allow(null)
        .example(DEFAULT_FAILED_CONTENT_RETENTION_SIZE)
        .description(
            `Total size of the retained failed-message content, in bytes (default 100MB, 0 keeps none). EENGINE_QUEUE_KEEP_FAILED_CONTENT_SIZE overrides it`
        ),

    deliveryAttempts: Joi.number()
        .integer()
        .empty('')
        .min(0)
        .example(10)
        .description(`Maximum number of delivery attempts before marking a message as permanently failed, at most ${MAX_DELIVERY_ATTEMPTS}`),

    gmailSubscriptionTtl: Joi.number()
        .integer()
        .empty('')
        .min(0)
        .max(365)
        .example(31)
        .description('Gmail Pub/Sub subscription inactivity expiration in days. Empty for Google default (31 days), 0 for no expiration.')
        .label('GmailSubscriptionTTL'),

    /* ──────────────  Templates  ────────────── */

    templateHeader: Joi.string()
        .empty('')
        .trim()
        .max(1024 * 1024)
        .example('<div class="brand-bar">Acme Mail</div>')
        .description('Custom HTML to inject at the top of hosted pages (e.g., for branding)'),
    templateHtmlHead: Joi.string()
        .empty('')
        .trim()
        .max(1024 * 1024)
        .example('<link rel="stylesheet" href="https://example.com/brand.css">')
        .description('Custom HTML to inject into the <head> section of hosted pages (e.g., for analytics)'),

    /* ──────────────  Pre-processing  ────────────── */

    scriptEnv: Joi.string()
        .empty('')
        .trim()
        .max(1024 * 1024)
        .custom(value => {
            if (!value?.trim()) return value;
            let parsed;
            try {
                parsed = JSON.parse(value);
            } catch {
                throw new Error('Value must be valid JSON');
            }
            if (typeof parsed !== 'object' || parsed === null) throw new Error('Value must be a JSON object');
            return value;
        }, 'JSON validation')
        .example('{"key":"value"}')
        .description('JSON object containing environment variables available to pre-processing scripts'),

    /* ──────────────  Reverse Proxy  ────────────── */

    enableApiProxy: formBoolean().description('Trust X-Forwarded-* headers when behind a reverse proxy'),

    /* ──────────────  Locale & Branding  ────────────── */

    locale: Joi.string()
        .max(100)
        .example('fr')
        .valid(...locales.map(l => l.locale))
        .description('Default language/locale for the user interface')
        .label('SettingsLocale'),
    timezone: Joi.string().max(100).example('Europe/Tallinn').description('Default timezone for date/time display (IANA timezone identifier)'),
    pageBrandName: Joi.string().allow('', null).max(1024).example('EmailEngine').description('Brand name displayed in page titles'),

    /* ──────────────  LLM Pre-processing  ────────────── */

    openAiPreProcessingFilter: aiFilterSchema
        .allow(null)
        .custom(value => normalizeAiFilter(value), 'normalize the AI filter, an empty one to null')
        .example({ paths: ['\\Inbox'], conditions: [{ field: 'data.from.address', op: 'endsWith', values: ['@example.com'] }] }),

    openAiPreProcessingFn: Joi.string()
        .allow('')
        .max(512 * 1024)
        .example('return true; // pass every email')
        .description(
            `Deprecated: the script stops running after ${SCRIPT_ROUTES_REMOVAL_DATE}. Use openAiPreProcessingFilter, whose accounts, folders and conditions replace it; while that is set, this script is not run. JavaScript function to filter emails before AI processing (return true to process, false to skip)`
        ),

    /* ──────────────  IMAP ID Extension  ────────────── */

    imapClientName: Joi.string().allow('').max(1024).example('EmailEngine').description('Client name advertised via IMAP ID extension'),
    imapClientVersion: Joi.string().allow('').max(1024).example('1.3.45').description('Client version advertised via IMAP ID extension'),
    imapClientVendor: Joi.string().allow('').max(1024).example('Postal Systems').description('Vendor name advertised via IMAP ID extension'),
    imapClientSupportUrl: Joi.string()
        .allow('')
        .uri({ scheme: ['http', 'https', 'mailto'], allowRelative: false })
        .example('https://emailengine.app/support')
        .description('Support URL advertised via IMAP ID extension'),

    /* ──────────────  Export  ────────────── */

    exportMaxConcurrent: Joi.number().integer().min(1).max(100).example(2).description('Maximum concurrent exports per account'),

    exportMaxGlobalConcurrent: Joi.number().integer().min(1).max(100).example(8).description('Maximum concurrent exports system-wide across all accounts'),

    gmailExportBatchSize: Joi.number()
        .integer()
        .min(1)
        .max(50)
        .example(10)
        .description('Number of parallel message fetch requests for Gmail export operations (default: 10, max: 50)'),

    outlookExportBatchSize: Joi.number()
        .integer()
        .min(1)
        .max(20)
        .example(20)
        .description('Messages per batch request of an Outlook export (default: 20, max: 20 - MS Graph API limit)'),

    exportMaxMessages: Joi.number().integer().min(1).max(10000000).example(500000).description('Maximum number of messages per export (default: 500000)'),

    exportMaxSize: Joi.number().integer().min(1).example(10737418240).description('Maximum export file size in bytes (default: 10GB)'),

    exportMaxMessageSize: Joi.number()
        .integer()
        .min(1)
        .example(52428800)
        .description('Maximum size of a single message included in an export, in bytes. Larger messages are skipped (default: 50MB)'),

    exportMaxAge: Joi.number()
        .integer()
        .min(60000)
        .example(86400000)
        .description('How long a finished export is kept before it is deleted, in milliseconds (default: 24 hours)')
};

// The per-account proxy. Covers every outbound connection made for the account, as the instance-wide
// proxy does for all of them (see getAccountHttpRoute() in lib/utils/network.js)
const accountProxySchema = settingsSchema.proxyUrl
    .description(
        'Proxy for this account, used instead of the instance-wide proxy: its IMAP and SMTP connections and, for an OAuth2 account, its token requests and Gmail API or MS Graph API calls'
    )
    .label('AccountProxyURL');

// A message sender or recipient address. joi's default 64 octet local part limit is dropped, since
// real services issue longer addresses their own MX accepts (ClickUp task addresses run to 65 octets);
// the 254 overall cap joi applied before is kept, and domain label limits still apply.
const mailboxAddressSchema = Joi.string().email({ ignoreLength: true }).max(254);

const addressSchema = Joi.object({
    name: Joi.string().trim().empty('').max(256).example('Some Name').description('Display name for the email address'),
    address: mailboxAddressSchema.example('user@example.com').required().description('Email address')
})
    .description('Email address with optional display name')
    .label('EmailAddress');

// generate a list of boolean values
/**
 * Whether a setting is hidden from the published document, which is how a deprecated key stays
 * accepted without being advertised. The one spelling of the check: lib/api-routes/settings-routes.js
 * reads it too, to decide which settings the MCP tools offer.
 *
 * @param {String} key - a settingsSchema key
 * @returns {Boolean}
 */
const isHiddenSetting = key => !!settingsSchema[key] && (settingsSchema[key].describe().metas || []).some(meta => meta && meta.swaggerHidden);

// The selectors GET /v1/settings takes, one per setting. Built from a fresh apiBoolean(), so the
// hidden marker on the setting itself did not carry over and the document offered a query argument for
// every removed feature whose setting is still accepted (documentStoreEnabled and two others).
const settingsQuerySchema = Object.fromEntries(
    Object.keys(Object.assign({ eventTypes: true }, settingsSchema)).map(key => {
        const selector = apiBoolean()
            .default(false)
            .description(key === 'eventTypes' ? 'Include the list of webhook event types in the response' : `Include the \`${key}\` setting in the response`);
        return [key, isHiddenSetting(key) ? selector.meta({ swaggerHidden: true }) : selector];
    })
);

const imapMaxIdleTimeSchema = Joi.number()
    .integer()
    .min(IMAP_MAX_IDLE_TIME_MIN)
    .max(IMAP_MAX_IDLE_TIME_MAX)
    .example(2 * 60 * 1000)
    .description('Restart IDLE after this many milliseconds. Also caps the polling interval for servers without IDLE support.')
    .meta({ usage: FIELD_USAGE.maxIdleTime });

// The `tls` object of an IMAP or SMTP configuration is merged as it is into the options the
// connection is opened with, so it names Node's TLS options and nothing else. It used to accept
// any key, which made it a second place to say where the connection goes: `path` connects to a
// Unix socket, `host` and `port` override the validated host and port, `lookup` and
// `localAddress` reroute it. The keys below are the ones that configure the TLS session itself
// (plus the client certificate for servers that ask for one).
const PEM_MAX = 64 * 1024;
const pemSchema = Joi.string().max(PEM_MAX);
const PEM_CERT_EXAMPLE = '-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----';
const PEM_KEY_EXAMPLE = '-----BEGIN PRIVATE KEY-----\nMIIE...\n-----END PRIVATE KEY-----';

// Whether a connection that starts in cleartext (`secure: false`) must upgrade with STARTTLS.
// Required unless set to false: left to chance, a server that does not advertise STARTTLS, or an
// attacker on the path who strips the advertisement, gets the password in cleartext. False is for
// a server on a trusted network that has no TLS at all. No default, so an update that does not
// mention the field keeps the stored value and a stored account without it reads as required.
function requireTlsSchema(label, base) {
    return (base || Joi.boolean())
        .example(true)
        .description(
            'Require STARTTLS when secure is false. Defaults to true: the connection fails if the server does not offer STARTTLS or the upgrade fails. Set to false only for a server on a trusted network that has no TLS at all'
        )
        .label(label);
}

function tlsOptionsSchema(label, opts) {
    opts = opts || {};
    let rejectUnauthorized = Joi.boolean().example(true).description('Reject connections to servers with invalid TLS certificates');
    if (opts.withDefaults) {
        rejectUnauthorized = rejectUnauthorized.default(true);
    }

    return Joi.object({
        rejectUnauthorized,
        minVersion: Joi.string().max(256).example('TLSv1.2').description('Minimum TLS version to accept (e.g., "TLSv1.2", "TLSv1.3")'),
        maxVersion: Joi.string().max(256).example('TLSv1.3').description('Maximum TLS version to accept'),
        servername: Joi.string()
            .max(256)
            .example('imap.example.com')
            .description('Server name for SNI and certificate validation, when it differs from the host'),
        ciphers: Joi.string().max(1024).example('HIGH:!aNULL:!MD5').description('Cipher suite specification, in OpenSSL format'),
        ca: Joi.alternatives()
            .try(pemSchema.example(PEM_CERT_EXAMPLE), Joi.array().items(pemSchema.example(PEM_CERT_EXAMPLE)).max(32).example([PEM_CERT_EXAMPLE]))
            .example(PEM_CERT_EXAMPLE)
            .description('Trusted CA certificates in PEM format, replacing the default trust store')
            .label('TlsCaCertificates'),
        cert: pemSchema.example(PEM_CERT_EXAMPLE).description('Client certificate in PEM format, for servers that require one'),
        key: pemSchema.example(PEM_KEY_EXAMPLE).description('Private key of the client certificate in PEM format'),
        passphrase: Joi.string().max(1024).example('key passphrase').description('Passphrase of the client certificate private key'),
        honorCipherOrder: Joi.boolean().example(false).description('Prefer the ciphers in the order given rather than the order the server lists them'),
        ecdhCurve: Joi.string().max(256).example('auto').description('ECDH curve name or list for key agreement'),
        sigalgs: Joi.string().max(1024).example('RSA-PSS+SHA256:ECDSA+SHA256').description('Supported signature algorithms, colon separated'),
        secureOptions: Joi.number().integer().example(0).description('OpenSSL option flags, as a number')
    })
        .description('Advanced TLS configuration options')
        .label(label);
}

const imapSchema = {
    auth: Joi.object({
        user: Joi.string().max(256).required().example('myuser@gmail.com').description('Username or email address for IMAP authentication'),
        pass: Joi.string()
            .max(256)
            .example('verysecret')
            .description('Password for IMAP authentication')
            .when('accessToken', {
                is: Joi.exist().not(false, null),
                then: Joi.optional().valid(false, null),
                otherwise: Joi.required()
            }),
        accessToken: Joi.string()
            .allow(false)
            .max(4 * 4096)
            .example(false)
            .description('OAuth2 access token (when using OAuth2 instead of password authentication)')
            .label('ImapAccessToken')
    })
        .allow(false)
        .when('useAuthServer', {
            is: true,
            then: Joi.optional().valid(false, null),
            otherwise: Joi.optional()
        })
        .description('Authentication credentials for the IMAP server')
        .meta({ usage: FIELD_USAGE.imapAuth })
        .label('ImapAuthentication'),

    useAuthServer: Joi.boolean()
        .example(false)
        .description('Use external authentication server to retrieve credentials dynamically')
        .meta({ usage: FIELD_USAGE.useAuthServer }),

    host: Joi.string()
        .hostname()
        .when('disabled', {
            is: true,
            then: Joi.optional().allow(false, null),
            otherwise: Joi.required()
        })
        .example('imap.gmail.com')
        .description('IMAP server hostname'),
    port: Joi.number()
        .integer()
        .min(1)
        .max(65535)
        .when('disabled', {
            is: true,
            then: Joi.optional().allow(false, null),
            otherwise: Joi.required()
        })
        .example(993)
        .description('IMAP server port (typically 993 for IMAP over TLS, 143 for STARTTLS)'),
    secure: Joi.boolean().default(false).example(true).description('Use TLS encryption for the connection (true for port 993, false for STARTTLS on port 143)'),
    requireTLS: requireTlsSchema('ImapRequireTLS'),
    tls: tlsOptionsSchema('ImapTlsOptions', { withDefaults: true }),
    // the field name deliberately matches the ImapFlow option name - the stored
    // imap object is merged verbatim into the ImapFlow connection config
    disableIMAP4rev2: Joi.boolean()
        .example(false)
        .description('Do not use IMAP4rev2 even if the server supports it')
        .meta({ usage: FIELD_USAGE.disableIMAP4rev2 }),
    resyncDelay: Joi.number().integer().example(RESYNC_DELAY).description('Delay in seconds between full mailbox resynchronizations').default(RESYNC_DELAY),
    maxIdleTime: imapMaxIdleTimeSchema,
    disabled: Joi.boolean().example(false).description('Temporarily disable IMAP operations for this account'),

    sentMailPath: Joi.string()
        .allow(null)
        .max(1024)
        .example('Sent Mail')
        .description('Custom folder path for sent messages. Defaults to auto-detected "Sent" folder. Set to null to use default.'),
    draftsMailPath: Joi.string()
        .allow(null)
        .max(1024)
        .example('Drafts')
        .description('Custom folder path for draft messages. Defaults to auto-detected "Drafts" folder. Set to null to use default.'),
    junkMailPath: Joi.string()
        .allow(null)
        .max(1024)
        .example('Junk')
        .description('Custom folder path for spam/junk messages. Defaults to auto-detected "Junk" folder. Set to null to use default.'),
    trashMailPath: Joi.string()
        .allow(null)
        .max(1024)
        .example('Trash')
        .description('Custom folder path for deleted messages. Defaults to auto-detected "Trash" folder. Set to null to use default.'),
    archiveMailPath: Joi.string()
        .allow(null)
        .max(1024)
        .example('Archive')
        .description('Custom folder path for archived messages. Defaults to auto-detected "Archive" folder. Set to null to use default.')
};

const smtpSchema = {
    auth: Joi.object({
        user: Joi.string().max(256).required().example('myuser@gmail.com').description('Username or email address for SMTP authentication'),
        pass: Joi.string()
            .max(256)
            .example('verysecret')
            .description('Password for SMTP authentication')
            .when('accessToken', {
                is: Joi.exist().not(false, null),
                then: Joi.optional().valid(false, null),
                otherwise: Joi.required()
            }),
        accessToken: Joi.string()
            .allow(false)
            .max(4 * 4096)
            .example(false)
            .description('OAuth2 access token (when using OAuth2 instead of password authentication)')
            .label('SmtpAccessToken')
    })
        .allow(false)
        .when('useAuthServer', {
            is: true,
            then: Joi.optional().valid(false, null),
            otherwise: Joi.optional()
        })
        .description('Authentication credentials for the SMTP server')
        .meta({ usage: FIELD_USAGE.smtpAuth })
        .label('SmtpAuthentication'),

    useAuthServer: Joi.boolean()
        .example(false)
        .description('Use external authentication server to retrieve credentials dynamically')
        .meta({ usage: FIELD_USAGE.useAuthServer }),

    host: Joi.string().hostname().required().example('smtp.gmail.com').description('SMTP server hostname'),
    port: Joi.number()
        .integer()
        .min(1)
        .max(65535)
        .required()
        .example(587)
        .description('SMTP server port (typically 587 for STARTTLS, 465 for SMTP over TLS, 25 for unencrypted)'),
    secure: Joi.boolean()
        .default(false)
        .example(false)
        .description('Use TLS encryption from the start (true for port 465, false for STARTTLS on ports 587/25)'),
    requireTLS: requireTlsSchema('SmtpRequireTLS'),
    tls: tlsOptionsSchema('SmtpTlsOptions', { withDefaults: true })
};

const oauth2AuthSchema = Joi.object({
    user: Joi.string().max(256).example('user@outlook.com').description('Primary email account username'),
    delegatedUser: Joi.string().max(256).optional().example('shared.mailbox@outlook.com').description('Shared mailbox username (Microsoft 365 delegation)'),
    delegatedAccount: accountIdSchema
        .when('delegatedUser', {
            is: Joi.exist().not(false, null),
            then: Joi.optional(),
            otherwise: Joi.forbidden()
        })
        .description(
            "Account ID to use for authenticating the shared mailbox. When provided, EmailEngine uses this account's credentials instead of creating new ones."
        )
})
    .required()
    .when('authorize', {
        is: true,
        then: Joi.optional()
    })
    .label('OAuth2Authentication');

const oauth2Schema = {
    authorize: Joi.boolean().example(false).description('Request an OAuth2 authorization URL instead of directly configuring credentials'),
    redirectUrl: Joi.string()
        .empty('')
        .uri({ scheme: ['http', 'https'], allowRelative: false })
        .example('https://myapp/account/settings.php')
        .description('URL to redirect to after OAuth2 authorization completes (only used when authorize=true)')
        .when('authorize', {
            is: true,
            then: Joi.optional(),
            otherwise: Joi.optional().valid(false, null)
        })
        .label('OAuth2RedirectUrl'),

    provider: Joi.string().max(256).example('AAABhaBPHscAAAAH').description('OAuth2 Application ID configured in EmailEngine').label('OAuth2AppProvider'),

    auth: oauth2AuthSchema,

    useAuthServer: Joi.boolean()
        .example(false)
        .description('Use external authentication server for token management instead of EmailEngine')
        .meta({ usage: FIELD_USAGE.useAuthServer }),

    accessToken: Joi.string()
        .max(4 * 4096)
        .example('ya29.a0ARrdaM8a...')
        .description('OAuth2 access token for the email account')
        .label('OAuth2SchemaAccessToken'),
    refreshToken: Joi.string()
        .max(4 * 4096)
        .example('1//09Ie3CtORQYm...')
        .description('OAuth2 refresh token for obtaining new access tokens'),

    authority: deprecated(Joi.string().trim().empty('').max(1024).example('consumers'), 'oauth2.authority').label('SupportedAccountTypes'),

    expires: Joi.date().iso().example('2021-03-22T13:13:31.000Z').description('Access token expiration timestamp')
};

const partialSchema = Joi.boolean()
    .example(false)
    .description('Update only the provided fields instead of replacing the entire configuration')
    .meta({ usage: FIELD_USAGE.partialUpdate })
    .default(false);

const imapUpdateSchema = {
    partial: partialSchema,

    auth: Joi.object({
        user: Joi.string().max(256).required().example('myuser@gmail.com').description('Username or email address for IMAP authentication'),
        pass: Joi.string()
            .max(256)
            .example('verysecret')
            .description('Password for IMAP authentication')
            .when('accessToken', {
                is: Joi.exist().not(false, null),
                then: Joi.optional().valid(false, null),
                otherwise: Joi.required()
            }),
        accessToken: Joi.string()
            .allow(false)
            .max(4 * 4096)
            .example(false)
            .description('OAuth2 access token (when using OAuth2 instead of password authentication)')
            .label('ImapUpdateAccessToken')
    })
        .allow(false)
        .when('useAuthServer', {
            is: true,
            then: Joi.optional().valid(false, null),
            otherwise: Joi.optional()
        })
        .description('Authentication credentials for the IMAP server')
        .meta({ usage: FIELD_USAGE.imapAuth })
        .label('ImapUpdateAuthentication'),

    useAuthServer: Joi.boolean()
        .example(false)
        .description('Use external authentication server to retrieve credentials dynamically')
        .meta({ usage: FIELD_USAGE.useAuthServer }),

    host: Joi.string().hostname().example('imap.gmail.com').description('IMAP server hostname'),
    port: Joi.number().integer().min(1).max(65535).example(993).description('IMAP server port'),
    secure: Joi.boolean().example(true).description('Use TLS encryption for the connection'),
    requireTLS: requireTlsSchema('ImapUpdateRequireTLS'),
    tls: tlsOptionsSchema('ImapUpdateTlsOptions'),
    disableIMAP4rev2: Joi.boolean()
        .example(false)
        .description('Do not use IMAP4rev2 even if the server supports it')
        .meta({ usage: FIELD_USAGE.disableIMAP4rev2 }),
    resyncDelay: Joi.number().integer().example(RESYNC_DELAY).description('Delay in seconds between full mailbox resynchronizations'),
    maxIdleTime: imapMaxIdleTimeSchema.allow(null),

    disabled: Joi.boolean().example(false).description('Temporarily disable IMAP operations for this account'),

    sentMailPath: Joi.string().allow(null).max(1024).example('Sent Mail').description('Custom folder path for sent messages. Set to null to use default.'),
    draftsMailPath: Joi.string().allow(null).max(1024).example('Drafts').description('Custom folder path for draft messages. Set to null to use default.'),
    junkMailPath: Joi.string().allow(null).max(1024).example('Junk').description('Custom folder path for spam/junk messages. Set to null to use default.'),
    trashMailPath: Joi.string().allow(null).max(1024).example('Trash').description('Custom folder path for deleted messages. Set to null to use default.'),
    archiveMailPath: Joi.string().allow(null).max(1024).example('Archive').description('Custom folder path for archived messages. Set to null to use default.')
};

const smtpUpdateSchema = {
    partial: partialSchema,
    auth: Joi.object({
        user: Joi.string().max(256).required().example('myuser@gmail.com').description('Username or email address for SMTP authentication'),
        pass: Joi.string()
            .max(256)
            .example('verysecret')
            .description('Password for SMTP authentication')
            .when('accessToken', {
                is: Joi.exist().not(false, null),
                then: Joi.optional().valid(false, null),
                otherwise: Joi.required()
            }),
        accessToken: Joi.string()
            .allow(false)
            .max(4 * 4096)
            .example(false)
            .description('OAuth2 access token (when using OAuth2 instead of password authentication)')
            .label('SmtpUpdateAccessToken')
    })
        .allow(false)
        .when('useAuthServer', {
            is: true,
            then: Joi.optional().valid(false, null),
            otherwise: Joi.optional()
        })
        .description('Authentication credentials for the SMTP server')
        .meta({ usage: FIELD_USAGE.smtpAuth })
        .label('SmtpUpdateAuthentication'),

    useAuthServer: Joi.boolean()
        .example(false)
        .description('Use external authentication server to retrieve credentials dynamically')
        .meta({ usage: FIELD_USAGE.useAuthServer }),

    host: Joi.string().hostname().example('smtp.gmail.com').description('SMTP server hostname'),
    port: Joi.number().integer().min(1).max(65535).example(587).description('SMTP server port'),
    secure: Joi.boolean().example(false).description('Use TLS encryption from the start'),
    requireTLS: requireTlsSchema('SmtpUpdateRequireTLS'),
    tls: tlsOptionsSchema('SmtpUpdateTlsOptions')
};

const oauth2UpdateSchema = {
    partial: partialSchema,

    authorize: Joi.boolean().example(false).description('Request an OAuth2 authorization URL instead of directly configuring credentials'),
    provider: Joi.string().max(256).example('AAABhaBPHscAAAAH').description('OAuth2 Application ID configured in EmailEngine').label('OAuth2UpdateAppProvider'),

    auth: oauth2AuthSchema,

    useAuthServer: Joi.boolean()
        .example(false)
        .description('Use external authentication server for token management instead of EmailEngine')
        .meta({ usage: FIELD_USAGE.useAuthServer }),

    accessToken: Joi.string()
        .max(4 * 4096)
        .example('ya29.a0ARrdaM8a...')
        .description('OAuth2 access token for the email account')
        .label('OAuth2UpdateAccessToken'),
    refreshToken: Joi.string()
        .max(4 * 4096)
        .example('1//09Ie3CtORQYm...')
        .description('OAuth2 refresh token for obtaining new access tokens'),
    authority: deprecated(Joi.string().trim().empty('').max(1024).example('consumers'), 'oauth2.authority').label('SupportedAccountTypes'),

    expires: Joi.date().iso().example('2021-03-22T13:13:31.000Z').description('Access token expiration timestamp')
};

const attachmentSchema = Joi.object({
    id: Joi.string().example('AAAAAgAACrIyLjI').description('Unique identifier for the attachment').label('AttachmentId'),
    contentType: Joi.string().example('image/gif').description('MIME type of the attachment'),
    encodedSize: Joi.number()
        .integer()
        .example(48)
        .description(
            'Size of the attachment as the mail server reports it. For IMAP accounts this is the encoded size of the MIME part (for base64 about 4/3 of the file); the Gmail API and MS Graph report the file size. Use `size` for the file size.'
        )
        .label('AttachmentEncodedSize'),
    size: Joi.number()
        .integer()
        .example(36)
        .description(
            'Size of the attachment file in bytes, as an estimate. For IMAP accounts it is computed from the encoded size, assuming base64 in 76 character lines, and is an upper bound for quoted-printable. MS Graph reports the size of the attachment item, which can be a little larger than the file'
        )
        .label('AttachmentSize'),
    embedded: Joi.boolean()
        .example(true)
        .description(
            'Whether the attachment belongs to the HTML content. IMAP and Gmail API accounts report whether it is inside a multipart/related part. MS Graph accounts report whether the HTML refers to it, and leave the field out unless the HTML was fetched as well'
        ),
    inline: Joi.boolean().example(true).description('Whether the attachment should be displayed inline rather than as a download'),
    encodedInMessage: Joi.boolean()
        .example(false)
        .description(
            'Whether the attachment is part of an enclosed message/rfc822 attachment rather than the message itself. Not returned for MS Graph accounts'
        ),
    contentId: Joi.string().example('<unique-image-id@localhost>').description('Content-ID header value used for embedding images in HTML'),
    filename: Joi.string().example('image.png').description('Original filename of the attachment'),
    method: Joi.string().example('REQUEST').description('Calendar method (REQUEST, REPLY, CANCEL, etc.) for iCalendar attachments')
}).label('AttachmentEntry');

// Response-side address entry. Mail servers can return name-only entries (empty address) and
// group-syntax artifacts (e.g. "undisclosed-recipients@") that are not valid email addresses,
// so this is laxer than the request-side addressSchema.
const responseAddressSchema = Joi.object({
    name: Joi.string().trim().empty('').max(256).example('Some Name').description('Display name for the email address'),
    address: Joi.string().allow('').example('user@example.com').description('Email address (can be empty for name-only entries)')
})
    .description('Email address with optional display name')
    .label('EmailAddressResponse');

const AddressListSchema = Joi.array().items(responseAddressSchema.label('RcptAddressEntry')).description('List of email addresses').label('AddressList');

// Request-side sender address - keeps strict email validation
const fromAddressSchema = addressSchema.example({ name: 'From Me', address: 'sender@example.com' }).description('Sender email address').label('FromAddress');

// Response-side sender address - lax, see responseAddressSchema
const responseFromAddressSchema = responseAddressSchema
    .example({ name: 'From Me', address: 'sender@example.com' })
    .description('Sender email address')
    .label('FromAddressResponse');

const emailIdSchema = Joi.string()
    .max(256)
    .example('1278455344230334865')
    .description('Globally unique email identifier (when supported by the email server)')
    .label('MessageEmailId');

const threadIdSchema = Joi.string()
    .example('1694936993596975454')
    .description('Thread identifier for email conversations (when supported by the email server)')
    .label('MessageThreadId');

// A provider id the caller supplies (a search by emailId or threadId, a reference threadId) is
// interpolated into a path segment of the provider's API URL. The response schemas above report
// whatever the provider handed out; the request-side ids below additionally have to stay inside
// their segment, see lib/utils/provider-id.js.
const requestEmailIdSchema = emailIdSchema.pattern(PROVIDER_ID_SEGMENT, 'provider id');
const requestThreadIdSchema = threadIdSchema.max(256).pattern(PROVIDER_ID_SEGMENT, 'provider id');

const messageSpecialUseSchema = Joi.string()
    .example('\\Sent')
    .valid('\\Drafts', '\\Junk', '\\Sent', '\\Trash', '\\Inbox')
    .description('Special folder type where this message is stored')
    .meta({ enumDescriptions: ENUM_DESCRIPTIONS.mailboxSpecialUse })
    .label('MessageSpecialUse');

const messageCategorySchema = Joi.string()
    .example('primary')
    .valid('primary', 'social', 'promotions', 'updates', 'forums')
    .description('Gmail inbox tab/category of the message (Gmail API accounts only)')
    .meta({ enumDescriptions: ENUM_DESCRIPTIONS.messageCategory })
    .label('MessageCategory');

const messageEntrySchema = Joi.object({
    id: Joi.string().example('AAAAAgAACrI').description('EmailEngine message identifier').label('MessageEntryId'),
    uid: Joi.number().integer().example(12345).description('IMAP UID (unique identifier within the mailbox). IMAP accounts only').label('MessageUid'),
    emailId: emailIdSchema,
    threadId: threadIdSchema,
    path: Joi.string()
        .example('INBOX')
        .description(
            'Mailbox folder path that contains this message. Returned with the message details, and by the Gmail API and MS Graph when listing a virtual folder like "\\\\All". IMAP listings do not carry it'
        ),
    date: Joi.date().iso().example('2021-03-22T13:13:31.000Z').description('Date when the message was received by the mail server'),
    draft: Joi.boolean().example(false).description('Whether this message is a draft'),
    unseen: Joi.boolean().example(true).description('Whether this message is unread'),
    flagged: Joi.boolean().example(true).description('Whether this message is flagged/starred'),
    answered: Joi.boolean().example(false).description('Whether this message has been answered (IMAP accounts only)'),
    size: Joi.number().integer().example(1040).description('Message size in bytes'),
    subject: Joi.string().allow('').example('What a wonderful message').description('Message subject line'),

    from: responseFromAddressSchema,
    replyTo: AddressListSchema,
    to: AddressListSchema,
    cc: AddressListSchema,
    messageId: Joi.string().example('<test123@example.com>').description('Message-ID header value'),
    inReplyTo: Joi.string().example('<7JBUMt0WOn+_==MOkaCOQ@mail.gmail.com>').description('Message-ID of the message this is replying to'),

    flags: Joi.array().items(Joi.string().example('\\Seen')).description('IMAP flags set on this message').label('FlagList'),
    labels: Joi.array().items(Joi.string().example('\\Important')).description('Gmail labels applied to this message').label('LabelList'),

    attachments: Joi.array().items(attachmentSchema).description('List of attachments').label('AttachmentList'),
    hasAttachments: Joi.boolean()
        .example(true)
        .description(
            'Whether the message has files attached. Images shown inside the text are not counted, though a compact listing of a Gmail API account can count one. Left out when Gmail could not tell'
        ),

    text: Joi.object({
        id: Joi.string().example('AAAAAgAACqiTkaExkaEykA').description('Identifier for fetching the full message text'),
        encodedSize: Joi.object({
            plain: Joi.number().integer().example(1013).description('Size of the plain text part in bytes'),
            html: Joi.number().integer().example(1013).description('Size of the HTML part in bytes')
        })
            .description('Sizes of different message parts')
            .label('TextEncodedSize')
    }).label('TextInfo'),

    preview: Joi.string().example('Hello, here is the report you asked for').description('Short preview of the message content'),

    category: messageCategorySchema,
    messageSpecialUse: messageSpecialUseSchema,
    isAutoReply: Joi.boolean().example(false).description('Whether this message appears to be an automatic reply (out of office, vacation responder, etc.)')
}).label('MessageListEntry');

// One-time passcode of the OTP-Token header (draft-goto-otp-token). Experimental: the draft is a
// work in progress, the field follows it
const messageOtpSchema = Joi.object({
    code: Joi.string().example('123456').description('The passcode'),
    origin: Joi.string().example('https://example.com').description('The origin the passcode is bound to'),
    authenticated: Joi.boolean()
        .example(true)
        .description(
            "Whether the receiving server vouches for the origin: its Authentication-Results header records a passing DKIM signature from the origin's organizational domain. Only Gmail and Microsoft 365 mailboxes can report true, for other servers this is always false"
        )
})
    .description(
        'One-time passcode from the OTP-Token header (draft-goto-otp-token), present when the message carries exactly one valid header. Experimental, follows the Internet-Draft. The header is not authenticated by itself, so name the origin to a user only when authenticated is true'
    )
    .label('MessageOtp');

// Optional one-time passcode for the OTP-Token header of an outgoing message
const submitOtpSchema = Joi.object({
    code: Joi.string()
        .pattern(/^[\x20-\x7e]+$/, 'printable ASCII')
        .max(256)
        .required()
        .example('123456')
        .description('The passcode, printable ASCII. It should also appear in the message body'),
    origin: Joi.string()
        .uri({ scheme: ['https', 'http'], allowRelative: false })
        .max(2048)
        .required()
        .example('https://example.com')
        .description('The site the passcode is for, https (or http on a loopback host). A full URL is reduced to its origin')
})
    .description(
        'Adds an OTP-Token header (draft-goto-otp-token) so that mail clients and browsers can offer the passcode. Experimental, follows the Internet-Draft. Cannot be combined with useStructuredFormat'
    )
    .label('SubmitOtp');

// newContentOnly on the two message body routes
const newContentOnlySchema = apiBoolean()
    .default(false)
    .description(
        'If true, removes the quoted reply and forward history, signatures and disclaimers from the rendered body, and reports what was removed in removed. Applies to webSafeHtml and textType=markdown only; the raw text parts are never changed'
    )
    .meta({ usage: FIELD_USAGE.newContentOnly })
    .label('NewContentOnly');

const removedContentSchema = Joi.object({
    quotes: Joi.boolean().example(true).description('Quoted reply or forward history was removed'),
    signature: Joi.boolean().example(false).description('A signature or a disclaimer was removed')
})
    .description('What newContentOnly removed from the rendered body (set when newContentOnly was requested)')
    .label('RemovedContent');

/**
 * Refuses newContentOnly where there is no rendered body for it to apply to: the raw text parts are
 * returned as the server stores them and are never cut. A joi custom rule on the whole query.
 */
function requireRenderedBody(value, helpers) {
    if (value.newContentOnly && !value.webSafeHtml && value.textType !== 'markdown') {
        return helpers.message('"newContentOnly" applies to a rendered body only: set webSafeHtml=true or textType=markdown');
    }
    return value;
}

const messageDetailsSchema = Joi.object({
    id: Joi.string().example('AAAAAgAACrI').description('EmailEngine message identifier').label('MessageEntryId'),
    uid: Joi.number().integer().example(12345).description('IMAP UID (unique identifier within the mailbox). IMAP accounts only').label('MessageUid'),
    emailId: emailIdSchema,
    threadId: threadIdSchema,
    path: Joi.string().example('INBOX').description('Mailbox folder path that contains this message. Not returned for Gmail API accounts'),
    date: Joi.date().iso().example('2021-03-22T13:13:31.000Z').description('Date when the message was received by the mail server'),
    draft: Joi.boolean().example(false).description('Whether this message is a draft'),
    unseen: Joi.boolean().example(true).description('Whether this message is unread'),
    flagged: Joi.boolean().example(true).description('Whether this message is flagged/starred'),
    answered: Joi.boolean().example(false).description('Whether this message has been answered (IMAP accounts only)'),
    size: Joi.number().integer().example(1040).description('Message size in bytes. Not returned for MS Graph API accounts'),
    subject: Joi.string().allow('').example('What a wonderful message').description('Message subject line'),

    from: responseFromAddressSchema,
    sender: responseFromAddressSchema,

    to: AddressListSchema,

    cc: AddressListSchema,

    bcc: AddressListSchema,
    replyTo: AddressListSchema,

    messageId: Joi.string().example('<test123@example.com>').description('Message-ID header value'),
    inReplyTo: Joi.string().example('<7JBUMt0WOn+_==MOkaCOQ@mail.gmail.com>').description('Message-ID of the message this is replying to'),

    flags: Joi.array().items(Joi.string().example('\\Seen')).description('IMAP flags set on this message').label('FlagList'),
    labels: Joi.array().items(Joi.string().example('\\Important')).description('Gmail labels applied to this message').label('LabelList'),

    attachments: Joi.array().items(attachmentSchema).description('List of attachments').label('AttachmentList'),

    headers: Joi.object()
        .example({ from: ['From Me <sender@example.com>'], subject: ['What a wonderful message'] })
        .label('MessageHeaders')
        .description('Raw email headers as key-value pairs (arrays contain multiple values for headers that appear multiple times)')
        .unknown(),

    text: Joi.object({
        id: Joi.string().example('AAAAAgAACqiTkaExkaEykA').description('Identifier for fetching additional text content'),
        encodedSize: Joi.object({
            plain: Joi.number().integer().example(1013).description('Size of the plain text part in bytes'),
            html: Joi.number().integer().example(1013).description('Size of the HTML part in bytes')
        })
            .description('Sizes of different message parts')
            .label('TextDetailEncodedSize'),
        plain: Joi.string().example('Hello from myself!').description('Plain text version of the message'),
        html: Joi.string().example('<p>Hello from myself!</p>').description('HTML version of the message'),
        hasMore: Joi.boolean()
            .example(false)
            .description('Whether the message content was truncated (true if more content is available via separate API call)'),
        webSafe: Joi.boolean()
            .example(true)
            .description(
                'Whether the HTML content has been processed into a web-safe version (set when webSafeHtml was requested). ' +
                    `Web-safe HTML for a reply also carries the quoted thread in a single collapsed <details class="${COLLAPSE_CLASS}"> ` +
                    'element, so renderers can hide it behind one control. Its <summary> is deliberately empty - supply your own label.'
            ),
        markdown: Joi.string()
            .example('Hello from **myself**!')
            .description(
                'Markdown rendering of the message body, made from the web-safe HTML (set when textType=markdown was requested, in place of plain and html)'
            ),
        removed: removedContentSchema
    }).label('TextInfoDetails'),

    isAutoReply: Joi.boolean().example(false).description('Whether this message appears to be an automatic reply (out of office, vacation responder, etc.)'),
    isBounce: Joi.boolean()
        .example(false)
        .description(
            'Whether this message is a bounce (a delivery failure report). Checked for messages in the Inbox only; a delivery or delay notification is not one'
        ),
    relatedMessageId: Joi.string().example('<original@example.com>').description('Message-ID of the message that bounced. Set together with isBounce'),
    otp: messageOtpSchema,

    preview: Joi.string()
        .example('Hello, here is the report you asked for')
        .description('Short preview of the message content (Gmail API and MS Graph API accounts only)'),
    category: messageCategorySchema,

    specialUse: Joi.string()
        .example('\\Sent')
        .valid('\\All', '\\Archive', '\\Drafts', '\\Flagged', '\\Junk', '\\Sent', '\\Trash', '\\Inbox')
        .description('Special folder type of the mailbox containing this message (IMAP accounts only)')
        .meta({ enumDescriptions: ENUM_DESCRIPTIONS.mailboxSpecialUse })
        .label('MessageMailboxSpecialUse'),
    messageSpecialUse: messageSpecialUseSchema
}).label('MessageDetails');

const messageListSchema = Joi.object({
    total: Joi.number()
        .integer()
        .example(120)
        .description(
            'Total number of messages matching the query (exact for IMAP, approximate for Gmail API, can be omitted for MS Graph API and Outlook search results)'
        )
        .label('TotalNumber'),
    page: Joi.number().integer().example(0).description('Current page number (zero-based)').label('PageNumber'),
    pages: Joi.number()
        .integer()
        .example(24)
        .description('Total number of pages available (exact for IMAP, approximate for Gmail API, can be omitted for MS Graph API and Outlook search results)')
        .label('PagesNumber'),
    nextPageCursor: Joi.string()
        .allow(null)
        .example('imap_kcQIji3UobDDTxc')
        .description('Cursor for fetching the next page (null when no more pages)')
        .label('NextPageCursor'),
    prevPageCursor: Joi.string().allow(null).example('imap_kcQIji3UobDDTxc').description('Cursor for fetching the previous page').label('PrevPageCursor'),
    messages: Joi.array().items(messageEntrySchema).label('PageMessages')
}).label('MessageList');

// Fields shared by both mailbox listing item shapes (the full listing and the short listing in
// the account verification response). Joi schema instances are immutable, so the same field
// instances are safely referenced from both objects
const mailboxBaseFields = {
    path: Joi.string().required().example('Kalender/S&APw-nnip&AOQ-evad').description('Full path to the mailbox').label('MailboxPath'),
    delimiter: Joi.string()
        .allow(null)
        .example('/')
        .description('Hierarchy delimiter character used in paths (can be null when the server uses a NIL delimiter)'),
    parentPath: Joi.string()
        .allow('')
        .example('Kalender')
        .description('Path to the parent mailbox. Not set (or empty) for root level mailboxes')
        .label('MailboxParentPath'),
    name: Joi.string().required().example('Sünnipäevad').description('Display name of the mailbox').label('MailboxName'),
    listed: Joi.boolean().example(true).description('Whether this mailbox appears in LIST command results').label('MailboxListed'),
    subscribed: Joi.boolean().example(true).description('Whether the user is subscribed to this mailbox').label('MailboxSubscribed'),
    specialUse: Joi.string()
        .example('\\Sent')
        .valid('\\All', '\\Archive', '\\Drafts', '\\Flagged', '\\Junk', '\\Sent', '\\Trash', '\\Inbox')
        .description('Special folder type (Inbox, Sent, Drafts, etc.)')
        .label('MailboxSpecialUse'),
    specialUseSource: Joi.string()
        .example('extension')
        .valid('user', 'extension', 'name')
        .description('How the special-use flag was determined')
        .meta({ enumDescriptions: ENUM_DESCRIPTIONS.specialUseSource })
        .label('MailboxSpecialUseSource'),
    noInferiors: Joi.boolean().example(false).description('True when this mailbox can not contain child mailboxes').label('MailboxNoInferiors')
};

const mailboxesSchema = Joi.array()
    .items(
        Joi.object({
            path: mailboxBaseFields.path,
            id: Joi.string()
                .example('AAMkAGVmMDEzMTM4LTZmYWUtNDdkNC1hMDZiLTU1OGY5OTZhYmY4OAAuAAAAAAAiQ8W967B7TKBjgx9rVEURAQAiIsqMbYjsT5e-T7KzowPTAAAAAAEMAAA=')
                .description('Stable folder ID (Gmail API and MS Graph API accounts only)')
                .label('MailboxId'),
            delimiter: mailboxBaseFields.delimiter,
            parentPath: mailboxBaseFields.parentPath,
            name: mailboxBaseFields.name,
            listed: mailboxBaseFields.listed,
            subscribed: mailboxBaseFields.subscribed,
            noSelect: Joi.boolean()
                .example(false)
                .description('Whether this mailbox can not be selected (virtual folders like "\\\\All")')
                .label('MailboxNoSelect'),
            specialUse: mailboxBaseFields.specialUse,
            specialUseSource: mailboxBaseFields.specialUseSource,
            noInferiors: mailboxBaseFields.noInferiors,
            messages: Joi.number()
                .integer()
                .allow(false)
                .example(120)
                .description('Total number of messages in the mailbox. False if the count is not known')
                .label('MailboxMessages'),
            uidNext: Joi.number()
                .integer()
                .allow(false)
                .example(121)
                .description('Next UID value that will be assigned. False if the value is not known')
                .label('MailboxUidNext'),
            status: Joi.object({
                messages: Joi.number().integer().example(120).description('Message count from STATUS command').label('StatusMessages'),
                unseen: Joi.number().integer().example(120).description('Unread message count from STATUS command').label('StatusUnseenMessages'),
                error: Joi.string()
                    .example('Mailbox does not exist')
                    .description('Error message if the STATUS command failed for this mailbox')
                    .label('StatusError')
            })
                .unknown()
                .description('Additional mailbox statistics')
                .label('MailboxResponseStatus')
        }).label('MailboxResponseItem')
    )
    .label('MailboxesList');

const shortMailboxesSchema = Joi.array().items(Joi.object(mailboxBaseFields).label('MailboxShortResponseItem')).label('ShortMailboxes');

const licenseSchema = Joi.object({
    active: Joi.boolean().example(true).description('Whether a valid license is currently active'),
    type: Joi.string().example('EmailEngine License').description('License type/product name'),
    details: Joi.object({
        application: Joi.string().example('@postalsys/emailengine-app').description('Licensed application identifier'),
        key: Joi.string().hex().example('1edf01e35e75ed3425808eba').description('License key'),
        licensedTo: Joi.string().example('Kreata OÜ').description('Organization or individual the license is issued to'),
        hostname: Joi.string().example('emailengine.example.com').description('Licensed hostname or environment'),
        created: Joi.date().example('2021-10-13T07:47:42.695Z').description('License creation date'),
        trial: Joi.boolean().example(false).description('Whether this is a trial license'),
        lt: Joi.boolean().example(false).description('Whether this is a lifetime license'),
        expires: Joi.date().iso().example('2026-01-01T00:00:00.000Z').description('License expiration time, if the license is time-limited'),
        billing: Joi.string().valid('monthly').example('monthly').description('Set for the license of a monthly plan').label('LicenseBilling'),
        tier: Joi.string()
            .valid('developer', 'starter')
            .example('developer')
            .description('Set for a limited license: the Developer plan or the Starter tier')
            .label('LicenseTier'),
        limits: Joi.object({
            accounts: Joi.number().integer().min(0).example(5).description('How many accounts may sync. The oldest accounts keep syncing above it'),
            singleWorkers: Joi.boolean().example(true).description('One worker of each kind, every queue at concurrency 1'),
            forceSentry: Joi.boolean().example(true).description('Error reports go to the EmailEngine developers, scrubbed, and cannot be switched off'),
            forceBeacon: Joi.boolean().example(true).description('The usage report is sent with the license check and cannot be switched off'),
            notice: Joi.boolean().example(true).description('The Developer plan notice is shown: for development and evaluation only, not for production use')
        })
            .description('The limits of a limited license. Present only for one')
            .label('LicenseLimits')
    })
        .allow(false)
        .description('Details of the registered license. False when no license is registered.')
        .label('LicenseDetails'),
    suspended: Joi.boolean().example(false).description('Whether email operations are suspended due to license issues'),
    accountLimit: Joi.object({
        limit: Joi.number().integer().min(0).example(5).description('How many accounts the license allows to sync'),
        held: Joi.number().integer().min(0).example(0).description('Accounts above the limit: kept, but not connected')
    })
        .description('Present only for a license with an account limit')
        .label('LicenseAccountLimit'),
    subscription: Joi.object({
        status: Joi.string()
            .valid('overdue', 'suspended')
            .example('overdue')
            .description(
                'overdue: a payment is due and EmailEngine keeps working until `until`; suspended: email processing has stopped until the subscription is in good standing'
            )
            .label('LicenseSubscriptionStatus'),
        code: Joi.string().allow(null).example('PaymentOverdue').description('Reason reported by the license server'),
        error: Joi.string().allow(null).example('Subscription payment overdue').description('Human-readable reason'),
        since: Joi.date().iso().allow(null).example('2026-12-01T10:00:00.000Z').description('When the payment became overdue or the subscription ended'),
        until: Joi.date().iso().allow(null).example('2026-12-08T10:00:00.000Z').description('When EmailEngine pauses, or paused')
    })
        .description('Present only while the subscription behind a subscription license is not in good standing')
        .label('LicenseSubscription')
}).label('LicenseInfo');

const lastErrorSchema = Joi.object({
    response: Joi.string()
        .example('Token request failed for gmail (refresh_token, HTTP 400): invalid_grant - Token has been expired or revoked.')
        .description('Human-readable error message'),
    description: Joi.string().example('Authentication failed').description('Additional details about the error'),
    serverResponseCode: Joi.string().example('OauthRenewError').description('Error code or classification'),
    tokenRequest: Joi.object({
        url: Joi.string().example('https://oauth2.googleapis.com/token').description('OAuth2 token endpoint URL').label('OAuthTokenUrl'),
        method: Joi.string().example('post').description('HTTP method used for the token request').label('OAuthTokenMethod'),
        grant: Joi.string()
            // client_credentials is what an Outlook application-permission app requests, and the
            // enum did not admit it although getClientCredentialsToken() has always recorded it
            .valid('refresh_token', 'authorization_code', 'client_credentials')
            .example('refresh_token')
            .description('OAuth2 grant type being requested')
            .label('OAuthGrant'),
        provider: Joi.string().max(256).example('gmail').description('OAuth2 provider name').label('OAuthProvider'),
        status: Joi.number().integer().example(400).description('HTTP status code from the OAuth2 server').label('OAuthStatusCode'),
        clientId: Joi.string()
            .example('1023289917884-h3nu00e9cb7h252e24c23sv19l8k57ah.apps.googleusercontent.com')
            .description('OAuth2 client ID used for authentication')
            .label('OAuthClientId'),
        clientSecret: Joi.string()
            .example('GOCSPX...V-Da')
            .description('Partially masked OAuth2 client secret, included when the OAuth2 server indicates an invalid client secret')
            .label('OAuthClientSecretPartial'),
        authority: Joi.string().example('common').description('Microsoft tenant configuration (Outlook applications only)').label('OAuthAuthority'),
        serviceClient: Joi.string()
            .example('113328088575113530522')
            .description('Service client ID (2-legged OAuth2 applications only)')
            .label('OAuthServiceClient'),
        signer: Joi.string().example('serviceKey').description('Signing method used for service account token requests').label('OAuthSigner'),
        googleProjectId: Joi.string()
            .example('project-name-425411')
            .description('Google Cloud project ID (Gmail service applications only)')
            .label('OAuthGoogleProjectId'),
        serviceClientEmail: Joi.string()
            .example('service-account@project-name-425411.iam.gserviceaccount.com')
            .description('Service account email (Gmail service applications only)')
            .label('OAuthServiceClientEmail'),
        code: Joi.string()
            .example('AAABhaBPHscAAAAH')
            .description('Value of the authorization code or error code related to the failure')
            .label('OAuthTokenErrorCode'),
        // Set instead of `status` when the request never reached the endpoint, so there is no
        // response to report (fetchTokenRequest() in lib/oauth/token-fetch.js)
        error: Joi.string()
            .example('fetch failed')
            .description('Transport failure message, set when the token endpoint could not be reached at all')
            .label('OAuthTokenTransportError'),
        errorCode: Joi.string()
            .example('ECONNREFUSED')
            .description('Transport failure code, set when the token endpoint could not be reached at all')
            .label('OAuthTokenTransportErrorCode'),
        flag: Joi.object({
            message: Joi.string().example('Please verify the OAuth2 application credentials').description('Description of the application-level problem'),
            code: Joi.string().example('INVALID_CLIENT_SECRET').description('Machine-readable code of the application-level problem'),
            url: Joi.string().example('https://console.developers.google.com/').description('Link with instructions to resolve the problem')
        })
            .unknown()
            .description('Application-level error flag raised by this failure')
            .label('OAuthTokenErrorFlag'),
        userFlag: Joi.object({
            message: Joi.string().example('The grant for this account has been revoked').description('Description of the account-level problem')
        })
            .unknown()
            .description('Account-level error flag raised by this failure')
            .label('OAuthTokenUserFlag'),
        scopes: Joi.array()
            .items(Joi.string().example('https://mail.google.com/').label('ScopeEntry').description('OAuth2 permission scope'))
            .description('Requested OAuth2 permission scopes')
            .label('OauthScopes'),
        response: Joi.object()
            .example({
                error: 'invalid_grant',
                error_description: 'Bad Request'
            })
            .description('Raw error response from the OAuth2 server')
            .unknown()
            .label('OAuthTokenErrorResponse')
    })
        .description('Details about the failed OAuth2 token request')
        .label('OAuthTokenRequestError')
}).label('AccountErrorEntry');

const pubSubErrorSchema = Joi.object({
    message: Joi.string().example('Failed to process subscription loop').description('Error message'),
    description: Joi.string().allow(null).example('Subscription not found').description('Error details')
})
    .description('Pub/Sub subscription error, if any')
    .label('PubSubError');

const templateSchemas = {
    subject: Joi.string()
        .allow('')
        .trim()
        .max(10 * 1024)
        .example('What a wonderful message')
        .description('Email subject line'),
    text: Joi.string().allow('').trim().max(MAX_ATTACHMENT_SIZE).example('Hello from myself!').description('Plain text message content'),
    html: Joi.string().allow('').trim().max(MAX_ATTACHMENT_SIZE).example('<p>Hello from myself!</p>').description('HTML message content'),
    previewText: Joi.string()
        .allow('')
        .max(1024)
        .example('Welcome to our newsletter!')
        .description('Preview text shown in email clients after the subject line')
};

// Every field carries its own `.example()`. The search object is embedded by five
// operations and only one of them - POST /v1/account/{account}/search - wraps it in a
// curated payload, so on the other four the API reference had nothing to show for any of
// these. Where the curated payload does set a value, the example here is the same value, so
// the property row and the payload above it never state two different things.
const searchSchema = Joi.object({
    seq: Joi.string()
        .max(8 * 1024)
        .example('1:10')
        .description('Sequence number range (e.g., "1:10" or "1,3,5"). Only supported for IMAP.'),

    answered: apiBoolean().description('Filter for messages that have been replied to. Only supported for IMAP.').label('AnsweredFlag'),
    deleted: apiBoolean().description('Filter for messages marked for deletion. Only supported for IMAP.').label('DeletedFlag'),
    draft: apiBoolean().description('Filter for draft messages').label('DraftFlag'),
    unseen: apiBoolean().description('Filter for unread messages').label('UnseenFlag'),
    flagged: apiBoolean().description('Filter for flagged/starred messages').label('Flagged'),
    seen: apiBoolean().description('Filter for read messages').label('SeenFlag'),

    from: Joi.string().max(256).example('nyan.cat@example.com').description('Search in From addresses').label('From'),
    to: Joi.string().max(256).example('support@example.com').description('Search in To addresses. Not supported for MS Graph API.').label('To'),
    cc: Joi.string().max(256).example('billing@example.com').description('Search in Cc addresses. Not supported for MS Graph API.').label('Cc'),
    bcc: Joi.string().max(256).example('archive@example.com').description('Search in Bcc addresses. Not supported for MS Graph API.').label('Bcc'),

    body: Joi.string().max(256).example('Hello world').description('Search in message body content').label('MessageBody'),
    subject: Joi.string()
        .allow('')
        .max(10 * 256)
        .example('Hello world')
        .description('Search in message subject')
        .label('Subject'),

    larger: Joi.number()
        .integer()
        .min(0)
        .max(1024 * 1024 * 1024)
        .example(1048576)
        .description('Find messages larger than specified size in bytes. Not supported for MS Graph API.')
        .label('MessageLarger'),

    smaller: Joi.number()
        .integer()
        .min(0)
        .max(1024 * 1024 * 1024)
        .example(102400)
        .description('Find messages smaller than specified size in bytes. Not supported for MS Graph API.')
        .label('MessageSmaller'),

    uid: Joi.string()
        .max(8 * 1024)
        .example('100:200')
        .description('UID range (e.g., "100:200" or "150,200,250"). Only supported for IMAP.')
        .label('UIDRange'),

    modseq: Joi.number()
        .integer()
        .min(0)
        .example(12345)
        .description('Find messages with modification sequence higher than specified value. Only supported for IMAP with CONDSTORE.')
        .label('ModseqLarger'),

    before: Joi.date().example('2024-08-09').description('Find messages received before this date').label('EnvelopeBefore'),
    since: Joi.date().example('2022-08-09').description('Find messages received after this date').label('EnvelopeSince'),

    sentBefore: Joi.date().example('2024-08-09').description('Find messages sent before this date').label('HeaderBefore'),
    sentSince: Joi.date().example('2022-08-09').description('Find messages sent after this date').label('HeaderSince'),

    emailId: requestEmailIdSchema,
    threadId: requestThreadIdSchema,

    header: Joi.object().description('Search specific email headers').label('Headers').unknown().example({ 'Message-ID': '<1DAF52A51E674A2@example.com>' }),

    gmailRaw: Joi.string().max(1024).example('has:attachment in:unread').description('Gmail search syntax (only works with Gmail accounts)'),

    labels: Joi.object({
        has: Joi.array()
            .items(Joi.string().max(128))
            .single()
            .description('Match messages that contain ALL of these labels/categories. Supported for Gmail and MS Graph (Outlook) accounts only.')
            .example(['Horizon'])
            .label('HasLabels'),
        not: Joi.array()
            .items(Joi.string().max(128))
            .single()
            .description('Match messages that contain NONE of these labels/categories. Supported for Gmail and MS Graph (Outlook) accounts only.')
            .example(['Horizon'])
            .label('NotLabels')
    })
        .description('Filter by Gmail labels or MS Graph (Outlook) categories. Not supported for generic IMAP accounts.')
        .label('LabelFilter'),

    emailIds: Joi.array()
        .items(requestEmailIdSchema)
        .single()
        .description('List of specific email IDs to fetch')
        .meta({ usage: FIELD_USAGE.searchEmailIds })
        .example(['1278455344230334865'])
        .label('EmailIds')
})
    .required()
    .description('Search criteria for filtering messages')
    .label('SearchQuery');

const messageUpdateSchema = Joi.object({
    flags: Joi.object({
        add: Joi.array().items(Joi.string().max(128)).single().description('Flags to add to the message').example(['\\Seen']).label('AddFlags'),
        delete: Joi.array().items(Joi.string().max(128)).single().description('Flags to remove from the message').example(['\\Flagged']).label('DeleteFlags'),
        set: Joi.array()
            .items(Joi.string().max(128))
            .single()
            .description('Replace all flags with this list')
            .example(['\\Seen', '\\Flagged'])
            .label('SetFlags')
    })
        .description('Flag operations to perform')
        .label('FlagUpdate'),

    labels: Joi.object({
        add: Joi.array()
            .items(Joi.string().max(128))
            .single()
            .description('Gmail labels to add (use label ID or path)')
            .example(['Label_971539351003152516'])
            .label('AddLabels'),
        delete: Joi.array()
            .items(Joi.string().max(128))
            .single()
            .description('Gmail labels to remove (use label ID or path)')
            .example(['Label_971539351003152516'])
            .label('DeleteLabels'),
        set: Joi.array()
            .items(Joi.string().max(128))
            .single()
            .description('Replace all labels with this list')
            .example(['Inbox', 'Important'])
            .label('SetLabels')
            .meta({ swaggerHidden: true })
    })
        .description('Label operations to perform (Gmail only)')
        .label('LabelUpdate')
})
    .label('MessageUpdate')
    .example({
        flags: {
            add: '\\Seen',
            delete: '\\Flagged'
        }
    });

// The update variant below is derived from this one, so the two cannot drift apart in the published API
// document - only the "how to clear it" sentence differs. The five sentences of caveats that
// used to live here are now the usage note, which the API reference renders collapsed.
const EXPECTED_EMAIL_DESCRIPTION = 'Pins the account to an email address';

const expectedEmailSchema = Joi.string()
    .empty('')
    .email()
    .example('user@example.com')
    .description(EXPECTED_EMAIL_DESCRIPTION)
    .meta({ usage: FIELD_USAGE.expectedEmail });

const accountSchemas = {
    // The Document Store sync start date. Accepted and dropped since the feature's removal, so an
    // integration written against an older release keeps working
    syncFrom: deprecated(Joi.any().strip(), 'syncFrom'),

    notifyFrom: Joi.date()
        .iso()
        .allow(null)
        .example('2021-07-08T07:06:34.336Z')
        .description('Only send webhooks for messages received after this date. Defaults to account creation time. IMAP only.'),

    subconnections: Joi.array()
        .items(Joi.string().max(256))
        .single()
        .example(['[Gmail]/Spam', '\\Sent'])
        .description(
            'Additional mailbox paths to monitor with dedicated IMAP connections for faster change detection. Use sparingly as connection limits are strict.'
        )
        .label('SubconnectionPaths'),

    expectedEmail: expectedEmailSchema,

    // Same field on the update endpoint, where null clears the constraint.
    expectedEmailUpdate: expectedEmailSchema.allow(null).description(`${EXPECTED_EMAIL_DESCRIPTION}. Set to \`null\` to remove the constraint`),

    imapIndexer: Joi.string()
        .empty('')
        .trim()
        .allow(null)
        .valid('full', 'fast')
        .example('full')
        .description('Override the global IMAP indexing strategy for this account')
        .meta({ enumDescriptions: ENUM_DESCRIPTIONS.imapIndexer, usage: FIELD_USAGE.imapIndexer })
        .label('AccountImapIndexer'),

    // Read-only, and no `.label()`: the generator inlines scalars, so a label here would name a
    // public type that never appears in the document.
    authFailureDisabledAt: Joi.date()
        .iso()
        .allow(null)
        .example('2021-03-22T13:13:31.000Z')
        .description(
            "When EmailEngine switched syncing off for this account after repeated authentication failures, or `null`. Read-only. Supply working credentials - re-authorize an OAuth2 account, or save new IMAP settings - and syncing resumes. `imap.disabled` is also the operator's own send-only switch, so this is what tells an automatic disable from a deliberate one."
        )
};

// The service account fields every gmailService app names, except one using the attached service
// account, which the metadata server identifies
const requiredUnlessMetadataServer = Joi.when('authMethod', {
    is: 'metadataServer',
    then: Joi.optional(),
    otherwise: Joi.required()
});

const googleProjectIdSchema = Joi.string()
    .trim()
    .allow('', false, null)
    .max(256)
    .pattern(/^[a-z][a-z0-9-]{4,28}[a-z0-9]$/)
    .example('project-name-425411')
    .description('Google Cloud Project ID')
    .label('GoogleProjectId');
const googleTopicNameSchema = Joi.string()
    .trim()
    .allow('', false, null)
    .pattern(/^(?!goog)[A-Za-z][A-Za-z0-9\-_.~+%]{2,254}$/)
    .max(256)
    .example('ee-pub-12345')
    .description('Google Pub/Sub topic name for Gmail push notifications')
    .label('GoogleTopicName');

const googleSubscriptionNameSchema = Joi.string()
    .trim()
    .allow('', false, null)
    .pattern(/^(?!goog)[A-Za-z][A-Za-z0-9\-_.~+%]{2,254}$/)
    .max(256)
    .example('ee-sub-12345')
    .description('Google Pub/Sub subscription name')
    .label('GoogleSubscriptionName');

const googleWorkspaceAccountsSchema = formBoolean().example(false).description('Restrict OAuth2 login to Google Workspace accounts only');

// The client secret expiry an operator enters by hand (Microsoft apps), used only while EmailEngine
// cannot read the date from Microsoft Entra itself (lib/oauth/secret-expiry.js). An empty string or
// null clears it; a date-only value is the start of that day in UTC
const clientSecretExpiresAtSchema = Joi.date()
    .iso()
    .allow('', null)
    .example('2027-06-30')
    .description(
        'When the client secret expires, as the Microsoft Entra admin center shows it (Microsoft apps only). EmailEngine reads the date from Microsoft Entra itself where it can; this date is used only while it cannot. Replacing the client secret clears it. Send null to clear it'
    )
    .label('ClientSecretExpiresAt');

const oauthCreateSchema = {
    name: Joi.string().trim().empty('').max(256).example('My Gmail App').required().description('Display name for the OAuth2 application'),
    description: Joi.string().trim().allow('').max(1024).example('My cool app').description('Detailed description of the application'),
    title: Joi.string().allow('').trim().max(256).example('App title').description('Short title shown on the OAuth2 button'),

    provider: Joi.string()
        .trim()
        .empty('')
        .max(256)
        .valid(...Object.keys(OAUTH_PROVIDERS))
        .example('gmail')
        .required()
        .description('OAuth2 provider type')
        .meta({ enumDescriptions: ENUM_DESCRIPTIONS.oauth2Provider })
        .label('CreateOAuth2Provider'),

    enabled: formBoolean().default(false).example(true).description('Whether this OAuth2 app is active'),

    clientId: Joi.string()
        .trim()
        .allow('')
        .max(256)
        .when('provider', {
            not: 'gmailService',
            then: Joi.required(),
            otherwise: Joi.optional().valid(false, null)
        })
        .example('52422112755-3uov8bjwlrullq122rdm6l8ui25ho7qf.apps.googleusercontent.com')
        .description('OAuth2 client ID from the provider'),

    clientSecret: Joi.string()
        .trim()
        .empty('')
        .max(256)
        .when('provider', {
            not: 'gmailService',
            then: Joi.required(),
            otherwise: Joi.optional().valid(false, null)
        })
        .example('example-client-secret')
        .description('OAuth2 client secret from the provider'),

    clientSecretExpiresAt: clientSecretExpiresAtSchema,

    baseScopes: Joi.string()
        .empty('')
        .trim()
        .valid('imap', 'api', 'pubsub')
        .example('imap')
        .description('Connection type (IMAP, API, or Pub/Sub)')
        .label('OAuth2BaseScopes'),

    pubSubApp: Joi.string()
        .empty('')
        .base64({ paddingRequired: false, urlSafe: true })
        .max(512)
        .example('AAAAAQAACnA')
        .allow(false, null)
        .description('Pub/Sub application ID for Gmail push notifications')
        .label('PubSubAppId'),

    extraScopes: Joi.any()
        .alter({
            web: () =>
                Joi.string()
                    .allow('')
                    .trim()
                    .example('User.Read')
                    .max(10 * 1024)
                    .label('OAuth2ExtraScopesWeb'),
            api: () => Joi.array().items(Joi.string().trim().max(255).example('User.Read').label('ExtraScopeEntry')).label('OAuth2ExtraScopesApi')
        })
        .description('Additional OAuth2 permission scopes'),

    skipScopes: Joi.any()
        .alter({
            web: () =>
                Joi.string()
                    .allow('')
                    .trim()
                    .example('SMTP.Send')
                    .max(10 * 1024)
                    .label('OAuth2SkipScopesWeb'),
            api: () => Joi.array().items(Joi.string().trim().max(255).example('SMTP.Send').label('SkipScopeEntry')).label('OAuth2SkipScopesApi')
        })
        .description('OAuth2 scopes to exclude from the default set'),

    serviceClient: Joi.string()
        .trim()
        .allow('')
        .max(256)
        .when('provider', {
            is: 'gmailService',
            then: requiredUnlessMetadataServer,
            otherwise: Joi.optional().valid(false, null)
        })
        .example('7103296518315821565203')
        .description('Service account unique ID (for 2-legged OAuth2)')
        .label('ServiceClientId'),

    googleProjectId: googleProjectIdSchema,
    googleWorkspaceAccounts: googleWorkspaceAccountsSchema,
    googleTopicName: googleTopicNameSchema,
    googleSubscriptionName: googleSubscriptionNameSchema,

    serviceClientEmail: Joi.string()
        .trim()
        .allow('')
        .email()
        .when('provider', {
            is: 'gmailService',
            then: requiredUnlessMetadataServer,
            otherwise: Joi.optional().valid(false, null)
        })
        .example('name@project-123.iam.gserviceaccount.com')
        .description('Service account email address'),

    serviceKey: Joi.string()
        .trim()
        .empty('')
        .max(100 * 1024)
        .when('provider', {
            is: 'gmailService',
            then: Joi.when('authMethod', {
                // a schema `is` is not required by default, so a missing authMethod would match
                is: Joi.valid('externalAccount', 'metadataServer').required(),
                then: Joi.optional().allow(''),
                otherwise: Joi.required()
            }),
            otherwise: Joi.optional().valid(false, null)
        })
        .example('-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgk...')
        .description('Service account private key in PEM format'),

    authMethod: Joi.string()
        .valid('serviceKey', 'externalAccount', 'metadataServer')
        .when('provider', {
            is: 'gmailService',
            then: Joi.optional().default('serviceKey'),
            otherwise: Joi.optional().valid(false, null)
        })
        // The metadata server's token is the attached service account's own and cannot impersonate
        // a Workspace user, so it only serves an app that acts as the service account: Pub/Sub.
        // Joi.override replaces the allowed list instead of adding to it, so the refusal is one
        // error with its reason rather than a generic "must be one of" next to it
        .when('baseScopes', {
            is: Joi.exist().valid('pubsub'),
            otherwise: Joi.valid(Joi.override, 'serviceKey', 'externalAccount', false, null).messages(
                fixedMessages({
                    'any.only': '{{#label}} must be one of [serviceKey, externalAccount]. metadataServer is only available to a Cloud Pub/Sub application'
                })
            )
        })
        .example('externalAccount')
        .description('How the Gmail service account authenticates')
        .meta({ enumDescriptions: ENUM_DESCRIPTIONS.gmailAuthMethod })
        .label('OAuth2AppAuthMethod'),

    externalAccount: Joi.string()
        .trim()
        .empty('')
        .max(64 * 1024)
        .when('provider', {
            is: 'gmailService',
            then: Joi.when('authMethod', {
                is: 'externalAccount',
                then: Joi.required(),
                otherwise: Joi.optional().allow('')
            }),
            otherwise: Joi.optional().valid(false, null)
        })
        .custom(externalAccountCustomValidator, 'external account JSON shape')
        .example('{"type":"external_account","audience":"//iam.googleapis.com/projects/.../providers/...",...}')
        .description('Google external_account credential JSON for Workload Identity Federation'),

    authority: Joi.string()
        .trim()
        .empty('')
        .max(1024)
        .when('provider', {
            switch: [
                {
                    is: 'outlookService',
                    then: Joi.string()
                        .required()
                        .invalid('common', 'organizations', 'consumers')
                        .messages(
                            fixedMessages({
                                'any.invalid': 'Client credentials flow requires a specific tenant ID; "{{#value}}" is not allowed'
                            })
                        )
                },
                {
                    is: 'outlook',
                    then: Joi.required()
                }
            ],
            otherwise: Joi.optional().valid(false, null)
        })
        .example('common')
        .description('Microsoft tenant configuration (common, organizations, consumers, or tenant ID)')
        .label('Authority'),

    cloud: Joi.string()
        .trim()
        .empty('')
        .when('provider', {
            is: Joi.valid('outlook', 'outlookService'),
            then: Joi.valid('global', 'gcc-high', 'dod', 'china').default('global'),
            otherwise: Joi.optional().valid(false, null)
        })
        .example('global')
        .description('Microsoft Azure cloud environment')
        .meta({ enumDescriptions: ENUM_DESCRIPTIONS.azureCloud })
        .label('AzureCloud'),

    tenant: Joi.any().alter({
        web: () =>
            Joi.string()
                .trim()
                .empty('')
                .max(1024)
                .example('f8cdef31-a31e-4b4a-93e4-5f571e91255a')
                .description('Azure Active Directory tenant ID')
                .label('DirectoryTenantId'),
        api: schema => schema.forbidden().meta({ swaggerHidden: true })
    }),

    redirectUrl: Joi.string()
        .allow('')
        .uri({ scheme: ['http', 'https'], allowRelative: false })
        .when('provider', {
            not: Joi.valid('gmailService', 'outlookService'),
            then: Joi.required(),
            otherwise: Joi.optional().valid(false, null)
        })
        .example('https://myservice.com/oauth')
        .description('OAuth2 redirect URI configured in the provider')
        .label('OAuth2AppRedirectUrl'),
    // calendar and contacts access, while that feature is on
    ...pimAppFields
};

const oauthUpdateSchema = {
    app: Joi.string().empty('').max(255).example('gmail').label('Provider').required(),

    provider: Joi.string()
        .trim()
        .empty('')
        .max(256)
        .valid(...Object.keys(OAUTH_PROVIDERS))
        .example('gmail')
        .required()
        .description('OAuth2 provider'),

    name: Joi.string().trim().empty('').max(256).example('My Gmail App').description('Application name').required(),
    description: Joi.string().trim().allow('').max(1024).example('My cool app').description('Application description'),

    title: Joi.string().allow('').trim().max(256).example('App title').description('Title for the application button'),

    enabled: formBoolean().default(false).description('Enable this app'),

    clientId: Joi.string()
        .trim()
        .allow('')
        .max(256)
        .when('provider', {
            not: 'gmailService',
            then: Joi.required(),
            otherwise: Joi.optional().valid(false, null)
        })
        .description('OAuth2 Client ID'),

    clientSecret: Joi.string()
        .trim()
        .empty('', false, null)
        .max(256)
        .when('provider', {
            not: 'gmailService',
            then: Joi.optional(),
            otherwise: Joi.forbidden()
        })
        .description('OAuth2 Client Secret'),

    clientSecretExpiresAt: clientSecretExpiresAtSchema,

    pubSubApp: Joi.string()
        .empty('')
        .base64({ paddingRequired: false, urlSafe: true })
        .max(512)
        .example('AAAAAQAACnA')
        .description('Cloud Pub/Sub app for Gmail API webhooks'),

    extraScopes: Joi.string()
        .allow('')
        .trim()
        .max(10 * 1024)
        .description('OAuth2 Extra Scopes'),

    skipScopes: Joi.string()
        .allow('')
        .trim()
        .max(10 * 1024)
        .description('OAuth2 scopes to skip from the base set'),

    serviceClient: Joi.string()
        .trim()
        .allow('')
        .max(256)
        .when('provider', {
            is: 'gmailService',
            then: requiredUnlessMetadataServer,
            otherwise: Joi.optional().valid(false, null)
        })
        .description('OAuth2 Service Client ID'),

    googleProjectId: googleProjectIdSchema,

    googleWorkspaceAccounts: googleWorkspaceAccountsSchema.when('provider', {
        is: 'gmail',
        then: Joi.optional().default(false)
    }),

    serviceClientEmail: Joi.string()
        .trim()
        .allow('')
        .email()
        .when('provider', {
            is: 'gmailService',
            then: requiredUnlessMetadataServer,
            otherwise: Joi.optional().valid(false, null)
        })
        .example('name@project-123.iam.gserviceaccount.com')
        .description('Service Client Email for 2-legged OAuth2 applications'),

    serviceKey: Joi.string()
        .trim()
        .empty('', false, null)
        .max(100 * 1024)
        .when('provider', {
            is: 'gmailService',
            then: Joi.optional(),
            otherwise: Joi.forbidden()
        })
        .description('OAuth2 Secret Service Key'),

    authMethod: Joi.string()
        .valid('serviceKey', 'externalAccount', 'metadataServer')
        .when('provider', {
            is: 'gmailService',
            then: Joi.optional().default('serviceKey'),
            otherwise: Joi.forbidden()
        })
        .description('How the Gmail service account authenticates')
        .meta({ enumDescriptions: ENUM_DESCRIPTIONS.gmailAuthMethod })
        .label('OAuth2AppUpdateAuthMethod'),

    externalAccount: Joi.string()
        .trim()
        .empty('', false, null)
        .max(64 * 1024)
        .when('provider', {
            is: 'gmailService',
            then: Joi.optional(),
            otherwise: Joi.forbidden()
        })
        .custom(externalAccountCustomValidator, 'external account JSON shape')
        .description('Google external_account credential JSON for Workload Identity Federation'),

    authority: Joi.string()
        .trim()
        .empty('')
        .max(1024)
        .when('provider', {
            switch: [
                {
                    is: 'outlookService',
                    then: Joi.string()
                        .required()
                        .invalid('common', 'organizations', 'consumers')
                        .messages(
                            fixedMessages({
                                'any.invalid': 'Client credentials flow requires a specific tenant ID; "{{#value}}" is not allowed'
                            })
                        )
                },
                {
                    is: 'outlook',
                    then: Joi.required()
                }
            ],
            otherwise: Joi.optional().valid(false, null)
        })
        .example(false)
        .label('SupportedAccountTypes'),

    cloud: Joi.string()
        .trim()
        .empty('')
        .valid('global', 'gcc-high', 'dod', 'china')
        .example('global')
        .description('Azure cloud type for Outlook OAuth2 applications')
        .label('AzureCloud'),

    tenant: Joi.string().trim().empty('').max(1024).example('f8cdef31-a31e-4b4a-93e4-5f571e91255a').label('Directorytenant'),

    redirectUrl: Joi.string()
        .allow('')
        .uri({ scheme: ['http', 'https'], allowRelative: false })
        .when('provider', {
            not: Joi.valid('gmailService', 'outlookService'),
            then: Joi.required(),
            otherwise: Joi.optional().valid(false, null)
        })
        .description('OAuth2 Callback URL'),
    // calendar and contacts access, while that feature is on
    ...pimAppFields
};

const tokenRestrictionsSchema = Joi.object({
    referrers: Joi.array()
        .items(Joi.string())
        .empty(Joi.valid('', false))
        .single()
        .allow(null)
        .default(null)
        .example(['*web.domain.org/*', '*.domain.org/*', 'https://domain.org/*'])
        .label('ReferrerAllowlist')
        .description('HTTP referrer patterns that are allowed to use this token (wildcards supported)'),
    addresses: Joi.array()
        .items(
            Joi.string().ip({
                version: ['ipv4', 'ipv6'],
                cidr: 'optional'
            })
        )
        .empty(Joi.valid('', false))
        .single()
        .allow(null)
        .default(null)
        .example(['1.2.3.4', '5.6.7.8', '127.0.0.0/8'])
        .label('AddressAllowlist')
        .description('IP addresses or CIDR ranges allowed to use this token'),
    rateLimit: Joi.object({
        maxRequests: Joi.number().integer().min(1).example(20).description('Maximum requests allowed in the time window'),
        timeWindow: Joi.number().integer().min(1).example(2).description('Time window duration in seconds')
    })
        .empty(Joi.valid('', false))
        .allow(null)
        .default(null)
        .example({ maxRequests: 20, timeWindow: 2 })
        .label('AddressRateLimit')
        .description('Rate limiting configuration for this token'),
    // Counted per submitted message, not per request: a mail merge spends one per entry. Applies
    // to both submit routes (and so to the MCP send tools, which dispatch through them) and to
    // the built-in SMTP server
    sendRateLimit: Joi.object({
        maxMessages: Joi.number().integer().min(1).max(1000000).required().example(20).description('Maximum messages this token may submit in the time window'),
        timeWindow: Joi.number()
            .integer()
            .min(1)
            .max(366 * 24 * 3600)
            .required()
            .example(3600)
            .description('Time window duration in seconds')
    })
        .empty(Joi.valid('', false))
        .allow(null)
        .default(null)
        .example({ maxMessages: 20, timeWindow: 3600 })
        .label('SendRateLimit')
        .description('Limits how many messages this token may submit. Over the limit, a submission is refused with 429'),
    replyOnly: Joi.boolean()
        .truthy('Y', 'true', '1', 'on')
        .falsy('N', 'false', '0', '')
        .example(false)
        .description(
            'Only allow replies to stored messages: every submission has to reference a message with `reference.action` set to reply or reply-all, and may not set its own recipients, custom headers, attachments, template, raw message or mail merge. Stored drafts and delivery tests can not be sent, messages can not be stored, calendar changes that email people are refused, and the token can not log in to the SMTP server or the IMAP proxy'
        )
        .label('ReplyOnly')
})
    .empty(Joi.valid('', false))
    .allow(null)
    .label('TokenRestrictions')
    .description('Security restrictions for API token usage');

// Narrowing below what the token's scope and account binding already allow. Both axes are optional
// and both only SUBTRACT - there is no value here that grants anything, so a token can be handed
// out for one job without widening what the holder can reach.
//
// `.min(1)` on the object refuses `{}`, ambiguous between "no narrowing" and "grant nothing"; the
// same on each array refuses an axis that lists nothing, which would mint a token that authenticates
// and then refuses every request. lib/token-permissions.js still treats an empty array as a denial,
// because tokens.setRawData() can write one without ever passing this schema.
// Refusing it at the schema keeps that ambiguity out of the record entirely; lib/token-permissions.js
// treats one that arrives by another path as a denial.
//
// The groups list omits `admin` on purpose, so the API refuses to ISSUE a token naming it rather
// than accepting one and denying every request it makes. The request-time deny in
// lib/token-permissions.js stays regardless - it has to, because tokens.setRawData() writes a record
// with no schema at all.
// One instance of each value schema, referenced from both the axis lists and the pair entries: the
// OpenAPI generator names components after labels, and two schema objects carrying the same label
// come out numbered.
const tokenActionSchema = Joi.string()
    .valid(...Object.values(ACTION))
    .meta({ enumDescriptions: ENUM_DESCRIPTIONS.tokenAction })
    .label('TokenAction');

const tokenGroupSchema = Joi.string()
    .valid(...GRANTABLE_GROUPS)
    .meta({ enumDescriptions: ENUM_DESCRIPTIONS.tokenGroup })
    .label('TokenGroup');

const tokenPermissionsSchema = Joi.object({
    actions: Joi.array()
        .items(tokenActionSchema)
        .single()
        .min(1)
        .example(['read', 'write'])
        .description('Which kinds of operation this token may perform. Omit to allow all of them')
        .label('TokenActions'),

    groups: Joi.array()
        .items(tokenGroupSchema)
        .single()
        .min(1)
        .example(['message', 'mailbox'])
        .description(
            `Which parts of the API this token may reach. Omitted, the token reaches every section except the instance sections (${GRANTABLE_GROUPS.filter(
                group => !IMPLICIT_GROUPS.includes(group)
            )
                .map(group => `\`${group}\``)
                .join(', ')}), which have to be named`
        )
        .label('TokenGroups'),

    grants: Joi.array()
        .items(
            Joi.object({
                action: tokenActionSchema.required(),
                group: tokenGroupSchema.required()
            }).label('TokenGrant')
        )
        .min(1)
        .example([
            { action: 'read', group: 'message' },
            { action: 'write', group: 'template' }
        ])
        .description(
            'Exact (action, group) pairs this token may perform, for a narrowing the two axes cannot express, such as reading one section while changing another. Stands alone: a record that sets `grants` may not set `actions` or `groups`'
        )
        .label('TokenGrants')
})
    .without('grants', ['actions', 'groups'])
    .min(1)
    .empty(Joi.valid('', false))
    .allow(null)
    .example({ actions: ['read'], groups: ['message', 'mailbox'] })
    .label('TokenPermissions')
    .description(
        'Restricts a token below its scope. Written either as two axes, `actions` and `groups`, which are allowlists that apply together so an operation must match both, or as `grants`, a list of exact (action, group) pairs. Endpoints that hand out credentials can never be reached by a token that sets this field, whatever it lists'
    );

const ipSchema = Joi.string()
    .empty('')
    .trim()
    .ip({
        version: ['ipv4', 'ipv6'],
        cidr: 'forbidden'
    })
    .example('127.0.0.1');

const tokenIdSchema = Joi.string()
    .length(64)
    .hex()
    .example('1bc12baf7f0d5e51fe0a4e0eda06e1be5b8d6cc2c66b95dc0fbe4d2e9f5d5e1a')
    .description('Token identifier (SHA-256 hash of the token)')
    .label('TokenId');

const accountCountersSchema = Joi.object({
    events: Joi.object()
        .unknown()
        .description('Cumulative event counters for the account lifetime')
        .label('AccountCountersEvents')
        .example({ messageNew: 30, messageDeleted: 5 })
}).label('AccountCounters');

const pathSchemaDescription =
    'Mailbox paths to monitor for changes. Use folder names, special-use flags like "\\Sent", or "*" for all folders. Set to null to reset to default.';
const pathSchema = Joi.string().empty('').max(1024).example('INBOX').description(pathSchemaDescription);
const accountPathSchema = Joi.array()
    .items(pathSchema)
    .single()
    .allow(null)
    .description('Mailbox folders to monitor for changes (IMAP only). Use "*" to monitor all folders (default)')
    .meta({ usage: FIELD_USAGE.imapPath });

const defaultAccountTypeSchema = Joi.string()
    .empty('')
    .allow(false)
    .default(false)
    .example('imap')
    .description('Pre-select a specific account type (use "imap" or an OAuth2 app ID) instead of showing the selection screen')
    .label('DefaultAccountType');

// Per-protocol result block of a connection check - the IMAP and SMTP results carry the same
// fields built by verifyAccountInfo, only labels, wording, and the server response example
// differ. Shared by the account verification and the gateway verification responses
const verifyResultSchema = (proto, responseTextExample) =>
    Joi.object({
        success: Joi.boolean().example(true).description(`Was ${proto.toUpperCase()} account verified`).label(`Verify${proto}Success`),
        error: Joi.string()
            .example('Something went wrong')
            .description(`Error messages for ${proto.toUpperCase()} verification. Only present if success=false`)
            .label(`Verify${proto}Error`),
        code: Joi.string().example('ERR_SSL_WRONG_VERSION_NUMBER').description('Error code. Only present if success=false').label(`Verify${proto}Code`),
        statusCode: Joi.number()
            .integer()
            .example(500)
            .description('HTTP-style status code for the error. Only present if success=false')
            .label(`Verify${proto}StatusCode`),
        responseText: Joi.string()
            .example(responseTextExample)
            .description('Server response for the failed verification. Only present if success=false')
            .label(`Verify${proto}ResponseText`)
    }).label(`Verify${proto}Result`);

/**
 * The free-text filter of a list endpoint, the same case-insensitive substring match the admin
 * list pages apply
 * @param {string} fields - What the text is matched against, for the description
 * @param {string} label - Schema label, distinct per endpoint
 * @returns {Object} Joi schema
 */
const listQuerySchema = (fields, label) =>
    Joi.string().trim().empty('').max(256).example('example').description(`List only entries whose ${fields} contains this text, ignoring case`).label(label);

const outboxEntrySchema = Joi.object({
    queueId: Joi.string().example('1869c5692565f756b33').description('Unique queue entry identifier'),
    account: accountIdSchema.required(),
    source: Joi.string()
        .example('smtp')
        .valid('smtp', 'api', 'test', 'ui')
        .description('How this message entered the queue')
        .meta({ enumDescriptions: ENUM_DESCRIPTIONS.outboxSource })
        .label('OutboxSource'),

    messageId: Joi.string().max(996).example('<test123@example.com>').description('Message-ID header value'),
    envelope: Joi.object({
        from: mailboxAddressSchema.allow('').example('sender@example.com'),
        to: Joi.array().items(mailboxAddressSchema.required().example('recipient@example.com')).label('OutboxEnvelopeTo')
    })
        .description('SMTP envelope information')
        .label('OutboxEnvelope'),

    subject: Joi.string()
        .allow('', null)
        .max(10 * 1024)
        .example('What a wonderful message')
        .description('Email subject line'),

    gateway: Joi.string().allow(null).max(256).example('example').description('Gateway ID used for delivery, or null when no gateway is set'),
    proxy: Joi.string().allow(null).example('socks5://proxy.example.com:1080').description('Proxy URL used for delivery, or null when no proxy is set'),
    localAddress: Joi.string().allow(null).example('198.51.100.24').description('Local IP address used for delivery, or null when not set'),
    idempotencyKey: Joi.string().allow(null).max(1024).example('submit-12345').description('Idempotency key provided when the message was submitted'),
    useStructuredFormat: Joi.boolean().description('Whether this message is sent to MS Graph as structured JSON instead of raw MIME'),

    created: Joi.date().iso().example('2021-02-17T13:43:18.860Z').description('When this message was added to the queue'),
    scheduled: Joi.date().iso().example('2021-02-17T13:43:18.860Z').description('Scheduled delivery time'),
    nextAttempt: Joi.date()
        .iso()
        .allow(false)
        .example('2021-02-17T13:43:18.860Z')
        .description(
            'Next delivery attempt time (approximate, computed from the retry backoff without jitter). False when all delivery attempts have been used up'
        )
        .label('OutboxNextAttempt'),

    attemptsMade: Joi.number().integer().example(3).description('Number of delivery attempts made'),
    attempts: Joi.number().integer().example(3).description('Maximum delivery attempts before marking as failed'),

    state: Joi.string()
        .valid('delayed', 'waiting', 'active', 'failed')
        .example('waiting')
        .description('Where the message is in the queue')
        .meta({ enumDescriptions: ENUM_DESCRIPTIONS.outboxState })
        .label('OutboxState'),

    progress: Joi.object({
        status: Joi.string()
            .valid('queued', 'processing', 'smtp-starting', 'smtp-completed', 'submitted', 'error')
            .example('queued')
            .description('Current delivery status')
            .meta({ enumDescriptions: ENUM_DESCRIPTIONS.outboxStatus })
            .label('OutboxStatus'),
        response: Joi.string().example('250 Message Accepted').description('SMTP server response (when status is "submitted" or "smtp-completed")'),
        messageId: Joi.string().example('<test123@example.com>').description('Message-ID header value of the sent message (when status is "smtp-completed")'),
        originalMessageId: Joi.string()
            .example('<test123@example.com>')
            .description('Original Message-ID header value if the server assigned a new one (when status is "smtp-completed")'),
        error: Joi.object({
            message: Joi.string().example('Authentication failed').description('Error description'),
            code: Joi.string().example('EAUTH').description('Error code'),
            statusCode: Joi.number().integer().example(502).description('SMTP response code'),
            responseCode: Joi.number()
                .integer()
                .example(550)
                .description('The SMTP reply code when the receiving server answered. A 5xx other than 503 is a permanent rejection that is not retried')
        })
            .label('OutboxListProgressError')
            .description('Error details (when status is "error")'),
        // The submit worker writes this beside `error`, not inside it (workers/submit.js). It was
        // declared one level deeper here, so a client reading the documented location found nothing
        networkRouting: Joi.object()
            .unknown()
            .allow(null)
            .example({ localAddress: '198.51.100.24', name: 'relay.example.com' })
            .description('Network routing information for the failed delivery attempt (when status is "error")')
            .label('OutboxErrorNetworkRouting')
    }).label('OutboxEntryProgress')
}).label('OutboxEntry');

// The Document Store was removed in 2.82.0. The request fields that selected it are still
// accepted and dropped, so an integration written against an older release keeps working and a
// request that names them is answered from the live mailbox, as it already was with the feature off
const documentStoreSchema = deprecated(Joi.any().strip(), 'documentStore');

const messageReferenceSchema = Joi.object({
    message: Joi.string()
        .base64({ paddingRequired: false, urlSafe: true })
        .max(256)
        .example('AAAAAQAACnA')
        .description('EmailEngine message ID to reply to or forward'),

    action: Joi.string()
        .lowercase()
        .valid('forward', 'reply', 'reply-all')
        .example('reply')
        .default('reply')
        .description('What to do with the referenced message')
        .meta({ enumDescriptions: ENUM_DESCRIPTIONS.messageAction })
        .label('MessageAction'),

    inline: apiBoolean()
        .default(false)
        .description('Quote the referenced message under the new text, the way an email client does. Without it only the new text is sent')
        .label('InlineReply'),

    forwardAttachments: apiBoolean()
        .default(false)
        .description('Carry the attachments of the referenced message over to the forwarded copy. Only valid when action is "forward"')
        .when('action', {
            is: 'forward',
            then: Joi.optional(),
            // a client sending every field with its default passes false on a reply as well
            otherwise: Joi.valid(false).messages(fixedMessages({ 'any.only': '"forwardAttachments" can only be enabled when action is "forward"' }))
        })
        .label('ForwardAttachments'),

    ignoreMissing: apiBoolean().default(false).description('Continue sending even if the referenced message cannot be found').label('IgnoreMissing'),

    messageId: Joi.string()
        .max(996)
        .example('<test123@example.com>')
        .description('Verify the Message-ID of the referenced email matches this value before proceeding'),

    threadId: requestThreadIdSchema.description('Gmail thread ID to attach the outgoing message to').meta({ usage: FIELD_USAGE.referenceThreadId }),

    documentStore: documentStoreSchema
})
    .or('message', 'threadId')
    .description(
        'Reply to or forward a stored message. EmailEngine fills in the subject, the recipients and the In-Reply-To/References headers from the ' +
            'referenced message, and flags it as answered or forwarded once the new message is sent, so only the new content has to be supplied'
    )
    .label('MessageReference');

const idempotencyKeySchema = Joi.string()
    .empty('')
    .trim()
    .min(0)
    .max(1024)
    .optional()
    .replace(/^\s*"\s*|\s*"\s*$/g, '')
    .replace(/\\([\\"])/g, '$1')
    .example('submit-12345')
    .description('Unique key to prevent duplicate processing of the same request')
    .label('Idempotency-Key');

const headerTimeoutSchema = Joi.number()
    .integer()
    .min(0)
    .max(2 * 3600 * 1000)
    .optional()
    .example(30000)
    .description(
        'Request timeout in milliseconds. Raises the command timeout above the EENGINE_TIMEOUT default for a long-running request; a value below the default has no effect'
    )
    .label('X-EE-Timeout');

// Headers every API route accepts, applied as a server-wide route default in workers/api.js rather
// than being repeated per route. Exported because it also reaches the generated OpenAPI document -
// every operation documents this header - so anything reproducing that document has to apply the
// same default (test/helpers/build-openapi-spec.js).
const apiHeadersSchema = Joi.object({
    'x-ee-timeout': headerTimeoutSchema
}).unknown();

// Export schemas
const exportRequestSchema = Joi.object({
    folders: Joi.array()
        .items(Joi.string().max(1024).example('INBOX'))
        .single()
        .description('Folder paths or special-use flags (e.g., \\Inbox, \\Sent, \\All) to export from')
        .meta({ usage: FIELD_USAGE.exportFolders })
        .label('ExportFolders'),
    startDate: Joi.date().iso().required().example('2024-01-01T00:00:00Z').description('Export messages from this date'),
    endDate: Joi.date().iso().required().example('2024-12-31T23:59:59Z').description('Export messages until this date'),
    textType: Joi.string()
        .valid('plain', 'html', '*')
        .default('*')
        .example('*')
        .description('Which message bodies to include in the export')
        .meta({ enumDescriptions: ENUM_DESCRIPTIONS.exportTextType })
        .label('ExportTextType'),
    maxBytes: Joi.number()
        .integer()
        .min(0)
        .default(5 * 1024 * 1024)
        .example(5242880)
        .description('Maximum bytes for text content (0 = unlimited)'),
    includeAttachments: apiBoolean().default(false).description('Include attachment content as base64 blob in attachments array')
})
    .custom((value, helpers) => {
        if (value.startDate && value.endDate && value.startDate >= value.endDate) {
            return helpers.error('any.invalid');
        }
        return value;
    }, 'date range validation')
    .messages(fixedMessages({ 'any.invalid': 'startDate must be before endDate' }))
    .label('ExportRequest');

const exportProgressSchema = Joi.object({
    foldersScanned: Joi.number().integer().example(1).description('Number of folders scanned'),
    foldersTotal: Joi.number().integer().example(2).description('Total number of folders to scan'),
    messagesQueued: Joi.number().integer().example(1500).description('Number of messages queued for export'),
    messagesExported: Joi.number().integer().example(500).description('Number of messages exported'),
    messagesSkipped: Joi.number().integer().example(5).description('Number of messages skipped (deleted or inaccessible)'),
    bytesWritten: Joi.number().integer().example(52428800).description('Bytes written to export file')
}).label('ExportProgress');

const exportStatusSchema = Joi.object({
    exportId: Joi.string().example('exp_abc123def456abc123def456').description('Export job identifier'),
    status: Joi.string()
        .valid('queued', 'processing', 'completed', 'failed', 'cancelled')
        .example('processing')
        .description('Export status')
        .label('ExportStatusValue'),
    phase: Joi.string()
        .valid('indexing', 'exporting', 'complete')
        .example('indexing')
        .description('Current export phase')
        .meta({ enumDescriptions: ENUM_DESCRIPTIONS.exportPhase })
        .label('ExportPhase'),
    folders: Joi.array().items(Joi.string().example('INBOX').label('ExportFolderItem')).description('Folders being exported').label('ExportStatusFolders'),
    startDate: Joi.date().iso().example('2024-01-01T00:00:00Z').description('Export start date filter'),
    endDate: Joi.date().iso().example('2024-12-31T23:59:59Z').description('Export end date filter'),
    isEncrypted: Joi.boolean().example(false).description('Whether the export file is encrypted'),
    progress: exportProgressSchema,
    created: Joi.date().iso().example('2024-01-15T10:30:00Z').description('When export was created'),
    expiresAt: Joi.date().iso().example('2024-01-16T10:30:00Z').description('When export file expires'),
    truncated: Joi.boolean()
        .example(true)
        .description('Whether the export was truncated due to message count or size limits. Only present (as true) for truncated exports'),
    error: Joi.string().allow(null).example('Mailbox listing failed').description('Error message if export failed')
}).label('ExportStatus');

const exportListEntrySchema = Joi.object({
    exportId: Joi.string().example('exp_abc123def456abc123def456').description('Export job identifier'),
    status: Joi.string()
        .valid('queued', 'processing', 'completed', 'failed', 'cancelled')
        .example('completed')
        .description('Export status')
        .meta({ enumDescriptions: ENUM_DESCRIPTIONS.exportStatus })
        .label('ExportListStatusValue'),
    created: Joi.date().iso().example('2024-01-15T10:30:00Z').description('When export was created'),
    expiresAt: Joi.date().iso().example('2024-01-16T10:30:00Z').description('When export file expires')
}).label('ExportListEntry');

const exportListSchema = Joi.object({
    total: Joi.number().integer().example(5).description('Total number of exports'),
    page: Joi.number().integer().example(0).description('Current page number'),
    pages: Joi.number().integer().example(1).description('Total number of pages'),
    exports: Joi.array().items(exportListEntrySchema).description('Export entries').label('ExportEntries')
}).label('ExportList');

const exportIdSchema = Joi.string()
    .pattern(/^exp_[a-f0-9]{24}$/)
    .required()
    .example('exp_abc123def456abc123def456')
    .description('Export job identifier')
    .label('ExportId');

// Boom-style error payloads returned by failed API requests. These schemas are used for API
// documentation only - they reach the OpenAPI document through the plugins.openapi.responses
// route option and are never used to validate or modify actual responses at runtime.

// Builds one documented error response: a response description (shown next to the status code
// in the API reference) paired with a labeled Joi schema for the Boom-style error payload. The
// optional extra fields document values that EmailEngine adds to the base
// { statusCode, error, message } payload for that error type.
const errorResponseEntry = ({ statusCode, statusText, messageExample, label, title, description, fields }) => ({
    description,
    schema: Joi.object({
        statusCode: Joi.number().integer().example(statusCode).description('HTTP status code'),
        error: Joi.string().example(statusText).description('HTTP status text'),
        message: Joi.string().example(messageExample).description('Error message'),
        ...fields
    })
        .label(label)
        .description(title)
});

const errorResponseSchemas = {
    400: errorResponseEntry({
        statusCode: 400,
        statusText: 'Bad Request',
        messageExample: 'Invalid input',
        label: 'ValidationErrorResponse',
        title: 'Validation error',
        description:
            'Invalid input - the path parameters, query arguments, or request payload did not pass validation. Also returned when the email server refused the request, in which case the response carries a code and the server response instead of a field list',
        fields: {
            fields: Joi.array()
                .items(
                    Joi.object({
                        message: Joi.string().example('"pageSize" must be less than or equal to 1000').description('Description of the validation failure'),
                        key: Joi.string().example('pageSize').description('Name of the input field that failed validation'),
                        path: Joi.string()
                            .example('to.0.address')
                            .description('Full path of the input field that failed validation. Same as key for a top-level field, dotted for a nested one')
                    }).label('ValidationErrorField')
                )
                .description('List of input fields that failed validation')
                .label('ValidationErrorFields'),
            code: Joi.string().example('MailboxNotFound').description('Machine-readable error code, if available'),
            details: Joi.any().description('Additional error details, if available. The email server response for a refused mailbox operation'),
            info: Joi.any().description('Additional error details, if available. The email server response for a refused message operation')
        }
    }),

    401: errorResponseEntry({
        statusCode: 401,
        statusText: 'Unauthorized',
        messageExample: 'Missing authentication',
        label: 'AuthenticationErrorResponse',
        title: 'Authentication error',
        description: 'Authentication failed - the access token is missing, invalid, or was not accepted'
    }),

    403: errorResponseEntry({
        statusCode: 403,
        statusText: 'Forbidden',
        messageExample: 'Unauthorized scope',
        label: 'AccessDeniedErrorResponse',
        title: 'Access denied error',
        description: 'Access denied - the access token does not grant permission for this operation (token scope, account, or IP address restriction)',
        fields: {
            requestedScope: Joi.string().example('api').description('The scope the operation needed, when the token does not carry it'),
            requiredPermission: Joi.object({
                action: Joi.string().allow(null).example('write').description('The kind of operation'),
                group: Joi.string().allow(null).example('message').description('The section of the API')
            })
                .example({ action: 'write', group: 'message' })
                .description('The permission grant the operation needed, as an action and group pair, when the token permissions do not include it')
                .label('RequiredPermission'),
            remoteAddress: Joi.string().example('203.0.113.1').description('The client IP address, when the token is restricted to other addresses')
        }
    }),

    404: errorResponseEntry({
        statusCode: 404,
        statusText: 'Not Found',
        messageExample: 'Requested message was not found',
        label: 'NotFoundErrorResponse',
        title: 'Not found error',
        description: 'Not found - the requested entity (account, message, mailbox, etc.) does not exist',
        fields: {
            code: Joi.string().example('MessageNotFound').description('Machine-readable error code')
        }
    }),

    409: errorResponseEntry({
        statusCode: 409,
        statusText: 'Conflict',
        messageExample: 'Only a message whose delivery has failed can be retried',
        label: 'ConflictErrorResponse',
        title: 'Conflict error',
        description: 'Conflict - the entity is not in a state the operation applies to',
        fields: {
            code: Joi.string().example('NotFailed').description('Machine-readable error code')
        }
    }),

    422: errorResponseEntry({
        statusCode: 422,
        statusText: 'Unprocessable Entity',
        messageExample: 'The mail server does not support the requested operation',
        label: 'UnprocessableErrorResponse',
        title: 'Unprocessable request error',
        description: 'Unprocessable request - the request is well-formed, but the email server cannot perform the requested operation',
        fields: {
            code: Joi.string().example('MissingServerExtension').description('Machine-readable error code')
        }
    }),

    429: errorResponseEntry({
        statusCode: 429,
        statusText: 'Too Many Requests',
        messageExample: 'Rate limit exceeded',
        label: 'RateLimitErrorResponse',
        title: 'Rate limit error',
        description: 'Rate limit exceeded - too many requests were made with this access token',
        fields: {
            ttl: Joi.number().integer().example(30).description('Seconds until the rate limit window resets')
        }
    }),

    500: errorResponseEntry({
        statusCode: 500,
        statusText: 'Internal Server Error',
        messageExample: 'An internal server error occurred',
        label: 'InternalErrorResponse',
        title: 'Internal server error',
        description: 'Internal server error - an unexpected error occurred while processing the request',
        fields: {
            code: Joi.string().example('InternalError').description('Machine-readable error code, if available'),
            details: Joi.any().description('Additional error details, if available')
        }
    }),

    503: errorResponseEntry({
        statusCode: 503,
        statusText: 'Service Unavailable',
        messageExample: 'No active handler for requested account. Try again later.',
        label: 'ServiceUnavailableErrorResponse',
        title: 'Service unavailable error',
        description: 'Service unavailable - the worker processing this account is not available, try again later',
        fields: {
            code: Joi.string().example('WorkerNotAvailable').description('Machine-readable error code')
        }
    })
};

// Builds the value for the plugins.openapi.responses route option from a list of HTTP error
// status codes, so that error responses are documented in addition to the 200 response the
// generator picks up from the route's response.schema option. This is documentation only and
// does not affect request processing in any way.
function errorResponses(...statusCodes) {
    let responses = {};
    for (let statusCode of statusCodes) {
        if (!errorResponseSchemas[statusCode]) {
            throw new Error(`Missing error response schema for HTTP status code ${statusCode}`);
        }
        responses[statusCode] = errorResponseSchemas[statusCode];
    }
    return responses;
}

// Builds the full `responses` value for a route: the documented success case plus the
// error cases. The generator derives a 200 entry from the route's response.schema but can
// only label it "Successful", and for a raw stream or binary body there is no schema to
// derive anything from - so the description is stated here. It is documentation only and
// never affects request processing.
//
// `description` should say what the caller gets back, in the style of "Returns the
// updated account." Passing it per route rather than putting it on the joi response
// schema keeps it operation-specific, since several operations share a response schema.
function apiResponses(description, ...statusCodes) {
    return Object.assign({ 200: { description } }, errorResponses(...statusCodes));
}

// What DELETE /v1/account/{account} reports about revoking the OAuth2 grant, present only when
// revoke was requested. Also the `info.revocation` of a revoke=required refusal
const accountRevocationSchema = Joi.object({
    attempted: Joi.boolean().example(true).description('Whether the provider was asked to revoke the grant'),
    revoked: Joi.boolean().example(true).description('Whether the provider confirmed the revocation'),
    status: Joi.number().integer().example(200).description('HTTP status of the provider response, when one arrived'),
    reason: Joi.string()
        .valid('NotOAuth2', 'NoToken', 'AppNotFound', 'AppError', 'ServiceAccount', 'Unsupported', 'TokenInvalid', 'ProviderRefused', 'RequestFailed')
        .example('ProviderRefused')
        .label('AccountRevocationReason')
        .description(
            'Why the grant was not revoked. NotOAuth2: not an OAuth2 account. NoToken: no stored token to revoke with. AppNotFound / AppError: the OAuth2 application is missing or could not be loaded. ServiceAccount: a Workspace service account, which has no per-user grant. Unsupported: the provider offers no revocation endpoint (Microsoft). TokenInvalid: the provider reports the token as already revoked or expired. ProviderRefused: the provider answered with an error. RequestFailed: no answer from the provider'
        ),
    error: Joi.string().example('invalid_request').description('OAuth2 error code the provider returned, or the network error code')
})
    .description('Outcome of the OAuth2 grant revocation, included when revoke was requested')
    .label('AccountRevocation');

module.exports = {
    fixedMessages,
    webhookErrorSchema,
    requireTlsSchema,
    messageOtpSchema,
    submitOtpSchema,
    accountRevocationSchema,
    apiBoolean,
    formBoolean,
    MAX_MESSAGE_ATTACHMENTS,
    ADDRESS_STRATEGIES,
    ACCOUNT_DISPLAY_STATES,
    accountListingSchemas,

    settingsSchema,
    accountSchemas,
    addressSchema,
    mailboxAddressSchema,
    accountProxySchema,
    settingsQuerySchema,
    isHiddenSetting,
    imapSchema,
    smtpSchema,
    oauth2Schema,
    imapUpdateSchema,
    smtpUpdateSchema,
    oauth2UpdateSchema,
    attachmentSchema,
    messageEntrySchema,
    messageDetailsSchema,
    messageListSchema,
    mailboxesSchema,
    shortMailboxesSchema,
    licenseSchema,
    lastErrorSchema,
    templateSchemas,
    documentStoreSchema,
    newContentOnlySchema,
    removedContentSchema,
    requireRenderedBody,
    searchSchema,
    messageUpdateSchema,
    oauthCreateSchema,
    oauthUpdateSchema,
    clientSecretExpiresAtSchema,
    tokenRestrictionsSchema,
    tokenPermissionsSchema,
    accountIdSchema,
    messageIdSchema,
    blocklistListIdSchema,
    oauth2ProviderSchema,
    accountTypeSchema,
    apiHeadersSchema,
    ipSchema,
    tokenIdSchema,
    accountCountersSchema,
    accountPathSchema,
    messageSpecialUseSchema,
    defaultAccountTypeSchema,
    fromAddressSchema,
    responseAddressSchema,
    responseFromAddressSchema,
    emailIdSchema,
    threadIdSchema,
    requestThreadIdSchema,
    signedFormBlobFields,
    outboxEntrySchema,
    verifyResultSchema,
    listQuerySchema,
    googleProjectIdSchema,
    googleTopicNameSchema,
    googleSubscriptionNameSchema,
    googleWorkspaceAccountsSchema,
    messageReferenceSchema,
    idempotencyKeySchema,
    headerTimeoutSchema,
    exportRequestSchema,
    exportStatusSchema,
    exportListSchema,
    exportProgressSchema,
    exportIdSchema,
    pubSubErrorSchema,
    apiResponses,
    ENUM_DESCRIPTIONS
};
