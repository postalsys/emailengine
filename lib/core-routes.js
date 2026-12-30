'use strict';

// The routes the API worker serves outside /v1 and the admin UI: the public pages and static
// files, the health checks, open and click tracking, unsubscribe, the Microsoft Graph notification
// callbacks, the calendar and contacts push notifications, the OAuth callback, the change stream page, metrics and the catch-all 404.
//
// They used to be registered inside workers/api.js, which boots a server when it is loaded, so no
// test could see them. Here they are registered by functions a test can call against a mock Hapi
// server, the same way lib/api-routes and lib/routes-ui are: test/core-routes-table-test.js keeps
// their table, and test/conformance-surface-test.js the complete route and webhook event list the
// conformance suite reads.
//
// The worker passes in what only it has: the RPC `call` to the main thread, `sendWebhook` (which
// reports metrics to the main thread), the health checks (they know when the worker is draining)
// and the OAuth callback handler (it shares the account setup flow with the rest of the worker).

const fs = require('fs');
const pathlib = require('path');
const marked = require('marked');
const Boom = require('@hapi/boom');
const Joi = require('joi');

const { redis } = require('./db');
const { Account } = require('./account');
const getSecret = require('./get-secret');
const { lists } = require('./lists');
const consts = require('./consts');
const { TRACK_OPEN_NOTIFY, TRACK_CLICK_NOTIFY, LIST_UNSUBSCRIBE_NOTIFY } = consts;
const { failAction, verifyServiceSignature, SIGNING_PURPOSE } = require('./tools');
const { detectAutomatedRequest } = require('./utils/network');
const { accountIdSchema, headerTimeoutSchema } = require('./schemas');
const { openChangeStream } = require('./response-stream');
const {
    graphNotificationEntries,
    partitionGraphEntries,
    graphValidationResponse,
    logRejectedGraphEntries,
    logUnknownGraphSubscription
} = require('./graph-notifications');
const { pimFeatureEnabled } = require('./pim/feature');
const { registerPimNotificationRoutes } = require('./pim/notification-routes');

// The license agreement as HTML for /license.html, rendered on the first request that needs it
let eulaHtml = null;
const eulaText = () => {
    if (eulaHtml === null) {
        eulaHtml = marked.parse(
            fs.readFileSync(pathlib.join(__dirname, '..', 'LICENSE_EMAILENGINE.txt'), 'utf-8').replace(/\blicenses\.html\b/g, '[licenses.html](/licenses.html)')
        );
    }
    return eulaHtml;
};

const TRACKER_IMAGE = Buffer.from('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7', 'base64');

/**
 * A URL as a Location header can carry it. A tracked link may hold characters outside of ASCII, in the
 * host name too, and Node refuses a header with those
 * @param {string} url
 * @returns {string}
 */
function asciiLocation(url) {
    return URL.canParse(url) ? new URL(url).href : url.replace(/[^\x21-\x7e]+/g, part => encodeURIComponent(part.toWellFormed()));
}

function registerStaticPageRoutes(server) {
    server.route({
        method: 'GET',
        path: '/',
        async handler(request, h) {
            return h.view(
                'index',
                {},
                {
                    layout: 'main'
                }
            );
        },
        options: {
            auth: false
        }
    });

    server.route({
        method: 'GET',
        path: '/favicon.ico',
        handler: {
            file: { path: pathlib.join(__dirname, '..', 'static', 'favicon.ico'), confine: false }
        },
        options: {
            auth: false,
            tags: ['static']
        }
    });

    server.route({
        method: 'GET',
        path: '/licenses.html',
        handler: {
            file: { path: pathlib.join(__dirname, '..', 'static', 'licenses.html'), confine: false }
        },
        options: {
            auth: false,
            tags: ['static']
        }
    });

    server.route({
        method: 'GET',
        path: '/LICENSE.txt',
        handler: {
            file: { path: pathlib.join(__dirname, '..', 'LICENSE_EMAILENGINE.txt'), confine: false }
        },
        options: {
            auth: false,
            tags: ['static']
        }
    });

    server.route({
        method: 'GET',
        path: '/LICENSE_EMAILENGINE.txt',
        handler: {
            file: { path: pathlib.join(__dirname, '..', 'LICENSE_EMAILENGINE.txt'), confine: false }
        },
        options: {
            auth: false,
            tags: ['static']
        }
    });

    // The dependency inventory. Unlike the licence texts and the favicon next to it this is not
    // public content: it names every package and version the instance runs, which is the first
    // thing worth having when looking for a way in. An operator or an auditor asking for it holds a
    // token; nobody else has business reading it.
    //
    // `scope:api` rather than a scope of its own, and no `api` tag: the tag is what selects a route
    // into /swagger.json, and this is a file download rather than an API operation. The route names
    // no account, so an account-bound token is refused by the binding check, and it is in no
    // permission group, so a narrowed token is refused as unclassified - both correct for a
    // instance-wide inventory.
    server.route({
        method: 'GET',
        path: '/sbom.json',
        handler: {
            file: { path: pathlib.join(__dirname, '..', 'sbom.json'), confine: false }
        },
        options: {
            tags: ['static', 'scope:api'],
            auth: {
                strategy: 'api-token',
                mode: 'required'
            }
        }
    });

    server.route({
        method: 'GET',
        path: '/license.html',
        async handler(request, h) {
            return h.view(
                'license',
                {
                    eulaText: eulaText()
                },
                {
                    layout: 'main'
                }
            );
        },
        options: {
            auth: false
        }
    });

    server.route({
        method: 'GET',
        path: '/robots.txt',
        handler: {
            file: { path: pathlib.join(__dirname, '..', 'static', 'robots.txt'), confine: false }
        },
        options: {
            auth: false,
            tags: ['static']
        }
    });
}

function registerStaticFilesRoute(server) {
    const staticRoot = pathlib.resolve(__dirname, '..', 'static');
    const staticRootPrefix = staticRoot + pathlib.sep;

    server.route({
        method: 'GET',
        path: '/static/{file*}',
        handler: {
            directory: {
                path: staticRoot,
                index: false
            }
        },
        options: {
            auth: false,
            tags: ['static'],
            // Prevent EISDIR crash in pkg snapshot environments.
            // Inert calls fs.open() on directory paths which triggers an uncaught exception
            // in pkg's patched fs, so we intercept directory requests before they reach Inert.
            pre: process.pkg
                ? [
                      {
                          method: async request => {
                              const filePath = request.params.file;
                              if (!filePath) {
                                  throw Boom.notFound();
                              }

                              const resolved = pathlib.resolve(staticRoot, filePath);
                              if (!resolved.startsWith(staticRootPrefix)) {
                                  throw Boom.notFound();
                              }

                              try {
                                  const stat = await fs.promises.stat(resolved);
                                  if (stat.isDirectory()) {
                                      throw Boom.notFound();
                                  }
                              } catch (err) {
                                  if (err.isBoom) {
                                      throw err;
                                  }
                                  // stat failed (ENOENT etc.) - let Inert handle it
                              }

                              return null;
                          }
                      }
                  ]
                : undefined
        }
    });
}

/**
 * Runs a readiness check and turns its failure into a 503 carrying a `code`
 * @param {Object} healthChecks - from lib/health.js createHealthChecks()
 * @param {Object} request - Hapi request
 * @returns {Promise<Object>} The check result
 */
async function answerReadiness(healthChecks, request) {
    // Same rule as the license lookup: a header value the timer would mangle is ignored
    const { error: timeoutError, value: timeout } = headerTimeoutSchema.validate(request.headers['x-ee-timeout']);
    try {
        return await healthChecks.ready(timeoutError ? undefined : timeout);
    } catch (err) {
        if (err.statusCode !== 503) {
            throw err;
        }
        const error = Boom.boomify(err, { statusCode: err.statusCode });
        error.output.payload.code = err.code;
        throw error;
    }
}

function registerHealthRoute(server, { healthChecks }) {
    const options = {
        auth: false,
        tags: ['static', 'health']
    };

    // Kept with its historical meaning (everything needed to serve traffic), for the probes and
    // smoke tests already pointed at it
    server.route({
        method: 'GET',
        path: '/health',
        handler: request => answerReadiness(healthChecks, request),
        options: Object.assign({ description: 'Health check' }, options)
    });

    server.route({
        method: 'GET',
        path: '/health/ready',
        handler: request => answerReadiness(healthChecks, request),
        options: Object.assign({ description: 'Readiness check' }, options)
    });

    server.route({
        method: 'GET',
        path: '/health/live',
        handler: () => healthChecks.live(),
        options: Object.assign({ description: 'Liveness check' }, options)
    });
}

function registerRedirectRoute(server, { sendWebhook }) {
    server.route({
        method: 'GET',
        path: '/redirect',
        async handler(request, h) {
            let data = Buffer.from(request.query.data, 'base64url').toString();
            if (!(await verifyServiceSignature(data, request.query.sig, SIGNING_PURPOSE.TRACKING))) {
                let error = Boom.boomify(new Error('Signature validation failed'), { statusCode: 403 });
                throw error;
            }

            data = JSON.parse(data);
            if (!data || !data.url || data.act !== 'click') {
                let error = Boom.boomify(new Error('Invalid query'), { statusCode: 403 });
                throw error;
            }

            if (!data.url) {
                let error = Boom.boomify(new Error('Missing URL'), { statusCode: 403 });
                throw error;
            }

            if (!(await detectAutomatedRequest(request.app.ip))) {
                await sendWebhook(data.acc, TRACK_CLICK_NOTIFY, {
                    messageId: data.msg,
                    url: data.url,
                    remoteAddress: request.app.ip,
                    userAgent: request.headers['user-agent']
                });
            } else {
                request.logger.debug({
                    msg: 'Detected automated request',
                    account: data.acc,
                    event: TRACK_CLICK_NOTIFY,
                    messageId: data.msg,
                    url: data.url,
                    remoteAddress: request.app.ip,
                    userAgent: request.headers['user-agent']
                });
            }

            // the serialized form is plain ASCII, which a header needs
            return h.redirect(asciiLocation(data.url));
        },
        options: {
            description: 'Click tracking redirect',

            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                failAction,

                query: Joi.object({
                    // `sig` is intentionally OPTIONAL on the tracking endpoints (/redirect, /open.gif,
                    // /unsubscribe), unlike the hosted form's signedFormBlobFields which requires it. The
                    // handler calls verifyServiceSignature and fails closed on a missing/bad signature, so a
                    // required-sig schema would only turn that 403 into a Joi 400 - and /unsubscribe must not
                    // 400 a missing-sig one-click request (RFC 8058 wants a benign non-throwing response).
                    // Kept optional deliberately; do not "align" these with the hosted-form fragment.
                    data: Joi.string().base64({ paddingRequired: false, urlSafe: true }).required(),
                    sig: Joi.string().base64({ paddingRequired: false, urlSafe: true })
                })
            },

            auth: false
        }
    });
}

function registerOpenTrackingRoute(server, { sendWebhook }) {
    server.route({
        method: 'GET',
        path: '/open.gif',
        async handler(request, h) {
            let data = Buffer.from(request.query.data, 'base64url').toString();
            if (!(await verifyServiceSignature(data, request.query.sig, SIGNING_PURPOSE.TRACKING))) {
                let error = Boom.boomify(new Error('Signature validation failed'), { statusCode: 403 });
                throw error;
            }

            data = JSON.parse(data);
            if (!data || data.act !== 'open') {
                let error = Boom.boomify(new Error('Invalid query'), { statusCode: 403 });
                throw error;
            }

            if (!(await detectAutomatedRequest(request.app.ip))) {
                await sendWebhook(data.acc, TRACK_OPEN_NOTIFY, {
                    messageId: data.msg,
                    remoteAddress: request.app.ip,
                    userAgent: request.headers['user-agent']
                });
            } else {
                request.logger.debug({
                    msg: 'Detected automated request',
                    account: data.acc,
                    event: TRACK_OPEN_NOTIFY,
                    messageId: data.msg,
                    remoteAddress: request.app.ip,
                    userAgent: request.headers['user-agent']
                });
            }

            // respond with a static image file
            return h
                .response(TRACKER_IMAGE)
                .header('Content-Type', 'image/gif')
                .header('Content-Disposition', 'inline; filename="open.gif"')
                .header('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0, post-check=0, pre-check=0')
                .header('Pragma', 'no-cache')
                .code(200);
        },
        options: {
            description: 'Open tracking image',

            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                failAction,

                query: Joi.object({
                    // sig intentionally optional - see the note on the /redirect schema above.
                    data: Joi.string().base64({ paddingRequired: false, urlSafe: true }).required(),
                    sig: Joi.string().base64({ paddingRequired: false, urlSafe: true })
                })
            },

            auth: false
        }
    });
}

function registerUnsubscribeRoute(server, { call, sendWebhook }) {
    server.route({
        method: 'POST',
        path: '/unsubscribe',
        async handler(request) {
            // This unauthenticated RFC 8058 one-click endpoint separates two failure classes:
            //   - Permanent (forged/malformed/incomplete blob, unknown account): retrying cannot help,
            //     so return a benign 2xx string and do not invite a retry.
            //   - Transient (a Redis/getSecret hiccup while recording the suppression): must surface as
            //     a retryable 5xx. An RFC 8058 client treats any 2xx as "unsubscribed" and never retries,
            //     so swallowing a transient failure to 2xx would silently drop the unsubscribe and the
            //     recipient would keep receiving mail. eeListAdd is idempotent (isNew), so a retry is safe.

            // Joi already enforces base64url on request.query.data, and Buffer.from(<string>, 'base64url')
            // never throws, so decode inline like the sibling /redirect and /open.gif handlers.
            let raw = Buffer.from(request.query.data, 'base64url').toString();

            // A false result is a forged/bad signature (permanent -> benign); a THROWN error is a
            // transient failure reading the service secret and is intentionally left to surface as 5xx.
            if (!(await verifyServiceSignature(raw, request.query.sig, SIGNING_PURPOSE.UNSUBSCRIBE))) {
                return 'data validation failed';
            }

            let data;
            try {
                data = JSON.parse(raw);
            } catch (err) {
                // Malformed JSON inside a validly-signed blob - permanent.
                return 'not ok';
            }

            if (!data || typeof data !== 'object' || data.act !== 'unsub' || !data.acc || !data.list || !data.rcpt) {
                return 'not ok';
            }

            let accountObject = new Account({
                redis,
                account: data.acc,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout']
            });

            try {
                // throws if account does not exist
                await accountObject.loadAccountData();
            } catch (err) {
                // A genuine "account does not exist" is a permanent 404 -> benign 2xx (retrying cannot
                // help). Any other error (e.g. a transient Redis/decrypt failure) must NOT be swallowed
                // to a 2xx: an RFC 8058 client treats any 2xx as "unsubscribed" and never retries, so
                // dropping the unsubscribe would leave the recipient subscribed. Let it surface as 5xx.
                if (err.output && err.output.statusCode === 404) {
                    return 'unknown account';
                }
                throw err;
            }

            // Record the suppression. A transient backend failure here is intentionally NOT swallowed to
            // a 2xx: it propagates as a 5xx so the client retries rather than dropping the unsubscribe.
            let isNew = await lists.add(data.list, data.rcpt, {
                account: data.acc,
                source: 'one-click',
                reason: 'unsubscribe',
                messageId: data.msg,
                remoteAddress: request.app.ip,
                userAgent: request.headers['user-agent']
            });

            if (isNew) {
                // The suppression is already stored; a webhook delivery hiccup must not fail (and thus
                // trigger a client retry of) an unsubscribe that already succeeded. Log and move on.
                try {
                    await sendWebhook(data.acc, LIST_UNSUBSCRIBE_NOTIFY, {
                        recipient: data.rcpt,
                        messageId: data.msg,
                        listId: data.list,
                        remoteAddress: request.app.ip,
                        userAgent: request.headers['user-agent']
                    });
                } catch (err) {
                    request.logger.error({ msg: 'Failed to send one-click unsubscribe webhook', account: data.acc, listId: data.list, err });
                }
            }

            return 'ok';
        },
        options: {
            description: 'One-click unsubscribe',

            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                failAction,

                query: Joi.object({
                    // sig intentionally optional - see the note on the /redirect schema above. Especially
                    // here: making sig required would 400 a missing-sig one-click POST, but RFC 8058 wants a
                    // benign non-throwing response (the handler returns 'data validation failed' instead).
                    data: Joi.string().base64({ paddingRequired: false, urlSafe: true }).required(),
                    sig: Joi.string().base64({ paddingRequired: false, urlSafe: true })
                }).label('OneClickUnsubQuery'),

                payload: Joi.object({
                    'List-Unsubscribe': Joi.string().required().valid('One-Click')
                }).label('OneClickUnsubPayload')
            },

            plugins: {
                crumb: false
            },

            auth: false
        }
    });
}

function registerOutlookNotificationRoute(server, { call }) {
    server.route({
        method: 'POST',
        path: '/oauth/msg/notification',
        async handler(request, h) {
            const handshake = graphValidationResponse(request, h, 'notification');
            if (handshake) {
                return handshake;
            }

            let accountObject = new Account({
                account: request.query.account,
                redis,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout']
            });

            let accountData;
            try {
                accountData = await accountObject.loadAccountData();
            } catch (err) {
                if (err.output && err.output.statusCode === 404) {
                    //ignore, this subscription will expire after a while anyway
                    return h.response(Buffer.alloc(0)).code(202);
                }
                throw err;
            }

            const notificationEntries = graphNotificationEntries(request.payload);

            if (!accountData.outlookSubscription) {
                logUnknownGraphSubscription(request, notificationEntries);
                return h.response(Buffer.alloc(0)).code(202);
            }

            const outlookSubscription = accountData.outlookSubscription;

            const { valid, rejected } = partitionGraphEntries(notificationEntries, outlookSubscription, entry => ({
                changeType: entry.changeType,
                resource: entry.resource
            }));
            const events = valid.map(entry => ({
                type: entry.changeType,
                message: entry.resourceData && entry.resourceData.id
            }));

            // Security: log webhook validation failures - could indicate spoofed notifications
            logRejectedGraphEntries(request, rejected, {
                msg: 'Webhook validation failed - potential security issue',
                securityEvent: 'webhook_validation_failure'
            });

            if (events.length) {
                await accountObject.pushQueueEvents(events);
            }

            return h.response(Buffer.alloc(0)).code(202);
        },
        options: {
            description: 'MS Graph API notification handler',

            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },
                failAction,

                query: Joi.object({
                    account: accountIdSchema.required(),
                    validationToken: Joi.string()
                }).label('MSGNotificationQuery')
            },

            plugins: {
                crumb: false
            },

            auth: false
        }
    });
}

function registerOutlookLifecycleRoute(server, { call }) {
    server.route({
        method: 'POST',
        path: '/oauth/msg/lifecycle',
        async handler(request, h) {
            const handshake = graphValidationResponse(request, h, 'lifecycle');
            if (handshake) {
                return handshake;
            }

            let accountObject = new Account({
                account: request.query.account,
                redis,
                call,
                secret: await getSecret(),
                timeout: request.headers['x-ee-timeout']
            });

            let accountData;
            try {
                accountData = await accountObject.loadAccountData();
            } catch (err) {
                if (err.output && err.output.statusCode === 404) {
                    //ignore, this subscription will expire after a while anyway
                    return h.response(Buffer.alloc(0)).code(202);
                }
                throw err;
            }

            const lifecycleEntries = graphNotificationEntries(request.payload);

            if (!accountData.outlookSubscription) {
                logUnknownGraphSubscription(request, lifecycleEntries);
                return h.response(Buffer.alloc(0)).code(202);
            }

            const outlookSubscription = accountData.outlookSubscription;

            // Deduplicate lifecycle events within the same batch to prevent
            // concurrent handlers racing (e.g., two subscriptionRemoved entries)
            const seenLifecycleEvents = new Set();

            const { valid, rejected } = partitionGraphEntries(lifecycleEntries, outlookSubscription, entry => ({ lifecycleEvent: entry.lifecycleEvent }));
            for (let entry of valid) {
                request.logger.debug({
                    msg: 'MS Graph subscription event',
                    type: 'lifecycle',
                    account: request.query.account,
                    lifecycleEvent: entry.lifecycleEvent,
                    subscriptionId: entry.subscriptionId
                });

                // Route recognized lifecycle events to the IMAP worker
                // so the live client with its OAuth state handles them
                if (entry.lifecycleEvent === 'reauthorizationRequired' || entry.lifecycleEvent === 'subscriptionRemoved' || entry.lifecycleEvent === 'missed') {
                    const dedupeKey = `${entry.lifecycleEvent}:${entry.subscriptionId}`;
                    if (seenLifecycleEvents.has(dedupeKey)) {
                        request.logger.debug({
                            msg: 'Skipping duplicate lifecycle event in batch',
                            lifecycleEvent: entry.lifecycleEvent,
                            subscriptionId: entry.subscriptionId,
                            account: request.query.account
                        });
                        continue;
                    }
                    seenLifecycleEvents.add(dedupeKey);

                    request.logger.info({
                        msg: 'Received lifecycle event',
                        lifecycleEvent: entry.lifecycleEvent,
                        subscriptionId: outlookSubscription.id,
                        account: request.query.account
                    });

                    if (entry.lifecycleEvent === 'missed') {
                        // Stored before answering, one quick write: the worker call below may find
                        // no worker for the account, and the lost changes are not reported again.
                        // A failed write is answered with an error, so Graph delivers it again
                        await accountObject.queueMissedRecovery();
                    }

                    // Fire-and-forget: return HTTP 202 immediately so Microsoft
                    // does not time out the lifecycle webhook delivery
                    call({
                        cmd: 'subscriptionLifecycle',
                        account: request.query.account,
                        event: entry.lifecycleEvent,
                        timeout: consts.OUTLOOK_SUBSCRIPTION_LOCK_TTL
                    }).catch(err => {
                        request.logger.error({
                            msg: 'Failed to handle lifecycle event via worker',
                            account: request.query.account,
                            lifecycleEvent: entry.lifecycleEvent,
                            err
                        });
                    });
                }
            }

            // Security: log lifecycle webhook validation failures - could indicate spoofed notifications
            logRejectedGraphEntries(request, rejected, {
                msg: 'Lifecycle webhook validation failed - potential security issue',
                securityEvent: 'lifecycle_webhook_validation_failure'
            });

            return h.response(Buffer.alloc(0)).code(202);
        },
        options: {
            description: 'MS Graph API notification handler',

            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },
                failAction
            },

            plugins: {
                crumb: false
            },

            auth: false
        }
    });
}

function registerOAuthCallbackRoute(server, { handleOAuthCallback }) {
    server.route({
        method: 'GET',
        path: '/oauth',
        handler: handleOAuthCallback,
        options: {
            description: 'OAuth2 response endpoint',

            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },
                failAction,

                query: Joi.object({
                    state: Joi.string()
                        .empty('')
                        .max(100 * 1024)
                        .example('account:add:12345')
                        .description('OAuth2 state info'),
                    code: Joi.string()
                        .empty('')
                        .max(100 * 1024)
                        .example('67890...')
                        .description('OAuth2 setup code'),
                    scope: Joi.string()
                        .empty('')
                        .max(100 * 1024)
                        .example('https://mail.google.com/')
                        .description('OAuth2 scopes'),
                    client_info: Joi.string()
                        .empty('')
                        // A few hundred bytes of JSON in practice. Bounded tightly because this is an
                        // unauthenticated route and the value is JSON.parse-d.
                        .max(4 * 1024)
                        .base64({ urlSafe: true, paddingRequired: false })
                        .description('Outlook client info'),
                    error: Joi.string()
                        .empty('')
                        .max(100 * 1024)
                        .example('access_denied')
                        .description('OAuth2 Error')
                }).label('CreateAccount')
            },

            auth: false
        }
    });
}

function registerChangesRoute(server) {
    server.route({
        method: 'GET',
        path: '/admin/changes',

        // Same feed as /v1/changes (lib/api-routes/changes-routes.js), opened through the shared
        // helper so the two can not drift apart on framing or on stream cleanup.
        handler: openChangeStream
    });
}

function registerMetricsRoute(server, { call }) {
    server.route({
        method: 'GET',
        path: '/metrics',

        async handler(request, h) {
            const renderedMetrics = await call({ cmd: 'metrics', timeout: request.headers['x-ee-timeout'] });
            return h.response(renderedMetrics).type('text/plain');
        },
        options: {
            // external: a Prometheus scraper wants JSON errors and no CSRF or page policy
            tags: ['scope:metrics', 'external'],
            auth: {
                strategy: 'api-token',
                mode: 'required'
            }
        }
    });
}

function registerNotFoundRoute(server) {
    // An unknown API path answers like the API: a JSON error with the API's security headers, not
    // the HTML error page. The external tag selects both, as it does for /metrics and /swagger.json
    server.route({
        method: '*',
        path: '/v1/{any*}',
        options: {
            // without it the default strategy applies, the admin session once a password is set, and
            // a mistyped API path was redirected to the login page
            auth: false,
            tags: ['external']
        },
        async handler() {
            throw Boom.notFound('Requested API endpoint not found'); // 404
        }
    });

    server.route({
        method: '*',
        path: '/{any*}',
        async handler(request) {
            throw Boom.notFound(request.app.gt.gettext('Requested page not found')); // 404
        }
    });
}

/**
 * Registers the routes that go in before the /v1 routes
 * @param {Object} options
 * @param {Object} options.server - Hapi server
 * @param {Function} options.call - RPC call to the main thread
 * @param {Function} options.sendWebhook - queues a webhook for an account
 * @param {Object} options.healthChecks - from lib/health.js createHealthChecks()
 * @param {Function} options.handleOAuthCallback - handler of GET /oauth
 */
function registerCoreRoutes({ server, call, sendWebhook, healthChecks, handleOAuthCallback }) {
    registerStaticPageRoutes(server);
    registerStaticFilesRoute(server);
    registerHealthRoute(server, { healthChecks });
    registerRedirectRoute(server, { sendWebhook });
    registerOpenTrackingRoute(server, { sendWebhook });
    registerUnsubscribeRoute(server, { call, sendWebhook });
    registerOutlookNotificationRoute(server, { call });
    registerOutlookLifecycleRoute(server, { call });
    if (pimFeatureEnabled) {
        registerPimNotificationRoutes(server, { call });
    }
    registerOAuthCallbackRoute(server, { handleOAuthCallback });
}

/**
 * Registers the routes that go in after the session extensions and the admin UI: the change
 * stream page (it takes the admin session through server.auth.default(), which the worker sets up
 * before it), metrics and the catch-all 404
 * @param {Object} options
 * @param {Object} options.server - Hapi server
 * @param {Function} options.call - RPC call to the main thread
 */
function registerLateCoreRoutes({ server, call }) {
    registerChangesRoute(server);
    registerMetricsRoute(server, { call });
    registerNotFoundRoute(server);
}

module.exports = { registerCoreRoutes, registerLateCoreRoutes };
