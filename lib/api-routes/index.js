'use strict';

// Single registration point for every REST API route module.
//
// workers/api.js used to inline this wiring, which meant nothing could enumerate the API surface
// without booting a Hapi server (the worker joins the worker-thread message port on require).
// The admin UI half already had this shape - lib/routes-ui.js is a plain module that
// test/helpers/capture-ui-routes.js can call against a mock server - and this brings the API half
// in line, so test/api-routes-table-test.js checks the REAL wiring instead of a hand-maintained
// mirror of it.
//
// Every module receives only the arguments it actually reads. Keep it that way: handing all of
// them the same bag hides which module depends on what, and hides it from the route-table test too.

const templateRoutes = require('./template-routes');
const accountRoutes = require('./account-routes');
const messageRoutes = require('./message-routes');
const exportRoutes = require('./export-routes');
const pubsubRoutes = require('./pubsub-routes');
const tokenRoutes = require('./token-routes');
const mailboxRoutes = require('./mailbox-routes');
const settingsRoutes = require('./settings-routes');
const statsRoutes = require('./stats-routes');
const instanceRoutes = require('./instance-routes');
const licenseRoutes = require('./license-routes');
const outboxRoutes = require('./outbox-routes');
const webhookRouteRoutes = require('./webhook-route-routes');
const webhookRouteWriteRoutes = require('./webhook-route-write-routes');
const webhookTargetRoutes = require('./webhook-target-routes');
const filterCheckRoutes = require('./filter-check-routes');
const webhookDeliveryRoutes = require('./webhook-delivery-routes');
const oauth2AppRoutes = require('./oauth2-app-routes');
const gatewayRoutes = require('./gateway-routes');
const deliveryTestRoutes = require('./delivery-test-routes');
const blocklistRoutes = require('./blocklist-routes');
const submitRoutes = require('./submit-routes');
const invitationRoutes = require('./invitation-routes');
const pimRoutes = require('./pim-routes');
const { pimFeatureEnabled } = require('../pim/feature');
const changesRoutes = require('./changes-routes');
const mcpRoutes = require('./mcp-routes');
const mcpOauthRoutes = require('./mcp-oauth-routes');
const { registerSendGuard } = require('./send-guard');

/**
 * Registers every /v1 route module on the supplied Hapi server.
 *
 * @param {Object} args
 * @param {Object} args.server - Hapi server (or a route-recording mock)
 * @param {Function} args.call - RPC helper for talking to the main thread
 * @param {Object} args.notify - notify (webhooks) BullMQ queue
 * @param {Object} args.metrics - Prometheus metrics registry
 * @param {Object|Boolean} args.CORS_CONFIG
 * @param {Array} args.FLAG_SORT_ORDER
 * @param {String} args.SMTP_TEST_HOST
 * @param {Number} args.MAX_ATTACHMENT_SIZE
 * @param {Number} args.MAX_BODY_SIZE
 * @param {Number} args.MAX_PAYLOAD_TIMEOUT
 * @param {Boolean} args.mcpFeatureEnabled - gate for the MCP endpoint
 * @param {Object} args.oauth2Schema
 * @param {Object} args.imapSchema
 * @param {Object} args.smtpSchema
 * @param {Object} args.AccountTypeSchema
 * @param {Object} args.OAuth2ProviderSchema
 */
async function registerApiRoutes(args) {
    const {
        server,
        call,
        notify,
        metrics,
        CORS_CONFIG,
        FLAG_SORT_ORDER,
        SMTP_TEST_HOST,
        MAX_ATTACHMENT_SIZE,
        MAX_BODY_SIZE,
        MAX_PAYLOAD_TIMEOUT,
        mcpFeatureEnabled,
        oauth2Schema,
        imapSchema,
        smtpSchema,
        AccountTypeSchema,
        OAuth2ProviderSchema
    } = args;

    // The per-token send restrictions, applied to every route that sends mail
    registerSendGuard(server);

    // setup template routes
    await templateRoutes({ server, call, CORS_CONFIG });

    // setup account CRUD routes
    await accountRoutes({
        server,
        call,
        oauth2Schema,
        imapSchema,
        smtpSchema,
        CORS_CONFIG,
        AccountTypeSchema,
        OAuth2ProviderSchema,
        metrics
    });

    // setup message routes
    await messageRoutes({
        server,
        call,
        CORS_CONFIG,
        MAX_ATTACHMENT_SIZE,
        MAX_BODY_SIZE,
        MAX_PAYLOAD_TIMEOUT
    });

    // setup export routes
    await exportRoutes({
        server,
        CORS_CONFIG
    });

    // setup Pub/Sub status route
    await pubsubRoutes({ server, CORS_CONFIG });

    // setup access token routes
    await tokenRoutes({ server, call, CORS_CONFIG });

    // setup mailbox routes
    await mailboxRoutes({ server, call, CORS_CONFIG, FLAG_SORT_ORDER });

    // setup settings routes
    await settingsRoutes({ server, call, notify, CORS_CONFIG });

    // setup stats route
    await statsRoutes({ server, call, CORS_CONFIG });

    // setup instance health route
    await instanceRoutes({ server, call, CORS_CONFIG });

    // setup license routes
    await licenseRoutes({ server, call, CORS_CONFIG });

    // setup outbox routes
    await outboxRoutes({ server, CORS_CONFIG });

    // setup webhook route management routes
    await webhookRouteRoutes({ server, CORS_CONFIG });
    await webhookRouteWriteRoutes({ server, CORS_CONFIG });

    // setup the global webhook target write
    await webhookTargetRoutes({ server, CORS_CONFIG });

    // setup the dry runs of the webhook route and AI processing filters
    await filterCheckRoutes({ server, CORS_CONFIG });

    // setup webhook delivery routes, failed and queued
    await webhookDeliveryRoutes({ server, CORS_CONFIG });

    // setup OAuth2 application routes
    await oauth2AppRoutes({ server, call, CORS_CONFIG, OAuth2ProviderSchema });

    // setup SMTP gateway routes
    await gatewayRoutes({ server, call, CORS_CONFIG });

    // setup delivery test routes
    await deliveryTestRoutes({ server, call, CORS_CONFIG, SMTP_TEST_HOST });

    // setup blocklist routes
    await blocklistRoutes({ server, call, CORS_CONFIG });

    // setup message submit route
    await submitRoutes({ server, call, CORS_CONFIG, MAX_ATTACHMENT_SIZE, MAX_BODY_SIZE, MAX_PAYLOAD_TIMEOUT });

    // setup the routes that read and answer meeting invitations received by email
    await invitationRoutes({ server, call, CORS_CONFIG });

    // setup calendar and contacts routes, only while the feature switch is on (lib/pim/feature.js)
    if (pimFeatureEnabled) {
        await pimRoutes({ server, call, CORS_CONFIG });
    }

    // setup the account state change stream (SSE)
    await changesRoutes({ server, CORS_CONFIG });

    // setup the MCP endpoint and its OAuth discovery/registration/token routes (only when the
    // deployment gate is on; the OAuth routes additionally answer 404 until the mcpOAuthEnabled
    // setting is turned on)
    if (mcpFeatureEnabled) {
        await mcpRoutes({ server, CORS_CONFIG, MAX_BODY_SIZE, MAX_PAYLOAD_TIMEOUT });
        await mcpOauthRoutes({ server });
    }
}

module.exports = registerApiRoutes;
