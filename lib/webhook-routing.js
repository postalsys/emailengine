'use strict';

// Shared webhook routing rules. The notify pipeline (lib/webhooks.js, workers/webhooks.js)
// and the admin account page's routing card resolve targets and gates through the helpers
// here, so the debug view cannot drift from what the worker actually does.

const {
    MESSAGE_NEW_NOTIFY,
    DEFAULT_WEBHOOK_ATTEMPTS,
    MAX_WEBHOOK_ATTEMPTS,
    DEFAULT_WEBHOOK_RETRY_DELAY,
    MIN_WEBHOOK_RETRY_DELAY,
    MAX_WEBHOOK_RETRY_DELAY
} = require('./consts');
const { boundedInt } = require('./utils/int-setting');

// Precedence: custom route target, then the per-account webhooks override, then the global
// webhooks setting. Returns the winning URL and which configuration level provided it.
function resolveTargetUrl(customRouteTargetUrl, accountWebhooks, globalWebhooks) {
    if (customRouteTargetUrl) {
        return { url: customRouteTargetUrl, source: 'route' };
    }
    if (accountWebhooks) {
        return { url: accountWebhooks, source: 'account' };
    }
    if (globalWebhooks) {
        return { url: globalWebhooks, source: 'global' };
    }
    return { url: null, source: null };
}

// A custom route can only deliver when it is enabled and has a target URL
function isDeliverableRoute(route) {
    return !!(route && route.enabled && route.targetUrl);
}

// The webhookEvents allowlist applies to the default route only; '*' allows everything
function eventAllowed(webhookEvents, eventName) {
    let events = [].concat(webhookEvents || []);
    return events.includes('*') || events.includes(eventName);
}

// A messageNew counts as an Inbox message when any of the ways the clients report the folder says so:
// the IMAP path, the folder's special use, or the message's own special use or Gmail label
function isInboxPayload(payload) {
    return !!(
        (payload.account && payload.path === 'INBOX') ||
        payload.specialUse === '\\Inbox' ||
        (payload.data && payload.data.messageSpecialUse === '\\Inbox') ||
        (payload.data && payload.data.labels && payload.data.labels.includes('\\Inbox'))
    );
}

// Whether the default route takes an event: the webhookEvents allowlist, then inboxNewOnly for
// messageNew. The worker asks this at delivery, and lib/webhooks.js asks it before queueing so an
// event the default route would drop is not written to Redis only for the worker to drop it.
function defaultRouteTakes(eventName, payload, { webhookEvents, inboxNewOnly }) {
    if (!eventAllowed(webhookEvents, eventName)) {
        return false;
    }
    if (eventName === MESSAGE_NEW_NOTIFY && inboxNewOnly && !isInboxPayload(payload)) {
        return false;
    }
    return true;
}

// Which custom header lists travel with a delivery, by the configuration level whose target won
// (`source`, from resolveTargetUrl), in the order they are merged (later lists override earlier):
//
// - A custom route carries its own headers and nothing else. The global and account-level headers
//   belong to the default target, and letting them ride along sent an account's secrets to an
//   operator-defined endpoint and let an account override the route's own Authorization.
// - The global headers go to the global target only. They typically hold the credential of the
//   operator's own receiver, and the per-account URL is settable by an account-scoped API token,
//   so sending them along to an account's URL handed that credential to whoever set the URL.
// - An account's headers accompany its deliveries to whichever default target they go to: an
//   account identifying itself to the global receiver is what the account-level list is for.
// - Except to a global target a restricted credential set (`globalRestricted`): the account's
//   headers were written for the receiver an administrator chose, and would hand it their
//   credentials. They travel again once an administrator has saved the target.
//
// The worker reads this to decide which lists to load, deliveryCustomHeaders() to merge them and
// describeEffectiveRouting() to count them, so the rule lives in one place.
const HEADER_LEVELS = {
    route: ['route'],
    global: ['global', 'account'],
    globalRestricted: ['global'],
    account: ['account']
};

function headerLevels(source, restrictedTarget) {
    return HEADER_LEVELS[source === 'global' && restrictedTarget ? 'globalRestricted' : source] || [];
}

// The custom headers of one delivery: `levels` from headerLevels(), `lists` maps a level name to its
// header list.
function deliveryCustomHeaders(levels, lists) {
    let headers = {};
    for (let level of levels) {
        for (let header of [].concat(lists[level] || [])) {
            if (header && header.key && !isReservedDeliveryHeader(header.key)) {
                headers[header.key] = header.value;
            }
        }
    }
    return headers;
}

// Headers a custom header list may not set. The framing ones describe the request the worker is
// sending and are not the sender's to change; the X-EE-Wh-* ones are what the receiver reads to
// tell EmailEngine's own deliveries apart (the job id it deduplicates on, the attempt count, the
// custom route), so a list an account-scoped token writes must not be able to forge them
const RESERVED_DELIVERY_HEADERS = new Set(['host', 'content-length', 'transfer-encoding', 'connection', 'expect', 'te', 'upgrade']);

function isReservedDeliveryHeader(key) {
    let name = String(key).trim().toLowerCase();
    return RESERVED_DELIVERY_HEADERS.has(name) || name.startsWith('x-ee-wh-');
}

// Whether a queued custom-route job was meant to carry a mapped payload and does not. A route
// with a map script is queued with its mapping or not at all (lib/webhooks.js pushToQueue), so
// this only fires for jobs queued before that, which carry the result of a failed map as
// `mapping: null`. Such a job must be dropped: sending the original payload in its place
// delivers everything the map was there to strip.
function isRouteMappingMissing(routeMarker) {
    return !!routeMarker && 'mapping' in routeMarker && routeMarker.mapping == null;
}

// Assembles a render-ready description of the webhook routing that applies to one account.
// All inputs are pre-fetched values; this function does not touch Redis or settings.
function describeEffectiveRouting(opts) {
    opts = opts || {};

    let events = [].concat(opts.webhookEvents || []);
    let allEvents = events.includes('*');

    let { url, source } = resolveTargetUrl(null, opts.accountWebhooks, opts.globalWebhooks);

    // Only the lists that travel to the winning target are counted, so an account that overrides
    // the URL is shown its own headers alone
    let levels = headerLevels(source, opts.globalRestrictedTarget);
    let globalHeaders = levels.includes('global') ? [].concat(opts.globalCustomHeaders || []).length : 0;
    let accountHeaders = levels.includes('account') ? [].concat(opts.accountCustomHeaders || []).length : 0;

    let customHeadersLabel = null;
    if (globalHeaders && accountHeaders) {
        customHeadersLabel = `${globalHeaders} global, ${accountHeaders} account-specific`;
    } else if (globalHeaders) {
        customHeadersLabel = `${globalHeaders} global`;
    } else if (accountHeaders) {
        customHeadersLabel = `${accountHeaders} account-specific`;
    }

    return {
        enabled: !!opts.webhooksEnabled,

        defaultRoute: {
            url,
            source,
            events: allEvents ? [] : events,
            allEvents,
            inboxNewOnly: !!opts.inboxNewOnly,
            customHeadersLabel
        },

        // Enabled custom routes deliver independently of the default route, each gated by its
        // own filter function instead of the webhookEvents allowlist. The worker requires that
        // filter to exist (lib/webhooks.js pushToQueue skips a route without a compiled
        // function), so a route whose `hasFilter` marker is false is flagged rather than
        // presented as delivering - it never fires anything.
        customRoutes: []
            .concat(opts.routes || [])
            .filter(isDeliverableRoute)
            .map(route => ({
                id: route.id,
                name: route.name,
                targetUrl: route.targetUrl,
                missingFilter: route.hasFilter === false
            }))
    };
}

/**
 * The attempts and backoff a webhook delivery job is queued with, from the webhooksDeliveryAttempts
 * and webhooksRetryDelay settings. Read when an event is queued, so a change applies to the events
 * queued after it, never to the deliveries already waiting.
 *
 * @param {Object} [values] - The two settings, as settings.getMulti() returns them
 * @returns {{attempts: number, backoff: Object}} BullMQ job options
 */
function webhookRetryPolicy(values) {
    values = values || {};
    return {
        attempts: boundedInt(values.webhooksDeliveryAttempts, DEFAULT_WEBHOOK_ATTEMPTS, 1, MAX_WEBHOOK_ATTEMPTS),
        backoff: {
            type: 'exponential',
            delay: boundedInt(values.webhooksRetryDelay, DEFAULT_WEBHOOK_RETRY_DELAY, MIN_WEBHOOK_RETRY_DELAY, MAX_WEBHOOK_RETRY_DELAY),
            jitter: 0.2 // 20% randomization to prevent thundering herd
        }
    };
}

/**
 * The host of a route's target URL, the short form the admin pages show (the full URL can carry
 * credentials), or null when there is none
 *
 * @param {String} [url]
 * @returns {String|null}
 */
function targetHost(url) {
    try {
        return url ? new URL(url).host : null;
    } catch (err) {
        return null;
    }
}

module.exports = {
    targetHost,
    webhookRetryPolicy,
    resolveTargetUrl,
    isDeliverableRoute,
    eventAllowed,
    defaultRouteTakes,
    describeEffectiveRouting,
    headerLevels,
    deliveryCustomHeaders,
    isReservedDeliveryHeader,
    isRouteMappingMissing
};
