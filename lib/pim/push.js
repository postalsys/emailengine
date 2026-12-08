'use strict';

// Push for calendar and contacts sync: a Microsoft Graph change subscription, or a Google Calendar
// watch channel, per synced collection. A notification only says that a collection changed; it
// starts a sync round, which reads the changes the usual way. Push needs EmailEngine to be reachable
// from the provider, so it is only set up while the notification base URL (or else the Service URL)
// is a public https address; without one, and for what a provider cannot push (Google contacts,
// CalDAV and CardDAV), the sync rounds keep polling. With push working, a round still runs every
// PUSH_FALLBACK_INTERVAL, since neither provider promises to deliver every notification.
//
// A backend that pushes declares `pushFeatures` and `pushPath` (its notification route) and
// implements startPush(), stopPush() and optionally renewPush(). What was set up is kept in the
// account's calendar index (`push:<feature>` in its state hash) and matched by the notification
// routes (lib/pim/notification-routes.js): a notification is only acted on when it names a
// subscription or channel stored for the account and carries that one's secret.

const crypto = require('crypto');
const net = require('net');
const settings = require('../settings');
const { prepareUrl, constantTimeEqual } = require('../tools');
const { addressRange } = require('../egress-filter');

const PUSH_FALLBACK_INTERVAL = 30 * 60 * 1000;
// a subscription or channel is renewed once it has less than this left
const RENEW_BEFORE = 24 * 60 * 60 * 1000;
// how many collections of a feature get a subscription each; past it the feature is polled
const MAX_PUSH_COLLECTIONS = 25;

const PUSH_FEATURES = ['calendar', 'contacts'];

const NOTIFICATION_PATHS = {
    graph: '/pim/notify/graph',
    google: '/pim/notify/google'
};

// Names that never resolve to a host a provider can reach
const LOCAL_NAME = /(^|\.)(localhost|local|internal|lan)$/i;

/**
 * The base URL a provider can deliver notifications to, or null when there is none: push is only
 * set up for a public https address
 * @param {Object} urls - { notificationBaseUrl, serviceUrl }
 * @returns {string|null}
 */
function publicBaseUrl(urls) {
    const base = (urls && (urls.notificationBaseUrl || urls.serviceUrl)) || null;
    let parsed;
    try {
        parsed = new URL(base);
    } catch {
        return null;
    }
    const host = parsed.hostname.replace(/^\[|\]$/g, '');
    if (parsed.protocol !== 'https:' || LOCAL_NAME.test(host) || (net.isIP(host) && addressRange(host) !== 'unicast')) {
        return null;
    }
    return base;
}

async function loadPush(index, feature) {
    const state = await index.getState('push', feature);
    return { subs: (state && state.subs) || {} };
}

/**
 * The stored push state of an account's features, for matching a notification
 * @param {Object} index - the account's PimIndex
 * @param {string[]} [features]
 * @returns {Promise<Object[]>} `{ feature, subs }` per feature
 */
async function loadPushStates(index, features = PUSH_FEATURES) {
    return Promise.all(features.map(async feature => Object.assign({ feature }, await loadPush(index, feature))));
}

/**
 * The stored subscription a notification names, by its id
 * @param {Object[]} states - loadPushStates() result
 * @param {string} id
 * @returns {{feature: string, sub: Object}|null}
 */
function findSubscription(states, id) {
    for (const state of states) {
        for (const sub of Object.values(state.subs)) {
            if (id && sub.id === id) {
                return { feature: state.feature, sub };
            }
        }
    }
    return null;
}

/**
 * The feature a notification asks to sync: it has to name a stored subscription and carry its secret
 * @param {Object[]} states - loadPushStates() result
 * @param {string} id - the subscription or channel id the notification names
 * @param {string} secret - the clientState or channel token it carries
 * @returns {string|null}
 */
function matchNotification(states, id, secret) {
    const found = findSubscription(states, id);
    return found && found.sub.secret && constantTimeEqual(found.sub.secret, secret) ? found.feature : null;
}

/**
 * Keeps the push subscriptions of one account's features in step with its collections
 */
class PushManager {
    /**
     * @param {Object} opts
     * @param {Object} opts.index - the account's PimIndex
     * @param {string} opts.account
     * @param {Object} opts.logger
     */
    constructor({ index, account, logger }) {
        this.index = index;
        this.account = account;
        this.logger = logger;
        // features whose subscriptions a lifecycle notification asked to renew
        this.renewNext = new Set();
    }

    async save(feature, subs) {
        if (Object.keys(subs).length) {
            await this.index.setState('push', feature, { subs });
        } else {
            await this.index.clearState('push', feature);
        }
    }

    /**
     * Makes sure every synced collection of a feature has a live subscription
     * @param {string} feature
     * @param {Object} backend
     * @returns {Promise<boolean>} whether push covers every collection of the feature
     */
    async ensure(feature, backend) {
        if (!(backend.pushFeatures || []).includes(feature)) {
            return false;
        }
        const [state, urls, collectionMap] = await Promise.all([
            loadPush(this.index, feature),
            settings.getMulti('serviceUrl', 'notificationBaseUrl'),
            this.index.getCollections(feature)
        ]);
        const base = publicBaseUrl(urls);
        if (!base) {
            await this.stop(feature, async () => backend);
            return false;
        }
        const collections = [...collectionMap.keys()];
        const covered = new Set(collections.slice(0, MAX_PUSH_COLLECTIONS));
        const opts = {
            feature,
            backend,
            base,
            address: prepareUrl(backend.pushPath, base, { account: this.account }),
            forceRenew: this.renewNext.delete(feature)
        };

        const results = await Promise.all([...covered].map(async collection => [collection, await this.refresh(collection, state.subs[collection], opts)]));
        const subs = Object.fromEntries(results.filter(([, sub]) => sub));
        // collections that went away, or past the cap, lose their subscriptions
        await Promise.all(
            Object.entries(state.subs)
                .filter(([collection]) => !covered.has(collection))
                .map(([, sub]) => backend.stopPush(sub).catch(() => false))
        );
        if (JSON.stringify(subs) !== JSON.stringify(state.subs)) {
            await this.save(feature, subs);
        }
        return collections.length > 0 && Object.keys(subs).length === collections.length;
    }

    /**
     * The subscription of one collection after this round: kept while it is fresh, renewed when it
     * is about to lapse, created (in place of one that can not be renewed) otherwise. Null when the
     * provider refused, and the collection is polled
     */
    async refresh(collection, current, { feature, backend, base, address, forceRenew }) {
        const reusable = current && current.base === base;
        try {
            if (reusable && !forceRenew && Date.parse(current.expires) - Date.now() > RENEW_BEFORE) {
                return current;
            }
            if (reusable && backend.renewPush) {
                const renewed = await backend.renewPush(current).catch(err => {
                    this.logger.info({ msg: 'Could not renew a push subscription, creating a new one', feature, collection, err });
                    return null;
                });
                if (renewed) {
                    return Object.assign({}, current, renewed);
                }
            }
            if (current) {
                await backend.stopPush(current).catch(() => false);
            }
            const secret = crypto.randomBytes(24).toString('base64url');
            return Object.assign({ base, secret }, await backend.startPush(feature, collection, { address, secret }));
        } catch (err) {
            this.logger.warn({ msg: 'Failed to set up push for a collection, it is polled instead', feature, collection, err });
            return null;
        }
    }

    /**
     * Removes every subscription of a feature. Never throws
     * @param {string} feature
     * @param {Function} getBackend - async () => backend, only called when there is something to remove
     * @returns {Promise<boolean>} whether anything was removed
     */
    async stop(feature, getBackend) {
        try {
            const subs = Object.values((await loadPush(this.index, feature)).subs);
            if (!subs.length) {
                return false;
            }
            const backend = await getBackend().catch(() => null);
            if (backend && backend.stopPush) {
                await Promise.all(subs.map(sub => backend.stopPush(sub).catch(() => false)));
            }
            await this.save(feature, {});
            return true;
        } catch (err) {
            this.logger.warn({ msg: 'Failed to remove push subscriptions', feature, err });
            return false;
        }
    }
}

module.exports = {
    PushManager,
    publicBaseUrl,
    loadPushStates,
    findSubscription,
    matchNotification,
    NOTIFICATION_PATHS,
    PUSH_FALLBACK_INTERVAL,
    RENEW_BEFORE
};
