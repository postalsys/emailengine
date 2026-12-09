'use strict';

// What the license page (/admin/config/license, lib/ui-routes/license-routes.js) shows: the license and
// the subscription behind it, a limited license's plan and limits, why a limited license was paused,
// the server id and the plans the license server offers this server.

const settings = require('./settings');
const { redis } = require('./db');
const { httpAgent, hasEnvValue, readEnvValue, getBoolean } = require('./tools');
const { isSubscriptionLicense, isSuspended } = require('./license-subscription');
const { licenseLimits, UPGRADE_URL } = require('./license-limits');
const { offersEligible, getOffers, NO_OFFERS } = require('./license-offers');

// A date as the license page prints it, "10 December 2026", in UTC so every admin reads the same day
const dayLabel = value => new Date(value).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });

// What the license page says when the license server paused a limited license for a reason other
// than an unpaid invoice (lib/license-subscription.js keeps the code it sent)
const SUSPENSION_REASONS = {
    DeveloperPlanEnded: {
        title: 'The Developer plan has ended',
        text: 'The Developer plan behind this license key has ended, so EmailEngine has paused.',
        next: 'To resume, choose a plan at postalsys.com and register its license key here, or start the Developer plan again and check below.',
        action: { href: UPGRADE_URL, label: 'Choose a plan', icon: 'icon-[tabler--arrow-up-right]' },
        recheck: 'License checked: the Developer plan behind this license key has ended'
    },
    LicenseUnchecked: {
        title: 'This license could not be checked',
        text: 'A Developer or Starter license key is checked online, and this server has not reached postalsys.com to check it for 14 days, so EmailEngine has paused.',
        next: 'Make sure this server can reach postalsys.com (directly or through the configured HTTP proxy), then check below. EmailEngine resumes as soon as a check succeeds.',
        action: null
    },
    LicenseBoundElsewhere: {
        title: 'This license key is in use on another server',
        text: 'Developer and Starter license keys work on one EmailEngine server at a time, and this key is tied to another server, so EmailEngine has paused here.',
        next: 'Release the key from its server on the License keys page at postalsys.com, then check below. Or register a different key.',
        action: { href: 'https://postalsys.com/licenses', label: 'Manage license keys', icon: 'icon-[tabler--key]' },
        recheck: 'License checked: this license key is still tied to another server'
    }
};

/**
 * The explanation for a pause the license server gave a reason code for, or null
 * @param {Object} [subscription] - the license command's subscription view
 * @returns {Object|null}
 */
const suspensionReason = subscription =>
    subscription && typeof subscription.code === 'string' && Object.hasOwn(SUSPENSION_REASONS, subscription.code)
        ? SUSPENSION_REASONS[subscription.code]
        : null;

const TIER_LABELS = { developer: 'Developer plan', starter: 'Starter' };

// Whether the usage report, and so the offers check, is switched off (EENGINE_BEACON_DISABLED)
const beaconDisabled = () => (hasEnvValue('EENGINE_BEACON_DISABLED') ? getBoolean(readEnvValue('EENGINE_BEACON_DISABLED')) : false);

/**
 * The rows the license page lists for a limited license
 * @param {Object} licenseInfo
 * @returns {Array<{label: string, value: string}>|null}
 */
function limitRows(licenseInfo) {
    let limits = licenseLimits(licenseInfo && licenseInfo.details);
    if (!limits) {
        return null;
    }
    let rows = [];
    if (Number.isInteger(limits.accounts)) {
        let held = licenseInfo.accountLimit && licenseInfo.accountLimit.held;
        rows.push({ label: 'Accounts', value: `Up to ${limits.accounts}`, held: held || 0 });
    }
    if (limits.singleWorkers) {
        rows.push({ label: 'Workers', value: 'One worker of each kind' });
    }
    if (limits.forceSentry) {
        rows.push({ label: 'Error reports', value: 'Always sent to the EmailEngine developers, without email addresses or message content' });
    }
    if (limits.forceBeacon) {
        rows.push({ label: 'Usage report', value: 'Always sent with the license check' });
    }
    return rows;
}

/**
 * The license page's view context: the GET and the error paths of the POST render the same page
 * @param {Object|undefined} licenseInfo - the `license` command's answer
 * @param {Object} [extra] - errors, the offers, the server id and the like
 * @returns {Object}
 */
function licensePageContext(licenseInfo, extra) {
    let subscription = licenseInfo && licenseInfo.subscription;
    let details = licenseInfo && licenseInfo.details;
    return Object.assign(
        {
            pageTitle: 'License',
            menuLicense: true,
            hideLicenseWarning: true,

            // what the license page says about the subscription behind the key
            licenseInfo,
            isSubscriptionLicense: !!(licenseInfo && isSubscriptionLicense(details)),
            isPaused: isSuspended(licenseInfo),
            suspensionReason: suspensionReason(subscription),
            subscriptionSince: subscription && subscription.since ? dayLabel(subscription.since) : null,
            subscriptionUntil: subscription && subscription.until ? dayLabel(subscription.until) : null,
            expiresDays: subscription ? subscription.days : undefined,

            // a limited license: its plan and what it allows
            tierLabel: (details && Object.hasOwn(TIER_LABELS, details.tier || '') && TIER_LABELS[details.tier]) || null,
            limitRows: limitRows(licenseInfo),

            offers: NO_OFFERS,

            // a paused license is still registered, so the form to add one stays closed
            showLicenseText: !licenseInfo || !details || !!details.trial
        },
        extra
    );
}

/**
 * The service id the license server knows this instance by, and the plans on offer for it
 * @param {Object} licenseInfo
 * @param {Object} logger
 * @returns {Promise<Object>} { serverId, offers }
 */
async function licensePageExtras(licenseInfo, logger) {
    let serverId = (await settings.get('serviceId')) || null;
    let offers = NO_OFFERS;
    if (offersEligible(licenseInfo, beaconDisabled())) {
        try {
            offers = await getOffers({ redis, instance: serverId, logger, dispatcher: httpAgent.fetch });
        } catch (err) {
            logger.warn({ msg: 'Failed to read the license offers', err });
        }
    }
    return { serverId, offers };
}

/**
 * What the missing-license card is told: only whether the Developer plan is on offer, and where
 * @param {Object} licenseInfo
 * @param {Object} logger
 * @returns {Promise<{developer: boolean, url: (string|null)}>}
 */
async function offersAnswer(licenseInfo, logger) {
    let { offers } = await licensePageExtras(licenseInfo, logger);
    return { developer: offers.developer, url: offers.developer ? offers.url : null };
}

// The flash after "Check subscription now", by what the forced check reported
const RECHECK_MESSAGES = {
    ok: { type: 'success', message: 'Subscription checked: it is in good standing' },
    refused: { type: 'warning', message: 'Subscription checked: the payment is still overdue' },
    unreachable: { type: 'danger', message: 'Could not reach postalsys.com. Try again in a minute.' },
    error: { type: 'danger', message: 'postalsys.com could not check the subscription. Try again in a minute.' },
    throttled: { type: 'info', message: 'The subscription was checked less than a minute ago. Try again shortly.' },
    busy: { type: 'info', message: 'A subscription check is already running. Reload the page in a moment.' },
    skipped: { type: 'info', message: 'This license does not depend on a subscription.' },
    checkin: { type: 'info', message: 'This license does not depend on a subscription.' }
};

/**
 * The flash after "Check subscription now"
 * @param {Object} result - the checkLicense command's answer
 * @param {boolean} wasPaused - the license was paused before the check
 * @returns {Object} { type, message }
 */
function recheckFlash(result, wasPaused) {
    let outcome = result && result.checkOutcome;
    if (outcome === 'ok' && wasPaused) {
        return { type: 'success', message: 'Subscription in good standing: EmailEngine has resumed' };
    }
    let reason = outcome === 'refused' && suspensionReason(result.subscription);
    if (reason) {
        return { type: 'warning', message: reason.recheck };
    }
    return RECHECK_MESSAGES[outcome] || RECHECK_MESSAGES.error;
}

module.exports = { licensePageContext, licensePageExtras, offersAnswer, recheckFlash, limitRows, SUSPENSION_REASONS };
