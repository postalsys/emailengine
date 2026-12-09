'use strict';

/**
 * What the online subscription check decides, as pure functions: server.js applies the result to
 * Redis and to the workers, and the unit tests pin every rule here.
 *
 * State kept in the settings hash:
 *   subexp  - the deadline (ms) until which EmailEngine keeps working while the subscription behind
 *             its license is not in good standing
 *   subsusp - JSON describing a suspension: the deadline has passed and the license server asked to
 *             keep the key (keepLicense), so the workers stop but the key stays registered
 *
 * The license server (postalsys.com) decides the deadline and sends it as graceUntil: 7 days after a
 * failed monthly renewal, 28 after a yearly one, none after a cancellation. A server that sends no
 * graceUntil gets the 28 days counted from the first refusal, and without keepLicense the key is
 * removed when they run out, which is how every earlier release behaved.
 */

const { duration } = require('./duration-overrides');
const { compareVersions, parseVersion } = require('./utils/version');
const { isBeaconForced } = require('./license-limits');

const HOUR = 60 * 60 * 1000;
const DAY = 24 * HOUR;

// Days of service after the first refusal when the server names no deadline
const LEGACY_GRACE = 28 * DAY;
// How often the subscription is checked online: daily, and hourly while it is not in good standing
// EENGINE_LICENSE_CHECK_INTERVAL shortens both, never lengthening the overdue one
const CHECK_INTERVAL = duration('licenseCheckInterval');
const OVERDUE_CHECK_INTERVAL = Math.min(HOUR, CHECK_INTERVAL);
// The furthest a successful answer may postpone the next check
const MAX_LICENSE_CHECK_DELAY = 30 * DAY;
// A startup check is skipped when the last successful one is this recent
const STARTUP_CHECK_FRESHNESS = Math.min(HOUR, CHECK_INTERVAL);

const toTime = value => {
    if (value === null || value === undefined || value === '') {
        return null;
    }
    // Redis hands back a stored millisecond value as a string of digits
    const time = typeof value === 'number' ? value : /^\d+$/.test(value) ? Number(value) : new Date(value).getTime();
    return Number.isFinite(time) ? time : null;
};

/**
 * Parses the stored subsusp value
 * @param {string|null} raw
 * @returns {Object|null} { code, error, since, overdueSince, endedAt } or null
 */
function parseSuspension(raw) {
    if (!raw) {
        return null;
    }
    try {
        const parsed = JSON.parse(raw);
        return parsed && typeof parsed === 'object' ? parsed : null;
    } catch (err) {
        return null;
    }
}

/**
 * Is a license one whose validity depends on a subscription, and so is checked online?
 * Trial and other time-limited licenses carry their own expiry, lifetime ones never lapse.
 * @param {Object} details - checkLicense() output
 * @returns {boolean}
 */
const isSubscriptionLicense = details => !!details && !details.expires && !details.lt && !details.trial;

/**
 * What the periodic online check does for a license: a subscription license (limited ones included)
 * is validated and acts on the answer; a trial only checks in, sending the usage report, and the
 * answer never ends, suspends or shortens it; a lifetime license and no license stay silent. Trials
 * check in only while the usage report is allowed (EENGINE_BEACON_DISABLED switches it off)
 * @param {Object} licenseInfo - the running license state (`active`, `suspension`, `details`)
 * @param {boolean} beaconDisabled - EENGINE_BEACON_DISABLED
 * @returns {'subscription'|'trial'|null}
 */
function checkMode(licenseInfo, beaconDisabled) {
    const details = licenseInfo && licenseInfo.details;
    if (!details || details.lt) {
        return null;
    }
    if (isSubscriptionLicense(details)) {
        return licenseInfo.active || licenseInfo.suspension ? 'subscription' : null;
    }
    return details.trial && licenseInfo.active && !beaconDisabled ? 'trial' : null;
}

/**
 * Whether the usage report rides on a license check: always under a license that requires it,
 * otherwise unless EENGINE_BEACON_DISABLED is set
 * @param {Object|false} details - checkLicense() output
 * @param {boolean} beaconDisabled
 * @returns {boolean}
 */
const beaconAllowed = (details, beaconDisabled) => !beaconDisabled || isBeaconForced(details);

/**
 * How long to wait between online checks
 * @param {Object} state - { subexp, subsusp } as stored
 * @returns {number} milliseconds
 */
const checkInterval = state => (state && (toTime(state.subexp) || state.subsusp) ? OVERDUE_CHECK_INTERVAL : CHECK_INTERVAL);

/**
 * What one answer of the license server changes
 * @param {Object} result
 * @param {boolean} result.ok - the answer was 2xx
 * @param {Object} result.data - its JSON body
 * @param {number} result.now
 * @param {number|null} result.subexp - the stored deadline
 * @param {boolean} [result.limited] - the license is a limited one (details.tier)
 * @returns {Object} { clear, resume, subexp, suspend, removeLicense, nextCheck }: clear drops subexp
 *   and subsusp; resume drops subsusp only (the deadline is in the future again); subexp is a deadline
 *   to store; suspend is the subsusp record to store; removeLicense is the legacy outcome; nextCheck is
 *   when the next online check is due (ms), or null to leave it
 */
// A server-provided time as an ISO string, or null when it does not parse
const isoOrNull = value => {
    const time = toTime(value);
    return time ? new Date(time).toISOString() : null;
};

// Refusals that pause a license at once, whatever deadline they carry
const IMMEDIATE_CODES = ['DeveloperPlanEnded', 'LicenseBoundElsewhere'];

// What decide() returns when nothing changes; each branch states only what differs
const NO_CHANGE = Object.freeze({ clear: false, resume: false, subexp: null, suspend: null, removeLicense: false, nextCheck: null });

function decide({ ok, data, now, subexp, limited }) {
    data = data || {};

    if (ok) {
        const validatedUntil = toTime(data.validatedUntil);
        return {
            ...NO_CHANGE,
            clear: true,
            resume: true,
            nextCheck: validatedUntil ? Math.min(now + MAX_LICENSE_CHECK_DELAY, validatedUntil) : null
        };
    }

    // A refusal without invalidate is not about the subscription (bad input, a server error):
    // nothing changes, EmailEngine never stops over the license server's own trouble
    if (!data.invalidate) {
        return { ...NO_CHANGE };
    }

    const stored = toTime(subexp);
    // A Developer plan that ended or a limited key used on another server stops at once. The server
    // says so with graceUntil set to its own now, which can read as a moment ahead of this one. Only a
    // limited license is answered with these codes; any other keeps its usual handling
    const immediate = !!limited && IMMEDIATE_CODES.includes(data.code) && !!data.keepLicense;
    const deadline = immediate ? now : toTime(data.graceUntil) || stored || now + LEGACY_GRACE;

    if (deadline > now) {
        // inside the window: working, even if a stored suspension said otherwise (the server's
        // deadline is the one that counts, and it can move later)
        return { ...NO_CHANGE, resume: true, subexp: deadline, nextCheck: now + OVERDUE_CHECK_INTERVAL };
    }

    if (!data.keepLicense) {
        return { ...NO_CHANGE, removeLicense: true };
    }

    return {
        ...NO_CHANGE,
        subexp: deadline,
        suspend: {
            code: typeof data.code === 'string' ? data.code.slice(0, 64) : 'SubscriptionInactive',
            error: typeof data.error === 'string' ? data.error.slice(0, 256) : 'Subscription inactive',
            since: new Date(deadline).toISOString(),
            overdueSince: isoOrNull(data.overdueSince),
            endedAt: isoOrNull(data.endedAt)
        },
        nextCheck: now + OVERDUE_CHECK_INTERVAL
    };
}

// How long a limited license keeps working without a successful online check: from its
// registration, or from the last check that succeeded
const UNCHECKED_LIMIT = 14 * DAY;

/**
 * The suspension a limited license gets when it has not been checked online for UNCHECKED_LIMIT, so
 * blocking the license server does not lift its limits checks for good. The next successful check
 * lifts it (decide() clears every suspension on success)
 * @param {Object|false} details - checkLicense() output
 * @param {Object} input
 * @param {number|string|null} input.subok - when the license was registered or last checked successfully (ms)
 * @param {string|null} input.subsusp - the stored suspension
 * @param {number} input.now
 * @returns {Object|null} the suspension record to store, or null
 */
function uncheckedSuspension(details, { subok, subsusp, now }) {
    if (!details || !details.tier || !isSubscriptionLicense(details) || parseSuspension(subsusp)) {
        return null;
    }
    const since = toTime(subok);
    if (!since || now - since < UNCHECKED_LIMIT) {
        return null;
    }
    return {
        code: 'LicenseUnchecked',
        error: 'The license could not be checked',
        since: new Date(since + UNCHECKED_LIMIT).toISOString()
    };
}

/**
 * The suspension a stored deadline implies on its own: when it has passed and no suspension is
 * recorded yet (the license server could not be asked, or the deadline ran out while EmailEngine
 * was not running), EmailEngine suspends itself and lets the next answer of the server decide
 * @param {number|string|null} subexp - the stored deadline
 * @param {string|null} subsusp - the stored suspension
 * @param {number} now
 * @returns {Object|null} the suspension record to store, or null
 */
function expiredSuspension(subexp, subsusp, now) {
    const deadline = toTime(subexp);
    if (parseSuspension(subsusp) || !deadline || deadline > now) {
        return null;
    }
    return { code: 'SubscriptionInactive', error: 'Subscription inactive', since: new Date(deadline).toISOString() };
}

/**
 * Whether the record of the last successful validation no longer covers this instance, so the
 * scheduled online check is allowed to run. It is covered while the version that validated (kv,
 * hex) is this release or a later one and the record's own expiry (ks, hex ms) has not passed;
 * an unreadable or missing record means checking again, which also rewrites it
 * @param {Object} input
 * @param {string|null} input.kv - the stored validated version
 * @param {string|null} input.ks - the stored record expiry
 * @param {string} input.version - the running version
 * @param {number} input.now
 * @returns {boolean}
 */
function needsVersionRecheck({ kv, ks, version, now }) {
    if (!ks || typeof ks !== 'string' || new Date(parseInt(ks, 16)) < now) {
        return true;
    }
    let validatedVersion = kv && typeof kv === 'string' ? Buffer.from(kv, 'hex').toString() : null;
    return !(parseVersion(validatedVersion) && compareVersions(version, validatedVersion) <= 0);
}

/**
 * Which license the periodic check concerns, and whether a passed deadline suspends it before
 * the license server is asked
 * @param {Object} licenseInfo - the running license state (`active`, `suspension`, `details`)
 * @param {Object} input
 * @param {number|string|null} input.subexp - the stored deadline
 * @param {string|null} input.subsusp - the stored suspension
 * @param {number} input.now
 * @returns {{subscriptionLicense: boolean, localSuspension: (Object|null)}} subscriptionLicense says
 *   the online check applies (a suspended license is still registered and still checked, which is
 *   how it resumes); localSuspension is the suspension record to apply now, or null
 */
function subscriptionCheckState(licenseInfo, { subexp, subsusp, subok, now }) {
    let subscriptionLicense = (licenseInfo.active || !!licenseInfo.suspension) && isSubscriptionLicense(licenseInfo.details);
    let localSuspension =
        subscriptionLicense && !licenseInfo.suspension
            ? expiredSuspension(subexp, subsusp, now) || uncheckedSuspension(licenseInfo.details, { subok, subsusp, now })
            : null;
    return { subscriptionLicense, localSuspension };
}

/**
 * What a license check does to the licensed workers
 * @param {boolean} licenseActive
 * @param {number} suspendedTypes - how many worker types are suspended now
 * @returns {'suspend'|'resume'|null} suspend every licensed worker type, respawn the suspended
 *   ones, or leave them as they are
 */
function workerSuspensionChange(licenseActive, suspendedTypes) {
    if (!licenseActive && !suspendedTypes) {
        return 'suspend';
    }
    if (licenseActive && suspendedTypes) {
        return 'resume';
    }
    return null;
}

/**
 * What a start of EmailEngine does before any worker runs
 * @param {Object} input
 * @param {Object|false} input.details - the loaded license (checkLicense() output), or false
 * @param {number|string|null} input.subexp - the stored deadline
 * @param {string|null} input.subsusp - the stored suspension
 * @param {number|string|null} input.subcheck - when the last online check ran (ms)
 * @param {number} input.now
 * @returns {Object} { suspension, checkNow }: suspension is the record to start suspended with, or
 *   null; checkNow asks for an online check right away instead of in 20 minutes
 */
function startupPlan({ details, subexp, subsusp, subcheck, subok, now }) {
    if (!isSubscriptionLicense(details)) {
        return { suspension: null, checkNow: false };
    }

    const deadline = toTime(subexp);
    const suspension = parseSuspension(subsusp) || expiredSuspension(subexp, subsusp, now) || uncheckedSuspension(details, { subok, subsusp, now });

    const lastCheck = toTime(subcheck);
    const recentlyChecked = !!lastCheck && now - lastCheck < STARTUP_CHECK_FRESHNESS;
    // a restart loop costs one call an hour, whatever the reason to check
    const checkNow = (!!suspension || !!deadline || details.billing === 'monthly') && !recentlyChecked;

    return { suspension, checkNow };
}

/**
 * Does registering a license keep the stored subscription state? Only when it is the key already
 * registered: registering the same file again (by hand, through the API, or at every start from a
 * license file or EENGINE_PREPARED_LICENSE) must not lift a suspension. A different key starts clean,
 * and the online check that follows registration decides its standing.
 * @param {string|null} storedKey - key of the license currently registered
 * @param {string} newKey - key of the license being registered
 * @returns {boolean}
 */
const keepsSubscriptionState = (storedKey, newKey) => !!storedKey && !!newKey && storedKey === newKey;

/**
 * The subscription state as the license page and the API report it
 * @param {Object} input - { subexp, suspension, now }
 * @returns {Object|null} { status, code, error, since, until, days } or null when in good standing;
 *   days is how many whole days remain until `until` (0 once it has passed)
 */
function subscriptionView({ subexp, suspension, now }) {
    let view = null;
    if (suspension) {
        view = {
            status: 'suspended',
            code: suspension.code || null,
            error: suspension.error || null,
            since: suspension.overdueSince || suspension.endedAt || suspension.since || null,
            until: suspension.since || null
        };
    } else if (toTime(subexp)) {
        const deadline = toTime(subexp);
        view = { status: deadline > now ? 'overdue' : 'suspended', code: null, error: null, since: null, until: new Date(deadline).toISOString() };
    }
    if (view) {
        const until = toTime(view.until);
        view.days = until ? Math.max(Math.ceil((until - now) / DAY), 0) : 0;
    }
    return view;
}

/**
 * Is the subscription behind a license reported as suspended?
 * @param {Object} licenseInfo - the `license` command's answer
 * @returns {boolean}
 */
const isSuspended = licenseInfo => !!(licenseInfo && licenseInfo.subscription && licenseInfo.subscription.status === 'suspended');

module.exports = {
    decide,
    uncheckedSuspension,
    UNCHECKED_LIMIT,
    checkMode,
    beaconAllowed,
    startupPlan,
    expiredSuspension,
    needsVersionRecheck,
    subscriptionCheckState,
    workerSuspensionChange,
    checkInterval,
    subscriptionView,
    isSuspended,
    parseSuspension,
    isSubscriptionLicense,
    keepsSubscriptionState,
    toTime,
    LEGACY_GRACE,
    CHECK_INTERVAL,
    OVERDUE_CHECK_INTERVAL,
    MAX_LICENSE_CHECK_DELAY
};
