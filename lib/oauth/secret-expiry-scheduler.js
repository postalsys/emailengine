'use strict';

// Runs on the main thread: keeps the client secret expiry of every Microsoft OAuth2 app current
// (lib/oauth/secret-expiry.js), sends the oauthSecretExpiring webhook when a secret reaches a
// threshold, and publishes the dates as a Prometheus gauge.
//
// Every EVALUATE_INTERVAL it reads the apps from Redis (one round trip), asks Microsoft Entra
// again for an app whose last check is older than CHECK_INTERVAL (one token request and one Graph
// call each), and evaluates the thresholds. Saving an app with a new secret checks it at once from
// the API worker (checkAfterSave()); the next evaluation here sends what that changed.

const logger = require('../logger');
const { checkSecretExpiry, secretExpiryState, dueNotification, notificationPayload } = require('./secret-expiry');

const EVALUATE_INTERVAL = 10 * 60 * 1000;
const FIRST_EVALUATION_DELAY = 60 * 1000;
const CHECK_INTERVAL = 24 * 3600 * 1000;

/**
 * Whether an app's stored check is due again
 * @param {Object} app - app record with meta
 * @param {number} now
 * @returns {boolean}
 */
function checkDue(app, now) {
    let checked = app.meta && app.meta.secretExpiry;
    let last = checked && (checked.lastAttemptAt || checked.checkedAt);
    let lastTime = last ? new Date(last).getTime() : NaN;
    return !Number.isFinite(lastTime) || now - lastTime >= CHECK_INTERVAL;
}

/**
 * One evaluation round
 * @param {Object} deps - { oauth2Apps, webhooks, settings, gauge, event, check, now }
 * @returns {Promise<{checked: number, notified: number}>}
 */
async function evaluate(deps) {
    let now = deps.now ? deps.now() : Date.now();
    let check = deps.check || checkSecretExpiry;
    let apps = await deps.oauth2Apps.listSecretExpiryApps();
    let counts = { checked: 0, notified: 0 };

    // one app at a time: the checks are cheap, and a burst of token requests helps nobody
    for (let app of apps) {
        if (!checkDue(app, now)) {
            continue;
        }
        try {
            let outcome = await check(app.id);
            if (outcome) {
                app.meta = Object.assign({}, app.meta, { secretExpiry: outcome });
                counts.checked++;
            }
        } catch (err) {
            logger.error({ msg: 'Failed to check the client secret expiry of an OAuth2 app', app: app.id, err });
        }
    }

    let serviceUrl = (await deps.settings.get('serviceUrl')) || undefined;
    for (let app of apps) {
        let due = dueNotification(app, now);
        if (!due) {
            continue;
        }
        try {
            await deps.webhooks.enqueue(deps.event, notificationPayload(app, due.state, serviceUrl, now));
            let secretExpiry = Object.assign({}, app.meta.secretExpiry, { notified: { key: due.key, level: due.state.level } });
            await deps.oauth2Apps.setMeta(app.id, { secretExpiry });
            app.meta = Object.assign({}, app.meta, { secretExpiry });
            counts.notified++;
            logger.info({ msg: 'Client secret of an OAuth2 app is expiring', app: app.id, level: due.state.level, expiresAt: due.state.expiresAt });
        } catch (err) {
            logger.error({ msg: 'Failed to send the client secret expiry webhook', app: app.id, err });
        }
    }

    if (deps.gauge) {
        // reset first, so a deleted app or a forgotten date leaves the gauge
        deps.gauge.reset();
        for (let app of apps) {
            let state = secretExpiryState(app, now);
            if (state && state.expiresAt) {
                deps.gauge.set({ app: app.id, provider: app.provider, source: state.source }, Math.round(new Date(state.expiresAt).getTime() / 1000));
            }
        }
    }

    return counts;
}

/**
 * Starts the evaluation timer
 * @param {Object} deps - see evaluate()
 * @returns {Function} stops the timer
 */
function start(deps) {
    let timer = null;
    let stopped = false;
    let run = async () => {
        try {
            await evaluate(deps);
        } catch (err) {
            logger.error({ msg: 'Client secret expiry evaluation failed', err });
        }
        if (!stopped) {
            timer = setTimeout(run, EVALUATE_INTERVAL);
            timer.unref();
        }
    };
    timer = setTimeout(run, FIRST_EVALUATION_DELAY);
    timer.unref();
    return () => {
        stopped = true;
        clearTimeout(timer);
    };
}

/**
 * Checks an app right after it was created, or saved with a new secret or registration
 * (oauth2Apps.create() and update()), without holding up the save. Never throws
 * @param {string} appId
 * @param {Function} [check]
 */
function checkAfterSave(appId, check) {
    (check || checkSecretExpiry)(appId).catch(err => {
        logger.error({ msg: 'Failed to check the client secret expiry of an OAuth2 app', app: appId, err });
    });
}

module.exports = { evaluate, start, checkDue, checkAfterSave, CHECK_INTERVAL };
