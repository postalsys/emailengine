'use strict';

// Whether the built-in SMTP server and IMAP proxy are still starting, for /health/ready (lib/health.js). Kept per
// listener type in the main thread, not per worker thread, so readiness does not answer 200 in the gaps a worker set
// leaves: at boot before the listener's worker is spawned, and while a listener that was up is being respawned.
//
// A listener is "starting" from the moment its start is decided until its worker reports that the port bound
// ("listening") or did not ("failed"). Only "starting" holds readiness back: a listener that failed, or a worker that
// died before it reported, does not keep the instance out of rotation, since the API still serves and the failure is
// on the listener's own status. A failed listener is not "starting" again until it is disabled or comes up, so a
// crash loop does not make readiness flap. Dependency-free, so the transitions are unit tested on their own.

const LISTENER_TYPES = ['smtp', 'imapProxy'];

function createListenerReadiness() {
    // type -> 'starting' | 'listening' | 'failed' | 'off'
    const states = new Map();

    const isListener = type => LISTENER_TYPES.includes(type);

    return {
        /** A listener's start is decided: at boot, or when its worker is about to be spawned */
        starting(type) {
            if (isListener(type) && states.get(type) !== 'failed') {
                states.set(type, 'starting');
            }
        },

        /** The listener is not run: disabled in the settings, or suspended without a license */
        off(type) {
            if (isListener(type)) {
                states.set(type, 'off');
            }
        },

        /**
         * A state change a worker sent ({ type: 'smtpServerState', key: 'listening' } ...)
         * @param {string} type - The worker type that sent it
         * @param {Object} message - The change message
         */
        report(type, message) {
            if (!isListener(type) || !message || message.type !== `${type}ServerState`) {
                return;
            }
            if (message.key === 'listening' || message.key === 'failed') {
                states.set(type, message.key);
            }
        },

        /** The listener's worker exited and is about to be respawned */
        exited(type) {
            if (!isListener(type)) {
                return;
            }
            const state = states.get(type);
            if (state === 'listening') {
                // a listener that was up is starting again
                states.set(type, 'starting');
            } else if (state === 'starting') {
                // died before it reported: the same as a failed start
                states.set(type, 'failed');
            }
        },

        /** @returns {string[]} The listener types readiness waits for */
        startingTypes() {
            return LISTENER_TYPES.filter(type => states.get(type) === 'starting');
        }
    };
}

module.exports = { createListenerReadiness, LISTENER_TYPES };
