'use strict';

// Which Cloud Pub/Sub app a Gmail API application may use for change notifications. Gmail publishes
// a mailbox's changes only to a topic in the Google Cloud project of the OAuth client that set up the
// watch, and answers "Invalid topicName does not match" for any other (PROJECT_MISMATCH in
// lib/oauth/gmail.js). Before this check an app could be saved with a Pub/Sub app from another
// project, and the failure only surfaced later, on every account, as a watch error. Pub/Sub stays
// optional: an app without one is checked about every 10 minutes instead.

const { GMAIL_PROVIDERS } = require('./gmail');

// Whether an application takes a Pub/Sub app at all: the Gmail providers in API mode
function takesPubSubApp(app) {
    return !!app && GMAIL_PROVIDERS.has(app.provider) && app.baseScopes === 'api';
}

function linkError(message, code) {
    const err = new Error(message);
    err.code = code;
    err.statusCode = 400;
    return err;
}

/**
 * Throws a 400 when the Pub/Sub app an application links cannot deliver to it
 * @param {Object} app - the application record as it will be stored (provider, baseScopes,
 *   googleProjectId, pubSubApp)
 * @param {Object|false|null} pubSubApp - the linked Pub/Sub app as stored, false when missing
 */
function assertPubSubLink(app, pubSubApp) {
    if (!takesPubSubApp(app) || !app.pubSubApp) {
        return;
    }
    if (!pubSubApp || pubSubApp.baseScopes !== 'pubsub') {
        throw linkError(`The Pub/Sub app "${app.pubSubApp}" was not found`, 'PubSubAppNotFound');
    }
    if (!app.googleProjectId) {
        throw linkError(
            `Set googleProjectId to the Google Cloud project of this OAuth client: a Pub/Sub app can only deliver Gmail changes to an app of its own project (${pubSubApp.googleProjectId})`,
            'PubSubProjectMissing'
        );
    }
    if (pubSubApp.googleProjectId !== app.googleProjectId) {
        throw linkError(
            `The Pub/Sub app is in project ${pubSubApp.googleProjectId}, this application in ${app.googleProjectId}. Gmail only publishes to a topic in the application's own project`,
            'PubSubProjectMismatch'
        );
    }
}

module.exports = { takesPubSubApp, assertPubSubLink };
