'use strict';

// The Change notifications card of a Gmail API application's form and page: which Cloud Pub/Sub apps
// exist, in which project, how they are doing and who uses them. A Gmail API app can only use a
// Pub/Sub app of its own Google Cloud project (lib/oauth/pubsub-link.js); the form filters the list
// by the project in the browser (static/js/oauth-pubsub.js) and picks the default from it. Pub/Sub is
// optional: "No Pub/Sub" leaves the account polled about every 10 minutes.

const Joi = require('joi');
const { redis } = require('../db');
const { oauth2Apps } = require('../oauth2-apps');
const { formBoolean } = require('../schemas');
const { takesPubSubApp } = require('../oauth/pubsub-link');

const STATUS_LABELS = { ok: 'Healthy', fail: 'Failing', pending: 'Not set up' };
const STATUS_VARIANTS = { ok: 'success', fail: 'error', pending: 'warning' };

// A Pub/Sub app as the form's cards and the app pages show it
function pubSubChoice(app, usedBy) {
    const failure = app.meta && app.meta.pubSubFlag;
    const status = failure ? 'fail' : app.pubSubTopic ? 'ok' : 'pending';
    return {
        id: app.id,
        name: app.name,
        description: app.description || '',
        googleProjectId: app.googleProjectId || '',
        topic: app.pubSubTopic || '',
        status,
        statusLabel: STATUS_LABELS[status],
        variant: STATUS_VARIANTS[status],
        problem: (failure && failure.message) || '',
        usedBy: Number(usedBy) || 0
    };
}

/**
 * Every Pub/Sub app, for the form's cards and its refresh route
 * @param {string} [selectedId] - the Pub/Sub app the application links, marked checked
 * @returns {Promise<Object[]>}
 */
async function pubSubChoices(selectedId) {
    const result = await oauth2Apps.list(0, 1000, { pubsub: true });
    const apps = (result && result.apps) || [];
    const counts = apps.length ? await redis.multi(apps.map(app => ['scard', oauth2Apps.getPubsubAppKey(app.id)])).exec() : [];
    return apps.map((app, i) => Object.assign(pubSubChoice(app, counts[i] && counts[i][1]), { checked: app.id === selectedId }));
}

/**
 * The Gmail API applications a Pub/Sub app delivers to, for its page and its delete dialog
 * @param {string} id - the Pub/Sub app
 * @returns {Promise<Object[]>} id, name, accounts
 */
async function linkedApps(id) {
    const ids = await redis.smembers(oauth2Apps.getPubsubAppKey(id));
    const apps = await Promise.all(ids.map(appId => oauth2Apps.get(appId)));
    return apps
        .filter(app => app)
        .map(app => ({ id: app.id, name: app.name, accounts: app.accounts }))
        .sort((a, b) => a.name.localeCompare(b.name));
}

/**
 * The Change notifications card of a Gmail API application's page
 * @param {Object} app - the stored application (with pubSubAppData when it links one)
 * @returns {Promise<Object|null>} null for an application that takes no Pub/Sub app
 */
async function notificationsContext(app) {
    if (!takesPubSubApp(app)) {
        return null;
    }
    if (!app.pubSubApp) {
        return { realtime: false };
    }
    const linked = app.pubSubAppData;
    if (!linked) {
        return { realtime: true, missing: true };
    }
    const usedBy = await redis.scard(oauth2Apps.getPubsubAppKey(linked.id));
    return {
        realtime: true,
        pubsub: pubSubChoice(linked, usedBy),
        // a pair saved before the project check: Gmail refuses its watches
        mismatch: linked.googleProjectId !== app.googleProjectId ? linked.googleProjectId : null
    };
}

// The form-only fields of the Change notifications card
const notificationFields = {
    pubSubMode: Joi.string().empty('').valid('poll', 'pubsub'),
    pubSubAutoCreate: formBoolean()
};

/**
 * The submitted Change notifications choice turned into what is stored: "No Pub/Sub" clears the link
 * @param {Object} record - the submitted fields, changed in place; the form-only fields are removed
 * @returns {{autoCreate: boolean}} whether a Pub/Sub app is to be set up from the same service account
 * @throws {Error} PubSubAppMissing when real time was chosen with no Pub/Sub app and none to set up
 */
function applyNotificationChoice(record) {
    const mode = record.pubSubMode;
    const autoCreate = !!record.pubSubAutoCreate && mode === 'pubsub' && !record.pubSubApp;
    if (mode === 'poll') {
        record.pubSubApp = '';
    } else if (mode === 'pubsub' && !record.pubSubApp && !autoCreate) {
        const err = new Error('Choose the Pub/Sub app that delivers to this application, or choose No Pub/Sub');
        err.code = 'PubSubAppMissing';
        err.statusCode = 400;
        throw err;
    }
    delete record.pubSubMode;
    delete record.pubSubAutoCreate;
    return { autoCreate };
}

// A refused Pub/Sub link as a field error of the form
function pubSubFieldErrors(err) {
    return err && typeof err.code === 'string' && err.code.startsWith('PubSub') ? { pubSubApp: err.message } : null;
}

/**
 * Creates the Pub/Sub app a Gmail service account application asked for ("Also set up Pub/Sub with
 * this service account"), from the same credentials, and links it
 * @param {Object} app - the saved application as stored
 * @param {Object} fields - the submitted fields, whose credentials win over the stored (encrypted) ones
 * @returns {Promise<Object>} what oauth2Apps.create() returned for the Pub/Sub app (id, pubsubUpdates)
 */
async function createCompanionPubSubApp(app, fields) {
    const secret = async key => fields[key] || (app[key] ? await oauth2Apps.decrypt(app[key]) : undefined);
    const companion = {
        provider: 'gmailService',
        name: `${app.name} Pub/Sub`.slice(0, 256),
        description: `Change notifications for ${app.name}`.slice(0, 1024),
        baseScopes: 'pubsub',
        googleProjectId: app.googleProjectId,
        authMethod: app.authMethod,
        serviceClient: app.serviceClient,
        serviceClientEmail: app.serviceClientEmail,
        serviceKey: await secret('serviceKey'),
        externalAccount: await secret('externalAccount')
    };
    for (const key of Object.keys(companion)) {
        if (companion[key] === undefined || companion[key] === null || companion[key] === '') {
            delete companion[key];
        }
    }
    const created = await oauth2Apps.create(companion);
    await oauth2Apps.update(app.id, { pubSubApp: created.id });
    return created;
}

/**
 * After a form save: sets up the Pub/Sub app the operator asked for, if any, and starts its subscriber
 * @param {string} id - the saved application
 * @param {boolean} autoCreate - from applyNotificationChoice()
 * @param {Object} fields - the submitted fields
 * @param {Function} call - the worker RPC the routes get
 */
async function setUpCompanionPubSub(id, autoCreate, fields, call) {
    if (!autoCreate) {
        return;
    }
    const app = await oauth2Apps.get(id);
    if (!app || app.provider !== 'gmailService' || !takesPubSubApp(app)) {
        return;
    }
    const created = await createCompanionPubSubApp(app, fields);
    if (created.pubsubUpdates && Object.keys(created.pubsubUpdates).length > 0) {
        await call({ cmd: 'googlePubSub', app: created.id });
    }
}

// GET /admin/config/oauth/pubsub-apps: the Pub/Sub app list again, for the form's Refresh button
// after one was created in another tab
function registerGetConfigOauthPubSubApps(server) {
    server.route({
        method: 'GET',
        path: '/admin/config/oauth/pubsub-apps',
        async handler() {
            return { apps: await pubSubChoices() };
        }
    });
}

module.exports = {
    pubSubChoices,
    linkedApps,
    notificationsContext,
    notificationFields,
    applyNotificationChoice,
    pubSubFieldErrors,
    createCompanionPubSubApp,
    setUpCompanionPubSub,
    registerGetConfigOauthPubSubApps
};
