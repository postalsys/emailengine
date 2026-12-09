'use strict';

// The mail access levels of an OAuth2 application, as the Access card of the app form offers them:
// full access, read only, read and send, send only. A level is not stored as such. It is a set of
// scopes added to (extraScopes) and left out of (skipScopes) the base scope defaults, which is what
// the sign-in requests with and what the API has always accepted, so the form derives the level of a
// stored app from its two lists and turns a chosen level back into them. Only an API-mode app of a
// provider listed here has levels: IMAP scopes have no finer grain, and an Outlook application app
// requests {resource}/.default.

const Joi = require('joi');
const { GMAIL_API_SCOPES, GMAIL_PROVIDERS } = require('./gmail');
const { OUTLOOK_API_SCOPES } = require('./outlook');
const { normalizeMsGraphScope, gmailScopeUrl } = require('./scope-checker');

const MAIL_LEVEL_IDS = ['full', 'read', 'readsend', 'send'];

// What each level adds and leaves out, per provider family
const MAIL_LEVEL_SCOPES = {
    gmail: {
        full: { extra: [], skip: [] },
        read: { extra: [GMAIL_API_SCOPES.readonly, GMAIL_API_SCOPES.labels], skip: [GMAIL_API_SCOPES.modify] },
        readsend: { extra: [GMAIL_API_SCOPES.readonly, GMAIL_API_SCOPES.send, GMAIL_API_SCOPES.labels], skip: [GMAIL_API_SCOPES.modify] },
        send: { extra: [GMAIL_API_SCOPES.send], skip: [GMAIL_API_SCOPES.modify] }
    },
    outlook: {
        full: { extra: [], skip: [] },
        read: { extra: [OUTLOOK_API_SCOPES.read], skip: [OUTLOOK_API_SCOPES.readWrite, OUTLOOK_API_SCOPES.send] },
        readsend: { extra: [OUTLOOK_API_SCOPES.read], skip: [OUTLOOK_API_SCOPES.readWrite] },
        send: { extra: [], skip: [OUTLOOK_API_SCOPES.readWrite] }
    }
};

const MAIL_LEVEL_TEXT = {
    full: { label: 'Full access', description: 'Read, organize and send mail' },
    read: { label: 'Read only', description: 'Read mail; cannot send, move or delete' },
    readsend: { label: 'Read and send', description: 'Read and send mail; cannot move or delete' },
    send: { label: 'Send only', description: 'Send mail; the mailbox is not read' },
    custom: { label: 'Custom', description: 'Set by the scope lists, matching no level' }
};

// Google's send-only scope is not a restricted one, which is the reason to pick it
const GMAIL_SEND_NOTE = 'Send mail; the mailbox is not read and sent mail is not tracked. Needs no restricted-scope verification';

// The family whose levels an app takes, or null when its mail access has no levels
function levelFamily(app) {
    if (!app || app.baseScopes !== 'api') {
        return null;
    }
    if (GMAIL_PROVIDERS.has(app.provider)) {
        return 'gmail';
    }
    return app.provider === 'outlook' ? 'outlook' : null;
}

// One spelling per scope, so "Mail.Read" and the Graph URL of it, or "gmail.send" and its Google URL,
// count as the same scope
const CANONICAL = { gmail: gmailScopeUrl, outlook: scope => normalizeMsGraphScope(scope) };

// Per family, built once: every scope some level adds or leaves out, and each level's two sets
const FAMILIES = Object.fromEntries(
    Object.entries(MAIL_LEVEL_SCOPES).map(([family, levels]) => {
        const canonical = CANONICAL[family];
        const presets = Object.fromEntries(
            MAIL_LEVEL_IDS.map(id => [id, { extra: new Set(levels[id].extra.map(canonical)), skip: new Set(levels[id].skip.map(canonical)) }])
        );
        const managed = new Set(Object.values(presets).flatMap(preset => [...preset.extra, ...preset.skip]));
        return [family, { canonical, presets, managed }];
    })
);

const sameSet = (a, b) => a.size === b.size && [...a].every(entry => b.has(entry));

// The level whose scopes the managed part of the lists is, 'custom' when it is no level's
function levelOf(table, extraScopes, skipScopes) {
    const managedPart = list => new Set(list.map(table.canonical).filter(scope => table.managed.has(scope)));
    const extra = managedPart(extraScopes);
    const skip = managedPart(skipScopes);
    return MAIL_LEVEL_IDS.find(id => sameSet(extra, table.presets[id].extra) && sameSet(skip, table.presets[id].skip)) || 'custom';
}

/**
 * The mail level of an application, and its scope lists without the scopes the level accounts for
 * @param {Object} app - provider, baseScopes, extraScopes, skipScopes
 * @returns {{mailAccess: string|null, extraScopes: string[], skipScopes: string[]}} mailAccess is a
 *   level id, 'custom' when the managed scopes match no level (the lists are then returned whole), or
 *   null when the app has no levels
 */
function splitMailAccess(app) {
    const extraScopes = [].concat((app && app.extraScopes) || []);
    const skipScopes = [].concat((app && app.skipScopes) || []);
    const family = levelFamily(app);
    if (!family) {
        return { mailAccess: null, extraScopes, skipScopes };
    }
    const table = FAMILIES[family];
    const mailAccess = levelOf(table, extraScopes, skipScopes);
    if (mailAccess === 'custom') {
        return { mailAccess, extraScopes, skipScopes };
    }
    const own = scope => !table.managed.has(table.canonical(scope));
    return { mailAccess, extraScopes: extraScopes.filter(own), skipScopes: skipScopes.filter(own) };
}

/**
 * The scope lists to store for a chosen mail level: the level's own scopes, then the other scopes of
 * the lists. Scopes some other level manages are dropped, so switching levels never leaves the old
 * level's scopes behind. 'custom', a missing level, or an app without levels keeps the lists as given
 * @param {Object} app - provider, baseScopes, mailAccess, extraScopes, skipScopes (arrays)
 * @returns {{extraScopes: string[], skipScopes: string[]}}
 */
function applyMailAccess(app) {
    const extraScopes = [].concat(app.extraScopes || []);
    const skipScopes = [].concat(app.skipScopes || []);
    const family = levelFamily(app);
    const preset = family && MAIL_LEVEL_SCOPES[family][app.mailAccess];
    if (!preset) {
        return { extraScopes, skipScopes };
    }
    const table = FAMILIES[family];
    const own = scope => !table.managed.has(table.canonical(scope));
    return {
        extraScopes: [...preset.extra, ...extraScopes.filter(own)],
        skipScopes: [...preset.skip, ...skipScopes.filter(own)]
    };
}

/**
 * The mail levels an app offers, for the form's level menu
 * @param {Object} app - provider, baseScopes
 * @param {string} current - the level id shown as chosen
 * @returns {Object[]|null} value, suffix (for the input id), label, description, checked; null when
 *   the app has no levels
 */
function mailLevelChoices(app, current) {
    const family = levelFamily(app);
    if (!family) {
        return null;
    }
    const ids = current === 'custom' ? [...MAIL_LEVEL_IDS, 'custom'] : MAIL_LEVEL_IDS;
    return ids.map(id => ({
        value: id,
        suffix: id.charAt(0).toUpperCase() + id.slice(1),
        label: MAIL_LEVEL_TEXT[id].label,
        description: family === 'gmail' && id === 'send' ? GMAIL_SEND_NOTE : MAIL_LEVEL_TEXT[id].description,
        checked: id === (current || 'full')
    }));
}

/**
 * The name of an app's mail level as its pages show it
 * @param {Object} app
 * @returns {string}
 */
function mailLevelLabel(app) {
    const family = levelFamily(app);
    const level = family ? levelOf(FAMILIES[family], [].concat(app.extraScopes || []), [].concat(app.skipScopes || [])) : 'full';
    return MAIL_LEVEL_TEXT[level].label;
}

// The form field the Access card posts the chosen level in
const mailAccessSchema = Joi.string()
    .empty('')
    .valid(...MAIL_LEVEL_IDS, 'custom');

module.exports = { MAIL_LEVEL_IDS, splitMailAccess, applyMailAccess, mailLevelChoices, mailLevelLabel, mailAccessSchema };
