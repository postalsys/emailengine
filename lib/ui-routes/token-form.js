'use strict';

// The parts of the admin token forms that are parsed rather than stored as posted: the expiry
// presets and the send restrictions (reply-only, send limit). Shared by the three pages that mint
// a token - the access token form, the MCP configuration page's generator and the MCP consent
// prompt - so the same choice means the same credential on all of them, and kept apart from the
// route modules so the rules are unit tested without a server (test/admin-token-detail-test.js).

const Boom = require('@hapi/boom');
const Joi = require('joi');
const { tokenRestrictionsSchema } = require('../schemas');
const { hasSendLimit } = require('../send-restrictions');

const DAY_MS = 24 * 3600 * 1000;

// The lifetimes the form offers. `never` is the default: a token that expires is a choice the
// operator makes, and a credential silently dying under a running integration is the worse surprise
const EXPIRY_PRESETS = [
    { value: 'never', label: 'Never' },
    { value: '30d', label: '30 days', days: 30 },
    { value: '90d', label: '90 days', days: 90 },
    { value: '1y', label: '1 year', days: 365 },
    { value: 'custom', label: 'Custom date' }
];

// Windows the send limit can be counted over, in seconds
const SEND_LIMIT_WINDOWS = [
    { value: 60, label: 'per minute' },
    { value: 3600, label: 'per hour' },
    { value: 86400, label: 'per day' }
];

// What the form fills in when the operator turns the limit on: enough for an agent answering mail
// through the day, few enough that a hijacked agent cannot use the account to spam
const DEFAULT_SEND_LIMIT = { maxMessages: 20, timeWindow: 3600 };

const expiryFields = {
    expiresIn: Joi.string()
        .valid(...EXPIRY_PRESETS.map(preset => preset.value))
        .default('never'),
    // A calendar date from <input type="date">; the token stops working at the end of that day (UTC)
    expiresAt: Joi.string()
        .empty('')
        .pattern(/^\d{4}-\d{2}-\d{2}$/)
};

// The send restrictions as the token form and the MCP generator post them (JSON)
const sendRestrictionsSchema = tokenRestrictionsSchema.default(null);

// The same choice as the consent prompt posts it (an HTML form, so flat fields and checkboxes)
const consentRestrictionFields = {
    replyOnly: Joi.boolean().truthy('on', '1', 'true').falsy('', '0', 'false').default(false),
    sendLimitEnabled: Joi.boolean().truthy('on', '1', 'true').falsy('', '0', 'false').default(false),
    sendLimitMax: Joi.number().integer().min(1).max(1000000).empty('').default(DEFAULT_SEND_LIMIT.maxMessages),
    sendLimitWindow: Joi.number()
        .integer()
        .valid(...SEND_LIMIT_WINDOWS.map(entry => entry.value))
        .empty('')
        .default(DEFAULT_SEND_LIMIT.timeWindow)
};

/**
 * The expiry a form choice stands for.
 *
 * @param {Object} input
 * @param {String} [input.expiresIn] - one of EXPIRY_PRESETS
 * @param {String} [input.expiresAt] - YYYY-MM-DD, with `custom`
 * @param {Number} [now] - for tests
 * @returns {Date|null} null for a token that never expires
 * @throws {Boom} 400 for a custom date that is missing, malformed or not in the future
 */
function parseTokenExpiry(input, now) {
    const { expiresIn, expiresAt } = input || {};
    now = now || Date.now();

    if (!expiresIn || expiresIn === 'never') {
        return null;
    }

    const preset = EXPIRY_PRESETS.find(entry => entry.value === expiresIn);
    if (!preset) {
        throw Boom.badRequest('Unknown expiry choice');
    }

    if (preset.days) {
        return new Date(now + preset.days * DAY_MS);
    }

    const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(expiresAt || '');
    if (!match) {
        throw Boom.badRequest('Choose the date the token should expire on');
    }

    // The end of the chosen day, so a token set to expire "on the 31st" still works on the 31st
    const end = Date.UTC(Number(match[1]), Number(match[2]) - 1, Number(match[3]), 23, 59, 59, 999);
    const check = new Date(end);
    // Date.UTC() rolls 2026-02-30 over into March rather than failing
    if (!Number.isFinite(end) || check.getUTCDate() !== Number(match[3]) || check.getUTCMonth() !== Number(match[2]) - 1) {
        throw Boom.badRequest('The expiry date is not a valid date');
    }
    if (end <= now) {
        throw Boom.badRequest('The expiry date has to be in the future');
    }
    return check;
}

/**
 * The restrictions record a posted send-restriction choice stands for, or null when nothing was
 * turned on. Only the two send fields are read: the admin pages offer nothing else, and a record
 * carrying only what was asked for reads the same in every listing.
 *
 * @param {Object} [restrictions] - { replyOnly, sendRateLimit } as validated
 * @returns {Object|null}
 */
function sendRestrictionsRecord(restrictions) {
    if (!restrictions) {
        return null;
    }
    const record = {};
    if (restrictions.replyOnly) {
        record.replyOnly = true;
    }
    if (hasSendLimit(restrictions)) {
        const limit = restrictions.sendRateLimit;
        record.sendRateLimit = { maxMessages: limit.maxMessages, timeWindow: limit.timeWindow };
    }
    return Object.keys(record).length ? record : null;
}

/**
 * The send restrictions a consent decision mints: the posted ones while the chosen mail level can
 * send, none otherwise (a level that cannot send has nothing to restrict, and a hidden control
 * must not decide anything).
 *
 * @param {Object} mailLevel - the chosen MCP_SECTIONS.mail level record, or null for none
 * @param {Object} payload - the validated consent POST
 * @returns {Object|null}
 */
function consentRestrictionsFor(mailLevel, payload) {
    if (!mailLevel || !mailLevel.canSend) {
        return null;
    }
    return sendRestrictionsRecord({
        replyOnly: payload.replyOnly,
        sendRateLimit: payload.sendLimitEnabled ? { maxMessages: payload.sendLimitMax, timeWindow: payload.sendLimitWindow } : null
    });
}

/**
 * What the send restriction controls need to render, shared by the three pages.
 *
 * @param {Boolean} auditLogEnabled - the tokenAuditLog setting
 * @param {Object} [values] - posted values of a re-render, for the window to show selected
 * @returns {Object}
 */
function sendRestrictionsView(auditLogEnabled, values) {
    const selectedWindow = Number(values && values.sendLimitWindow) || DEFAULT_SEND_LIMIT.timeWindow;
    return {
        sendLimitWindows: SEND_LIMIT_WINDOWS.map(entry => Object.assign({ selected: entry.value === selectedWindow }, entry)),
        defaultSendLimit: DEFAULT_SEND_LIMIT,
        auditLogEnabled: !!auditLogEnabled
    };
}

module.exports = {
    EXPIRY_PRESETS,
    SEND_LIMIT_WINDOWS,
    DEFAULT_SEND_LIMIT,
    expiryFields,
    sendRestrictionsSchema,
    consentRestrictionFields,
    parseTokenExpiry,
    sendRestrictionsRecord,
    consentRestrictionsFor,
    sendRestrictionsView
};
