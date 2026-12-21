'use strict';

const { ACCESS_LEVELS, accessOf } = require('../pim/scopes');
const { appPermissions, LEVEL_LABELS } = require('../oauth/app-permissions');
const { splitMailAccess, applyMailAccess, mailLevelChoices } = require('../oauth/access-levels');
const { parseScopeList } = require('./form-lists');

/**
 * Render-context booleans for the OAuth2 app form's base scope radios and the sections they reveal,
 * shared by the create, edit and app pages and their validation re-renders. A missing scope is an
 * app stored before base scopes existed, which used IMAP and SMTP.
 *
 * @param {string} [baseScopes] - 'imap', 'api' or 'pubsub'
 * @returns {{baseScopesApi: boolean, baseScopesImap: boolean, baseScopesPubsub: boolean}}
 */
function baseScopesContext(baseScopes) {
    return {
        baseScopesApi: baseScopes === 'api',
        baseScopesImap: baseScopes === 'imap' || !baseScopes,
        baseScopesPubsub: baseScopes === 'pubsub'
    };
}

/**
 * The setup guide an OAuth2 app's scope list links: a Gmail API app has its own, the other providers
 * one each
 * @param {Object} app - the application record or the form's values
 * @param {Object} providerData - oauth2ProviderData() of its provider
 * @returns {string|null}
 */
function appGuideUrl(app, providerData) {
    if (app.provider === 'gmail' && app.baseScopes === 'api') {
        return 'https://learn.emailengine.app/docs/accounts/gmail/gmail-api';
    }
    return (providerData && providerData.tutorialUrl) || null;
}

// The form fields the scope list is derived from. The custom and left-out scopes arrive as text
// from the browser and as lists from a stored app
const PREVIEW_FIELDS = ['provider', 'baseScopes', 'cloud', 'calendarAccess', 'contactsAccess', 'tasksAccess', 'googleProjectId', 'serviceClient', 'authMethod'];

const scopeList = value => (Array.isArray(value) ? value : parseScopeList(value));

/**
 * The app record the form's values stand for: a stored app as it is, or the submitted fields with
 * the chosen mail level turned into the scope lists it is stored as
 * @param {Object} values - a stored app, the submitted fields, or the defaults
 * @returns {Object}
 */
function formAppRecord(values) {
    const app = {};
    for (const key of PREVIEW_FIELDS) {
        if (values[key]) {
            app[key] = values[key];
        }
    }
    const lists = applyMailAccess({
        ...app,
        mailAccess: values.mailAccess,
        extraScopes: scopeList(values.extraScopes),
        skipScopes: scopeList(values.skipScopes)
    });
    return Object.assign(app, lists);
}

/**
 * Render-context values for the Access card of the app form and of the app page: what the app
 * being created or edited requests and will have to be granted at the provider, as its page lists
 * it once saved. The form keeps it current through POST /admin/config/oauth/scopes-preview
 * @param {Object} values - the form's values (a stored app, the submitted fields, or the defaults)
 * @param {Object} providerData - oauth2ProviderData() of the app's provider
 * @returns {{permissions: Object|null, guideUrl: string|null}}
 */
function scopesPreviewContext(values, providerData) {
    const app = formAppRecord(values);
    return { permissions: appPermissions(app), guideUrl: appGuideUrl(app, providerData) };
}

// What each calendar, contacts and tasks level means, in the level menu
const PIM_LEVEL_TEXT = {
    calendar: { read: 'Calendars, events and free/busy', write: 'Also create, change and answer events' },
    contacts: { read: 'Contacts and groups', write: 'Also create, change and delete contacts' },
    tasks: { read: 'Task lists and tasks', write: 'Also create, complete and delete tasks' }
};
// The examples the Custom and Left out rows' inputs show
const CUSTOM_PLACEHOLDERS = {
    gmail: 'Type a scope, such as https://www.googleapis.com/auth/drive.readonly',
    outlook: 'Type a scope, such as Files.Read',
    mailRu: 'Type a scope'
};
const LEAVE_OUT_PLACEHOLDERS = {
    outlook: 'Type a default scope to leave out, such as offline_access',
    mailRu: 'Type a default scope to leave out, such as userinfo'
};

const SUFFIX = id => id.charAt(0).toUpperCase() + id.slice(1);

function pimLevelChoices(values) {
    const choices = {};
    for (const feature of Object.keys(PIM_LEVEL_TEXT)) {
        const current = accessOf(values, feature);
        choices[feature] = ACCESS_LEVELS.map(level => ({
            value: level,
            suffix: SUFFIX(level),
            label: LEVEL_LABELS[level],
            description: level === 'none' ? 'Not requested' : PIM_LEVEL_TEXT[feature][level],
            checked: level === current
        }));
    }
    return choices;
}

/**
 * Render-context values only the editable Access card needs (@root.access in
 * views/partials/oauth_access.hbs): the mail and calendar, contacts and tasks level menus, the custom
 * scopes as chips, and the left-out scopes, each without the scopes the chosen mail level accounts
 * for. A stored app's level is derived from its scope lists; a re-rendered form keeps the submitted one
 * @param {Object} values - a stored app (scope lists as arrays) or the submitted fields (text)
 * @param {Object} [opts]
 * @param {boolean} [opts.create] - the create form, whose base scope can still change to API
 * @param {boolean} [opts.hidden] - render the card hidden (a Cloud Pub/Sub app being created)
 * @param {Object} [opts.errors] - field errors of a failed save, shown under the scope lists
 * @returns {{access: Object}}
 */
function accessFormContext(values, opts = {}) {
    // the create form switches between IMAP and API in the browser, so its menu is built for API
    const api = { provider: values.provider, baseScopes: 'api' };
    const submitted = typeof values.mailAccess === 'string' && values.mailAccess;
    const split = submitted
        ? { mailAccess: values.mailAccess, extraScopes: scopeList(values.extraScopes), skipScopes: scopeList(values.skipScopes) }
        : splitMailAccess(Object.assign({}, values, { extraScopes: scopeList(values.extraScopes), skipScopes: scopeList(values.skipScopes) }));
    // Mail.ru has one mode and no levels
    const offersLevels = values.provider !== 'mailRu' && (values.baseScopes === 'api' || opts.create);
    return {
        access: {
            hidden: !!opts.hidden,
            // what the preview is asked with when the form has no base scope field (a stored app's)
            baseScopes: values.baseScopes || 'imap',
            mailApi: values.baseScopes === 'api',
            mailLevels: offersLevels ? mailLevelChoices(api, split.mailAccess || 'full') : null,
            pimLevels: pimLevelChoices(values),
            // the Custom and Left out rows' scope lists (oauth_access_tags.hbs), keyed by row id
            editors: {
                custom: {
                    field: 'extraScopes',
                    inputId: 'customScopeInput',
                    label: 'Custom scopes',
                    scopes: split.extraScopes,
                    text: split.extraScopes.join('\n'),
                    placeholder: CUSTOM_PLACEHOLDERS[values.provider] || CUSTOM_PLACEHOLDERS.gmail,
                    error: opts.errors && opts.errors.extraScopes
                },
                skip: {
                    field: 'skipScopes',
                    inputId: 'leaveOutScopeInput',
                    label: 'Left out scopes',
                    scopes: split.skipScopes,
                    text: split.skipScopes.join('\n'),
                    placeholder: LEAVE_OUT_PLACEHOLDERS[values.provider] || 'Type a default scope to leave out',
                    error: opts.errors && opts.errors.skipScopes
                }
            }
        }
    };
}

/**
 * Everything the editable Access card renders from: the scope table and the form-only values. A
 * Cloud Pub/Sub app being created has no Access card; it is rendered hidden with the IMAP rows,
 * which the form refreshes when another base scope is chosen
 * @param {Object} values - a stored app, the submitted fields, or the defaults
 * @param {Object} providerData - oauth2ProviderData() of the app's provider
 * @param {Object} [opts]
 * @param {boolean} [opts.create] - the create form
 * @param {Object} [opts.errors] - field errors of a failed save
 * @returns {Object}
 */
function accessCardContext(values, providerData, opts = {}) {
    const hidden = !!opts.create && values.baseScopes === 'pubsub';
    return Object.assign(
        scopesPreviewContext(hidden ? Object.assign({}, values, { baseScopes: 'imap' }) : values, providerData),
        accessFormContext(values, { create: opts.create, hidden, errors: opts.errors })
    );
}

/**
 * The record a submitted app form stores: the scope lists parsed from their text fields, and the
 * Access card's mail level turned into the lists it stands for, the level itself left out
 * @param {Object} fields - the submitted fields
 * @param {Object} app - provider and baseScopes of the app (the stored ones on an edit, which cannot
 *   change them)
 * @param {Object} [opts]
 * @param {boolean} [opts.create] - a new app: a missing list is an empty one. On an edit a missing
 *   list is left out, which keeps the stored one
 * @returns {Object}
 */
function submittedAppRecord(fields, app, opts = {}) {
    const record = Object.assign({}, fields);
    delete record.mailAccess;
    for (const key of ['extraScopes', 'skipScopes']) {
        if (typeof fields[key] === 'string' || opts.create) {
            record[key] = parseScopeList(fields[key]);
        }
    }
    if (fields.mailAccess && record.extraScopes && record.skipScopes) {
        Object.assign(record, applyMailAccess({ ...record, provider: app.provider, baseScopes: app.baseScopes, mailAccess: fields.mailAccess }));
    }
    return record;
}

module.exports = { baseScopesContext, scopesPreviewContext, accessFormContext, accessCardContext, submittedAppRecord, appGuideUrl };
