'use strict';

// How the admin pages show calendar data: the card on the account page and the browser pages of
// lib/ui-routes/pim-ui-routes.js

const Joi = require('joi');
const { isDeepStrictEqual } = require('util');
const { pimFeatureEnabled } = require('./feature');
const { ACCESS_LABELS } = require('./scopes');
const { adminUrl } = require('../ui-routes/route-helpers');

const FEATURES = [
    { feature: 'calendar', flag: 'calendarSync', label: 'Calendars', browse: 'calendars' },
    { feature: 'contacts', flag: 'contactSync', label: 'Contacts', browse: 'contacts' },
    { feature: 'tasks', flag: 'taskSync', label: 'Tasks', browse: 'tasks' }
];

// The tabs of the browser pages, in the order of FEATURES
const BROWSE_ICONS = { calendars: 'icon-[tabler--calendar]', contacts: 'icon-[tabler--address-book]', tasks: 'icon-[tabler--checklist]' };

/**
 * The tabs that switch between an account's calendars, contacts and tasks pages
 * @param {string} account - the account id
 * @param {string} current - calendars, contacts or tasks
 * @returns {Object[]}
 */
const browseNav = (account, current) =>
    FEATURES.map(({ label, browse }) => ({
        label,
        icon: BROWSE_ICONS[browse],
        href: adminUrl`/admin/accounts/${account}/${browse}`,
        active: browse === current
    }));

const TASK_STATUS = {
    needsAction: { label: 'Open', variant: 'neutral' },
    inProgress: { label: 'In progress', variant: 'info' },
    completed: { label: 'Completed', variant: 'success' },
    cancelled: { label: 'Cancelled', variant: 'neutral' }
};
const TASK_PRIORITY = { high: { label: 'High', variant: 'warning' }, low: { label: 'Low', variant: 'neutral' } };

/**
 * A task as the tasks page shows it: its state and priority as badges, and whether an open task
 * is past its due day
 * @param {Object} task
 * @param {string} today - YYYY-MM-DD
 * @returns {Object}
 */
function taskView(task, today) {
    const open = task.status === 'needsAction' || task.status === 'inProgress';
    const dueDay = task.due ? task.due.date || task.due.dateTime.slice(0, 10) : null;
    return Object.assign({}, task, {
        statusBadge: TASK_STATUS[task.status] || TASK_STATUS.needsAction,
        priorityBadge: TASK_PRIORITY[task.priority] || null,
        overdue: open && !!dueDay && dueDay < today,
        done: !open,
        dueDay
    });
}

/**
 * The order of the tasks page: open before done, then by due day (none last), then by title
 * @returns {number}
 */
function compareTasks(a, b) {
    return a.done - b.done || (a.dueDay || '9999').localeCompare(b.dueDay || '9999') || (a.title || '').localeCompare(b.title || '');
}
const STATE_LABELS = {
    synced: { label: 'Synced', variant: 'success' },
    error: { label: 'Sync failed', variant: 'error' },
    stopped: { label: 'Stopped', variant: 'error' },
    needsConsent: { label: 'Needs consent', variant: 'warning' }
};

// A provider's calendar colour goes into a style attribute, so only a plain hex colour does
const safeColor = color => (/^#[0-9a-f]{3,8}$/i.test(color || '') ? color : null);

// A link from the provider (an online meeting URL) goes into an href, so only an http(s) one does
const safeHttpUrl = url => {
    try {
        return ['https:', 'http:'].includes(new URL(url).protocol) ? url : null;
    } catch {
        return null;
    }
};

// How the event page names an attendee's answer and an event's status
const ANSWER_LABELS = { 'needs-action': 'No answer yet', accepted: 'Accepted', tentative: 'Tentative', declined: 'Declined', delegated: 'Delegated' };
const ANSWER_VARIANTS = { accepted: 'success', declined: 'error', tentative: 'warning' };

/**
 * An event as the event page shows it: the last day of an all-day event, the attendees' answers in
 * words, the status only when it is not simply confirmed, and only an http(s) meeting link
 * @param {Object} event
 * @returns {Object}
 */
function eventView(event) {
    return Object.assign({}, event, {
        lastDay: lastDayOf(event),
        statusLabel: event.status && event.status !== 'confirmed' ? event.status : null,
        attendees: (event.attendees || []).map(attendee =>
            Object.assign({}, attendee, {
                answer: ANSWER_LABELS[attendee.status] || null,
                answerVariant: ANSWER_VARIANTS[attendee.status] || 'neutral'
            })
        ),
        conference: event.conference && Object.assign({}, event.conference, { url: safeHttpUrl(event.conference.url) })
    });
}

// The last day of an all-day event: its end date is exclusive, as in iCalendar
const lastDayOf = event => {
    if (!event.allDay || !event.end || !event.end.date) {
        return null;
    }
    const day = new Date(`${event.end.date}T00:00:00Z`);
    day.setUTCDate(day.getUTCDate() - 1);
    return day.toISOString().slice(0, 10);
};

// The start of an event, in milliseconds, for ordering an agenda
const startOf = event => (event.start ? Date.parse(event.start.dateTime || `${event.start.date}T00:00:00Z`) : 0);

/**
 * What the account page shows about calendars and contacts, or null while the feature is off
 * @param {Object} accountObject - Account
 * @param {Object} accountData - the loaded account
 * @returns {Promise<Object|null>}
 */
async function pimAccountView(accountObject, accountData) {
    if (!pimFeatureEnabled) {
        return null;
    }
    let status = null;
    let statusError = null;
    try {
        status = await accountObject.pimCall('status');
    } catch (err) {
        // the worker answers for a connected account only
        statusError = err.message;
    }
    const kind = status && status.calendar ? status.calendar.kind : accountData.oauth2 ? null : 'dav';
    const features = FEATURES.map(({ feature, flag, label, browse }) => {
        const entry = (status && status[feature]) || {};
        const access = entry.access || null;
        return {
            feature,
            label,
            enabled: !!accountData[flag],
            access,
            accessLabel: access ? ACCESS_LABELS[access] : null,
            state: entry.state ? STATE_LABELS[entry.state] || { label: entry.state, variant: 'neutral' } : null,
            error: entry.error || null,
            updated: entry.updated || null,
            collections: typeof entry.collections === 'number' ? entry.collections : null,
            browseHref: access && access !== 'none' ? adminUrl`/admin/accounts/${accountData.account}/${browse}` : null
        };
    });
    const dav = accountData.dav || {};
    return {
        features,
        statusError,
        isDav: kind === 'dav',
        // an OAuth2 account whose authorization does not carry a scope the app asks for
        needsConsent: kind !== 'dav' && features.some(entry => entry.enabled && entry.access === 'none'),
        dav: {
            caldavUrl: dav.caldavUrl || '',
            carddavUrl: dav.carddavUrl || '',
            user: (dav.auth && dav.auth.user) || '',
            hasPass: !!(dav.auth && dav.auth.pass),
            disabled: !!dav.disabled
        }
    };
}

// The calendar and contacts fields of the account edit form. `pim_section` marks that the section
// was on the page: a checkbox posts nothing when unticked, so its absence alone can not tell a
// cleared switch from a form that did not show it
const pimEditFields = pimFeatureEnabled
    ? {
          pim_section: Joi.boolean().truthy('true'),
          calendarSync: Joi.boolean().truthy('true', 'on'),
          contactSync: Joi.boolean().truthy('true', 'on'),
          taskSync: Joi.boolean().truthy('true', 'on'),
          dav_caldavUrl: Joi.string()
              .uri({ scheme: ['https', 'http'] })
              .max(2048)
              .allow(''),
          dav_carddavUrl: Joi.string()
              .uri({ scheme: ['https', 'http'] })
              .max(2048)
              .allow(''),
          dav_auth_user: Joi.string().trim().max(256).allow(''),
          dav_auth_pass: Joi.string().max(1024).allow(''),
          dav_disabled: Joi.boolean().truthy('true', 'on')
      }
    : {};

const davWithoutPass = dav => {
    const copy = JSON.parse(JSON.stringify(dav || {}));
    if (copy.auth) {
        delete copy.auth.pass;
    }
    return { caldavUrl: copy.caldavUrl || null, carddavUrl: copy.carddavUrl || null, disabled: !!copy.disabled, auth: copy.auth || null };
};

/**
 * The calendar and contacts part of an account edit: the sync switches, and for an IMAP account
 * the DAV settings, written only when they change so an untouched save does not restart sync.
 * An empty password keeps the stored one (keepStoredDavPassword() in lib/account.js)
 * @param {Object} payload - the validated form payload
 * @param {Object} oldData - the stored account
 * @returns {Object} updates to merge into the account update
 */
function pimEditUpdates(payload, oldData) {
    if (!pimFeatureEnabled || !payload.pim_section) {
        return {};
    }
    const updates = { calendarSync: !!payload.calendarSync, contactSync: !!payload.contactSync, taskSync: !!payload.taskSync };
    if (oldData.oauth2) {
        return updates;
    }
    const user = payload.dav_auth_user || '';
    const dav = {
        caldavUrl: payload.dav_caldavUrl || null,
        carddavUrl: payload.dav_carddavUrl || null,
        disabled: !!payload.dav_disabled,
        auth: user ? { user } : null
    };
    if (payload.dav_auth_pass || !isDeepStrictEqual(dav, davWithoutPass(oldData.dav))) {
        if (user && payload.dav_auth_pass) {
            dav.auth.pass = payload.dav_auth_pass;
        }
        updates.dav = dav;
    }
    return updates;
}

/**
 * What the account edit form's calendar and contacts section needs, or null while the feature is off
 * @param {Object} accountData - the stored account
 * @returns {{isDav: boolean, hasPass: boolean}|null}
 */
function pimEditView(accountData) {
    if (!pimFeatureEnabled) {
        return null;
    }
    const auth = accountData.dav && accountData.dav.auth;
    return { isDav: !accountData.oauth2, hasPass: !!(auth && auth.pass) };
}

/**
 * The first moment of the calendar agenda: the start (UTC) of the day asked for, today by default.
 * The whole day, not the current time: an event earlier today belongs in today's agenda.
 *
 * @param {String} [from] - a YYYY-MM-DD day
 * @param {Date} [now]
 * @returns {Date}
 */
function agendaStart(from, now) {
    return new Date(`${from || (now || new Date()).toISOString().slice(0, 10)}T00:00:00Z`);
}

module.exports = {
    agendaStart,
    safeColor,
    safeHttpUrl,
    eventView,
    taskView,
    compareTasks,
    browseNav,
    lastDayOf,
    startOf,
    pimAccountView,
    pimEditFields,
    pimEditUpdates,
    pimEditView,
    FEATURES
};
