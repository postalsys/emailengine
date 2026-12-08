'use strict';

// Webhook events of calendar and contacts sync. Kept out of lib/consts.js until the feature is
// switched on by default, so the conformance surface and the webhook event lists only gain them
// then (see lib/pim/feature.js).

const PIM_EVENTS = {
    CALENDAR_EVENT_NEW: 'calendarEventNew',
    CALENDAR_EVENT_UPDATED: 'calendarEventUpdated',
    CALENDAR_EVENT_DELETED: 'calendarEventDeleted',
    CALENDAR_NEW: 'calendarNew',
    CALENDAR_DELETED: 'calendarDeleted',
    CALENDAR_RESET: 'calendarReset',
    CONTACT_NEW: 'contactNew',
    CONTACT_UPDATED: 'contactUpdated',
    CONTACT_DELETED: 'contactDeleted',
    ADDRESS_BOOK_NEW: 'addressBookNew',
    ADDRESS_BOOK_DELETED: 'addressBookDeleted',
    ADDRESS_BOOK_RESET: 'addressBookReset',
    TASK_NEW: 'taskNew',
    TASK_UPDATED: 'taskUpdated',
    TASK_DELETED: 'taskDeleted',
    TASK_LIST_NEW: 'taskListNew',
    TASK_LIST_DELETED: 'taskListDeleted',
    TASK_LIST_RESET: 'taskListReset',
    SCOPES_MISSING: 'accountScopesMissing',
    SYNC_ERROR: 'pimSyncError'
};

const PIM_EVENT_DESCRIPTIONS = {
    calendarEventNew: 'A calendar event was created',
    calendarEventUpdated: 'A calendar event was changed',
    calendarEventDeleted: 'A calendar event, or one occurrence of a series, was deleted',
    calendarNew: 'A calendar was added to the account',
    calendarDeleted: 'A calendar was removed from the account',
    calendarReset: 'The provider could not report changes for a calendar and it was synced again from the start',
    contactNew: 'A contact was created',
    contactUpdated: 'A contact was changed',
    contactDeleted: 'A contact was deleted',
    addressBookNew: 'An address book or contact group was added',
    addressBookDeleted: 'An address book or contact group was removed',
    addressBookReset: 'The provider could not report changes for an address book and it was synced again from the start',
    taskNew: 'A task was created',
    taskUpdated: 'A task was changed, completed or reopened',
    taskDeleted: 'A task was deleted',
    taskListNew: 'A task list was added to the account',
    taskListDeleted: 'A task list was removed from the account',
    taskListReset: 'The provider could not report changes for a task list and it was synced again from the start',
    accountScopesMissing: 'Calendar, contacts or tasks sync is enabled for the account, but its authorization does not include the access it needs',
    pimSyncError: 'Calendar, contacts or tasks sync stopped for the account'
};

module.exports = { PIM_EVENTS, PIM_EVENT_DESCRIPTIONS };
