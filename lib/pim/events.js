'use strict';

// Webhook events of calendar, contacts and tasks sync. lib/consts.js lists them with the other
// *_NOTIFY constants while the feature is registered (lib/pim/feature.js), so the webhook event
// pickers, the conformance surface and the generated webhook table include them; a build with the
// feature switched off has none of them.

// [constant key, event name, label, description]
const EVENTS = [
    ['CALENDAR_EVENT_NEW', 'calendarEventNew', 'Calendar event created', 'A calendar event was created'],
    ['CALENDAR_EVENT_UPDATED', 'calendarEventUpdated', 'Calendar event changed', 'A calendar event was changed'],
    ['CALENDAR_EVENT_DELETED', 'calendarEventDeleted', 'Calendar event deleted', 'A calendar event, or one occurrence of a series, was deleted'],
    ['CALENDAR_NEW', 'calendarNew', 'Calendar added', 'A calendar was added to the account'],
    ['CALENDAR_DELETED', 'calendarDeleted', 'Calendar removed', 'A calendar was removed from the account'],
    ['CALENDAR_RESET', 'calendarReset', 'Calendar resynced', 'The provider could not report changes for a calendar and it was synced again from the start'],
    ['CONTACT_NEW', 'contactNew', 'Contact created', 'A contact was created'],
    ['CONTACT_UPDATED', 'contactUpdated', 'Contact changed', 'A contact was changed'],
    ['CONTACT_DELETED', 'contactDeleted', 'Contact deleted', 'A contact was deleted'],
    ['ADDRESS_BOOK_NEW', 'addressBookNew', 'Address book added', 'An address book or contact group was added'],
    ['ADDRESS_BOOK_DELETED', 'addressBookDeleted', 'Address book removed', 'An address book or contact group was removed'],
    [
        'ADDRESS_BOOK_RESET',
        'addressBookReset',
        'Address book resynced',
        'The provider could not report changes for an address book and it was synced again from the start'
    ],
    ['TASK_NEW', 'taskNew', 'Task created', 'A task was created'],
    ['TASK_UPDATED', 'taskUpdated', 'Task changed', 'A task was changed, completed or reopened'],
    ['TASK_DELETED', 'taskDeleted', 'Task deleted', 'A task was deleted'],
    ['TASK_LIST_NEW', 'taskListNew', 'Task list added', 'A task list was added to the account'],
    ['TASK_LIST_DELETED', 'taskListDeleted', 'Task list removed', 'A task list was removed from the account'],
    ['TASK_LIST_RESET', 'taskListReset', 'Task list resynced', 'The provider could not report changes for a task list and it was synced again from the start'],
    [
        'SCOPES_MISSING',
        'accountScopesMissing',
        'Calendar access missing',
        'Calendar, contacts or tasks sync is enabled for the account, but its authorization does not include the access it needs'
    ],
    ['SYNC_ERROR', 'pimSyncError', 'Calendar sync stopped', 'Calendar, contacts or tasks sync stopped for the account']
];

// The names the sync code emits, by key: PIM_EVENTS.TASK_NEW is 'taskNew'
const PIM_EVENTS = Object.fromEntries(EVENTS.map(([key, name]) => [key, name]));

// The same events as lib/consts.js lists webhook events: FOO_NOTIFY and FOO_DESCRIPTION
// ("Label - description") per event
const PIM_NOTIFY_CONSTANTS = Object.fromEntries(
    EVENTS.flatMap(([key, name, label, description]) => [
        [`${key}_NOTIFY`, name],
        [`${key}_DESCRIPTION`, `${label} - ${description}`]
    ])
);

module.exports = { PIM_EVENTS, PIM_NOTIFY_CONSTANTS };
