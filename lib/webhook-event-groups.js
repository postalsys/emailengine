'use strict';

// The categories the event pickers group the events into, in the order they are shown. An event
// no category names (a new one, or one this list has not caught up with) lands in "Other", so it
// is never silently left out of a picker.
const EVENT_GROUPS = [
    { label: 'Messages', events: ['messageNew', 'messageDeleted', 'messageUpdated', 'messageMissing'] },
    { label: 'Folders', events: ['mailboxNew', 'mailboxDeleted', 'mailboxReset'] },
    { label: 'Sending', events: ['messageSent', 'messageDeliveryError', 'messageFailed', 'messageBounce', 'messageComplaint'] },
    {
        label: 'Account and connection',
        events: ['accountAdded', 'accountInitialized', 'accountDeleted', 'authenticationError', 'authenticationSuccess', 'connectError']
    },
    { label: 'Tracking and lists', events: ['trackOpen', 'trackClick', 'listUnsubscribe', 'listSubscribe'] },
    { label: 'Exports', events: ['exportCompleted', 'exportFailed'] },
    { label: 'OAuth2 apps', events: ['oauthSecretExpiring'] },
    { label: 'Calendars', match: name => /^calendar/.test(name) },
    { label: 'Contacts', match: name => /^(contact|addressBook)/.test(name) },
    { label: 'Tasks', match: name => /^task/.test(name) },
    { label: 'Calendar and contact sync', events: ['accountScopesMissing', 'pimSyncError'] }
];

/**
 * The event checkboxes of a picker, each with its short label and its API name and meaning on
 * hover, checked when its name is in `selected`.
 *
 * @param {Array} notificationTypes - `{ name, description }` entries
 * @param {Iterable<String>} [selected] - the event names to check
 * @returns {Array}
 */
function eventOptions(notificationTypes, selected) {
    const checked = new Set(selected || []);
    return notificationTypes.map(type => {
        // "New email - A new email is found in a folder (new email)": the short name is the label,
        // the rest is what hovering it says
        const [label, ...rest] = String(type.description || type.name).split(' - ');
        return { name: type.name, label, title: `${type.name}: ${rest.join(' - ') || label}`, checked: checked.has(type.name) };
    });
}

/**
 * Splits event options into the categories of EVENT_GROUPS, keeping each category's own order and
 * dropping categories with no events (the calendar events are absent in a build without them).
 *
 * @param {Object[]} options - items carrying a `name` (the event name)
 * @returns {Object[]} `[{ label, events: [option], checkedCount, open }]`
 */
function groupEvents(options) {
    const byName = new Map(options.map(option => [option.name, option]));
    const groups = EVENT_GROUPS.map(group => ({
        label: group.label,
        events: group.events ? group.events.filter(name => byName.has(name)).map(name => byName.get(name)) : options.filter(option => group.match(option.name))
    }));
    const grouped = new Set(groups.flatMap(group => group.events));
    groups.push({ label: 'Other', events: options.filter(option => !grouped.has(option)) });
    const result = groups.filter(group => group.events.length);
    // The picker opens the categories that hold a choice, and the first one when nothing is chosen
    // yet, so a stored selection is visible without expanding anything
    for (const group of result) {
        group.checkedCount = group.events.filter(option => option.checked).length;
        group.open = group.checkedCount > 0;
    }
    if (result.length && !result.some(group => group.open)) {
        result[0].open = true;
    }
    return result;
}

module.exports = { eventOptions, groupEvents };
