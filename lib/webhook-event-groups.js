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
    { label: 'Calendars', match: name => /^calendar/.test(name) },
    { label: 'Contacts', match: name => /^(contact|addressBook)/.test(name) },
    { label: 'Tasks', match: name => /^task/.test(name) },
    { label: 'Calendar and contact sync', events: ['accountScopesMissing', 'pimSyncError'] }
];

/**
 * Splits event options into the categories of EVENT_GROUPS, keeping each category's own order and
 * dropping categories with no events (the calendar events are absent in a build without them).
 *
 * @param {Object[]} options - items carrying a `name` (the event name)
 * @returns {Object[]} `[{ label, events: [option] }]`
 */
function groupEvents(options) {
    const groups = EVENT_GROUPS.map(group => ({ label: group.label, events: [] }));
    const other = { label: 'Other', events: [] };
    for (const option of options) {
        const index = EVENT_GROUPS.findIndex(group => (group.events ? group.events.includes(option.name) : group.match(option.name)));
        (index >= 0 ? groups[index] : other).events.push(option);
    }
    for (const [index, group] of EVENT_GROUPS.entries()) {
        if (group.events) {
            groups[index].events.sort((a, b) => group.events.indexOf(a.name) - group.events.indexOf(b.name));
        }
    }
    return groups.concat(other).filter(group => group.events.length);
}

/**
 * The event picker of the Webhooks settings page: the route form's short labels and categories,
 * checked from that page's own notify_<event> fields.
 *
 * @param {Object[]} notificationTypes - consts.listWebhookEvents()
 * @param {Object} values - the settings form values
 * @returns {Object[]} as groupEvents()
 */
function settingsEventGroups(notificationTypes, values) {
    // required here so this module stays loadable without the route form's dependencies
    const { eventOptions } = require('./ui-routes/webhook-route-form');
    return groupEvents(
        eventOptions(notificationTypes, {}).map(option =>
            Object.assign(option, { checked: !!values[`notify_${option.name}`], isMessageNew: option.name === 'messageNew' })
        )
    );
}

module.exports = { EVENT_GROUPS, groupEvents, settingsEventGroups };
