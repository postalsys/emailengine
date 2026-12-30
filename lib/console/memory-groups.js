'use strict';

// What a key is to an operator: the groups the memory view counts, and which of them can be cleared.
// Finer than the groups of the database browser (./browse.js), which sort keys by where they are
// stored: here an account log and a message list are two things, because one of them may go.

const { REDIS_PREFIX } = require('../consts');

// `clearable` is only what is safe to lose. `uneven` groups hold keys of very different sizes, so many
// more of them are measured
const GROUPS = [
    { id: 'message-lists', label: 'Message lists', uneven: true },
    { id: 'folder-lists', label: 'Folder lists', uneven: true },
    { id: 'accounts', label: 'Accounts' },
    { id: 'account-logs', label: 'Account logs', uneven: true, clearable: true },
    { id: 'calendars', label: 'Calendars and contacts', uneven: true },
    { id: 'queue-content', label: 'Messages waiting to be sent', uneven: true },
    { id: 'queue-waiting', label: 'Waiting queue entries' },
    { id: 'queue-finished', label: 'Finished queue entries', clearable: true },
    { id: 'failed-webhooks', label: 'Failed webhooks', queue: 'notify', clearable: true },
    { id: 'failed-messages', label: 'Failed messages', queue: 'submit', clearable: true },
    { id: 'failed-exports', label: 'Failed exports', queue: 'export', clearable: true },
    { id: 'exports', label: 'Exports', uneven: true },
    { id: 'token-logs', label: 'Access token logs', uneven: true },
    { id: 'statistics', label: 'Statistics' },
    { id: 'leftovers', label: 'Left from deleted accounts', uneven: true, clearable: true },
    { id: 'other', label: 'Everything else', uneven: true }
];

const GROUPS_BY_ID = new Map(GROUPS.map(group => [group.id, group]));

// By the part of the key after the prefix, first match wins. The end of an `iam:` key says what it is,
// since an account id may hold colons itself
const FAMILIES = [
    ['calendars', /^iam:.+:pim(?::.*)?$/],
    // a mailbox can have the key `g` as well
    ['account-logs', /^iam:(?!.*:[hln]:g$).+:g$/],
    ['message-lists', /^(?:iam|iar|iac|iap):/],
    ['folder-lists', /^(?:ial|iah):/],
    ['accounts', /^(?:iad:|ia:|account:|idle:)/],
    ['queue-content', /^iaq:/],
    ['exports', /^(?:exp|exq|expidx):/],
    ['token-logs', /^tokens:log:/],
    ['statistics', /^(?:stats|bck):/]
];

const BULL_KEY = /^bull:(?:notify|submit|export):(.+)$/;
const FAILED_GROUPS = Object.fromEntries(GROUPS.filter(({ queue }) => queue).map(({ id, queue }) => [queue, id]));

/**
 * The keys BullMQ holds the jobs of a state in
 * @param {string} queue
 * @returns {Array<{list: string, group: string, sorted: boolean}>}
 */
const queueStates = queue => [
    { list: 'wait', group: 'queue-waiting', sorted: false },
    { list: 'paused', group: 'queue-waiting', sorted: false },
    { list: 'active', group: 'queue-waiting', sorted: false },
    { list: 'delayed', group: 'queue-waiting', sorted: true },
    { list: 'prioritized', group: 'queue-waiting', sorted: true },
    { list: 'completed', group: 'queue-finished', sorted: true },
    { list: 'failed', group: FAILED_GROUPS[queue], sorted: true }
];

const QUEUES = Object.keys(FAILED_GROUPS);

// What BullMQ keeps next to the jobs of a queue
const QUEUE_RECORDS = new Set(['id', 'meta', 'events', 'pc', 'marker', 'stalled', 'stalled-check', 'limiter', 'repeat', 'waiting-children']);

const queueKey = (queue, name) => `${REDIS_PREFIX}bull:${queue}:${name}`;

/**
 * The group of a key
 * @param {string} key
 * @returns {string|null} null for a queue entry, whose own key does not say which state it is in, and
 *   for the lists that do: ./memory-queues.js counts both
 */
function groupOf(key) {
    const name = key.slice(REDIS_PREFIX.length);
    const entry = BULL_KEY.exec(name);
    if (entry) {
        return QUEUE_RECORDS.has(entry[1]) ? 'other' : null;
    }
    const family = FAMILIES.find(([, pattern]) => pattern.test(name));
    return family ? family[0] : 'other';
}

module.exports = { GROUPS, GROUPS_BY_ID, QUEUES, queueStates, queueKey, groupOf };
