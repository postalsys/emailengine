'use strict';

// One sync round of a feature (calendar, contacts or tasks) for one account: ask the backend what changed
// in each collection since the stored cursor, compare with the index, emit webhooks, store the new
// cursor. Pure apart from what it is given (backend, index, emit), so the rules can be tested
// against a fake backend.
//
// The rules:
// - the first round of a collection seeds the index and emits nothing, like the mail index
// - a recurring series is one item: plain occurrences are not indexed and do not emit webhooks of
//   their own; an occurrence that differs from the series (an exception) does, and a cancelled
//   one is reported as deleted with its seriesId and recurrenceId
// - Graph reports a series only through its occurrences, so a changed occurrence makes the series
//   be fetched and compared once
// - calendars are indexed inside a window (90 days back and a year ahead by default) that moves
//   with the days; an event that only enters the window because it moved emits nothing
// - a cursor the provider no longer accepts resets the collection: calendarReset or
//   addressBookReset, then a silent reseed

const { PIM_EVENTS } = require('./events');
const { eventFingerprint, contactFingerprint, taskFingerprint } = require('./index-store');
const { statusError } = require('../utils/status-error');

const DAY = 24 * 3600 * 1000;

const DEFAULT_WINDOW = { daysBack: 90, daysAhead: 365 };

function windowFor(now, opts) {
    const back = (opts && opts.daysBack) || DEFAULT_WINDOW.daysBack;
    const ahead = (opts && opts.daysAhead) || DEFAULT_WINDOW.daysAhead;
    const today = Date.UTC(new Date(now).getUTCFullYear(), new Date(now).getUTCMonth(), new Date(now).getUTCDate());
    return { start: new Date(today - back * DAY).toISOString(), end: new Date(today + ahead * DAY).toISOString() };
}

function startMs(event) {
    if (!event.start) {
        return null;
    }
    return Date.parse(event.start.date ? `${event.start.date}T00:00:00Z` : event.start.dateTime);
}

function deletedEventPayload(id, calendar, prev) {
    return Object.assign(
        { id, calendar },
        prev.seriesId ? { seriesId: prev.seriesId } : {},
        prev.uid ? { uid: prev.uid } : {},
        prev.recurrenceId ? { recurrenceId: prev.recurrenceId } : {},
        prev.title ? { title: prev.title } : {},
        prev.start ? { start: prev.start } : {}
    );
}

class CollectionDiff {
    constructor({ existing, emit, silent, silentAfter }) {
        this.existing = existing;
        this.emit = emit;
        this.silent = silent;
        this.silentAfter = silentAfter;
        this.puts = [];
        this.removes = [];
    }

    report(event, data, item) {
        if (this.silent) {
            return;
        }
        if (this.silentAfter && item && startMs(item) !== null && startMs(item) >= this.silentAfter && event !== PIM_EVENTS.CALENDAR_EVENT_DELETED) {
            return;
        }
        this.emit(event, data);
    }

    put(id, fingerprint) {
        this.puts.push([id, fingerprint]);
        this.existing.set(id, fingerprint);
    }

    remove(id) {
        this.removes.push(id);
        this.existing.delete(id);
    }
}

/**
 * Refuses a round that would take the index of the account over its limit, before anything of the
 * collection is reported or stored
 * @param {Object} ctx - the round
 * @param {string} collection
 * @param {number} size - how many items the collection would have
 */
async function checkLimit({ index, feature, limit, collectionIds }, collection, size) {
    if (!limit) {
        return;
    }
    const others = collectionIds.filter(id => id !== collection);
    const total = size + (await index.countItems(feature, others));
    if (total > limit) {
        throw statusError(`The ${feature} index of this account holds ${total} items, over the limit of ${limit}`, 'IndexLimitExceeded', 507);
    }
}

/**
 * Applies one calendar change set to the index
 * @returns {Promise<void>}
 */
async function applyCalendarChanges({ backend, collection: calendar, result, diff }) {
    const handled = new Set();
    const seriesToCheck = new Set();

    const handle = event => {
        handled.add(event.id);
        const prev = diff.existing.get(event.id);
        if (event.status === 'cancelled') {
            if (prev || event.seriesId) {
                diff.report(PIM_EVENTS.CALENDAR_EVENT_DELETED, deletedEventPayload(event.id, calendar, prev || eventFingerprint(event)), event);
            }
            if (prev) {
                diff.remove(event.id);
            }
            return;
        }
        const fingerprint = eventFingerprint(event);
        if (!prev) {
            diff.report(PIM_EVENTS.CALENDAR_EVENT_NEW, event, event);
            diff.put(event.id, fingerprint);
        } else if (prev.v !== fingerprint.v) {
            diff.report(PIM_EVENTS.CALENDAR_EVENT_UPDATED, event, event);
            diff.put(event.id, fingerprint);
        }
    };

    for (const event of result.changes) {
        if (event.type === 'occurrence') {
            if (event.seriesId) {
                seriesToCheck.add(event.seriesId);
            }
            continue;
        }
        handle(event);
    }

    for (const seriesId of seriesToCheck) {
        if (handled.has(seriesId)) {
            continue;
        }
        const series = await backend.getEvent(calendar, seriesId).catch(err => (err.statusCode === 404 ? null : Promise.reject(err)));
        if (series) {
            handle(series);
        } else if (diff.existing.has(seriesId)) {
            diff.report(PIM_EVENTS.CALENDAR_EVENT_DELETED, deletedEventPayload(seriesId, calendar, diff.existing.get(seriesId)));
            diff.remove(seriesId);
        }
    }

    for (const id of result.removed || []) {
        const prev = diff.existing.get(id);
        if (prev) {
            diff.report(PIM_EVENTS.CALENDAR_EVENT_DELETED, deletedEventPayload(id, calendar, prev));
            diff.remove(id);
        }
    }
}

/**
 * Compares a change feed of plain items (contacts, tasks) with the index: new and changed items
 * by their fingerprint, deletions from the feed or, for a full listing, by absence
 * @param {Object} def - the feature's entry in FEATURES
 * @param {string} collection - the address book or task list id
 */
function applyItemChanges(def, collection, { result, diff }) {
    const seen = new Set();
    for (const item of result.changes) {
        seen.add(item.id);
        const fingerprint = def.fingerprint(item);
        const prev = diff.existing.get(item.id);
        if (!prev || prev.v !== fingerprint.v) {
            diff.report(prev ? def.items.updated : def.items.created, item);
            diff.put(item.id, fingerprint);
        }
    }
    const removed = result.full ? [...diff.existing.keys()].filter(id => !seen.has(id)) : result.removed || [];
    for (const id of removed) {
        const prev = diff.existing.get(id);
        if (prev) {
            diff.report(def.items.deleted, def.deletedPayload(id, collection, prev));
            diff.remove(id);
        }
    }
}

const FEATURES = {
    calendar: {
        list: backend => backend.listCalendars(),
        changes: (backend, id, opts) => backend.calendarChanges(id, opts),
        apply: applyCalendarChanges,
        events: { added: PIM_EVENTS.CALENDAR_NEW, removed: PIM_EVENTS.CALENDAR_DELETED, reset: PIM_EVENTS.CALENDAR_RESET },
        items: { created: PIM_EVENTS.CALENDAR_EVENT_NEW, updated: PIM_EVENTS.CALENDAR_EVENT_UPDATED, deleted: PIM_EVENTS.CALENDAR_EVENT_DELETED },
        fingerprint: eventFingerprint,
        deletedPayload: (id, collection, prev) => deletedEventPayload(id, collection, prev || {}),
        key: 'calendar'
    },
    contacts: {
        list: backend => backend.listAddressBooks(),
        changes: (backend, id, opts) => backend.contactChanges(id, opts),
        apply: args => applyItemChanges(FEATURES.contacts, args.collection, args),
        events: { added: PIM_EVENTS.ADDRESS_BOOK_NEW, removed: PIM_EVENTS.ADDRESS_BOOK_DELETED, reset: PIM_EVENTS.ADDRESS_BOOK_RESET },
        items: { created: PIM_EVENTS.CONTACT_NEW, updated: PIM_EVENTS.CONTACT_UPDATED, deleted: PIM_EVENTS.CONTACT_DELETED },
        fingerprint: contactFingerprint,
        deletedPayload: (id, collection, prev) => Object.assign({ id, addressBook: collection }, prev && prev.name ? { name: prev.name } : {}),
        key: 'addressBook'
    },
    tasks: {
        list: backend => backend.listTaskLists(),
        changes: (backend, id, opts) => backend.taskChanges(id, opts),
        apply: args => applyItemChanges(FEATURES.tasks, args.collection, args),
        events: { added: PIM_EVENTS.TASK_LIST_NEW, removed: PIM_EVENTS.TASK_LIST_DELETED, reset: PIM_EVENTS.TASK_LIST_RESET },
        items: { created: PIM_EVENTS.TASK_NEW, updated: PIM_EVENTS.TASK_UPDATED, deleted: PIM_EVENTS.TASK_DELETED },
        fingerprint: taskFingerprint,
        deletedPayload: (id, collection, prev) => Object.assign({ id, taskList: collection }, prev && prev.title ? { title: prev.title } : {}),
        key: 'taskList'
    }
};

async function syncCollection(ctx, def, collection, attempt = 0) {
    const { backend, index, emit, feature, now, window: windowOpts } = ctx;
    const state = await index.getState(feature, collection.id);
    const window = feature === 'calendar' ? windowFor(now, windowOpts) : null;

    let cursor = state && state.cursor;
    let silent = !state;
    let silentAfter = null;

    // A Graph delta cursor is bound to the window it started with; when the window moves the
    // round starts again, and what only entered the window by moving is not reported
    if (window && state && state.window && state.window.start !== window.start) {
        if (backend.windowBoundCursor) {
            cursor = null;
        }
        silentAfter = Date.parse(state.window.end);
    }

    const result = await def.changes(backend, collection.id, { cursor, start: window && window.start, end: window && window.end });

    if (result.reset) {
        await index.dropCollection(feature, collection.id);
        if (!silent) {
            emit(def.events.reset, { [def.key]: collection.id });
        }
        if (attempt > 0) {
            throw statusError('The provider rejected a fresh sync cursor', 'SyncCursorRejected', 502);
        }
        return syncCollection(ctx, def, collection, attempt + 1);
    }

    // a reseed after a reset is silent like the first round
    const existing = attempt > 0 ? new Map() : await index.getItems(feature, collection.id);
    const events = [];
    const diff = new CollectionDiff({
        existing,
        emit: (event, data) => events.push([event, Object.assign({ [def.key]: collection.id }, data)]),
        silent: silent || attempt > 0,
        silentAfter
    });

    await def.apply({ backend, collection: collection.id, result, diff });

    // diff.existing is the collection as it would be
    await checkLimit(ctx, collection.id, diff.existing.size);
    for (const [event, data] of events) {
        emit(event, data);
    }

    await index.removeItems(feature, collection.id, diff.removes);
    await index.putItems(feature, collection.id, diff.puts);
    await index.setState(feature, collection.id, { cursor: result.cursor || null, window, synced: new Date(now).toISOString() });
}

/**
 * Runs one sync round of a feature
 * @param {Object} ctx
 * @param {Object} ctx.backend - a backend (lib/pim/backends/*)
 * @param {Object} ctx.index - a PimIndex
 * @param {Function} ctx.emit - (event, data) => void
 * @param {string} ctx.feature - calendar or contacts
 * @param {number} [ctx.now] - the time, for tests
 * @param {Object} [ctx.window] - { daysBack, daysAhead }
 * @param {number} [ctx.limit] - the most items the account may index for the feature
 * @param {Object} [ctx.logger]
 * @param {AbortSignal} [ctx.signal] - ends the round: the remaining collections are left alone
 * @returns {Promise<{collections: number}>}
 */
async function syncFeature(ctx) {
    ctx = Object.assign({ now: Date.now() }, ctx);
    const def = FEATURES[ctx.feature];
    const { index, emit, feature } = ctx;

    const collections = (await def.list(ctx.backend)).filter(
        collection => !collection.components || collection.components.includes('event') || feature !== 'calendar'
    );
    const known = await index.getCollections(feature);
    const firstRound = known.size === 0 && !(await index.getStatus(feature));

    for (const collection of collections) {
        if (!known.has(collection.id) && !firstRound) {
            emit(def.events.added, { [def.key]: collection.id, name: collection.name });
        }
    }
    for (const [id, entry] of known) {
        if (!collections.some(collection => collection.id === id)) {
            emit(def.events.removed, { [def.key]: id, name: entry.name });
            await index.dropCollection(feature, id);
        }
    }
    await index.setCollections(feature, collections);
    ctx.collectionIds = collections.map(collection => collection.id);

    for (const collection of collections) {
        try {
            await syncCollection(ctx, def, collection);
        } catch (err) {
            if (err.code === 'IndexLimitExceeded' || (ctx.signal && ctx.signal.aborted)) {
                throw err;
            }
            // one collection failing (a shared calendar that went away mid-round) does not stop
            // the others; the next round tries it again
            if (ctx.logger) {
                ctx.logger.warn({ msg: 'Failed to sync collection', feature, collection: collection.id, err });
            }
            if (err.statusCode === 401 || err.statusCode === 403) {
                throw err;
            }
        }
    }

    await index.setStatus(feature, { state: 'synced', collections: collections.length });
    return { collections: collections.length };
}

/**
 * Records a change made through the API the way a sync round would have: the same webhook and
 * payload, and the index updated at once so the next round does not report it again
 * @param {Object} ctx - { index, emit, feature, collection, item } or { ..., deletedId }
 */
async function recordLocalChange({ index, emit, feature, collection, item, deletedId }) {
    const def = FEATURES[feature];
    const id = deletedId || item.id;
    const prev = await index.getItem(feature, collection, id);
    if (deletedId) {
        await index.removeItems(feature, collection, [id]);
        emit(def.items.deleted, def.deletedPayload(id, collection, prev));
        return;
    }
    await index.putItems(feature, collection, [[id, def.fingerprint(item)]]);
    emit(prev ? def.items.updated : def.items.created, Object.assign({ [def.key]: collection }, item));
}

module.exports = { syncFeature, recordLocalChange, windowFor };
