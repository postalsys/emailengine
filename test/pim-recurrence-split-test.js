'use strict';

// "This and following" edits of a recurring event (lib/pim/recurrence-split.js): the old series ends
// before the occurrence, a new series carries the rest of the pattern with the change.

const test = require('node:test');
const assert = require('node:assert').strict;

const { truncateRules, continueRules, editFollowing } = require('../lib/pim/recurrence-split');

test('truncateRules() ends the series before the split', () => {
    assert.deepEqual(truncateRules(['RRULE:FREQ=WEEKLY;BYDAY=TU;COUNT=10', 'EXDATE:20270119T070000Z'], { dateTime: '2027-02-02T07:00:00.000Z' }), [
        'RRULE:FREQ=WEEKLY;BYDAY=TU;UNTIL=20270202T065959Z',
        'EXDATE:20270119T070000Z'
    ]);
    assert.deepEqual(truncateRules(['RRULE:FREQ=DAILY;UNTIL=20271231'], { date: '2027-03-01' }), ['RRULE:FREQ=DAILY;UNTIL=20270228']);
});

test('continueRules() reduces a COUNT by the occurrences the old series keeps', () => {
    const start = { dateTime: '2027-02-01T08:00:00.000Z' };
    assert.deepEqual(continueRules(['RRULE:FREQ=DAILY;COUNT=5'], start, { dateTime: '2027-02-03T08:00:00.000Z' }), ['RRULE:FREQ=DAILY;COUNT=3']);
    assert.deepEqual(continueRules(['RRULE:FREQ=WEEKLY;BYDAY=MO'], start, { dateTime: '2027-02-15T08:00:00.000Z' }), ['RRULE:FREQ=WEEKLY;BYDAY=MO']);
    assert.deepEqual(continueRules(['RRULE:FREQ=DAILY;COUNT=2'], start, { dateTime: '2027-02-05T08:00:00.000Z' }), [], 'nothing left');
    assert.deepEqual(continueRules(['RRULE:FREQ=DAILY;COUNT=3'], { date: '2027-02-01' }, { date: '2027-02-02' }), ['RRULE:FREQ=DAILY;COUNT=2']);
});

function fakeBackend() {
    const calls = [];
    const events = {
        occ: {
            id: 'occ',
            seriesId: 'ser',
            recurrenceId: { dateTime: '2027-02-03T08:00:00.000Z' },
            start: { dateTime: '2027-02-03T08:00:00.000Z' },
            end: { dateTime: '2027-02-03T08:15:00.000Z' }
        },
        first: { id: 'first', seriesId: 'ser', recurrenceId: { dateTime: '2027-02-01T08:00:00.000Z' } },
        ser: { id: 'ser', title: 'Standup', location: 'Room 1', start: { dateTime: '2027-02-01T08:00:00.000Z' }, recurrence: ['RRULE:FREQ=DAILY;COUNT=5'] },
        single: { id: 'single', title: 'Once' }
    };
    return {
        calls,
        getEvent: async (calendar, id) => events[id],
        updateEvent: async (calendar, id, input, options) => {
            calls.push(['update', id, input, options.scope]);
            return events[id];
        },
        createEvent: async (calendar, input, options) => {
            calls.push(['create', input, options]);
            return Object.assign({ id: 'new' }, input);
        },
        deleteEvent: async (calendar, id, options) => {
            calls.push(['delete', id, options.scope]);
            return { deleted: true, id };
        }
    };
}

test('editFollowing() splits the series and starts a new one with the change', async () => {
    const backend = fakeBackend();
    const created = await editFollowing(backend, {
        calendar: 'c',
        event: 'occ',
        input: { title: 'Standup v2' },
        options: { notify: 'none', idempotencyKey: 'k' }
    });
    assert.deepEqual(backend.calls[0], ['update', 'ser', { recurrence: ['RRULE:FREQ=DAILY;UNTIL=20270203T075959Z'] }, 'series']);
    assert.deepEqual(created, {
        id: 'new',
        title: 'Standup v2',
        location: 'Room 1',
        start: { dateTime: '2027-02-03T08:00:00.000Z' },
        end: { dateTime: '2027-02-03T08:15:00.000Z' },
        recurrence: ['RRULE:FREQ=DAILY;COUNT=3']
    });
    assert.deepEqual(backend.calls[1][2], { notify: 'none', idempotencyKey: 'k' });
});

test('editFollowing() on the first occurrence is the whole series, and removing only ends it', async () => {
    const backend = fakeBackend();
    await editFollowing(backend, { calendar: 'c', event: 'first', input: { title: 'All' }, options: {} });
    assert.deepEqual(backend.calls[0], ['update', 'ser', { title: 'All' }, 'series']);

    const removing = fakeBackend();
    assert.deepEqual(await editFollowing(removing, { calendar: 'c', event: 'occ', options: {} }, true), { deleted: true, id: 'occ' });
    assert.equal(removing.calls.length, 1);
    assert.equal(removing.calls[0][0], 'update');

    await assert.rejects(editFollowing(fakeBackend(), { calendar: 'c', event: 'single', input: {}, options: {} }), err => err.statusCode === 400);
});
