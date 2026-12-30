'use strict';

// "This and following" edits of a recurring event, the way calendar clients make them: the series
// is ended before the chosen occurrence and a new series starts there with the change. Written once
// here over the backend operations every provider has (get, update the series, create), since none
// of Microsoft Graph, Google Calendar or CalDAV offers it as one request. Exceptions after the split
// stay with the old series, which drops them as it now ends earlier, as clients do.

const ical = require('ical.js');
const { statusError } = require('../utils/status-error');
const { boundedICal } = require('../utils/icalendar');

// What the new series takes from the old one, unless the edit changes it
const CARRIED = ['title', 'description', 'location', 'attendees', 'busy', 'visibility', 'reminders', 'metadata', 'allDay'];

const instantOf = time => Date.parse(time.dateTime || `${time.date}T00:00:00Z`);

// An iCalendar UNTIL value: the last instant (or day) the old series may still hold
function untilBefore(time) {
    if (time.date) {
        const day = new Date(`${time.date}T00:00:00Z`);
        day.setUTCDate(day.getUTCDate() - 1);
        return day.toISOString().slice(0, 10).replace(/-/g, '');
    }
    return new Date(instantOf(time) - 1000)
        .toISOString()
        .replace(/[-:]/g, '')
        .replace(/\.\d{3}/, '');
}

const splitRule = rule => {
    const [name, value] = String(rule).split(':');
    return { name: name.toUpperCase(), parts: value ? value.split(';').filter(Boolean) : [] };
};

/**
 * The rules of the old series, ended before the occurrence it is split at
 * @param {Array<string>} rules - RRULE/EXDATE/RDATE lines of the series
 * @param {Object} splitAt - the original start of the first occurrence of the new series
 * @returns {Array<string>}
 */
function truncateRules(rules, splitAt) {
    const until = untilBefore(splitAt);
    return (rules || []).map(rule => {
        const { name, parts } = splitRule(rule);
        if (name !== 'RRULE') {
            return rule;
        }
        const kept = parts.filter(part => !/^(UNTIL|COUNT)=/i.test(part));
        return `RRULE:${kept.concat(`UNTIL=${until}`).join(';')}`;
    });
}

/**
 * The rules of the new series: the same pattern, with a COUNT reduced by the occurrences the old
 * series keeps, and the EXDATE and RDATE lines that fall in its part
 * @param {Array<string>} rules
 * @param {Object} seriesStart - the start of the old series
 * @param {Object} splitAt
 * @returns {Array<string>}
 */
function continueRules(rules, seriesStart, splitAt) {
    const splitMs = instantOf(splitAt);
    return (rules || [])
        .map(rule => {
            const { name, parts } = splitRule(rule);
            if (name !== 'RRULE') {
                return rule;
            }
            const count = parts.find(part => /^COUNT=/i.test(part));
            if (!count) {
                return rule;
            }
            const recur = ical.Recur.fromString(parts.join(';'));
            const start = seriesStart.date ? ical.Time.fromDateString(seriesStart.date) : ical.Time.fromJSDate(new Date(instantOf(seriesStart)), true);
            const iterator = recur.iterator(start);
            // an all-day series counts by date, a timed one by instant
            const isBefore = next => (seriesStart.date ? next.toString() < splitAt.date : next.toJSDate().getTime() < splitMs);
            let before = 0;
            for (let next = iterator.next(); next && isBefore(next); next = iterator.next()) {
                before++;
            }
            const remaining = Number(count.split('=')[1]) - before;
            return remaining > 0 ? `RRULE:${parts.map(part => (/^COUNT=/i.test(part) ? `COUNT=${remaining}` : part)).join(';')}` : null;
        })
        .filter(Boolean);
}

const boundedContinueRules = boundedICal(continueRules);

/**
 * Edits, or with `remove` deletes, an occurrence and every one after it
 * @param {Object} backend
 * @param {Object} args - { calendar, event, input, options }
 * @param {boolean} [remove]
 * @returns {Promise<Object>} the new series, or `{ deleted, id }`
 */
async function editFollowing(backend, args, remove) {
    const options = args.options || {};
    const occurrence = await backend.getEvent(args.calendar, args.event);
    if (!occurrence.seriesId || !occurrence.recurrenceId) {
        throw statusError('Only an occurrence of a recurring event has occurrences following it', 'InputValidationError', 400);
    }
    const series = await backend.getEvent(args.calendar, occurrence.seriesId);
    const seriesOptions = Object.assign({}, options, { scope: 'series' });
    if (series.start && instantOf(occurrence.recurrenceId) <= instantOf(series.start)) {
        // the first occurrence: the whole series
        return remove ? backend.deleteEvent(args.calendar, series.id, seriesOptions) : backend.updateEvent(args.calendar, series.id, args.input, seriesOptions);
    }
    const rest = boundedContinueRules(series.recurrence, series.start, occurrence.recurrenceId);
    await backend.updateEvent(args.calendar, series.id, { recurrence: truncateRules(series.recurrence, occurrence.recurrenceId) }, seriesOptions);
    if (remove) {
        return { deleted: true, id: args.event };
    }
    const input = {};
    for (const key of CARRIED) {
        if (series[key] !== undefined && series[key] !== null) {
            input[key] = series[key];
        }
    }
    Object.assign(input, { start: occurrence.start, end: occurrence.end, recurrence: rest }, args.input);
    return backend.createEvent(args.calendar, input, { notify: options.notify, idempotencyKey: options.idempotencyKey });
}

module.exports = { editFollowing, truncateRules, continueRules: boundedContinueRules };
