'use strict';

// Reads iCalendar text somebody else wrote. ical.js resolves DTSTART;TZID=X by expanding every rule
// of the VTIMEZONE in the same file, synchronously and without a limit, so a rule that never matches
// (30 February) or matches every second stops the thread. Two things hold it:
//
// - parseICalendar() is the one way to parse a calendar document. It accepts only the rules real time
//   zones use; anything else throws, like any other unreadable file.
// - boundedICal() puts a time limit around the functions that read the parsed document, because dates
//   are resolved when they are asked for and a recurrence rule of an event can search for ever too.

const ical = require('ical.js');
const { runWithDeadline, DeadlineError } = require('./deadline');
const { statusError } = require('./status-error');

const MAX_ZONE_OBSERVANCES = 500;
const MAX_ZONE_RULES = 20;
// At most this many values per part, so one rule makes about one change a year. Seven days of the
// month is how libical writes "second Sunday". A part that is not listed is refused
const RULE_PARTS = { BYMONTH: 1, BYDAY: 1, BYMONTHDAY: 7, BYHOUR: 1, BYMINUTE: 1, BYSECOND: 1 };
const MIN_YEAR = 1600;
const MAX_YEAR = 2100;
// DTEND can be given as a DURATION, which ical.js adds to the start before it asks the zone
const MAX_DURATION = 10 * 366 * 24 * 3600;

/** The longest one read or change of a calendar resource may take, in milliseconds */
const MAX_ICAL_TIME = 2000;

function isBoundedZoneRule(rule) {
    const { BYMONTH, BYDAY = [], BYMONTHDAY = [] } = rule.parts;
    // without a month, BYDAY=SU is every Sunday of the year
    if (!BYMONTH && (BYDAY.length || BYMONTHDAY.length)) {
        return false;
    }
    // ical.js searches for centuries for a day that never comes, such as Sunday 30 February, or a
    // Sunday counted from the end of the month: one day has to be one that every month has
    if (BYMONTHDAY.length && !BYMONTHDAY.some(day => day >= 1 && day <= 28)) {
        return false;
    }
    if (BYDAY.some(day => /\d/.test(day) && (BYMONTHDAY.length || !/^[+-]?[1-5][A-Z]{2}$/.test(day)))) {
        return false;
    }
    return rule.freq === 'YEARLY' && rule.interval === 1 && Object.entries(rule.parts).every(([part, values]) => values.length <= (RULE_PARTS[part] || 0));
}

function assertBoundedZones(comp) {
    let observances = 0;
    let rules = 0;
    for (const zone of comp.getAllSubcomponents('vtimezone')) {
        for (const observance of zone.getAllSubcomponents()) {
            const start = observance.getFirstPropertyValue('dtstart');
            const found = observance.getAllProperties('rrule').map(prop => prop.getFirstValue());
            observances++;
            rules += found.length;
            const isBounded = observances <= MAX_ZONE_OBSERVANCES && rules <= MAX_ZONE_RULES && found.every(isBoundedZoneRule);
            if (!isBounded || (found.length && !(start && start.year >= MIN_YEAR))) {
                throw new Error('Unsupported time zone definition');
            }
        }
    }
}

// ical.js expands a zone up to the year of the time it resolves
function assertBoundedDates(comp) {
    for (const entry of comp.getAllSubcomponents()) {
        for (const prop of entry.getAllProperties()) {
            if (prop.name === 'duration' && !(Math.abs(prop.getFirstValue().toSeconds()) <= MAX_DURATION)) {
                throw new Error('Unsupported duration');
            }
            if (prop.getParameter('tzid') && prop.jCal.slice(3).some(value => Number(String(value).slice(0, 4)) > MAX_YEAR)) {
                throw new Error('Unsupported date');
            }
        }
    }
}

/**
 * @param {string|Buffer} content - iCalendar text
 * @returns {Object} the root ical.js component
 * @throws When the content is not iCalendar data, or its time zones are not bounded
 */
function parseICalendar(content) {
    const comp = new ical.Component(ical.parse(content.toString()));
    assertBoundedZones(comp);
    assertBoundedDates(comp);
    return comp;
}

/**
 * Wraps a function that reads or changes calendar data so that it can not hold the thread
 * @param {Function} fn - synchronous
 * @returns {Function}
 */
function boundedICal(fn) {
    return (...args) => {
        // ical.js never empties these two caches, and every day it searches adds to them
        ical.Time._dowCache = {};
        ical.Time._wnCache = {};
        try {
            return runWithDeadline(MAX_ICAL_TIME, () => fn(...args));
        } catch (err) {
            if (err instanceof DeadlineError) {
                throw statusError('The calendar data takes too much work to read, probably because of its recurrence rule', 'UnsupportedRecurrence', 422);
            }
            throw err;
        }
    };
}

module.exports = { parseICalendar, boundedICal, MAX_ICAL_TIME };
