'use strict';

// A VTIMEZONE (RFC 5545 3.6.5) for an IANA zone, built from the zone data Node already carries in
// Intl. A CalDAV event written in a zone has to carry the zone's definition: a recurring meeting
// written in UTC instead would move by an hour across every DST change. The transitions are found
// by scanning the offset day by day and narrowing each change down to the minute, and written as
// one observance per transition over the years asked for.

const { wallClockMs } = require('../time');

const DAY = 86400000;
const MINUTE = 60000;

function offsetMinutes(ms, zone) {
    return Math.round((wallClockMs(ms, zone) - ms) / MINUTE);
}

function formatOffset(minutes) {
    const sign = minutes < 0 ? '-' : '+';
    const abs = Math.abs(minutes);
    return `${sign}${String(Math.floor(abs / 60)).padStart(2, '0')}${String(abs % 60).padStart(2, '0')}`;
}

// The local wall time of a transition, as the observance's DTSTART: the moment it happens in the
// time it switches from
function localStamp(ms, offset) {
    return new Date(ms + offset * MINUTE).toISOString().replace(/[-:]/g, '').slice(0, 15);
}

/**
 * The offset changes of a zone between two instants
 * @returns {{at: number, from: number, to: number}[]}
 */
function transitions(zone, startMs, endMs) {
    const out = [];
    let previous = offsetMinutes(startMs, zone);
    for (let day = startMs + DAY; day <= endMs; day += DAY) {
        const current = offsetMinutes(day, zone);
        if (current === previous) {
            continue;
        }
        // narrow the change down to the minute
        let low = day - DAY;
        let high = day;
        while (high - low > MINUTE) {
            const mid = low + Math.floor((high - low) / 2 / MINUTE) * MINUTE;
            if (offsetMinutes(mid, zone) === previous) {
                low = mid;
            } else {
                high = mid;
            }
        }
        out.push({ at: high, from: previous, to: current });
        previous = current;
    }
    return out;
}

/**
 * A VTIMEZONE component as iCalendar text
 * @param {string} zone - IANA name
 * @param {number} fromYear
 * @param {number} toYear
 * @returns {string}
 */
const BUILT = new Map();

function buildVTimezone(zone, fromYear, toYear) {
    // scanning seven years of offsets is a few thousand Intl calls; a zone is written often
    const key = `${zone}/${fromYear}/${toYear}`;
    if (!BUILT.has(key)) {
        BUILT.set(key, buildUncached(zone, fromYear, toYear));
    }
    return BUILT.get(key);
}

function buildUncached(zone, fromYear, toYear) {
    const startMs = Date.UTC(fromYear, 0, 1);
    const endMs = Date.UTC(toYear + 1, 0, 1);
    const changes = transitions(zone, startMs, endMs);
    const lines = ['BEGIN:VTIMEZONE', `TZID:${zone}`];

    // the offset in force before the first change of the range, so earlier times resolve too
    const initial = offsetMinutes(startMs, zone);
    const initialType = changes.length && changes[0].to > changes[0].from ? 'STANDARD' : changes.length ? 'DAYLIGHT' : 'STANDARD';
    lines.push(
        `BEGIN:${initialType}`,
        'DTSTART:19700101T000000',
        `TZOFFSETFROM:${formatOffset(initial)}`,
        `TZOFFSETTO:${formatOffset(initial)}`,
        `END:${initialType}`
    );

    for (const change of changes) {
        // the larger offset of a pair is summer time
        const type = change.to > change.from ? 'DAYLIGHT' : 'STANDARD';
        lines.push(
            `BEGIN:${type}`,
            `DTSTART:${localStamp(change.at, change.from)}`,
            `TZOFFSETFROM:${formatOffset(change.from)}`,
            `TZOFFSETTO:${formatOffset(change.to)}`,
            `END:${type}`
        );
    }

    lines.push('END:VTIMEZONE');
    return lines.join('\r\n');
}

module.exports = { buildVTimezone, transitions };
