'use strict';

// Microsoft Graph does not speak RRULE: a series carries a `patternedRecurrence` (a pattern and a
// range). The API reports and accepts recurrence as RRULE strings on every backend, so the two are
// converted both ways here. A rule Graph cannot express (BYHOUR, several BYSETPOS values, a
// monthly rule on several days with different positions, ...) is refused with the reason, never
// approximated: an approximation would put the meeting on days nobody chose.

const { statusError } = require('../utils/status-error');

const DAYS = { sunday: 'SU', monday: 'MO', tuesday: 'TU', wednesday: 'WE', thursday: 'TH', friday: 'FR', saturday: 'SA' };
const DAY_NAMES = Object.fromEntries(Object.entries(DAYS).map(([name, code]) => [code, name]));

const INDEXES = { first: 1, second: 2, third: 3, fourth: 4, last: -1 };
const INDEX_NAMES = Object.fromEntries(Object.entries(INDEXES).map(([name, value]) => [value, name]));

function unsupported(reason) {
    return statusError(`This recurrence rule can not be stored in Microsoft 365: ${reason}`, 'UnsupportedRecurrence', 400);
}

const compactDate = date => String(date).replace(/-/g, '');

/**
 * A Graph patternedRecurrence as RRULE strings
 * @param {Object} recurrence - { pattern, range }
 * @returns {string[]}
 */
function graphToRrule(recurrence) {
    if (!recurrence || !recurrence.pattern) {
        return [];
    }
    const { pattern, range = {} } = recurrence;
    const parts = [];
    const interval = pattern.interval && pattern.interval > 1 ? pattern.interval : null;
    const days = (pattern.daysOfWeek || []).map(day => DAYS[String(day).toLowerCase()]).filter(Boolean);
    const position = INDEXES[pattern.index] || 1;

    switch (pattern.type) {
        case 'daily':
            parts.push('FREQ=DAILY');
            break;
        case 'weekly':
            parts.push('FREQ=WEEKLY');
            if (days.length) {
                parts.push(`BYDAY=${days.join(',')}`);
            }
            if (pattern.firstDayOfWeek && DAYS[pattern.firstDayOfWeek] && DAYS[pattern.firstDayOfWeek] !== 'MO') {
                parts.push(`WKST=${DAYS[pattern.firstDayOfWeek]}`);
            }
            break;
        case 'absoluteMonthly':
            parts.push('FREQ=MONTHLY', `BYMONTHDAY=${pattern.dayOfMonth}`);
            break;
        case 'relativeMonthly':
            parts.push('FREQ=MONTHLY', ...relativeDays(days, position));
            break;
        case 'absoluteYearly':
            parts.push('FREQ=YEARLY', `BYMONTH=${pattern.month}`, `BYMONTHDAY=${pattern.dayOfMonth}`);
            break;
        case 'relativeYearly':
            parts.push('FREQ=YEARLY', `BYMONTH=${pattern.month}`, ...relativeDays(days, position));
            break;
        default:
            return [];
    }

    if (interval) {
        parts.push(`INTERVAL=${interval}`);
    }
    if (range.type === 'numbered' && range.numberOfOccurrences) {
        parts.push(`COUNT=${range.numberOfOccurrences}`);
    } else if (range.type === 'endDate' && range.endDate) {
        // Graph ends a series on a date; the last day is included
        parts.push(`UNTIL=${compactDate(range.endDate)}`);
    }

    return [`RRULE:${parts.join(';')}`];
}

function relativeDays(days, position) {
    if (days.length === 1) {
        return [`BYDAY=${position}${days[0]}`];
    }
    return [`BYDAY=${days.join(',')}`, `BYSETPOS=${position}`];
}

function parseRrule(rule) {
    const text = String(rule).replace(/^RRULE:/i, '');
    const parts = {};
    for (const entry of text.split(';')) {
        const [key, value] = entry.split('=');
        if (key && value !== undefined) {
            parts[key.trim().toUpperCase()] = value.trim().toUpperCase();
        }
    }
    return parts;
}

const SUPPORTED_PARTS = new Set(['FREQ', 'INTERVAL', 'BYDAY', 'BYMONTHDAY', 'BYMONTH', 'BYSETPOS', 'COUNT', 'UNTIL', 'WKST']);

function readByDay(value) {
    return (value || '')
        .split(',')
        .filter(Boolean)
        .map(entry => {
            const match = /^([+-]?\d{1,2})?(SU|MO|TU|WE|TH|FR|SA)$/.exec(entry);
            if (!match) {
                throw unsupported(`BYDAY=${value}`);
            }
            return { position: match[1] ? Number(match[1]) : null, day: match[2] };
        });
}

/**
 * RRULE strings as a Graph patternedRecurrence
 * @param {string[]} rules - RRULE strings (one RRULE; EXDATE and RDATE are refused)
 * @param {Object} start - the series start, { date } or { dateTime, timeZone }
 * @param {string} timeZone - the recurrence time zone, IANA or Windows name
 * @returns {Object|null}
 */
function rruleToGraph(rules, start, timeZone) {
    const list = (rules || []).filter(Boolean);
    if (!list.length) {
        return null;
    }
    const rrules = list.filter(rule => /^RRULE:/i.test(rule) || !/^[A-Z-]+:/i.test(rule));
    if (rrules.length !== 1 || rrules.length !== list.length) {
        throw unsupported('only a single RRULE is supported (no EXDATE, RDATE or EXRULE)');
    }

    const parts = parseRrule(rrules[0]);
    for (const key of Object.keys(parts)) {
        if (!SUPPORTED_PARTS.has(key)) {
            throw unsupported(`${key} is not supported`);
        }
    }

    const interval = parts.INTERVAL ? Number(parts.INTERVAL) : 1;
    const byDay = readByDay(parts.BYDAY);
    const setPos = parts.BYSETPOS ? parts.BYSETPOS.split(',').map(Number) : [];
    if (setPos.length > 1) {
        throw unsupported('several BYSETPOS values');
    }

    const pattern = { interval };
    const startDate = (start.date || start.dateTime || '').slice(0, 10);

    const relative = () => {
        const positions = new Set(byDay.map(entry => entry.position).filter(position => position !== null));
        if (positions.size > 1 || (positions.size && setPos.length)) {
            throw unsupported('days with different positions');
        }
        const position = positions.size ? [...positions][0] : setPos[0];
        if (!INDEX_NAMES[position]) {
            throw unsupported(`position ${position}`);
        }
        pattern.daysOfWeek = byDay.map(entry => DAY_NAMES[entry.day]);
        pattern.index = INDEX_NAMES[position];
    };

    switch (parts.FREQ) {
        case 'DAILY':
            if (byDay.length || parts.BYMONTHDAY || parts.BYMONTH) {
                throw unsupported('a daily rule with BYDAY, BYMONTHDAY or BYMONTH');
            }
            pattern.type = 'daily';
            break;
        case 'WEEKLY':
            if (byDay.some(entry => entry.position !== null) || parts.BYMONTHDAY || parts.BYMONTH || setPos.length) {
                throw unsupported('a weekly rule with positions, BYMONTHDAY or BYMONTH');
            }
            pattern.type = 'weekly';
            pattern.daysOfWeek = byDay.length ? byDay.map(entry => DAY_NAMES[entry.day]) : [weekdayOf(startDate)];
            pattern.firstDayOfWeek = DAY_NAMES[parts.WKST || 'MO'];
            break;
        case 'MONTHLY':
            if (parts.BYMONTH) {
                throw unsupported('a monthly rule with BYMONTH');
            }
            if (byDay.length) {
                pattern.type = 'relativeMonthly';
                relative();
            } else {
                pattern.type = 'absoluteMonthly';
                pattern.dayOfMonth = parts.BYMONTHDAY ? singleNumber(parts.BYMONTHDAY, 'BYMONTHDAY') : Number(startDate.slice(8, 10));
            }
            break;
        case 'YEARLY': {
            pattern.month = parts.BYMONTH ? singleNumber(parts.BYMONTH, 'BYMONTH') : Number(startDate.slice(5, 7));
            if (byDay.length) {
                pattern.type = 'relativeYearly';
                relative();
            } else {
                pattern.type = 'absoluteYearly';
                pattern.dayOfMonth = parts.BYMONTHDAY ? singleNumber(parts.BYMONTHDAY, 'BYMONTHDAY') : Number(startDate.slice(8, 10));
            }
            break;
        }
        default:
            throw unsupported(`FREQ=${parts.FREQ || 'none'}`);
    }

    const range = { startDate, recurrenceTimeZone: timeZone || 'UTC' };
    if (parts.COUNT) {
        range.type = 'numbered';
        range.numberOfOccurrences = Number(parts.COUNT);
    } else if (parts.UNTIL) {
        range.type = 'endDate';
        const until = parts.UNTIL;
        range.endDate = `${until.slice(0, 4)}-${until.slice(4, 6)}-${until.slice(6, 8)}`;
    } else {
        range.type = 'noEnd';
    }

    return { pattern, range };
}

function singleNumber(value, name) {
    if (!/^\d+$/.test(value)) {
        throw unsupported(`${name}=${value}`);
    }
    return Number(value);
}

function weekdayOf(date) {
    const day = new Date(`${date}T12:00:00Z`).getUTCDay();
    return ['sunday', 'monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday'][day];
}

module.exports = { graphToRrule, rruleToGraph };
