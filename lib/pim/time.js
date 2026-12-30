'use strict';

// Event times. The API reports a timed boundary as { dateTime, timeZone }: dateTime is the instant
// in UTC (ISO 8601 with Z) and timeZone the IANA zone the event was written in. An all-day
// boundary is { date: 'YYYY-MM-DD' } and is never turned into an instant. Writes accept either a
// dateTime with an offset (or Z), or a wall time without one plus a timeZone.

const { statusError } = require('../utils/status-error');

// CLDR windowsZones, territory 001: what Exchange reports as an event's original time zone
const WINDOWS_ZONES = {
    'Dateline Standard Time': 'Etc/GMT+12',
    'UTC-11': 'Etc/GMT+11',
    'Aleutian Standard Time': 'America/Adak',
    'Hawaiian Standard Time': 'Pacific/Honolulu',
    'Marquesas Standard Time': 'Pacific/Marquesas',
    'Alaskan Standard Time': 'America/Anchorage',
    'UTC-09': 'Etc/GMT+9',
    'Pacific Standard Time (Mexico)': 'America/Tijuana',
    'UTC-08': 'Etc/GMT+8',
    'Pacific Standard Time': 'America/Los_Angeles',
    'US Mountain Standard Time': 'America/Phoenix',
    'Mountain Standard Time (Mexico)': 'America/Mazatlan',
    'Mountain Standard Time': 'America/Denver',
    'Yukon Standard Time': 'America/Whitehorse',
    'Central America Standard Time': 'America/Guatemala',
    'Central Standard Time': 'America/Chicago',
    'Easter Island Standard Time': 'Pacific/Easter',
    'Central Standard Time (Mexico)': 'America/Mexico_City',
    'Canada Central Standard Time': 'America/Regina',
    'SA Pacific Standard Time': 'America/Bogota',
    'Eastern Standard Time (Mexico)': 'America/Cancun',
    'Eastern Standard Time': 'America/New_York',
    'Haiti Standard Time': 'America/Port-au-Prince',
    'Cuba Standard Time': 'America/Havana',
    'US Eastern Standard Time': 'America/Indianapolis',
    'Turks And Caicos Standard Time': 'America/Grand_Turk',
    'Paraguay Standard Time': 'America/Asuncion',
    'Atlantic Standard Time': 'America/Halifax',
    'Venezuela Standard Time': 'America/Caracas',
    'Central Brazilian Standard Time': 'America/Cuiaba',
    'SA Western Standard Time': 'America/La_Paz',
    'Pacific SA Standard Time': 'America/Santiago',
    'Newfoundland Standard Time': 'America/St_Johns',
    'Tocantins Standard Time': 'America/Araguaina',
    'E. South America Standard Time': 'America/Sao_Paulo',
    'SA Eastern Standard Time': 'America/Cayenne',
    'Argentina Standard Time': 'America/Buenos_Aires',
    'Greenland Standard Time': 'America/Godthab',
    'Montevideo Standard Time': 'America/Montevideo',
    'Magallanes Standard Time': 'America/Punta_Arenas',
    'Saint Pierre Standard Time': 'America/Miquelon',
    'Bahia Standard Time': 'America/Bahia',
    'UTC-02': 'Etc/GMT+2',
    'Azores Standard Time': 'Atlantic/Azores',
    'Cape Verde Standard Time': 'Atlantic/Cape_Verde',
    UTC: 'Etc/UTC',
    'GMT Standard Time': 'Europe/London',
    'Greenwich Standard Time': 'Atlantic/Reykjavik',
    'Sao Tome Standard Time': 'Africa/Sao_Tome',
    'Morocco Standard Time': 'Africa/Casablanca',
    'W. Europe Standard Time': 'Europe/Berlin',
    'Central Europe Standard Time': 'Europe/Budapest',
    'Romance Standard Time': 'Europe/Paris',
    'Central European Standard Time': 'Europe/Warsaw',
    'W. Central Africa Standard Time': 'Africa/Lagos',
    'Jordan Standard Time': 'Asia/Amman',
    'GTB Standard Time': 'Europe/Bucharest',
    'Middle East Standard Time': 'Asia/Beirut',
    'Egypt Standard Time': 'Africa/Cairo',
    'E. Europe Standard Time': 'Europe/Chisinau',
    'Syria Standard Time': 'Asia/Damascus',
    'West Bank Standard Time': 'Asia/Hebron',
    'South Africa Standard Time': 'Africa/Johannesburg',
    'FLE Standard Time': 'Europe/Kiev',
    'Israel Standard Time': 'Asia/Jerusalem',
    'South Sudan Standard Time': 'Africa/Juba',
    'Kaliningrad Standard Time': 'Europe/Kaliningrad',
    'Sudan Standard Time': 'Africa/Khartoum',
    'Libya Standard Time': 'Africa/Tripoli',
    'Namibia Standard Time': 'Africa/Windhoek',
    'Arabic Standard Time': 'Asia/Baghdad',
    'Turkey Standard Time': 'Europe/Istanbul',
    'Arab Standard Time': 'Asia/Riyadh',
    'Belarus Standard Time': 'Europe/Minsk',
    'Russian Standard Time': 'Europe/Moscow',
    'E. Africa Standard Time': 'Africa/Nairobi',
    'Volgograd Standard Time': 'Europe/Volgograd',
    'Iran Standard Time': 'Asia/Tehran',
    'Arabian Standard Time': 'Asia/Dubai',
    'Astrakhan Standard Time': 'Europe/Astrakhan',
    'Azerbaijan Standard Time': 'Asia/Baku',
    'Russia Time Zone 3': 'Europe/Samara',
    'Mauritius Standard Time': 'Indian/Mauritius',
    'Saratov Standard Time': 'Europe/Saratov',
    'Georgian Standard Time': 'Asia/Tbilisi',
    'Caucasus Standard Time': 'Asia/Yerevan',
    'Afghanistan Standard Time': 'Asia/Kabul',
    'West Asia Standard Time': 'Asia/Tashkent',
    'Ekaterinburg Standard Time': 'Asia/Yekaterinburg',
    'Pakistan Standard Time': 'Asia/Karachi',
    'Qyzylorda Standard Time': 'Asia/Qyzylorda',
    'India Standard Time': 'Asia/Calcutta',
    'Sri Lanka Standard Time': 'Asia/Colombo',
    'Nepal Standard Time': 'Asia/Katmandu',
    'Central Asia Standard Time': 'Asia/Almaty',
    'Bangladesh Standard Time': 'Asia/Dhaka',
    'Omsk Standard Time': 'Asia/Omsk',
    'Myanmar Standard Time': 'Asia/Rangoon',
    'SE Asia Standard Time': 'Asia/Bangkok',
    'Altai Standard Time': 'Asia/Barnaul',
    'W. Mongolia Standard Time': 'Asia/Hovd',
    'North Asia Standard Time': 'Asia/Krasnoyarsk',
    'N. Central Asia Standard Time': 'Asia/Novosibirsk',
    'Tomsk Standard Time': 'Asia/Tomsk',
    'China Standard Time': 'Asia/Shanghai',
    'North Asia East Standard Time': 'Asia/Irkutsk',
    'Singapore Standard Time': 'Asia/Singapore',
    'W. Australia Standard Time': 'Australia/Perth',
    'Taipei Standard Time': 'Asia/Taipei',
    'Ulaanbaatar Standard Time': 'Asia/Ulaanbaatar',
    'Aus Central W. Standard Time': 'Australia/Eucla',
    'Transbaikal Standard Time': 'Asia/Chita',
    'Tokyo Standard Time': 'Asia/Tokyo',
    'North Korea Standard Time': 'Asia/Pyongyang',
    'Korea Standard Time': 'Asia/Seoul',
    'Yakutsk Standard Time': 'Asia/Yakutsk',
    'Cen. Australia Standard Time': 'Australia/Adelaide',
    'AUS Central Standard Time': 'Australia/Darwin',
    'E. Australia Standard Time': 'Australia/Brisbane',
    'AUS Eastern Standard Time': 'Australia/Sydney',
    'West Pacific Standard Time': 'Pacific/Port_Moresby',
    'Tasmania Standard Time': 'Australia/Hobart',
    'Vladivostok Standard Time': 'Asia/Vladivostok',
    'Lord Howe Standard Time': 'Australia/Lord_Howe',
    'Bougainville Standard Time': 'Pacific/Bougainville',
    'Russia Time Zone 10': 'Asia/Srednekolymsk',
    'Magadan Standard Time': 'Asia/Magadan',
    'Norfolk Standard Time': 'Pacific/Norfolk',
    'Sakhalin Standard Time': 'Asia/Sakhalin',
    'Central Pacific Standard Time': 'Pacific/Guadalcanal',
    'Russia Time Zone 11': 'Asia/Kamchatka',
    'New Zealand Standard Time': 'Pacific/Auckland',
    'UTC+12': 'Etc/GMT-12',
    'Fiji Standard Time': 'Pacific/Fiji',
    'Chatham Islands Standard Time': 'Pacific/Chatham',
    'UTC+13': 'Etc/GMT-13',
    'Tonga Standard Time': 'Pacific/Tongatapu',
    'Samoa Standard Time': 'Pacific/Apia',
    'Line Islands Standard Time': 'Pacific/Kiritimati'
};

function isValidZone(zone) {
    try {
        return !!new Intl.DateTimeFormat('en-US', { timeZone: zone }).resolvedOptions().timeZone;
    } catch {
        return false;
    }
}

/**
 * An IANA zone name for a zone reported by a provider: a Windows name is mapped, an IANA name is
 * kept, anything else is null
 * @param {string} zone
 * @returns {string|null}
 */
function toIanaZone(zone) {
    if (!zone || typeof zone !== 'string') {
        return null;
    }
    if (WINDOWS_ZONES[zone]) {
        return WINDOWS_ZONES[zone];
    }
    if (/^(tzone:\/\/)?Microsoft\/Utc$/i.test(zone) || /^utc$/i.test(zone)) {
        return 'Etc/UTC';
    }
    return isValidZone(zone) ? zone : null;
}

const FORMATTERS = new Map();
// More than there are time zones. Offsets such as +01:23 are zones too, and there are thousands of them
const MAX_FORMATTERS = 1000;

function formatterFor(zone) {
    // Intl ignores the letter case of a zone name, so every spelling shares one formatter
    const key = zone.toLowerCase();
    let formatter = FORMATTERS.get(key);
    if (!formatter) {
        formatter = new Intl.DateTimeFormat('en-US', {
            timeZone: zone,
            hourCycle: 'h23',
            year: 'numeric',
            month: '2-digit',
            day: '2-digit',
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit'
        });
        if (FORMATTERS.size >= MAX_FORMATTERS) {
            FORMATTERS.delete(FORMATTERS.keys().next().value);
        }
        FORMATTERS.set(key, formatter);
    }
    return formatter;
}

// The wall clock of an instant in a zone, as milliseconds since the epoch read as if UTC
function wallClockMs(instantMs, zone) {
    const parts = Object.fromEntries(
        formatterFor(zone)
            .formatToParts(new Date(instantMs))
            .map(part => [part.type, part.value])
    );
    return Date.UTC(Number(parts.year), Number(parts.month) - 1, Number(parts.day), Number(parts.hour), Number(parts.minute), Number(parts.second));
}

/**
 * The wall time of an instant in a zone: 'YYYY-MM-DDTHH:mm:ss'
 * @param {string|Date} instant
 * @param {string} zone - IANA
 * @returns {string}
 */
function toLocalDateTime(instant, zone) {
    const ms = new Date(instant).getTime();
    return new Date(wallClockMs(ms, zone)).toISOString().slice(0, 19);
}

/**
 * The instant of a wall time in a zone. A wall time skipped by a DST change moves forward, one
 * that happens twice is the first of the two
 * @param {string} local - 'YYYY-MM-DDTHH:mm[:ss]'
 * @param {string} zone - IANA
 * @returns {string} ISO 8601 in UTC
 */
function fromLocalDateTime(local, zone) {
    const target = Date.parse(`${local.length === 16 ? `${local}:00` : local.slice(0, 19)}Z`);
    if (Number.isNaN(target)) {
        throw statusError(`Invalid date-time "${local}"`, 'InvalidDateTime', 400);
    }
    // two rounds settle any zone offset, including across a transition
    let guess = target;
    for (let i = 0; i < 2; i++) {
        guess = target - (wallClockMs(guess, zone) - guess);
    }
    return new Date(guess).toISOString();
}

const HAS_OFFSET = /(Z|[+-]\d{2}:?\d{2})$/i;

/**
 * Normalizes a boundary given in a request: { date } stays a date, { dateTime, timeZone } becomes
 * { dateTime (UTC), timeZone }. A dateTime without an offset is a wall time in timeZone
 * @param {Object} value
 * @param {string} [fallbackZone] - used when neither the value nor the request names a zone
 * @returns {Object}
 */
function normalizeBoundary(value, fallbackZone) {
    if (!value) {
        return null;
    }
    if (value.date) {
        if (!/^\d{4}-\d{2}-\d{2}$/.test(value.date)) {
            throw statusError(`Invalid date "${value.date}"`, 'InvalidDateTime', 400);
        }
        return { date: value.date };
    }
    const zone = toIanaZone(value.timeZone) || toIanaZone(fallbackZone) || 'Etc/UTC';
    if (value.timeZone && !toIanaZone(value.timeZone)) {
        throw statusError(`Unknown time zone "${value.timeZone}"`, 'InvalidTimeZone', 400);
    }
    let instant;
    if (HAS_OFFSET.test(value.dateTime)) {
        const ms = Date.parse(value.dateTime);
        if (Number.isNaN(ms)) {
            throw statusError(`Invalid date-time "${value.dateTime}"`, 'InvalidDateTime', 400);
        }
        instant = new Date(ms).toISOString();
    } else {
        instant = fromLocalDateTime(value.dateTime, zone);
    }
    return { dateTime: instant, timeZone: zone };
}

/**
 * Adds days to a calendar date
 * @param {string} date - YYYY-MM-DD
 * @param {number} days
 * @returns {string}
 */
function addDays(date, days) {
    const ms = Date.parse(`${date}T00:00:00Z`) + days * 86400000;
    return new Date(ms).toISOString().slice(0, 10);
}

module.exports = { toIanaZone, toLocalDateTime, fromLocalDateTime, normalizeBoundary, addDays, wallClockMs };
