'use strict';

// Calendars and contacts of a Google account: the Calendar API v3 and the People API.
//
// Runs inside the IMAP worker on the account's own client (lib/pim/service.js): `request(url,
// method, payload, options)` is the Gmail client's request layer, which holds the token, the
// per-account network route and the retries. Google tokens are not bound to an API, so the one
// token covers mail, calendar and contacts once the user consented to the scopes.
//
// Address books are contact groups: "myContacts" (every contact) and the user's own groups.
// Caller metadata lives in a private extended property on events and in clientData on contacts.

const crypto = require('crypto');
const { statusError } = require('../../utils/status-error');
const { statusOf, readJsonObject, ignoreNotFound, notFoundError: notFound } = require('./common');
const { googleTaskMethods } = require('./google-tasks');
const { NOTIFICATION_PATHS } = require('../push');
const { eventToICalendar } = require('../ical');
const { contactToVCard } = require('../vcard');

const CALENDAR_API = 'https://www.googleapis.com/calendar/v3';
const PEOPLE_API = 'https://people.googleapis.com/v1';

const PERSON_FIELDS = 'names,nicknames,emailAddresses,phoneNumbers,addresses,organizations,birthdays,biographies,urls,memberships,photos,metadata,clientData';
const METADATA_KEY = 'emailengine';

const RESPONSE_MAP = { needsAction: 'needs-action', accepted: 'accepted', tentative: 'tentative', declined: 'declined' };
const RESPONSE_TO_GOOGLE = { accepted: 'accepted', tentative: 'tentative', declined: 'declined' };
const NOTIFY_MAP = { all: 'all', external: 'externalOnly', none: 'none' };

const enc = encodeURIComponent;

// how long a watch channel is asked to live; Google may answer with less
const GOOGLE_PUSH_LIFETIME = 7 * 24 * 60 * 60 * 1000;

function readBoundary(boundary, fallbackZone) {
    if (!boundary) {
        return null;
    }
    if (boundary.date) {
        return { date: boundary.date };
    }
    if (!boundary.dateTime) {
        return null;
    }
    return { dateTime: new Date(boundary.dateTime).toISOString(), timeZone: boundary.timeZone || fallbackZone || 'Etc/UTC' };
}

function person(entry) {
    if (!entry || !entry.email) {
        return null;
    }
    return entry.displayName ? { name: entry.displayName, address: entry.email.toLowerCase() } : { address: entry.email.toLowerCase() };
}

/**
 * A Google event in the normalized shape
 * @param {Object} item
 * @param {string} calendar
 * @param {Object} [opts] - { expanded, timeZone (the calendar's) }
 * @returns {Object}
 */
function normalizeEvent(item, calendar, opts = {}) {
    const self = (item.attendees || []).find(attendee => attendee.self);
    let type = 'single';
    if (item.recurrence && item.recurrence.length) {
        type = 'series';
    } else if (item.recurringEventId) {
        type = opts.expanded ? 'occurrence' : 'exception';
    }
    const conferenceUrl =
        item.hangoutLink ||
        ((item.conferenceData && (item.conferenceData.entryPoints || []).find(entry => entry.entryPointType === 'video')) || {}).uri ||
        null;

    const event = {
        id: item.id,
        calendar,
        uid: item.iCalUID || null,
        type,
        seriesId: item.recurringEventId || null,
        recurrenceId: item.originalStartTime ? readBoundary(item.originalStartTime, opts.timeZone) : null,
        status: item.status || 'confirmed',
        title: item.summary || null,
        description: item.description || null,
        location: item.location || null,
        start: readBoundary(item.start, opts.timeZone),
        end: readBoundary(item.end, opts.timeZone),
        allDay: !!(item.start && item.start.date),
        organizer: person(item.organizer),
        attendees: (item.attendees || [])
            .map(attendee => {
                const entry = person(attendee);
                return (
                    entry &&
                    Object.assign(entry, {
                        role: attendee.resource ? 'resource' : attendee.optional ? 'optional' : attendee.organizer ? 'chair' : 'required',
                        status: RESPONSE_MAP[attendee.responseStatus] || 'needs-action'
                    })
                );
            })
            .filter(Boolean),
        self: {
            organizer: !!(item.organizer && item.organizer.self),
            status: self ? RESPONSE_MAP[self.responseStatus] || 'needs-action' : item.organizer && item.organizer.self ? 'accepted' : 'needs-action'
        },
        busy: item.transparency !== 'transparent',
        visibility: ['private', 'confidential'].includes(item.visibility) ? 'private' : 'default',
        reminders: item.reminders && !item.reminders.useDefault ? (item.reminders.overrides || []).map(entry => ({ minutesBefore: entry.minutes })) : [],
        conference: conferenceUrl
            ? {
                  provider: (item.conferenceData && item.conferenceData.conferenceSolution && item.conferenceData.conferenceSolution.name) || 'meet',
                  url: conferenceUrl
              }
            : null,
        created: item.created || null,
        updated: item.updated || null,
        etag: item.etag || null,
        kind: item.eventType || 'default',
        providerData: { google: { htmlLink: item.htmlLink, eventType: item.eventType, colorId: item.colorId } }
    };
    if (item.recurrence && item.recurrence.length) {
        event.recurrence = item.recurrence;
    }
    const metadata = item.extendedProperties && item.extendedProperties.private && readJsonObject(item.extendedProperties.private[METADATA_KEY]);
    if (metadata) {
        event.metadata = metadata;
    }
    return event;
}

function writeBoundary(boundary) {
    if (boundary.date) {
        return { date: boundary.date };
    }
    return { dateTime: boundary.dateTime, timeZone: boundary.timeZone || 'Etc/UTC' };
}

/**
 * A normalized event input as a Google event body; only the fields present are written
 * @param {Object} input
 * @returns {Object}
 */
function toGoogleEvent(input) {
    const body = {};
    if ('title' in input) {
        body.summary = input.title || '';
    }
    if ('description' in input) {
        body.description = input.description || '';
    }
    if ('location' in input) {
        body.location = input.location || '';
    }
    if (input.start) {
        body.start = writeBoundary(input.start);
    }
    if (input.end) {
        body.end = writeBoundary(input.end);
    }
    if ('recurrence' in input) {
        body.recurrence = input.recurrence || [];
    }
    if ('attendees' in input) {
        body.attendees = (input.attendees || []).map(attendee =>
            Object.assign(
                { email: attendee.address },
                attendee.name ? { displayName: attendee.name } : {},
                attendee.role === 'optional' ? { optional: true } : {},
                attendee.role === 'resource' ? { resource: true } : {}
            )
        );
    }
    if ('busy' in input) {
        body.transparency = input.busy === false ? 'transparent' : 'opaque';
    }
    if ('visibility' in input) {
        body.visibility = input.visibility === 'private' ? 'private' : 'default';
    }
    if ('reminders' in input) {
        body.reminders = { useDefault: false, overrides: (input.reminders || []).map(entry => ({ method: 'popup', minutes: entry.minutesBefore || 0 })) };
    }
    if (input.conference && input.conference.create) {
        body.conferenceData = { createRequest: { requestId: crypto.randomUUID(), conferenceSolutionKey: { type: 'hangoutsMeet' } } };
    }
    if ('metadata' in input) {
        body.extendedProperties = { private: { [METADATA_KEY]: JSON.stringify(input.metadata || {}) } };
    }
    return body;
}

// Google lets the client choose an event id: base32hex characters (0-9, a-v), 5 to 1024 long.
// Derived from the idempotency key, so a retried create finds the event instead of duplicating it
function eventIdFor(key) {
    const digest = crypto.createHash('sha256').update(String(key)).digest();
    const alphabet = '0123456789abcdefghijklmnopqrstuv';
    let out = '';
    for (const byte of digest) {
        out += alphabet[byte & 31];
    }
    return `ee${out}`;
}

const shortId = resourceName => String(resourceName || '').replace(/^(people|contactGroups)\//, '');

function first(list) {
    return (list || []).find(entry => entry.metadata && entry.metadata.primary) || (list || [])[0] || null;
}

function readDate(date) {
    if (!date || !date.month || !date.day) {
        return null;
    }
    const mm = String(date.month).padStart(2, '0');
    const dd = String(date.day).padStart(2, '0');
    return date.year ? `${String(date.year).padStart(4, '0')}-${mm}-${dd}` : `--${mm}-${dd}`;
}

function compact(object) {
    return Object.fromEntries(Object.entries(object).filter(([, value]) => value !== null && value !== undefined && value !== ''));
}

/**
 * A People API person in the normalized contact shape
 * @param {Object} item
 * @param {string} [addressBook]
 * @returns {Object}
 */
function normalizeContact(item, addressBook) {
    const name = first(item.names) || {};
    const organization = first(item.organizations);
    const birthday = first(item.birthdays);
    const note = first(item.biographies);
    const nickname = first(item.nicknames);
    const source = ((item.metadata && item.metadata.sources) || [])[0] || {};

    const contact = {
        id: shortId(item.resourceName),
        addressBook: addressBook || 'myContacts',
        uid: shortId(item.resourceName),
        name: compact({
            prefix: name.honorificPrefix,
            given: name.givenName,
            middle: name.middleName,
            family: name.familyName,
            suffix: name.honorificSuffix,
            full: name.displayName
        }),
        emails: (item.emailAddresses || []).map(entry =>
            compact({ type: entry.type, address: entry.value, pref: entry.metadata && entry.metadata.primary ? true : undefined })
        ),
        phones: (item.phoneNumbers || []).map(entry =>
            compact({ type: entry.type, number: entry.value, pref: entry.metadata && entry.metadata.primary ? true : undefined })
        ),
        addresses: (item.addresses || []).map(entry =>
            compact({
                type: entry.type,
                poBox: entry.poBox,
                extended: entry.extendedAddress,
                street: entry.streetAddress,
                locality: entry.city,
                region: entry.region,
                postalCode: entry.postalCode,
                country: entry.country
            })
        ),
        urls: (item.urls || []).map(entry => compact({ type: entry.type, url: entry.value })),
        groups: (item.memberships || [])
            .map(entry => entry.contactGroupMembership && entry.contactGroupMembership.contactGroupId)
            .filter(id => id && id !== 'myContacts'),
        photo: (item.photos || []).some(entry => !entry.default),
        updated: source.updateTime || null,
        etag: item.etag || null
    };
    if (nickname && nickname.value) {
        contact.nickname = nickname.value;
    }
    if (organization) {
        const org = compact({ name: organization.name, department: organization.department, title: organization.title });
        if (Object.keys(org).length) {
            contact.organization = org;
        }
    }
    const date = birthday && readDate(birthday.date);
    if (date) {
        contact.birthday = date;
    }
    if (note && note.value) {
        contact.notes = note.value;
    }
    const metadataEntry = (item.clientData || []).find(entry => entry.key === METADATA_KEY);
    const metadata = metadataEntry && readJsonObject(metadataEntry.value);
    if (metadata) {
        contact.metadata = metadata;
    }
    return contact;
}

function writeDate(value) {
    let match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value || '');
    if (match) {
        return { year: Number(match[1]), month: Number(match[2]), day: Number(match[3]) };
    }
    match = /^--(\d{2})-(\d{2})$/.exec(value || '');
    return match ? { month: Number(match[1]), day: Number(match[2]) } : null;
}

/**
 * A normalized contact input as a People API person, and the field mask of what it sets
 * @param {Object} input
 * @returns {{body: Object, fields: string[]}}
 */
function toGooglePerson(input) {
    const body = {};
    const fields = [];
    const set = (field, key, value) => {
        if (field in input) {
            body[key] = value;
            fields.push(key);
        }
    };
    const name = input.name || {};
    set('name', 'names', [
        compact({
            honorificPrefix: name.prefix,
            givenName: name.given,
            middleName: name.middle,
            familyName: name.family,
            honorificSuffix: name.suffix,
            unstructuredName: name.full
        })
    ]);
    set('nickname', 'nicknames', input.nickname ? [{ value: input.nickname }] : []);
    set(
        'emails',
        'emailAddresses',
        (input.emails || []).map(entry => compact({ value: entry.address, type: entry.type }))
    );
    set(
        'phones',
        'phoneNumbers',
        (input.phones || []).map(entry => compact({ value: entry.number, type: entry.type }))
    );
    set(
        'addresses',
        'addresses',
        (input.addresses || []).map(entry =>
            compact({
                type: entry.type,
                poBox: entry.poBox,
                extendedAddress: entry.extended,
                streetAddress: entry.street,
                city: entry.locality,
                region: entry.region,
                postalCode: entry.postalCode,
                country: entry.country
            })
        )
    );
    set(
        'urls',
        'urls',
        (input.urls || []).map(entry => compact({ value: entry.url, type: entry.type }))
    );
    set('organization', 'organizations', input.organization ? [compact(input.organization)] : []);
    const birthday = writeDate(input.birthday);
    set('birthday', 'birthdays', birthday ? [{ date: birthday }] : []);
    set('notes', 'biographies', input.notes ? [{ value: input.notes, contentType: 'TEXT_PLAIN' }] : []);
    set('metadata', 'clientData', [{ key: METADATA_KEY, value: JSON.stringify(input.metadata || {}) }]);
    return { body, fields };
}

class GoogleBackend {
    /**
     * @param {Object} opts
     * @param {Function} opts.request - (url, method, payload, options) => response
     * @param {Function} [opts.fetchRaw] - (url, init) => Response, for photo downloads
     */
    constructor(opts) {
        this.request = opts.request;
        this.fetchRaw = opts.fetchRaw;
        this.calendarZones = new Map();
        // push (lib/pim/push.js): a watch channel per calendar; the People API has no notifications
        this.pushFeatures = ['calendar'];
        this.pushPath = NOTIFICATION_PATHS.google;
    }

    // `limit` counts the pages of an event listing, see lib/pim/listing-limit.js; other listings give none
    async listAll(url, query, key, limit) {
        const items = [];
        let pageToken;
        let last;
        do {
            last = await this.request(url, 'get', Object.assign({}, query, pageToken ? { pageToken } : {}));
            const entries = last[key] || [];
            if (limit) {
                limit(entries.length, JSON.stringify(entries).length);
            }
            items.push(...entries);
            pageToken = last.nextPageToken;
        } while (pageToken);
        return { items, last };
    }

    // -- calendars

    normalizeCalendar(item) {
        if (item.timeZone) {
            this.calendarZones.set(item.id, item.timeZone);
        }
        const writable = ['owner', 'writer'].includes(item.accessRole);
        return {
            id: item.id,
            name: item.summaryOverride || item.summary || item.id,
            description: item.description || null,
            color: item.backgroundColor || null,
            timeZone: item.timeZone || null,
            primary: !!item.primary,
            readOnly: item.accessRole ? !writable : false,
            owner: null,
            components: ['event'],
            capabilities: {
                rename: item.accessRole === 'owner' || !item.accessRole,
                delete: !item.primary && (item.accessRole === 'owner' || !item.accessRole),
                update: ['name', 'description', 'timeZone']
            }
        };
    }

    async listCalendars() {
        const { items } = await this.listAll(`${CALENDAR_API}/users/me/calendarList`, { maxResults: 250 }, 'items');
        return items.map(item => this.normalizeCalendar(item));
    }

    async getCalendar(id) {
        try {
            return this.normalizeCalendar(await this.request(`${CALENDAR_API}/users/me/calendarList/${enc(id)}`, 'get'));
        } catch (err) {
            throw notFound(err, 'CalendarNotFound', 'Calendar');
        }
    }

    async createCalendar(input) {
        const item = await this.request(
            `${CALENDAR_API}/calendars`,
            'post',
            Object.assign(
                { summary: input.name },
                input.description ? { description: input.description } : {},
                input.timeZone ? { timeZone: input.timeZone } : {}
            )
        );
        return this.getCalendar(item.id);
    }

    async updateCalendar(id, input) {
        const body = {};
        if ('name' in input) {
            body.summary = input.name;
        }
        if ('description' in input) {
            body.description = input.description || '';
        }
        if ('timeZone' in input) {
            body.timeZone = input.timeZone;
        }
        await this.request(`${CALENDAR_API}/calendars/${enc(id)}`, 'patch', body).catch(err => {
            throw notFound(err, 'CalendarNotFound', 'Calendar');
        });
        return this.getCalendar(id);
    }

    async deleteCalendar(id) {
        await this.request(`${CALENDAR_API}/calendars/${enc(id)}`, 'delete', null, { returnText: true }).catch(err => {
            throw notFound(err, 'CalendarNotFound', 'Calendar');
        });
        return { deleted: true };
    }

    async zoneOf(calendar) {
        if (!this.calendarZones.has(calendar)) {
            await this.getCalendar(calendar).catch(() => null);
        }
        return this.calendarZones.get(calendar);
    }

    // -- events

    async listEvents(calendar, { start, end, expand = true }, limit) {
        const timeZone = await this.zoneOf(calendar);
        const { items } = await this.listAll(
            `${CALENDAR_API}/calendars/${enc(calendar)}/events`,
            Object.assign({ timeMin: start, timeMax: end, singleEvents: expand, maxResults: 250 }, expand ? { orderBy: 'startTime' } : {}),
            'items',
            limit
        ).catch(err => {
            throw notFound(err, 'CalendarNotFound', 'Calendar');
        });
        return items.map(item => normalizeEvent(item, calendar, { expanded: expand, timeZone }));
    }

    async getEvent(calendar, id) {
        try {
            const item = await this.request(`${CALENDAR_API}/calendars/${enc(calendar)}/events/${enc(id)}`, 'get');
            return normalizeEvent(item, calendar, { expanded: true, timeZone: await this.zoneOf(calendar) });
        } catch (err) {
            throw notFound(err, 'EventNotFound', 'Event');
        }
    }

    async createEvent(calendar, input, { notify, idempotencyKey } = {}) {
        const body = toGoogleEvent(input);
        if (idempotencyKey) {
            body.id = eventIdFor(idempotencyKey);
        }
        const query = `?sendUpdates=${NOTIFY_MAP[notify] || 'all'}&conferenceDataVersion=1`;
        let item;
        try {
            item = await this.request(`${CALENDAR_API}/calendars/${enc(calendar)}/events${query}`, 'post', body);
        } catch (err) {
            // the same idempotency key again: the event already exists, return it
            if (statusOf(err) === 409 && body.id) {
                return this.getEvent(calendar, body.id);
            }
            throw notFound(err, 'CalendarNotFound', 'Calendar');
        }
        return normalizeEvent(item, calendar, { expanded: true, timeZone: await this.zoneOf(calendar) });
    }

    async resolveTarget(calendar, id, scope) {
        if (scope !== 'series') {
            return id;
        }
        const event = await this.getEvent(calendar, id);
        return event.seriesId || id;
    }

    async updateEvent(calendar, id, input, { scope, notify } = {}) {
        const target = await this.resolveTarget(calendar, id, scope);
        const item = await this.request(
            `${CALENDAR_API}/calendars/${enc(calendar)}/events/${enc(target)}?sendUpdates=${NOTIFY_MAP[notify] || 'all'}&conferenceDataVersion=1`,
            'patch',
            toGoogleEvent(input)
        ).catch(err => {
            throw notFound(err, 'EventNotFound', 'Event');
        });
        return normalizeEvent(item, calendar, { expanded: true, timeZone: await this.zoneOf(calendar) });
    }

    async deleteEvent(calendar, id, { scope, notify } = {}) {
        const target = await this.resolveTarget(calendar, id, scope);
        await this.request(`${CALENDAR_API}/calendars/${enc(calendar)}/events/${enc(target)}?sendUpdates=${NOTIFY_MAP[notify] || 'all'}`, 'delete', null, {
            returnText: true
        }).catch(err => {
            throw notFound(err, 'EventNotFound', 'Event');
        });
        return { deleted: true, id: target };
    }

    async respondToEvent(calendar, id, { status, comment, notify }) {
        const item = await this.request(`${CALENDAR_API}/calendars/${enc(calendar)}/events/${enc(id)}`, 'get').catch(err => {
            throw notFound(err, 'EventNotFound', 'Event');
        });
        const attendees = item.attendees || [];
        const self = attendees.find(attendee => attendee.self);
        if (!self) {
            throw statusError('The account is not an attendee of this event', 'NotAnAttendee', 400);
        }
        self.responseStatus = RESPONSE_TO_GOOGLE[status];
        if (comment) {
            self.comment = comment;
        }
        const updated = await this.request(`${CALENDAR_API}/calendars/${enc(calendar)}/events/${enc(id)}?sendUpdates=${NOTIFY_MAP[notify] || 'all'}`, 'patch', {
            attendees
        });
        return normalizeEvent(updated, calendar, { expanded: true, timeZone: await this.zoneOf(calendar) });
    }

    /**
     * The event with an iCalendar UID in the primary calendar, for answering an invitation that
     * arrived by email through the calendar
     */
    async findEventByUid(uid) {
        const result = await this.request(`${CALENDAR_API}/calendars/primary/events`, 'get', { iCalUID: uid, maxResults: 1 });
        const item = (result.items || [])[0];
        return item ? { calendar: 'primary', id: item.id } : null;
    }

    async getEventICalendar(calendar, id) {
        return eventToICalendar(await this.getEvent(calendar, id));
    }

    async freeBusy({ start, end, addresses }) {
        const result = await this.request(`${CALENDAR_API}/freeBusy`, 'post', { timeMin: start, timeMax: end, items: addresses.map(id => ({ id })) });
        return addresses.map(address => {
            const entry = (result.calendars || {})[address] || {};
            return {
                address,
                error: entry.errors && entry.errors.length ? entry.errors[0].reason : undefined,
                busy: (entry.busy || []).map(slot => ({ start: new Date(slot.start).toISOString(), end: new Date(slot.end).toISOString(), status: 'busy' }))
            };
        });
    }

    async listEventAttachments(calendar, id) {
        const item = await this.request(`${CALENDAR_API}/calendars/${enc(calendar)}/events/${enc(id)}`, 'get').catch(err => {
            throw notFound(err, 'EventNotFound', 'Event');
        });
        return (item.attachments || []).map(entry => ({
            id: entry.fileId || entry.fileUrl,
            filename: entry.title,
            contentType: entry.mimeType,
            url: entry.fileUrl,
            inline: false
        }));
    }

    async getEventAttachment(calendar, id, attachment) {
        const entry = (await this.listEventAttachments(calendar, id)).find(item => item.id === attachment);
        if (!entry) {
            throw statusError('Attachment was not found', 'AttachmentNotFound', 404);
        }
        // a Google event attachment is a Drive link, not a file the event holds
        return { filename: entry.filename, contentType: entry.contentType, url: entry.url };
    }

    async addEventAttachment() {
        throw statusError('Google Calendar events only link Drive files; adding an attachment is not supported for this account', 'UnsupportedOperation', 400);
    }

    async deleteEventAttachment() {
        throw statusError(
            'Google Calendar events only link Drive files; removing an attachment is not supported for this account',
            'UnsupportedOperation',
            400
        );
    }

    // -- push (lib/pim/push.js)

    async startPush(feature, collection, { address, secret }) {
        const res = await this.request(`${CALENDAR_API}/calendars/${enc(collection)}/events/watch`, 'post', {
            id: crypto.randomUUID(),
            type: 'web_hook',
            address,
            token: secret,
            params: { ttl: String(GOOGLE_PUSH_LIFETIME / 1000) }
        });
        return { id: res.id, resourceId: res.resourceId, expires: new Date(Number(res.expiration) || Date.now() + GOOGLE_PUSH_LIFETIME).toISOString() };
    }

    async stopPush(sub) {
        await ignoreNotFound(this.request(`${CALENDAR_API}/channels/stop`, 'post', { id: sub.id, resourceId: sub.resourceId }, { returnText: true }));
    }

    async calendarChanges(calendar, { cursor, start }) {
        const timeZone = await this.zoneOf(calendar);
        const query = cursor
            ? { syncToken: cursor, showDeleted: true, maxResults: 250 }
            : { timeMin: start, showDeleted: true, singleEvents: false, maxResults: 250 };
        let result;
        try {
            result = await this.listAll(`${CALENDAR_API}/calendars/${enc(calendar)}/events`, query, 'items');
        } catch (err) {
            if (cursor && statusOf(err) === 410) {
                return { changes: [], removed: [], cursor: null, reset: true };
            }
            throw err;
        }
        const changes = [];
        const removed = [];
        for (const item of result.items) {
            if (item.status === 'cancelled' && !item.recurringEventId) {
                removed.push(item.id);
            } else {
                changes.push(normalizeEvent(item, calendar, { expanded: false, timeZone }));
            }
        }
        return { changes, removed, cursor: result.last.nextSyncToken || null, reset: false };
    }

    // -- address books (contact groups) and contacts

    normalizeGroup(item) {
        const id = shortId(item.resourceName);
        return {
            id,
            name: id === 'myContacts' ? 'My contacts' : item.formattedName || item.name,
            kind: 'group',
            primary: id === 'myContacts',
            readOnly: item.groupType === 'SYSTEM_CONTACT_GROUP' && id !== 'myContacts'
        };
    }

    async listAddressBooks() {
        const { items } = await this.listAll(`${PEOPLE_API}/contactGroups`, { pageSize: 1000 }, 'contactGroups');
        const books = items
            .filter(item => item.groupType === 'USER_CONTACT_GROUP' || shortId(item.resourceName) === 'myContacts')
            .map(item => this.normalizeGroup(item));
        if (!books.some(book => book.id === 'myContacts')) {
            books.unshift({ id: 'myContacts', name: 'My contacts', kind: 'group', primary: true, readOnly: false });
        }
        return books;
    }

    async getAddressBook(id) {
        try {
            return this.normalizeGroup(await this.request(`${PEOPLE_API}/contactGroups/${enc(id)}`, 'get'));
        } catch (err) {
            throw notFound(err, 'AddressBookNotFound', 'Address book');
        }
    }

    async createAddressBook(input) {
        return this.normalizeGroup(await this.request(`${PEOPLE_API}/contactGroups`, 'post', { contactGroup: { name: input.name } }));
    }

    async updateAddressBook(id, input) {
        const current = await this.request(`${PEOPLE_API}/contactGroups/${enc(id)}`, 'get').catch(err => {
            throw notFound(err, 'AddressBookNotFound', 'Address book');
        });
        return this.normalizeGroup(
            await this.request(`${PEOPLE_API}/contactGroups/${enc(id)}`, 'put', { contactGroup: { name: input.name, etag: current.etag } })
        );
    }

    async deleteAddressBook(id) {
        if (id === 'myContacts') {
            throw statusError('The main contact list can not be deleted', 'UnsupportedOperation', 400);
        }
        await this.request(`${PEOPLE_API}/contactGroups/${enc(id)}`, 'delete', null, { returnText: true }).catch(err => {
            throw notFound(err, 'AddressBookNotFound', 'Address book');
        });
        return { deleted: true };
    }

    async listContacts(addressBook) {
        if (addressBook === 'myContacts') {
            const { items } = await this.listAll(`${PEOPLE_API}/people/me/connections`, { personFields: PERSON_FIELDS, pageSize: 1000 }, 'connections');
            return items.map(item => normalizeContact(item, addressBook));
        }
        const group = await this.request(`${PEOPLE_API}/contactGroups/${enc(addressBook)}`, 'get', { maxMembers: 1000 }).catch(err => {
            throw notFound(err, 'AddressBookNotFound', 'Address book');
        });
        const members = group.memberResourceNames || [];
        const contacts = [];
        for (let i = 0; i < members.length; i += 200) {
            const batch = await this.request(
                `${PEOPLE_API}/people:batchGet?${members
                    .slice(i, i + 200)
                    .map(name => `resourceNames=${enc(name)}`)
                    .join('&')}`,
                'get',
                { personFields: PERSON_FIELDS }
            );
            contacts.push(...(batch.responses || []).filter(entry => entry.person).map(entry => normalizeContact(entry.person, addressBook)));
        }
        return contacts;
    }

    async getContact(addressBook, id) {
        try {
            return normalizeContact(await this.request(`${PEOPLE_API}/people/${enc(id)}`, 'get', { personFields: PERSON_FIELDS }), addressBook);
        } catch (err) {
            throw notFound(err, 'ContactNotFound', 'Contact');
        }
    }

    async createContact(addressBook, input) {
        const { body } = toGooglePerson(input);
        const groups = new Set([addressBook, ...(input.groups || [])].filter(id => id && id !== 'myContacts'));
        body.memberships = [{ contactGroupMembership: { contactGroupResourceName: 'contactGroups/myContacts' } }].concat(
            [...groups].map(id => ({ contactGroupMembership: { contactGroupResourceName: `contactGroups/${id}` } }))
        );
        const item = await this.request(`${PEOPLE_API}/people:createContact?personFields=${PERSON_FIELDS}`, 'post', body);
        return normalizeContact(item, addressBook);
    }

    async updateContact(addressBook, id, input) {
        const current = await this.request(`${PEOPLE_API}/people/${enc(id)}`, 'get', { personFields: PERSON_FIELDS }).catch(err => {
            throw notFound(err, 'ContactNotFound', 'Contact');
        });
        const { body, fields } = toGooglePerson(input);
        if ('groups' in input) {
            body.memberships = ['myContacts', ...(input.groups || [])].map(group => ({
                contactGroupMembership: { contactGroupResourceName: `contactGroups/${group}` }
            }));
            fields.push('memberships');
        }
        body.etag = current.etag;
        const item = await this.request(
            `${PEOPLE_API}/people/${enc(id)}:updateContact?updatePersonFields=${fields.join(',')}&personFields=${PERSON_FIELDS}`,
            'patch',
            body
        );
        return normalizeContact(item, addressBook);
    }

    async deleteContact(addressBook, id) {
        await this.request(`${PEOPLE_API}/people/${enc(id)}:deleteContact`, 'delete', null, { returnText: true }).catch(err => {
            throw notFound(err, 'ContactNotFound', 'Contact');
        });
        return { deleted: true };
    }

    async getContactVCard(addressBook, id) {
        return contactToVCard(await this.getContact(addressBook, id));
    }

    async searchContacts(query) {
        const result = await this.request(`${PEOPLE_API}/people:searchContacts`, 'get', { query, readMask: PERSON_FIELDS, pageSize: 30 });
        return (result.results || []).map(entry => normalizeContact(entry.person));
    }

    async getContactPhoto(addressBook, id) {
        const item = await this.request(`${PEOPLE_API}/people/${enc(id)}`, 'get', { personFields: 'photos' }).catch(err => {
            throw notFound(err, 'ContactNotFound', 'Contact');
        });
        const photo = (item.photos || []).find(entry => !entry.default);
        if (!photo) {
            throw statusError('Photo was not found', 'PhotoNotFound', 404);
        }
        const res = await this.fetchRaw(photo.url);
        if (!res.ok) {
            throw statusError(`Photo download failed with status ${res.status}`, 'PhotoUnavailable', 502);
        }
        return { contentType: res.headers.get('content-type') || 'image/jpeg', content: Buffer.from(await res.arrayBuffer()) };
    }

    async setContactPhoto(addressBook, id, { content }) {
        await this.request(`${PEOPLE_API}/people/${enc(id)}:updateContactPhoto`, 'patch', { photoBytes: content.toString('base64') }).catch(err => {
            throw notFound(err, 'ContactNotFound', 'Contact');
        });
        return { updated: true };
    }

    async deleteContactPhoto(addressBook, id) {
        await this.request(`${PEOPLE_API}/people/${enc(id)}:deleteContactPhoto`, 'delete', null, { returnText: true }).catch(err => {
            throw notFound(err, 'ContactNotFound', 'Contact');
        });
        return { deleted: true };
    }

    async contactChanges(addressBook, { cursor }) {
        if (addressBook !== 'myContacts') {
            // group membership has no change feed of its own; a group is synced by listing it
            const contacts = await this.listContacts(addressBook);
            return { changes: contacts, removed: null, cursor: null, reset: false, full: true };
        }
        const query = Object.assign({ personFields: PERSON_FIELDS, pageSize: 1000, requestSyncToken: true }, cursor ? { syncToken: cursor } : {});
        let result;
        try {
            result = await this.listAll(`${PEOPLE_API}/people/me/connections`, query, 'connections');
        } catch (err) {
            const reason = err && err.oauthRequest && err.oauthRequest.response && err.oauthRequest.response.error && err.oauthRequest.response.error.status;
            if (cursor && (statusOf(err) === 410 || reason === 'FAILED_PRECONDITION')) {
                return { changes: [], removed: [], cursor: null, reset: true };
            }
            throw err;
        }
        const changes = [];
        const removed = [];
        for (const item of result.items) {
            if (item.metadata && item.metadata.deleted) {
                removed.push(shortId(item.resourceName));
            } else {
                changes.push(normalizeContact(item, addressBook));
            }
        }
        return { changes, removed, cursor: result.last.nextSyncToken || null, reset: false };
    }
}

Object.assign(GoogleBackend.prototype, googleTaskMethods);

module.exports = { GoogleBackend, normalizeEvent, toGoogleEvent, normalizeContact, toGooglePerson, eventIdFor };
