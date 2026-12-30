'use strict';

// Calendars and contacts of a Microsoft 365 / Outlook.com mailbox through Microsoft Graph.
//
// Runs inside the IMAP worker on the account's own client (lib/pim/service.js), so every request
// goes through the client's token handling, per-account network route and retry layer:
// `request(path, method, payload, options)` is OutlookClient.request() or, for an account read
// over IMAP, the same call against a Graph token of its own.
//
// Times are read in UTC (Prefer: outlook.timezone) and reported with the event's own zone, mapped
// from its Windows name. Recurrence is converted to and from RRULE (./../recurrence-graph.js).
// Caller metadata is one JSON string extended property on the item.

const { statusError } = require('../../utils/status-error');
const { statusOf, readJsonObject, ignoreNotFound, notFoundError: notFound } = require('./common');
const { NOTIFICATION_PATHS } = require('../push');
const { GRAPH_PIM_EXPIRATION_TIME } = require('../../consts');
const { graphToRrule, rruleToGraph } = require('../recurrence-graph');
const { toIanaZone, toLocalDateTime, addDays } = require('../time');
const { eventToICalendar } = require('../ical');
const { contactToVCard } = require('../vcard');

// A named property in the PS_PUBLIC_STRINGS set
const METADATA_PROPERTY = 'String {00020329-0000-0000-C000-000000000046} Name EmailEngineMetadata';
const EXPAND_METADATA = `singleValueExtendedProperties($filter=id eq '${METADATA_PROPERTY}')`;

const PAGE_SIZE = 100;
// What Graph accepts as a small attachment; larger ones go through an upload session
const SMALL_ATTACHMENT = 3 * 1024 * 1024;

const TYPE_MAP = { singleInstance: 'single', seriesMaster: 'series', occurrence: 'occurrence', exception: 'exception' };
const RESPONSE_MAP = {
    none: 'needs-action',
    notResponded: 'needs-action',
    accepted: 'accepted',
    tentativelyAccepted: 'tentative',
    declined: 'declined',
    organizer: 'accepted'
};
const ROLE_MAP = { required: 'required', optional: 'optional', resource: 'resource' };
const RSVP_ACTIONS = { accepted: 'accept', tentative: 'tentativelyAccept', declined: 'decline' };

const enc = encodeURIComponent;
const { graphTaskMethods } = require('./graph-tasks');

function readMetadata(item) {
    const prop = (item.singleValueExtendedProperties || []).find(entry => entry.id === METADATA_PROPERTY);
    return prop ? readJsonObject(prop.value) : undefined;
}

function metadataProperty(metadata) {
    return [{ id: METADATA_PROPERTY, value: JSON.stringify(metadata || {}) }];
}

function utc(value) {
    if (!value) {
        return null;
    }
    // Graph writes UTC as a wall time with seven fraction digits and no offset
    return new Date(/(Z|[+-]\d{2}:\d{2})$/.test(value) ? value : `${value}Z`).toISOString();
}

function readBoundary(boundary, zone, allDay) {
    if (!boundary || !boundary.dateTime) {
        return null;
    }
    const instant = utc(boundary.dateTime);
    if (allDay) {
        // An all-day event is stored as midnight in its own zone; read in UTC that can be the
        // evening before, so the date is taken in the event's zone
        return { date: toLocalDateTime(instant, zone || 'Etc/UTC').slice(0, 10) };
    }
    return { dateTime: instant, timeZone: zone || 'Etc/UTC' };
}

function address(entry) {
    const email = entry && entry.emailAddress;
    if (!email || !email.address) {
        return null;
    }
    return email.name && email.name !== email.address ? { name: email.name, address: email.address.toLowerCase() } : { address: email.address.toLowerCase() };
}

/**
 * A Graph event in the normalized shape
 * @param {Object} item
 * @param {string} calendar - the calendar id it was read from
 * @returns {Object}
 */
function normalizeEvent(item, calendar) {
    const zone = toIanaZone(item.originalStartTimeZone) || toIanaZone(item.start && item.start.timeZone);
    const allDay = !!item.isAllDay;
    const event = {
        id: item.id,
        calendar: calendar || null,
        uid: item.iCalUId || null,
        type: TYPE_MAP[item.type] || 'single',
        seriesId: item.seriesMasterId || null,
        recurrenceId: item.originalStart ? { dateTime: utc(item.originalStart), timeZone: zone || 'Etc/UTC' } : null,
        status: item.isCancelled ? 'cancelled' : 'confirmed',
        title: item.subject || null,
        description: item.body && item.body.content ? item.body.content : null,
        location: (item.location && item.location.displayName) || null,
        start: readBoundary(item.start, zone, allDay),
        end: readBoundary(item.end, zone, allDay),
        allDay,
        organizer: address(item.organizer),
        attendees: (item.attendees || [])
            .map(entry => {
                const person = address(entry);
                return (
                    person &&
                    Object.assign(person, {
                        role: ROLE_MAP[entry.type] || 'required',
                        status: RESPONSE_MAP[entry.status && entry.status.response] || 'needs-action'
                    })
                );
            })
            .filter(Boolean),
        self: {
            organizer: !!item.isOrganizer,
            status: RESPONSE_MAP[item.responseStatus && item.responseStatus.response] || 'needs-action'
        },
        busy: !['free', 'workingElsewhere'].includes(item.showAs),
        visibility: ['private', 'confidential', 'personal'].includes(item.sensitivity) ? 'private' : 'default',
        reminders: item.isReminderOn ? [{ minutesBefore: item.reminderMinutesBeforeStart || 0 }] : [],
        conference:
            item.onlineMeeting && item.onlineMeeting.joinUrl ? { provider: item.onlineMeetingProvider || 'unknown', url: item.onlineMeeting.joinUrl } : null,
        created: item.createdDateTime || null,
        updated: item.lastModifiedDateTime || null,
        etag: item.changeKey || null,
        providerData: { graph: { showAs: item.showAs, sensitivity: item.sensitivity, categories: item.categories || [], webLink: item.webLink } }
    };
    const rules = item.type === 'seriesMaster' ? graphToRrule(item.recurrence) : [];
    if (rules.length) {
        event.recurrence = rules;
    }
    const metadata = readMetadata(item);
    if (metadata) {
        event.metadata = metadata;
    }
    return event;
}

function writeBoundary(boundary, allDay) {
    if (boundary.date) {
        return { dateTime: `${boundary.date}T00:00:00`, timeZone: 'UTC' };
    }
    const zone = boundary.timeZone || 'Etc/UTC';
    return { dateTime: toLocalDateTime(boundary.dateTime, zone), timeZone: allDay ? 'UTC' : zone };
}

/**
 * A normalized event input as a Graph event body. Only the fields present are written, so the
 * same function serves create and partial update
 * @param {Object} input
 * @param {Object} [opts] - { current } the stored event, for an update
 * @returns {Object}
 */
function toGraphEvent(input, opts = {}) {
    const body = {};
    if ('title' in input) {
        body.subject = input.title || '';
    }
    if ('description' in input) {
        body.body = { contentType: 'text', content: input.description || '' };
    }
    if ('location' in input) {
        body.location = { displayName: input.location || '' };
    }
    const allDay = 'allDay' in input ? !!input.allDay : !!(input.start && input.start.date);
    if (input.start) {
        body.start = writeBoundary(input.start, allDay);
        body.isAllDay = allDay;
    }
    if (input.end) {
        body.end = writeBoundary(input.end, allDay);
    } else if (input.start && input.start.date) {
        body.end = writeBoundary({ date: addDays(input.start.date, 1) }, true);
    }
    if ('recurrence' in input) {
        const start = input.start || (opts.current && opts.current.start);
        const zone = (start && start.timeZone) || 'UTC';
        body.recurrence = input.recurrence && input.recurrence.length ? rruleToGraph(input.recurrence, start || {}, zone) : null;
    }
    if ('attendees' in input) {
        body.attendees = (input.attendees || []).map(attendee => ({
            emailAddress: Object.assign({ address: attendee.address }, attendee.name ? { name: attendee.name } : {}),
            type: attendee.role === 'optional' ? 'optional' : attendee.role === 'resource' ? 'resource' : 'required'
        }));
    }
    if ('busy' in input) {
        body.showAs = input.busy === false ? 'free' : 'busy';
    }
    if ('visibility' in input) {
        body.sensitivity = input.visibility === 'private' ? 'private' : 'normal';
    }
    if ('reminders' in input) {
        const first = (input.reminders || [])[0];
        body.isReminderOn = !!first;
        if (first) {
            body.reminderMinutesBeforeStart = first.minutesBefore || 0;
        }
    }
    if (input.conference && input.conference.create) {
        body.isOnlineMeeting = true;
        body.onlineMeetingProvider = 'teamsForBusiness';
    }
    if ('metadata' in input) {
        body.singleValueExtendedProperties = metadataProperty(input.metadata);
    }
    return body;
}

const ADDRESS_FIELDS = { home: 'homeAddress', work: 'businessAddress', other: 'otherAddress' };

function readAddress(value, type) {
    if (!value || !Object.values(value).some(Boolean)) {
        return null;
    }
    return Object.fromEntries(
        Object.entries({
            type,
            street: value.street,
            locality: value.city,
            region: value.state,
            postalCode: value.postalCode,
            country: value.countryOrRegion
        }).filter(([, entry]) => entry)
    );
}

/**
 * A Graph contact in the normalized shape
 * @param {Object} item
 * @returns {Object}
 */
function normalizeContact(item) {
    const contact = {
        id: item.id,
        addressBook: item.parentFolderId || null,
        uid: item.id,
        name: Object.fromEntries(
            Object.entries({
                prefix: item.title,
                given: item.givenName,
                middle: item.middleName,
                family: item.surname,
                suffix: item.generation,
                full: item.displayName
            }).filter(([, value]) => value)
        ),
        emails: (item.emailAddresses || []).filter(entry => entry.address).map(entry => ({ address: entry.address })),
        phones: [
            ...(item.businessPhones || []).map(number => ({ type: 'work', number })),
            ...(item.homePhones || []).map(number => ({ type: 'home', number })),
            ...(item.mobilePhone ? [{ type: 'cell', number: item.mobilePhone }] : [])
        ],
        addresses: Object.entries(ADDRESS_FIELDS)
            .map(([type, field]) => readAddress(item[field], type))
            .filter(Boolean),
        urls: item.businessHomePage ? [{ type: 'work', url: item.businessHomePage }] : [],
        groups: item.categories || [],
        created: item.createdDateTime || null,
        updated: item.lastModifiedDateTime || null,
        etag: item.changeKey || null
    };
    if (item.nickName) {
        contact.nickname = item.nickName;
    }
    const organization = Object.fromEntries(
        Object.entries({ name: item.companyName, department: item.department, title: item.jobTitle }).filter(([, value]) => value)
    );
    if (Object.keys(organization).length) {
        contact.organization = organization;
    }
    if (item.birthday) {
        contact.birthday = String(item.birthday).slice(0, 10);
    }
    if (item.personalNotes) {
        contact.notes = item.personalNotes;
    }
    const metadata = readMetadata(item);
    if (metadata) {
        contact.metadata = metadata;
    }
    return contact;
}

function writeAddress(entry) {
    return {
        street: entry.street || '',
        city: entry.locality || '',
        state: entry.region || '',
        postalCode: entry.postalCode || '',
        countryOrRegion: entry.country || ''
    };
}

/**
 * A normalized contact input as a Graph contact body. Graph has fixed slots: phones go to work,
 * home and mobile by their type, one address per type
 * @param {Object} input
 * @returns {Object}
 */
function toGraphContact(input) {
    const body = {};
    if ('name' in input) {
        const name = input.name || {};
        Object.assign(body, {
            title: name.prefix || null,
            givenName: name.given || null,
            middleName: name.middle || null,
            surname: name.family || null,
            generation: name.suffix || null
        });
        if (name.full) {
            body.displayName = name.full;
        }
    }
    if ('nickname' in input) {
        body.nickName = input.nickname || null;
    }
    if ('emails' in input) {
        body.emailAddresses = (input.emails || []).slice(0, 3).map(entry => ({ address: entry.address, name: entry.address }));
    }
    if ('phones' in input) {
        const phones = input.phones || [];
        body.businessPhones = phones.filter(phone => phone.type === 'work').map(phone => phone.number);
        body.homePhones = phones.filter(phone => phone.type === 'home').map(phone => phone.number);
        const mobile = phones.find(phone => ['cell', 'mobile'].includes(phone.type)) || phones.find(phone => !['work', 'home'].includes(phone.type));
        body.mobilePhone = mobile ? mobile.number : null;
    }
    if ('addresses' in input) {
        for (const [type, field] of Object.entries(ADDRESS_FIELDS)) {
            const entry = (input.addresses || []).find(item => (item.type || 'other') === type);
            body[field] = entry ? writeAddress(entry) : {};
        }
    }
    if ('urls' in input) {
        body.businessHomePage = ((input.urls || [])[0] || {}).url || null;
    }
    if ('organization' in input) {
        const organization = input.organization || {};
        Object.assign(body, { companyName: organization.name || null, department: organization.department || null, jobTitle: organization.title || null });
    }
    if ('birthday' in input) {
        body.birthday = input.birthday && /^\d{4}-/.test(input.birthday) ? `${input.birthday}T00:00:00Z` : null;
    }
    if ('notes' in input) {
        body.personalNotes = input.notes || null;
    }
    if ('groups' in input) {
        body.categories = input.groups || [];
    }
    if ('metadata' in input) {
        body.singleValueExtendedProperties = metadataProperty(input.metadata);
    }
    return body;
}

class GraphBackend {
    /**
     * @param {Object} opts
     * @param {Function} opts.request - (path, method, payload, options) => response
     * @param {Function} [opts.fetchRaw] - (url, init) => Response, for upload sessions
     * @param {string} [opts.userPath] - 'me' or 'users/<id>'
     */
    constructor(opts) {
        this.requestFn = opts.request;
        this.fetchRaw = opts.fetchRaw;
        this.userPath = opts.userPath || 'me';
        // a calendarView delta cursor only covers the window it was started with
        this.windowBoundCursor = true;
        // push (lib/pim/push.js): a change subscription per calendar and contact folder
        this.pushFeatures = ['calendar', 'contacts'];
        this.pushPath = NOTIFICATION_PATHS.graph;
    }

    request(path, method, payload, options = {}) {
        const headers = options.headers || {};
        const prefer = ['outlook.timezone="UTC"', 'outlook.body-content-type="text"'].concat(headers.Prefer ? [headers.Prefer] : []);
        options.headers = Object.assign({}, headers, { Prefer: prefer.join(', ') });
        return this.requestFn(path.startsWith('https:') ? path : `/${this.userPath}${path}`, method, payload, options);
    }

    // `limit` counts the pages of an event listing, see lib/pim/listing-limit.js; other listings give none
    async listAll(path, query, limit) {
        const items = [];
        let next = path;
        let params = query;
        while (next) {
            const page = await this.request(next, 'get', params);
            const entries = page.value || [];
            if (limit) {
                limit(entries.length, JSON.stringify(entries).length);
            }
            items.push(...entries);
            next = page['@odata.nextLink'] || null;
            params = undefined;
        }
        return items;
    }

    // -- calendars

    normalizeCalendar(item) {
        return {
            id: item.id,
            name: item.name,
            description: null,
            color: item.hexColor || null,
            timeZone: null,
            primary: !!item.isDefaultCalendar,
            readOnly: item.canEdit === false,
            owner: item.owner && item.owner.address ? { name: item.owner.name, address: item.owner.address.toLowerCase() } : null,
            components: ['event'],
            capabilities: { rename: item.canEdit !== false, delete: !item.isDefaultCalendar && item.canEdit !== false, update: ['name'] }
        };
    }

    async listCalendars() {
        const items = await this.listAll('/calendars', { $top: PAGE_SIZE });
        return items.map(item => this.normalizeCalendar(item));
    }

    async getCalendar(id) {
        try {
            return this.normalizeCalendar(await this.request(`/calendars/${enc(id)}`, 'get'));
        } catch (err) {
            throw notFound(err, 'CalendarNotFound', 'Calendar');
        }
    }

    async createCalendar(input) {
        return this.normalizeCalendar(await this.request('/calendars', 'post', { name: input.name }));
    }

    async updateCalendar(id, input) {
        if (Object.keys(input).some(key => key !== 'name')) {
            throw statusError('Microsoft 365 only allows renaming a calendar', 'UnsupportedOperation', 400);
        }
        try {
            return this.normalizeCalendar(await this.request(`/calendars/${enc(id)}`, 'patch', { name: input.name }));
        } catch (err) {
            throw notFound(err, 'CalendarNotFound', 'Calendar');
        }
    }

    async deleteCalendar(id) {
        try {
            await this.request(`/calendars/${enc(id)}`, 'delete', Buffer.alloc(0), { returnText: true });
        } catch (err) {
            throw notFound(err, 'CalendarNotFound', 'Calendar');
        }
        return { deleted: true };
    }

    // -- events

    /**
     * Events of a calendar inside a window. expanded: occurrences, exceptions and single events
     * as they happen; not expanded: single events, series and exceptions
     */
    async listEvents(calendar, { start, end, expand = true }, limit) {
        const view = await this.listAll(
            `/calendars/${enc(calendar)}/calendarView`,
            {
                startDateTime: start,
                endDateTime: end,
                $top: PAGE_SIZE,
                $expand: EXPAND_METADATA
            },
            limit
        ).catch(err => {
            throw notFound(err, 'CalendarNotFound', 'Calendar');
        });
        const events = view.map(item => normalizeEvent(item, calendar));
        if (expand) {
            return events;
        }
        const masters = [...new Set(events.filter(event => event.seriesId).map(event => event.seriesId))];
        const series = await Promise.all(masters.map(id => this.getEvent(calendar, id)));
        return events.filter(event => event.type !== 'occurrence').concat(series);
    }

    async getEvent(calendar, id) {
        try {
            return normalizeEvent(await this.request(`/events/${enc(id)}`, 'get', { $expand: EXPAND_METADATA }), calendar);
        } catch (err) {
            throw notFound(err, 'EventNotFound', 'Event');
        }
    }

    assertNotify(input, notify) {
        // Graph sends invitations for every change to an event with attendees and offers no way
        // to stay silent, so a request asking for that is refused rather than ignored
        if (notify === 'none' && input.attendees && input.attendees.length) {
            throw statusError('Microsoft 365 always notifies attendees; notify=none is not supported for this account', 'NotifyNotSupported', 400);
        }
    }

    async createEvent(calendar, input, { notify, idempotencyKey } = {}) {
        this.assertNotify(input, notify);
        const body = toGraphEvent(input);
        if (idempotencyKey) {
            body.transactionId = String(idempotencyKey).slice(0, 255);
        }
        const item = await this.request(`/calendars/${enc(calendar)}/events`, 'post', body).catch(err => {
            throw notFound(err, 'CalendarNotFound', 'Calendar');
        });
        return this.getEvent(calendar, item.id);
    }

    async resolveTarget(calendar, id, scope) {
        if (scope !== 'series') {
            return id;
        }
        const event = await this.getEvent(calendar, id);
        return event.seriesId || id;
    }

    async updateEvent(calendar, id, input, { scope, notify } = {}) {
        const current = await this.getEvent(calendar, id);
        this.assertNotify({ attendees: input.attendees || current.attendees }, notify);
        const target = await this.resolveTarget(calendar, id, scope);
        await this.request(`/events/${enc(target)}`, 'patch', toGraphEvent(input, { current })).catch(err => {
            throw notFound(err, 'EventNotFound', 'Event');
        });
        return this.getEvent(calendar, target);
    }

    async deleteEvent(calendar, id, { scope, notify, comment } = {}) {
        const current = await this.getEvent(calendar, id);
        const target = await this.resolveTarget(calendar, id, scope);
        if (current.self.organizer && current.attendees.length) {
            this.assertNotify(current, notify);
            // the organizer's cancel tells the attendees; a plain delete would too, without the note
            await this.request(`/events/${enc(target)}/cancel`, 'post', { comment: comment || '' }, { returnText: true });
        } else {
            await this.request(`/events/${enc(target)}`, 'delete', Buffer.alloc(0), { returnText: true });
        }
        return { deleted: true, id: target };
    }

    async respondToEvent(calendar, id, { status, comment, notify }) {
        await this.request(
            `/events/${enc(id)}/${RSVP_ACTIONS[status]}`,
            'post',
            { comment: comment || '', sendResponse: notify !== 'none' },
            { returnText: true }
        ).catch(err => {
            throw notFound(err, 'EventNotFound', 'Event');
        });
        return this.getEvent(calendar, id);
    }

    /**
     * The event with an iCalendar UID in the account's calendars, for answering an invitation
     * that arrived by email through the calendar
     */
    async findEventByUid(uid) {
        const page = await this.request('/events', 'get', {
            $filter: `iCalUId eq '${String(uid).replace(/'/g, "''")}'`,
            $select: 'id',
            $expand: 'calendar($select=id)',
            $top: 1
        });
        const item = (page.value || [])[0];
        return item ? { calendar: item.calendar && item.calendar.id, id: item.id } : null;
    }

    async getEventICalendar(calendar, id) {
        return eventToICalendar(await this.getEvent(calendar, id));
    }

    async freeBusy({ start, end, addresses }) {
        const result = await this.request('/calendar/getSchedule', 'post', {
            schedules: addresses,
            startTime: { dateTime: start.replace(/Z$/, ''), timeZone: 'UTC' },
            endTime: { dateTime: end.replace(/Z$/, ''), timeZone: 'UTC' },
            availabilityViewInterval: 15
        });
        return (result.value || []).map(entry => ({
            address: entry.scheduleId,
            error: entry.error ? entry.error.message : undefined,
            busy: (entry.scheduleItems || [])
                .filter(item => item.status !== 'free')
                .map(item => ({ start: utc(item.start.dateTime), end: utc(item.end.dateTime), status: item.status === 'tentative' ? 'tentative' : 'busy' }))
        }));
    }

    async listEventAttachments(calendar, id) {
        const items = await this.listAll(`/events/${enc(id)}/attachments`, { $select: 'id,name,contentType,size,isInline' }).catch(err => {
            throw notFound(err, 'EventNotFound', 'Event');
        });
        return items.map(item => ({ id: item.id, filename: item.name, contentType: item.contentType, size: item.size, inline: !!item.isInline }));
    }

    async getEventAttachment(calendar, id, attachment) {
        const item = await this.request(`/events/${enc(id)}/attachments/${enc(attachment)}`, 'get').catch(err => {
            throw notFound(err, 'AttachmentNotFound', 'Attachment');
        });
        if (!item.contentBytes) {
            throw statusError('This attachment is a link or an item, not a file', 'UnsupportedAttachment', 400);
        }
        return { filename: item.name, contentType: item.contentType, content: Buffer.from(item.contentBytes, 'base64') };
    }

    async addEventAttachment(calendar, id, { filename, contentType, content }) {
        if (content.length <= SMALL_ATTACHMENT) {
            const item = await this.request(`/events/${enc(id)}/attachments`, 'post', {
                '@odata.type': '#microsoft.graph.fileAttachment',
                name: filename,
                contentType,
                contentBytes: content.toString('base64')
            });
            return { id: item.id };
        }
        // An upload session lives outside the Graph origin and takes no bearer token
        const session = await this.request(`/events/${enc(id)}/attachments/createUploadSession`, 'post', {
            AttachmentItem: { attachmentType: 'file', name: filename, size: content.length, contentType }
        });
        const chunk = 4 * 1024 * 1024;
        let response;
        for (let offset = 0; offset < content.length; offset += chunk) {
            const part = content.subarray(offset, Math.min(offset + chunk, content.length));
            response = await this.fetchRaw(session.uploadUrl, {
                method: 'PUT',
                headers: { 'Content-Length': String(part.length), 'Content-Range': `bytes ${offset}-${offset + part.length - 1}/${content.length}` },
                body: part
            });
            if (!response.ok) {
                throw statusError(`Attachment upload failed with status ${response.status}`, 'UploadFailed', 502);
            }
        }
        const location = response && response.headers.get('location');
        const match = location && /attachments\('([^']+)'\)/.exec(location);
        return { id: match ? match[1] : null };
    }

    async deleteEventAttachment(calendar, id, attachment) {
        await this.request(`/events/${enc(id)}/attachments/${enc(attachment)}`, 'delete', Buffer.alloc(0), { returnText: true }).catch(err => {
            throw notFound(err, 'AttachmentNotFound', 'Attachment');
        });
        return { deleted: true };
    }

    /**
     * Changes to a calendar since a cursor, for sync. Uses calendarView delta over the window,
     * which reports occurrences and exceptions but never a series itself (handled by the caller)
     * @returns {{changes: Object[], removed: string[], cursor: string, reset: boolean}}
     */
    /**
     * Follows a Graph delta to its end: the changed items, the removed ids and the delta link to
     * continue from. A cursor Graph no longer accepts resets the collection
     */
    async deltaChanges(first, params, cursor, normalize) {
        let next = cursor || first;
        let query = cursor ? undefined : params;
        const changes = [];
        const removed = [];
        let deltaLink = null;
        try {
            while (next) {
                const page = await this.request(next, 'get', query, { headers: { Prefer: `odata.maxpagesize=${PAGE_SIZE}` } });
                query = undefined;
                for (const item of page.value || []) {
                    if (item['@removed']) {
                        removed.push(item.id);
                    } else {
                        changes.push(normalize(item));
                    }
                }
                next = page['@odata.nextLink'] || null;
                deltaLink = page['@odata.deltaLink'] || deltaLink;
            }
        } catch (err) {
            if (cursor && [400, 410].includes(statusOf(err))) {
                return { changes: [], removed: [], cursor: null, reset: true };
            }
            throw err;
        }
        return { changes, removed, cursor: deltaLink, reset: false };
    }

    /**
     * Changes to a calendar since a cursor, for sync. Uses calendarView delta over the window,
     * which reports occurrences and exceptions but never a series itself (handled by the caller)
     */
    calendarChanges(calendar, { cursor, start, end }) {
        return this.deltaChanges(`/calendars/${enc(calendar)}/calendarView/delta`, { startDateTime: start, endDateTime: end }, cursor, item =>
            normalizeEvent(item, calendar)
        );
    }

    // -- address books and contacts

    normalizeFolder(item, primary) {
        return { id: item.id, name: item.displayName, kind: 'folder', primary: !!primary, readOnly: false };
    }

    async listAddressBooks() {
        const [root, folders] = await Promise.all([
            this.request('/contactFolders/contacts', 'get').catch(() => null),
            this.listAll('/contactFolders', { $top: PAGE_SIZE })
        ]);
        const books = folders.map(item => this.normalizeFolder(item, root && item.id === root.id));
        if (root && !books.some(book => book.id === root.id)) {
            books.unshift(this.normalizeFolder(root, true));
        }
        return books;
    }

    async getAddressBook(id) {
        try {
            const item = await this.request(`/contactFolders/${enc(id)}`, 'get');
            return this.normalizeFolder(item, item.displayName === 'Contacts' && !item.parentFolderId);
        } catch (err) {
            throw notFound(err, 'AddressBookNotFound', 'Address book');
        }
    }

    async createAddressBook(input) {
        return this.normalizeFolder(await this.request('/contactFolders', 'post', { displayName: input.name }));
    }

    async updateAddressBook(id, input) {
        try {
            return this.normalizeFolder(await this.request(`/contactFolders/${enc(id)}`, 'patch', { displayName: input.name }));
        } catch (err) {
            throw notFound(err, 'AddressBookNotFound', 'Address book');
        }
    }

    async deleteAddressBook(id) {
        await this.request(`/contactFolders/${enc(id)}`, 'delete', Buffer.alloc(0), { returnText: true }).catch(err => {
            throw notFound(err, 'AddressBookNotFound', 'Address book');
        });
        return { deleted: true };
    }

    async listContacts(addressBook) {
        const items = await this.listAll(`/contactFolders/${enc(addressBook)}/contacts`, { $top: PAGE_SIZE, $expand: EXPAND_METADATA }).catch(err => {
            throw notFound(err, 'AddressBookNotFound', 'Address book');
        });
        return items.map(normalizeContact);
    }

    async getContact(addressBook, id) {
        try {
            return normalizeContact(await this.request(`/contacts/${enc(id)}`, 'get', { $expand: EXPAND_METADATA }));
        } catch (err) {
            throw notFound(err, 'ContactNotFound', 'Contact');
        }
    }

    async createContact(addressBook, input) {
        const item = await this.request(`/contactFolders/${enc(addressBook)}/contacts`, 'post', toGraphContact(input)).catch(err => {
            throw notFound(err, 'AddressBookNotFound', 'Address book');
        });
        return this.getContact(addressBook, item.id);
    }

    async updateContact(addressBook, id, input) {
        await this.request(`/contacts/${enc(id)}`, 'patch', toGraphContact(input)).catch(err => {
            throw notFound(err, 'ContactNotFound', 'Contact');
        });
        return this.getContact(addressBook, id);
    }

    async deleteContact(addressBook, id) {
        await this.request(`/contacts/${enc(id)}`, 'delete', Buffer.alloc(0), { returnText: true }).catch(err => {
            throw notFound(err, 'ContactNotFound', 'Contact');
        });
        return { deleted: true };
    }

    async getContactVCard(addressBook, id) {
        return contactToVCard(await this.getContact(addressBook, id));
    }

    async searchContacts(query) {
        const items = await this.listAll('/contacts', {
            $top: PAGE_SIZE,
            $filter: `startswith(displayName,'${query.replace(/'/g, "''")}') or startswith(givenName,'${query.replace(/'/g, "''")}') or startswith(surname,'${query.replace(/'/g, "''")}')`
        });
        return items.map(normalizeContact);
    }

    async getContactPhoto(addressBook, id) {
        try {
            const content = await this.request(`/contacts/${enc(id)}/photo/$value`, 'get', null, { returnBuffer: true });
            return { contentType: 'image/jpeg', content };
        } catch (err) {
            throw notFound(err, 'PhotoNotFound', 'Photo');
        }
    }

    async setContactPhoto(addressBook, id, { contentType, content }) {
        await this.request(`/contacts/${enc(id)}/photo/$value`, 'put', content, { contentType, returnText: true }).catch(err => {
            throw notFound(err, 'ContactNotFound', 'Contact');
        });
        return { updated: true };
    }

    async deleteContactPhoto() {
        throw statusError('Microsoft 365 does not allow removing a contact photo; replace it instead', 'UnsupportedOperation', 400);
    }

    contactChanges(addressBook, { cursor }) {
        return this.deltaChanges(`/contactFolders/${enc(addressBook)}/contacts/delta`, undefined, cursor, normalizeContact);
    }

    // -- push (lib/pim/push.js)

    /**
     * The resource a change subscription watches for one collection. A subscription to /events or
     * /contacts would only cover the default calendar or contact folder
     */
    pushResource(feature, collection) {
        return feature === 'calendar'
            ? `/${this.userPath}/calendars/${enc(collection)}/events`
            : `/${this.userPath}/contactFolders/${enc(collection)}/contacts`;
    }

    async startPush(feature, collection, { address, secret }) {
        const res = await this.requestFn('/subscriptions', 'post', {
            changeType: 'created,updated,deleted',
            notificationUrl: address,
            lifecycleNotificationUrl: address,
            resource: this.pushResource(feature, collection),
            expirationDateTime: new Date(Date.now() + GRAPH_PIM_EXPIRATION_TIME).toISOString(),
            clientState: secret
        });
        return { id: res.id, expires: res.expirationDateTime };
    }

    async renewPush(sub) {
        const res = await this.requestFn(`/subscriptions/${enc(sub.id)}`, 'patch', {
            expirationDateTime: new Date(Date.now() + GRAPH_PIM_EXPIRATION_TIME).toISOString()
        });
        return { expires: res.expirationDateTime };
    }

    async stopPush(sub) {
        await ignoreNotFound(this.requestFn(`/subscriptions/${enc(sub.id)}`, 'delete', Buffer.alloc(0), { returnText: true }));
    }
}

Object.assign(GraphBackend.prototype, graphTaskMethods({ utc }));

module.exports = { GraphBackend, normalizeEvent, toGraphEvent, normalizeContact, toGraphContact, METADATA_PROPERTY };
