'use strict';

// Calendars and contacts of an IMAP account over CalDAV (RFC 4791) and CardDAV (RFC 6352).
//
// The servers come from the account's DAV settings or, when those name none, from discovery
// (discoverCandidates() of @postalsys/dav-client), which is remembered per account. The login is the DAV login of the
// account settings, or else the IMAP login. Every request goes through lib/pim/dav-fetch.js: the
// egress policy autodiscovery uses, each redirect vetted before it is taken, and the login sent only
// after a server's 401 challenge, to that origin and over https, since a discovered server is named
// by DNS records under the address domain's control.
//
// IDs: a calendar or address book is its collection path, an event or contact its resource path,
// base64url-encoded; an occurrence adds its original start (lib/pim/dav/events.js).

const crypto = require('crypto');
const { statusError } = require('../../utils/status-error');
const { REDIS_PREFIX } = require('../../consts');
const packageData = require('../../../package.json');
const { DavClient, DavError, textOf, escapeXml, isUnsafePath, NS_ATTRS, discoverCandidates } = require('@postalsys/dav-client');
const { davFetch } = require('../dav-fetch');
const { createBudget } = require('../../utils/deadline');
const { boundedICal } = require('../../utils/icalendar');
const { davTaskMethods } = require('./dav-tasks');
const Ev = require('../dav/events');
const { itipMessage, organizerMessage } = require('../dav/imip');
const { buildReply, replySubject, replyText } = require('../../calendar/invitation');
const { vcardToContact, contactToVCard, patchVCard } = require('../vcard');
const ical = require('ical.js');

// Discovery results are kept this long before they are looked up again
const DISCOVERY_TTL = 30 * 24 * 3600 * 1000;
// A discovery that found nothing is not tried again for this long: every RSVP and every meeting
// email of an IMAP account would otherwise ask DNS and probe hosts again
const DISCOVERY_FAILURE_TTL = 3600 * 1000;
// Files stored inline in an event when the server keeps no attachments of its own
const MAX_INLINE_ATTACHMENT = 1024 * 1024;

const encodeId = path => Buffer.from(path).toString('base64url');

function decodeId(id, what) {
    const path = Buffer.from(String(id), 'base64url').toString();
    // a path on the account's server only: never //host, a backslash or a control character
    if (!path.startsWith('/') || isUnsafePath(path)) {
        throw statusError(`${what} was not found`, `${what.replace(/\s/g, '')}NotFound`, 404);
    }
    return path;
}

function notFound(err, code, what) {
    if (err instanceof DavError && err.davStatus === 404) {
        return statusError(`${what} was not found`, code, 404);
    }
    return err;
}

// What a 401 from a DAV server usually means for a mail account: the provider wants an app password
function authFailure() {
    const err = statusError(
        'The CalDAV or CardDAV server refused the login. Many providers (iCloud, Fastmail, Yahoo, mailbox.org) need an app password for it, set in the account DAV settings',
        'DavAuthenticationFailed',
        403
    );
    err.needsConsent = true;
    return err;
}

const isCollectionOf = (props, kind) => props.resourcetype && typeof props.resourcetype === 'object' && kind in props.resourcetype;

class DavBackend {
    /**
     * @param {Object} opts - { accountData, redis, account, logger, mailer, fetch }
     */
    constructor(opts) {
        this.accountData = opts.accountData;
        this.redis = opts.redis;
        this.account = opts.account;
        this.logger = opts.logger;
        this.mailer = opts.mailer || null;
        // the login goes only where it is asked for, and in the clear only to a server configured here
        this.fetch =
            opts.fetch ||
            davFetch({ configuredUrls: [opts.accountData.dav && opts.accountData.dav.caldavUrl, opts.accountData.dav && opts.accountData.dav.carddavUrl] });
        this.services = new Map();
        this.collections = new Map();
        const dav = opts.accountData.dav || {};
        const imapAuth = (opts.accountData.imap && opts.accountData.imap.auth) || {};
        this.auth =
            dav.auth && dav.auth.user ? { user: dav.auth.user, pass: dav.auth.pass } : imapAuth.user ? { user: imapAuth.user, pass: imapAuth.pass } : null;
        this.userAgent = `${packageData.name}/${packageData.version} (+${packageData.homepage})`;
    }

    get discoveryKey() {
        return `${REDIS_PREFIX}iam:${this.account}:pim:dav`;
    }

    client(baseUrl) {
        return new DavClient({ baseUrl, fetch: this.fetch, auth: this.auth, userAgent: this.userAgent });
    }

    /**
     * The server, principal and home set of a service, from the account settings or discovery
     * @param {string} service - caldav or carddav
     */
    async service(service) {
        if (this.services.has(service)) {
            return this.services.get(service);
        }
        if (!this.auth) {
            throw statusError('The account has no login to use for CalDAV and CardDAV', 'DavNotConfigured', 400);
        }
        const configured = (this.accountData.dav || {})[service === 'caldav' ? 'caldavUrl' : 'carddavUrl'];
        // what a stored result was found for: the configured URL and the login
        const from = `${configured || ''} ${this.auth.user}`;
        const cached = await this.redis.hget(this.discoveryKey, service).catch(() => null);
        const entry = cached ? JSON.parse(cached) : null;
        if (entry && entry.from === from && entry.failed && Date.now() - entry.found < DISCOVERY_FAILURE_TTL) {
            throw statusError(entry.failed, entry.code, entry.code === 'DavAuthenticationFailed' ? 403 : 404);
        }
        if (entry && entry.from === from && !entry.failed && Date.now() - entry.found < DISCOVERY_TTL) {
            const resolved = Object.assign(entry, { client: this.client(entry.baseUrl) });
            this.services.set(service, resolved);
            return resolved;
        }
        const candidates = configured
            ? [configured]
            : await discoverCandidates({ email: this.accountData.email, imapHost: this.accountData.imap && this.accountData.imap.host, service });

        let refused = false;
        for (const candidate of candidates) {
            const client = this.client(candidate);
            try {
                const home = await client.discoverHome(service);
                const capabilities = await client.options(home.homeSet).catch(() => new Set());
                const entry = {
                    from,
                    found: Date.now(),
                    // where discovery settled, which later requests are held to
                    baseUrl: home.baseUrl,
                    homeSet: home.homeSet,
                    addresses: home.addresses,
                    serverSchedules: capabilities.has('calendar-auto-schedule'),
                    managedAttachments: capabilities.has('calendar-managed-attachments')
                };
                await this.remember(service, entry);
                const resolved = Object.assign(entry, { client });
                this.services.set(service, resolved);
                return resolved;
            } catch (err) {
                if (err.davStatus === 401) {
                    refused = true;
                }
                if (this.logger) {
                    this.logger.debug({ msg: 'DAV candidate did not answer', service, candidate, err });
                }
            }
        }
        const err = refused
            ? authFailure()
            : statusError(
                  `No ${service === 'caldav' ? 'CalDAV' : 'CardDAV'} server was found for the account. Set its URL in the account DAV settings`,
                  'DavNotFound',
                  404
              );
        await this.remember(service, { from, found: Date.now(), failed: err.message, code: err.code });
        throw err;
    }

    async remember(service, entry) {
        // a discovery that outlives the backend may belong to a deleted account
        if (!this.closed) {
            await this.redis.hset(this.discoveryKey, service, JSON.stringify(entry)).catch(() => false);
        }
    }

    close() {
        this.closed = true;
    }

    ownAddresses(svc) {
        const out = new Set();
        if (this.accountData.email) {
            out.add(this.accountData.email.toLowerCase());
        }
        for (const address of (svc && svc.addresses) || []) {
            if (/^mailto:/i.test(address)) {
                out.add(address.replace(/^mailto:/i, '').toLowerCase());
            }
        }
        return [...out];
    }

    // DAV errors as the API reports them
    async wrap(promise) {
        try {
            return await promise;
        } catch (err) {
            if (err instanceof DavError && err.davStatus === 401) {
                throw authFailure();
            }
            throw err;
        }
    }

    // -- what an id may name

    /**
     * The path of a collection id, which has to be one the account lists for the feature. The home
     * set is not enough: some servers keep calendars and address books in the same one
     * @param {string} kind - event, task or contact, or calendar for one of either component
     */
    async collectionPath(kind, id, what) {
        const path = decodeId(id, what);
        const key = path.replace(/\/$/, '');
        if (!this.collections.has(kind) || !this.collections.get(kind).has(key)) {
            const list =
                kind === 'contact'
                    ? await this.listAddressBooks()
                    : (await this.listCalendars()).filter(entry => kind === 'calendar' || entry.components.includes(kind));
            this.collections.set(kind, new Set(list.map(entry => decodeId(entry.id, what).replace(/\/$/, ''))));
        }
        if (!this.collections.get(kind).has(key)) {
            throw statusError(`${what} was not found`, `${what.replace(/\s(.)/g, (m, c) => c.toUpperCase())}NotFound`, 404);
        }
        return path;
    }

    /**
     * The path of an item id: a direct member of a collection of its kind
     */
    async itemPath(kind, id, what) {
        const path = decodeId(id, what);
        const split = path.lastIndexOf('/') + 1;
        const name = path.slice(split);
        // an encoded slash stays one segment here, but a server may decode it before it resolves the path
        if (!name || name.split(/%2f/i).some(part => part === '.' || part === '..') || name.includes('?')) {
            throw statusError(`${what} was not found`, `${what}NotFound`, 404);
        }
        await this.collectionPath(kind, encodeId(path.slice(0, split)), what);
        return path;
    }

    // -- calendars

    normalizeCalendar(entry) {
        const props = entry.props;
        const comps = []
            .concat((props['supported-calendar-component-set'] && props['supported-calendar-component-set'].comp) || [])
            .map(comp => String(comp['@name'] || '').toLowerCase());
        const components = comps.length ? comps.map(comp => (comp === 'vevent' ? 'event' : comp === 'vtodo' ? 'task' : comp)) : ['event'];
        const privileges = JSON.stringify(props['current-user-privilege-set'] || '');
        const readOnly = !!props['current-user-privilege-set'] && !/write|all/.test(privileges);
        return {
            id: encodeId(entry.href),
            name: textOf(props.displayname) || decodeURIComponent(entry.href.split('/').filter(Boolean).pop() || 'Calendar'),
            description: textOf(props['calendar-description']),
            color: (textOf(props['calendar-color']) || '').slice(0, 7) || null,
            timeZone: null,
            primary: false,
            readOnly,
            owner: null,
            components,
            capabilities: { rename: !readOnly, delete: !readOnly, update: ['name'] }
        };
    }

    async listCalendars() {
        const svc = await this.service('caldav');
        const entries = await this.wrap(
            svc.client.propfind(
                svc.homeSet,
                [
                    'd:resourcetype',
                    'd:displayname',
                    'c:calendar-description',
                    'ical:calendar-color',
                    'c:supported-calendar-component-set',
                    'd:current-user-privilege-set'
                ],
                1
            )
        );
        const calendars = entries.filter(entry => isCollectionOf(entry.props, 'calendar')).map(entry => this.normalizeCalendar(entry));
        const writable = calendars.find(calendar => !calendar.readOnly && calendar.components.includes('event'));
        if (writable) {
            writable.primary = true;
        }
        return calendars;
    }

    async getCalendar(id) {
        const calendar = (await this.listCalendars()).find(entry => entry.id === id);
        if (!calendar) {
            throw statusError('Calendar was not found', 'CalendarNotFound', 404);
        }
        return calendar;
    }

    async createCalendar(input) {
        const svc = await this.service('caldav');
        const href = new URL(`${crypto.randomUUID()}/`, svc.homeSet).pathname;
        await this.wrap(svc.client.mkcalendar(href, input.name));
        return this.getCalendar(encodeId(href));
    }

    async updateCalendar(id, input) {
        if (Object.keys(input).some(key => key !== 'name')) {
            throw statusError('Only the name of a CalDAV calendar can be changed', 'UnsupportedOperation', 400);
        }
        const svc = await this.service('caldav');
        await this.wrap(svc.client.setDisplayName(await this.collectionPath('event', id, 'Calendar'), input.name)).catch(err => {
            throw notFound(err, 'CalendarNotFound', 'Calendar');
        });
        return this.getCalendar(id);
    }

    async deleteCalendar(id) {
        const svc = await this.service('caldav');
        await this.wrap(svc.client.delete(await this.collectionPath('event', id, 'Calendar')));
        return { deleted: true };
    }

    // -- events

    async fetchResources(svc, calendarPath, start, end) {
        const timeRange = start ? `<c:time-range start="${toIcalUtc(start)}" end="${toIcalUtc(end)}"/>` : '';
        const body = `<c:calendar-query ${NS_ATTRS}><d:prop><d:getetag/><c:calendar-data/></d:prop><c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT">${timeRange}</c:comp-filter></c:comp-filter></c:filter></c:calendar-query>`;
        const entries = await this.wrap(svc.client.report(calendarPath, body, 1)).catch(err => {
            throw notFound(err, 'CalendarNotFound', 'Calendar');
        });
        return entries.filter(entry => textOf(entry.props['calendar-data']));
    }

    ctxFor(svc, calendar, entry) {
        return { resourceId: encodeId(entry.href), calendar, etag: textOf(entry.props.getetag), ownAddresses: this.ownAddresses(svc) };
    }

    async listEvents(calendar, { start, end, expand = true, budget = resourceBudget() }, limit) {
        const svc = await this.service('caldav');
        // the account's calendars list one that holds tasks only as well: it has no events, which is not an error
        const resources = await this.fetchResources(svc, await this.collectionPath('calendar', calendar, 'Calendar'), start, end);
        const out = [];
        let counted = 0;
        for (const entry of resources) {
            const text = textOf(entry.props['calendar-data']);
            const ctx = this.ctxFor(svc, calendar, entry);
            try {
                const events = budget.run(() => (expand ? Ev.expandResource(text, ctx, start, end) : Ev.readResource(text, ctx).events));
                for (const event of events) {
                    out.push(event);
                }
            } catch (err) {
                this.logger.warn({ msg: 'Skipped an unreadable calendar resource', href: entry.href, err });
            }
            // outside the try: this refusal is not about the resource
            if (limit) {
                limit(out.length - counted);
                counted = out.length;
            }
            // reading is synchronous: let the other accounts of the worker in between resources
            await nextTurn();
        }
        return out;
    }

    async loadResource(svc, eventId) {
        const { resource, recurrence } = Ev.splitEventId(eventId);
        const href = await this.itemPath('event', resource, 'Event');
        const res = await this.wrap(svc.client.get(href)).catch(err => {
            throw notFound(err, 'EventNotFound', 'Event');
        });
        // a calendar can hold tasks as well
        if (!/^BEGIN:VEVENT\s*$/im.test(res.body)) {
            throw statusError('Event was not found', 'EventNotFound', 404);
        }
        return { href, resource, recurrence, text: res.body, etag: res.etag };
    }

    async getEvent(calendar, id) {
        const svc = await this.service('caldav');
        const stored = await this.loadResource(svc, id);
        const ctx = { resourceId: stored.resource, calendar, etag: stored.etag, ownAddresses: this.ownAddresses(svc) };
        const { series, events } = Ev.readResource(stored.text, ctx);
        if (!stored.recurrence) {
            return series || events[0];
        }
        const exception = events.find(event => event.id === id);
        if (exception) {
            return exception;
        }
        // a plain occurrence: expand the day it falls on
        const day = stored.recurrence.slice(0, 8);
        const from = `${day.slice(0, 4)}-${day.slice(4, 6)}-${day.slice(6, 8)}T00:00:00Z`;
        const to = new Date(Date.parse(from) + 2 * 86400000).toISOString();
        const occurrence = Ev.expandResource(stored.text, ctx, new Date(Date.parse(from) - 86400000).toISOString(), to).find(event => event.id === id);
        if (!occurrence) {
            throw statusError('Event was not found', 'EventNotFound', 404);
        }
        return occurrence;
    }

    async notifyAttendees(svc, text, method, opts = {}) {
        if (svc.serverSchedules || !this.mailer || opts.notify === 'none') {
            return;
        }
        const message = itipMessage(text, method, opts);
        const ownAddresses = this.ownAddresses(svc);
        const organizer = Ev.readResource(text, { resourceId: 'x', ownAddresses }).series;
        if (organizer && organizer.organizer && !organizer.self.organizer) {
            // only the organizer invites; an attendee's own copy is not announced
            return;
        }
        const data = organizerMessage(Object.assign({ method, ownAddresses, update: opts.update }, message));
        if (data) {
            await this.mailer(data);
        }
    }

    async createEvent(calendar, input, { notify, idempotencyKey } = {}) {
        const svc = await this.service('caldav');
        const uid = idempotencyKey ? `ee-${crypto.createHash('sha256').update(String(idempotencyKey)).digest('hex').slice(0, 32)}` : crypto.randomUUID();
        const href = `${(await this.collectionPath('event', calendar, 'Calendar')).replace(/\/?$/, '/')}${encodeURIComponent(uid)}.ics`;
        const organizer = { address: this.ownAddresses(svc)[0], name: this.accountData.name };
        const text = Ev.createResource(input, { uid, organizer });
        try {
            await this.wrap(putCalendar(svc, href, text, { create: true }));
        } catch (err) {
            if (err.davStatus === 412 && idempotencyKey) {
                return this.getEvent(calendar, encodeId(href));
            }
            throw notFound(err, 'CalendarNotFound', 'Calendar');
        }
        if (input.attendees && input.attendees.length) {
            await this.notifyAttendees(svc, text, 'REQUEST', { notify });
        }
        return this.getEvent(calendar, encodeId(href));
    }

    async updateEvent(calendar, id, input, { scope, notify } = {}) {
        const svc = await this.service('caldav');
        const stored = await this.loadResource(svc, id);
        const updated = Ev.updateResource(stored.text, { recurrence: stored.recurrence, scope, input });
        await this.wrap(putCalendar(svc, stored.href, updated.text, { etag: stored.etag }));
        if (updated.scheduling) {
            await this.notifyAttendees(svc, updated.text, 'REQUEST', { notify, update: true });
        }
        return this.getEvent(calendar, scope === 'series' ? stored.resource : id);
    }

    async deleteEvent(calendar, id, { scope, notify } = {}) {
        const svc = await this.service('caldav');
        const stored = await this.loadResource(svc, id);
        if (stored.recurrence && scope !== 'series') {
            const text = Ev.removeOccurrence(stored.text, stored.recurrence);
            await this.wrap(putCalendar(svc, stored.href, text, { etag: stored.etag }));
            await this.notifyAttendees(svc, stored.text, 'CANCEL', { notify, recurrence: stored.recurrence });
            return { deleted: true, id };
        }
        await this.wrap(svc.client.delete(stored.href, { etag: stored.etag }));
        await this.notifyAttendees(svc, stored.text, 'CANCEL', { notify });
        return { deleted: true, id: stored.resource };
    }

    async respondToEvent(calendar, id, { status, comment, notify }) {
        const svc = await this.service('caldav');
        const stored = await this.loadResource(svc, id);
        const own = this.ownAddresses(svc);
        const { text, organizer } = Ev.setPartstat(stored.text, own, status);
        await this.wrap(putCalendar(svc, stored.href, text, { etag: stored.etag }));
        if (!svc.serverSchedules && this.mailer && notify !== 'none' && organizer) {
            const reply = buildReply(stored.text, { status, address: own[0], name: this.accountData.name, comment });
            const event = await this.getEvent(calendar, stored.resource);
            await this.mailer({
                to: [{ address: organizer }],
                subject: replySubject(status, event.title),
                text: replyText(status, { name: this.accountData.name, address: own[0], title: event.title, comment }),
                icalEvent: { method: 'REPLY', filename: 'reply.ics', content: reply }
            });
        }
        return this.getEvent(calendar, id);
    }

    async getEventICalendar(calendar, id) {
        const svc = await this.service('caldav');
        return (await this.loadResource(svc, id)).text;
    }

    async importEvent(calendar, content) {
        const svc = await this.service('caldav');
        const text = Buffer.from(content, 'base64').toString();
        const uid = Ev.resourceUid(text);
        const href = `${(await this.collectionPath('event', calendar, 'Calendar')).replace(/\/?$/, '/')}${encodeURIComponent(uid)}.ics`;
        await this.wrap(putCalendar(svc, href, text, { create: true })).catch(err => {
            if (err.davStatus === 412) {
                throw statusError('An event with this UID already exists in the calendar', 'EventExists', 409);
            }
            throw notFound(err, 'CalendarNotFound', 'Calendar');
        });
        return this.getEvent(calendar, encodeId(href));
    }

    /**
     * Busy times computed from the account's own calendars; CalDAV has no free/busy for other people
     */
    async freeBusy({ start, end, addresses }) {
        const svc = await this.service('caldav');
        const own = new Set(this.ownAddresses(svc));
        const calendars = (await this.listCalendars()).filter(calendar => calendar.components.includes('event'));
        const busy = [];
        const budget = resourceBudget();
        for (const calendar of calendars) {
            for (const event of await this.listEvents(calendar.id, { start, end, expand: true, budget })) {
                if (event.busy === false || event.status === 'cancelled' || event.allDay) {
                    continue;
                }
                busy.push({
                    start: event.start.dateTime,
                    end: (event.end || event.start).dateTime,
                    status: event.status === 'tentative' ? 'tentative' : 'busy'
                });
            }
        }
        busy.sort((a, b) => Date.parse(a.start) - Date.parse(b.start));
        return addresses.map(address =>
            own.has(address.toLowerCase()) ? { address, busy } : { address, error: 'CalDAV only reports the busy times of the account itself', busy: [] }
        );
    }

    // -- meeting messages

    /**
     * The stored event with a UID, in any of the account's calendars
     * @returns {Promise<{calendar: string, href: string, id: string, text: string, etag: string}|null>}
     */
    async findByUid(uid) {
        const svc = await this.service('caldav');
        const body = `<c:calendar-query ${NS_ATTRS}><d:prop><d:getetag/><c:calendar-data/></d:prop><c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT"><c:prop-filter name="UID"><c:text-match collation="i;octet">${escapeXml(uid)}</c:text-match></c:prop-filter></c:comp-filter></c:comp-filter></c:filter></c:calendar-query>`;
        const calendars = (await this.listCalendars()).filter(calendar => calendar.components.includes('event'));
        const results = await Promise.all(calendars.map(calendar => this.wrap(svc.client.report(decodeId(calendar.id, 'Calendar'), body, 1)).catch(() => [])));
        for (let i = 0; i < calendars.length; i++) {
            const entry = results[i].find(item => holdsUid(textOf(item.props['calendar-data']), uid));
            if (entry) {
                return {
                    calendar: calendars[i].id,
                    href: entry.href,
                    id: encodeId(entry.href),
                    text: textOf(entry.props['calendar-data']),
                    etag: textOf(entry.props.getetag)
                };
            }
        }
        return null;
    }

    async findEventByUid(uid) {
        const found = await this.findByUid(uid);
        return found ? { calendar: found.calendar, id: found.id } : null;
    }

    /**
     * Stores an invitation the account answered, with its answer, in the default calendar
     * @param {string} text - the invitation's iCalendar
     * @param {string} status
     * @returns {Promise<{calendar: string, id: string}>}
     */
    async storeInvitation(text, status) {
        const svc = await this.service('caldav');
        const calendar = (await this.listCalendars()).find(entry => entry.primary);
        if (!calendar) {
            throw statusError('The account has no calendar to store the invitation in', 'CalendarNotFound', 404);
        }
        const comp = Ev.parseCalendar(text);
        comp.removeAllProperties('method');
        const stored = Ev.setPartstat(comp.toString(), this.ownAddresses(svc), status).text;
        const uid = Ev.resourceUid(stored);
        const href = `${decodeId(calendar.id, 'Calendar').replace(/\/?$/, '/')}${encodeURIComponent(uid)}.ics`;
        await this.wrap(putCalendar(svc, href, stored, { create: true }));
        return { calendar: calendar.id, id: encodeId(href) };
    }

    /**
     * Applies an iTIP message that arrived by email to the stored event it is about, when the
     * server leaves scheduling to the client. Nothing new is created from a message: a new
     * invitation is stored only when the account answers it.
     *
     * A message is only applied when its sender is the person it speaks for (the attendee of a
     * REPLY, the organizer of an update or cancellation) and it is not older than what is stored,
     * since the email itself proves nothing and a forged one could otherwise rewrite a calendar.
     * Applying the same message twice changes nothing.
     *
     * @param {string} text - iCalendar with METHOD
     * @param {Object} opts - { sender }
     * @returns {Promise<{applied: boolean, reason?: string}>}
     */
    async applyItip(text, { sender }) {
        const svc = await this.service('caldav');
        if (svc.serverSchedules) {
            return { applied: false, reason: 'server-schedules' };
        }
        const incoming = Ev.parseCalendar(text);
        const method = String(incoming.getFirstPropertyValue('method') || '').toUpperCase();
        const uid = Ev.resourceUid(text);
        const found = await this.findByUid(uid);
        if (!found) {
            return { applied: false, reason: 'unknown-event' };
        }
        const from = String(sender || '').toLowerCase();
        const result = Ev.applyItip(found.text, incoming, { method, sender: from, ownAddresses: this.ownAddresses(svc) });
        if (!result.text && !result.deleted) {
            return { applied: false, reason: result.reason };
        }
        if (result.deleted) {
            await this.wrap(svc.client.delete(found.href, { etag: found.etag }));
        } else {
            await this.wrap(putCalendar(svc, found.href, result.text, { etag: found.etag }));
        }
        return { applied: true, calendar: found.calendar, id: found.id };
    }

    // -- attachments

    async listEventAttachments(calendar, id) {
        const svc = await this.service('caldav');
        const stored = await this.loadResource(svc, id);
        return attachmentsOf(stored.text, stored.recurrence);
    }

    async getEventAttachment(calendar, id, attachment) {
        const svc = await this.service('caldav');
        const stored = await this.loadResource(svc, id);
        const entry = attachmentsOf(stored.text, stored.recurrence, true).find(item => item.id === attachment);
        if (!entry) {
            throw statusError('Attachment was not found', 'AttachmentNotFound', 404);
        }
        if (entry.content) {
            return { filename: entry.filename, contentType: entry.contentType, content: entry.content };
        }
        // a managed attachment on the same server is fetched with the account's login
        const origin = new URL(svc.baseUrl).origin;
        if (svc.managedAttachments && entry.managed && new URL(entry.url, svc.baseUrl).origin === origin) {
            const res = await this.wrap(svc.client.get(entry.url, { binary: true }));
            return { filename: entry.filename, contentType: res.contentType || entry.contentType, content: res.body };
        }
        return { filename: entry.filename, contentType: entry.contentType, url: entry.url };
    }

    async addEventAttachment(calendar, id, { filename, contentType, content }) {
        const svc = await this.service('caldav');
        const stored = await this.loadResource(svc, id);
        if (svc.managedAttachments) {
            // RFC 8607: the server stores the file and adds the ATTACH property itself
            const url = `${stored.href}?action=attachment-add`;
            const res = await this.wrap(
                svc.client.request('POST', url, {
                    headers: {
                        'Content-Type': contentType,
                        'Content-Disposition': `attachment;filename=${encodeURIComponent(filename)}`,
                        'If-Match': stored.etag || '*'
                    },
                    body: content
                })
            );
            // the id the attachment is listed and read by, which hashes the managed id
            const managedId = res.headers.get('cal-managed-id');
            return { id: managedId ? hashAttachmentKey(managedId) : null };
        }
        if (content.length > MAX_INLINE_ATTACHMENT) {
            throw statusError(
                `This CalDAV server keeps no attachments of its own, and a file stored in the event can be at most ${MAX_INLINE_ATTACHMENT} bytes`,
                'AttachmentTooLarge',
                413
            );
        }
        const comp = Ev.parseCalendar(stored.text);
        const target = findTarget(comp, stored.recurrence);
        const prop = new ical.Property('attach');
        prop.setParameter('encoding', 'BASE64');
        prop.setParameter('value', 'BINARY');
        prop.setParameter('fmttype', contentType);
        prop.setParameter('x-filename', filename);
        prop.setValue(content.toString('base64'));
        target.addProperty(prop);
        await this.wrap(putCalendar(svc, stored.href, comp.toString(), { etag: stored.etag }));
        return { id: attachmentId(prop) };
    }

    async deleteEventAttachment(calendar, id, attachment) {
        const svc = await this.service('caldav');
        const stored = await this.loadResource(svc, id);
        const comp = Ev.parseCalendar(stored.text);
        const target = findTarget(comp, stored.recurrence);
        const prop = target.getAllProperties('attach').find(entry => attachmentId(entry) === attachment);
        if (!prop) {
            throw statusError('Attachment was not found', 'AttachmentNotFound', 404);
        }
        target.removeProperty(prop);
        await this.wrap(putCalendar(svc, stored.href, comp.toString(), { etag: stored.etag }));
        return { deleted: true };
    }

    // -- sync

    /**
     * Changes to a calendar since a cursor: sync-collection where the server has it, otherwise a
     * comparison of the stored etags with a fresh listing
     */
    async calendarChanges(calendar, { cursor }) {
        const svc = await this.service('caldav');
        return this.collectionChanges(svc, decodeId(calendar, 'Calendar'), cursor, 'calendar', (text, entry) => {
            const { events } = Ev.readResource(text, this.ctxFor(svc, calendar, entry));
            return events;
        });
    }

    async collectionChanges(svc, path, cursor, kind, normalize) {
        let state;
        try {
            state = cursor ? JSON.parse(cursor) : null;
        } catch {
            state = null;
        }

        if (!state || state.token !== undefined) {
            const result = await this.wrap(svc.client.syncCollection(path, state && state.token, ['d:getetag'])).catch(err =>
                err.davStatus === 403 || err.davStatus === 501 || err.davStatus === 400 ? null : Promise.reject(err)
            );
            if (result && result.reset) {
                return { changes: [], removed: [], cursor: null, reset: true };
            }
            if (result) {
                const fetched = await this.wrap(
                    svc.client.multiget(
                        path,
                        result.changed.map(entry => entry.href),
                        kind === 'calendar' ? 'calendar' : 'addressbook'
                    )
                );
                const changes = await this.readChanged(fetched, kind, normalize);
                return { changes, removed: result.removed.map(href => encodeId(href)), cursor: JSON.stringify({ token: result.syncToken }), reset: false };
            }
        }

        // no sync-collection: compare etags
        const listing = await this.wrap(svc.client.propfind(path, ['d:getetag', 'd:resourcetype'], 1));
        const now = {};
        for (const entry of listing) {
            if (entry.href && entry.props.getetag && !isCollectionOf(entry.props, 'collection')) {
                now[entry.href] = textOf(entry.props.getetag);
            }
        }
        const before = (state && state.etags) || {};
        const changedHrefs = Object.keys(now).filter(href => before[href] !== now[href]);
        const removed = Object.keys(before)
            .filter(href => !(href in now))
            .map(href => encodeId(href));
        const fetched = changedHrefs.length ? await this.wrap(svc.client.multiget(path, changedHrefs, kind === 'calendar' ? 'calendar' : 'addressbook')) : [];
        const changes = await this.readChanged(fetched, kind, normalize);
        return { changes, removed, cursor: JSON.stringify({ etags: now }), reset: false };
    }

    // The items of the changed resources. One that can not be read is left out, as in a listing: it
    // would otherwise stop the sync of the whole collection
    async readChanged(entries, kind, normalize) {
        const changes = [];
        const budget = resourceBudget();
        for (const entry of entries) {
            const data = textOf(entry.props[kind === 'calendar' ? 'calendar-data' : 'address-data']);
            if (!data) {
                continue;
            }
            try {
                for (const item of [].concat(budget.run(() => normalize(data, entry)))) {
                    changes.push(item);
                }
            } catch (err) {
                this.logger.warn({ msg: 'Skipped an unreadable resource', kind, href: entry.href, err });
            }
            await nextTurn();
        }
        return changes;
    }

    // -- address books and contacts

    async listAddressBooks() {
        const svc = await this.service('carddav');
        const entries = await this.wrap(svc.client.propfind(svc.homeSet, ['d:resourcetype', 'd:displayname', 'd:current-user-privilege-set'], 1));
        const books = entries
            .filter(entry => isCollectionOf(entry.props, 'addressbook'))
            .map(entry => {
                const privileges = JSON.stringify(entry.props['current-user-privilege-set'] || '');
                return {
                    id: encodeId(entry.href),
                    name: textOf(entry.props.displayname) || decodeURIComponent(entry.href.split('/').filter(Boolean).pop() || 'Contacts'),
                    kind: 'collection',
                    primary: false,
                    readOnly: !!entry.props['current-user-privilege-set'] && !/write|all/.test(privileges)
                };
            });
        const writable = books.find(book => !book.readOnly);
        if (writable) {
            writable.primary = true;
        }
        return books;
    }

    async getAddressBook(id) {
        const book = (await this.listAddressBooks()).find(entry => entry.id === id);
        if (!book) {
            throw statusError('Address book was not found', 'AddressBookNotFound', 404);
        }
        return book;
    }

    async createAddressBook(input) {
        const svc = await this.service('carddav');
        const href = new URL(`${crypto.randomUUID()}/`, svc.homeSet).pathname;
        await this.wrap(svc.client.mkAddressBook(href, input.name));
        return this.getAddressBook(encodeId(href));
    }

    async updateAddressBook(id, input) {
        const svc = await this.service('carddav');
        await this.wrap(svc.client.setDisplayName(await this.collectionPath('contact', id, 'Address book'), input.name)).catch(err => {
            throw notFound(err, 'AddressBookNotFound', 'Address book');
        });
        return this.getAddressBook(id);
    }

    async deleteAddressBook(id) {
        const svc = await this.service('carddav');
        await this.wrap(svc.client.delete(await this.collectionPath('contact', id, 'Address book')));
        return { deleted: true };
    }

    contactFrom(text, href, etag, addressBook) {
        return Object.assign(vcardToContact(text), { id: encodeId(href), addressBook, etag: etag || null });
    }

    async listContacts(addressBook) {
        const svc = await this.service('carddav');
        const path = await this.collectionPath('contact', addressBook, 'Address book');
        const body = `<card:addressbook-query ${NS_ATTRS}><d:prop><d:getetag/><card:address-data/></d:prop></card:addressbook-query>`;
        const entries = await this.wrap(svc.client.report(path, body, 1)).catch(err => {
            throw notFound(err, 'AddressBookNotFound', 'Address book');
        });
        const out = [];
        for (const entry of entries) {
            const data = textOf(entry.props['address-data']);
            if (!data) {
                continue;
            }
            try {
                out.push(this.contactFrom(data, entry.href, textOf(entry.props.getetag), addressBook));
            } catch (err) {
                this.logger.warn({ msg: 'Skipped an unreadable contact', href: entry.href, err });
            }
        }
        return out;
    }

    async loadContact(svc, id) {
        const href = await this.itemPath('contact', id, 'Contact');
        const res = await this.wrap(svc.client.get(href)).catch(err => {
            throw notFound(err, 'ContactNotFound', 'Contact');
        });
        return { href, text: res.body, etag: res.etag };
    }

    async getContact(addressBook, id) {
        const svc = await this.service('carddav');
        const stored = await this.loadContact(svc, id);
        return this.contactFrom(stored.text, stored.href, stored.etag, addressBook);
    }

    async createContact(addressBook, input) {
        const svc = await this.service('carddav');
        const uid = crypto.randomUUID();
        const href = `${(await this.collectionPath('contact', addressBook, 'Address book')).replace(/\/?$/, '/')}${uid}.vcf`;
        const text = contactToVCard(Object.assign({}, input, { uid }));
        await this.wrap(putCard(svc, href, text, { create: true })).catch(err => {
            throw notFound(err, 'AddressBookNotFound', 'Address book');
        });
        return this.getContact(addressBook, encodeId(href));
    }

    async importContact(addressBook, card) {
        const svc = await this.service('carddav');
        const uid = vcardToContact(card).uid || crypto.randomUUID();
        const href = `${(await this.collectionPath('contact', addressBook, 'Address book')).replace(/\/?$/, '/')}${encodeURIComponent(uid)}.vcf`;
        let text = card;
        if (!/^UID:/im.test(card)) {
            text = card.replace(/END:VCARD\s*$/i, `UID:${uid}\r\nEND:VCARD\r\n`);
        }
        await this.wrap(putCard(svc, href, text, { create: true }));
        return this.getContact(addressBook, encodeId(href));
    }

    async updateContact(addressBook, id, input) {
        const svc = await this.service('carddav');
        const stored = await this.loadContact(svc, id);
        const current = vcardToContact(stored.text);
        const text = patchVCard(stored.text, Object.assign({}, current, input));
        await this.wrap(putCard(svc, stored.href, text, { etag: stored.etag }));
        return this.getContact(addressBook, id);
    }

    async deleteContact(addressBook, id) {
        const svc = await this.service('carddav');
        const stored = await this.loadContact(svc, id);
        await this.wrap(svc.client.delete(stored.href, { etag: stored.etag }));
        return { deleted: true };
    }

    async getContactVCard(addressBook, id) {
        const svc = await this.service('carddav');
        return (await this.loadContact(svc, id)).text;
    }

    async searchContacts(query) {
        const needle = String(query).toLowerCase();
        const out = [];
        for (const book of await this.listAddressBooks()) {
            for (const contact of await this.listContacts(book.id)) {
                const haystack = JSON.stringify([contact.name, contact.emails, contact.phones, contact.organization]).toLowerCase();
                if (haystack.includes(needle)) {
                    out.push(contact);
                }
            }
        }
        return out.slice(0, 100);
    }

    async getContactPhoto(addressBook, id) {
        const svc = await this.service('carddav');
        const stored = await this.loadContact(svc, id);
        const photo = readPhoto(stored.text);
        if (!photo) {
            throw statusError('Photo was not found', 'PhotoNotFound', 404);
        }
        return photo;
    }

    async setContactPhoto(addressBook, id, { contentType, content }) {
        const svc = await this.service('carddav');
        const stored = await this.loadContact(svc, id);
        const comp = new ical.Component(ical.parse(stored.text));
        comp.removeAllProperties('photo');
        const prop = new ical.Property('photo');
        prop.setParameter('encoding', 'b');
        prop.setParameter('type', contentType.split('/')[1].toUpperCase());
        prop.setValue(content.toString('base64'));
        comp.addProperty(prop);
        await this.wrap(putCard(svc, stored.href, comp.toString(), { etag: stored.etag }));
        return { updated: true };
    }

    async deleteContactPhoto(addressBook, id) {
        const svc = await this.service('carddav');
        const stored = await this.loadContact(svc, id);
        const comp = new ical.Component(ical.parse(stored.text));
        comp.removeAllProperties('photo');
        await this.wrap(putCard(svc, stored.href, comp.toString(), { etag: stored.etag }));
        return { deleted: true };
    }

    async contactChanges(addressBook, { cursor }) {
        const svc = await this.service('carddav');
        return this.collectionChanges(svc, decodeId(addressBook, 'Address book'), cursor, 'addressbook', (text, entry) =>
            this.contactFrom(text, entry.href, textOf(entry.props.getetag), addressBook)
        );
    }
}

// How long the resources of one listing or sync round may take to read, together and each. An ordinary
// one takes a few milliseconds, so once the budget is spent the rest are still tried, briefly
const resourceBudget = () => createBudget(10 * 1000, { each: 1000, floor: 50 });

const nextTurn = () => new Promise(resolve => setImmediate(resolve));

const putCalendar = (svc, href, text, opts) => svc.client.put(href, text, 'text/calendar; charset=utf-8', opts);
const putCard = (svc, href, text, opts) => svc.client.put(href, text, 'text/vcard; charset=utf-8', opts);

// CALDAV:text-match finds substrings (RFC 4791 9.7.5), so the UID itself is compared here
function holdsUid(text, uid) {
    if (!text) {
        return false;
    }
    try {
        return Ev.resourceUid(text) === uid;
    } catch {
        return false;
    }
}

function toIcalUtc(iso) {
    return new Date(iso)
        .toISOString()
        .replace(/[-:]/g, '')
        .replace(/\.\d{3}/, '');
}

const findTarget = boundedICal((comp, recurrence) => {
    const vevents = comp.getAllSubcomponents('vevent');
    const target = recurrence
        ? vevents.find(entry => {
              const rid = entry.getFirstPropertyValue('recurrence-id');
              return rid && Ev.compactInstant(rid.isDate ? { date: rid.toString() } : { dateTime: rid.toJSDate().toISOString() }) === recurrence;
          })
        : vevents.find(entry => !entry.getFirstProperty('recurrence-id'));
    if (!target) {
        throw statusError(recurrence ? 'Attachments of an unchanged occurrence belong to its series' : 'Event was not found', 'EventNotFound', 404);
    }
    return target;
});

function hashAttachmentKey(key) {
    return crypto.createHash('sha1').update(key).digest('hex').slice(0, 24);
}

function attachmentId(prop) {
    const value = String(prop.getFirstValue() || '');
    return hashAttachmentKey(prop.getParameter('managed-id') || value.slice(0, 4096));
}

function attachmentsOf(text, recurrence, withContent) {
    const comp = Ev.parseCalendar(text);
    const target = findTarget(comp, recurrence);
    return target.getAllProperties('attach').map(prop => {
        const inline = String(prop.getParameter('encoding') || '').toUpperCase() === 'BASE64';
        const value = String(prop.getFirstValue() || '');
        const entry = {
            id: attachmentId(prop),
            filename:
                prop.getParameter('filename') ||
                prop.getParameter('x-filename') ||
                (inline ? 'attachment' : decodeURIComponent(value.split('/').pop() || 'attachment')),
            contentType: prop.getParameter('fmttype') || 'application/octet-stream',
            inline: false
        };
        if (inline) {
            entry.size = Math.floor((value.length * 3) / 4);
            if (withContent) {
                entry.content = Buffer.from(value, 'base64');
            }
        } else {
            entry.url = value;
            entry.managed = withContent ? !!prop.getParameter('managed-id') : undefined;
            if (prop.getParameter('size')) {
                entry.size = Number(prop.getParameter('size'));
            }
        }
        return entry;
    });
}

function readPhoto(text) {
    const comp = new ical.Component(ical.parse(text));
    const prop = comp.getFirstProperty('photo');
    if (!prop) {
        return null;
    }
    const value = String(prop.getFirstValue() || '');
    const dataUri = /^data:([^;,]+)?(;base64)?,(.*)$/s.exec(value);
    if (dataUri) {
        return { contentType: dataUri[1] || 'image/jpeg', content: Buffer.from(dataUri[3], dataUri[2] ? 'base64' : 'utf-8') };
    }
    const type = String(prop.getParameter('type') || 'jpeg').toLowerCase();
    if (/^https?:/i.test(value)) {
        return null;
    }
    return { contentType: `image/${type === 'jpg' ? 'jpeg' : type}`, content: Buffer.from(value, 'base64') };
}

/**
 * The backend of an IMAP account
 * @param {Object} opts - { accountData, redis, account, logger, mailer, fetch }
 * @returns {Promise<DavBackend>}
 */
async function createDavBackend(opts) {
    return new DavBackend(opts);
}

Object.assign(DavBackend.prototype, davTaskMethods({ encodeId, decodeId, notFound }));

module.exports = { DavBackend, createDavBackend, encodeId, decodeId };
