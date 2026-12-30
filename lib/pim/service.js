'use strict';

// Calendar and contacts of one account, inside the IMAP worker that holds the account. Every API
// call reaches it through one RPC command (`pimCall`, see Account.pimCall()), and it runs on the
// account's own client, so provider requests reuse the client's token handling, per-account network
// route and retries. It also owns the account's sync rounds and the webhooks they emit.
//
// The backend follows who runs the account, not how its mail is read:
// - Gmail API account, or a Google account read over IMAP: Google Calendar and People APIs
// - Graph account, or a Microsoft account read over IMAP: Microsoft Graph
// - any other IMAP account: CalDAV and CardDAV (lib/pim/backends/dav.js)

const { fetch: undiciFetch } = require('undici');
const { statusError } = require('../utils/status-error');
const { httpAgent } = require('../tools');
const settings = require('../settings');
const { getOverridableSettings } = require('../env-setting-overrides');
const { oauth2Apps } = require('../oauth2-apps');
const { pimFeatureEnabled } = require('./feature');
const { grantedAccess, accessOf } = require('./scopes');
const { PIM_EVENTS } = require('./events');
const { PimIndex } = require('./index-store');
const { listingLimit } = require('./listing-limit');
const { filterEvents } = require('./input');
const { editFollowing } = require('./recurrence-split');
const { PushManager, PUSH_FALLBACK_INTERVAL } = require('./push');
const { syncFeature, recordLocalChange } = require('./sync');
const { eventsFromICalendar } = require('./ical');
const { vcardToContact, splitVCards } = require('./vcard');
const { GraphBackend } = require('./backends/graph');
const { GoogleBackend } = require('./backends/google');
const { graphTokenRequest } = require('./tokens');
const { REDIS_PREFIX } = require('../consts');
const { calendarParts } = require('../calendar/message-invitations');
const { parseInvitation } = require('../calendar/invitation');
const { parseAuthenticationResults } = require('@postalsys/email-ai-tools/lib/authentication.js');
const { createBudget } = require('../utils/deadline');
const { MAX_ICAL_TIME } = require('../utils/icalendar');

const FEATURES = ['calendar', 'contacts', 'tasks'];

// The mailbox Graph requests address, read from the account record like the mail login is. Not from the
// client: its oauth2UserPath is only right once init() has resolved the delegation, and until then it
// names the person who signed in
function graphUserPath(accountData, appData) {
    const auth = (accountData.oauth2 && accountData.oauth2.auth) || {};
    const mailbox = auth.delegatedUser || (appData && appData.provider === 'outlookService' && auth.user);
    return mailbox ? `users/${encodeURIComponent(mailbox)}` : 'me';
}

// Folders whose messages do not change the calendar: spam, and what was not received
const NOT_RECEIVED = new Set(['\\Junk', '\\Trash', '\\Sent', '\\Drafts']);

// Whether a server on the way recorded that the From address is forged. Any such header counts, as only
// a failure is acted on. A mail server that records no result gives no protection, and requiring a pass
// would switch meeting updates off for most CalDAV hosts
function failsDmarc(headers) {
    return [].concat((headers && headers['authentication-results']) || []).some(value => {
        const parsed = parseAuthenticationResults(value);
        return !!parsed && parsed.results.dmarc === 'fail';
    });
}

const DEFAULT_INDEX_LIMIT = 50000;
const JITTER = 0.25;
// Calendars read side by side for one listing
const LISTED_AT_ONCE = 4;
const RETRY_DELAY = 60 * 1000;

// Per feature: the account's sync switch, the setting its rounds are spaced by, the error for an
// authorization without access, the argument naming its collection (which "primary" stands in
// for) and the one naming an item. Tasks change about as often as contacts, so share their interval
const FEATURE_DEFS = {
    calendar: {
        syncFlag: 'calendarSync',
        interval: 'calendarSyncInterval',
        accessMissing: 'CalendarAccessMissing',
        collectionArg: 'calendar',
        itemArg: 'event',
        list: backend => backend.listCalendars(),
        name: 'calendar',
        notFound: 'CalendarNotFound'
    },
    contacts: {
        syncFlag: 'contactSync',
        interval: 'contactSyncInterval',
        accessMissing: 'ContactsAccessMissing',
        collectionArg: 'addressBook',
        itemArg: 'contact',
        list: backend => backend.listAddressBooks(),
        name: 'address book',
        notFound: 'AddressBookNotFound'
    },
    tasks: {
        syncFlag: 'taskSync',
        interval: 'contactSyncInterval',
        accessMissing: 'TasksAccessMissing',
        collectionArg: 'taskList',
        itemArg: 'task',
        list: backend => backend.listTaskLists(),
        name: 'task list',
        notFound: 'TaskListNotFound'
    }
};

/**
 * Every operation the API can ask for: which feature it belongs to, whether it changes anything
 * (refused with read-only access), and what it does. An operation not in this table is refused,
 * so the RPC command can not reach anything else on the backend
 */
const OPS = {
    status: { feature: null, run: (service, args) => service.status(args) },
    restart: { feature: null, run: service => service.restart() },
    // a push notification for the account, from the notification routes (lib/core-routes.js)
    notify: { feature: null, run: (service, args) => service.notify(args) },

    listCalendars: { feature: 'calendar', run: backend => backend.listCalendars() },
    getCalendar: { feature: 'calendar', run: (backend, a) => backend.getCalendar(a.calendar) },
    createCalendar: { feature: 'calendar', write: true, run: (backend, a) => backend.createCalendar(a.input) },
    updateCalendar: { feature: 'calendar', write: true, run: (backend, a) => backend.updateCalendar(a.calendar, a.input) },
    deleteCalendar: { feature: 'calendar', write: true, run: (backend, a) => backend.deleteCalendar(a.calendar) },

    listEvents: { feature: 'calendar', run: (backend, a) => backend.listEvents(a.calendar, a.query, listingLimit()) },
    listEventsPage: { feature: 'calendar', run: (backend, a, service) => service.listEventsPage(backend, a) },
    getEvent: { feature: 'calendar', run: (backend, a) => backend.getEvent(a.calendar, a.event) },
    createEvent: { feature: 'calendar', write: true, own: 'saved', run: (backend, a) => backend.createEvent(a.calendar, a.input, a.options || {}) },
    updateEvent: {
        feature: 'calendar',
        write: true,
        own: 'saved',
        run: (backend, a) =>
            (a.options || {}).scope === 'following' ? editFollowing(backend, a) : backend.updateEvent(a.calendar, a.event, a.input, a.options || {})
    },
    deleteEvent: {
        feature: 'calendar',
        write: true,
        own: 'deleted',
        run: (backend, a) =>
            (a.options || {}).scope === 'following' ? editFollowing(backend, a, true) : backend.deleteEvent(a.calendar, a.event, a.options || {})
    },
    respondToEvent: { feature: 'calendar', write: true, own: 'saved', run: (backend, a) => backend.respondToEvent(a.calendar, a.event, a.options || {}) },
    getEventICalendar: { feature: 'calendar', run: (backend, a) => backend.getEventICalendar(a.calendar, a.event) },
    importEvent: { feature: 'calendar', write: true, own: 'saved', run: (backend, a, service) => service.importEvent(backend, a) },
    freeBusy: { feature: 'calendar', run: (backend, a) => backend.freeBusy(a.query) },
    respondToInvitation: { feature: 'calendar', write: true, run: (backend, a, service) => service.respondToInvitation(backend, a) },
    listEventAttachments: { feature: 'calendar', run: (backend, a) => backend.listEventAttachments(a.calendar, a.event) },
    getEventAttachment: { feature: 'calendar', run: (backend, a) => backend.getEventAttachment(a.calendar, a.event, a.attachment) },
    addEventAttachment: {
        feature: 'calendar',
        write: true,
        run: (backend, a) => backend.addEventAttachment(a.calendar, a.event, Object.assign({}, a.input, { content: Buffer.from(a.input.content, 'base64') }))
    },
    deleteEventAttachment: { feature: 'calendar', write: true, run: (backend, a) => backend.deleteEventAttachment(a.calendar, a.event, a.attachment) },

    listAddressBooks: { feature: 'contacts', run: backend => backend.listAddressBooks() },
    getAddressBook: { feature: 'contacts', run: (backend, a) => backend.getAddressBook(a.addressBook) },
    createAddressBook: { feature: 'contacts', write: true, run: (backend, a) => backend.createAddressBook(a.input) },
    updateAddressBook: { feature: 'contacts', write: true, run: (backend, a) => backend.updateAddressBook(a.addressBook, a.input) },
    deleteAddressBook: { feature: 'contacts', write: true, run: (backend, a) => backend.deleteAddressBook(a.addressBook) },

    listContacts: { feature: 'contacts', run: (backend, a) => backend.listContacts(a.addressBook, a.query || {}) },
    getContact: { feature: 'contacts', run: (backend, a) => backend.getContact(a.addressBook, a.contact) },
    createContact: { feature: 'contacts', write: true, own: 'saved', run: (backend, a) => backend.createContact(a.addressBook, a.input) },
    updateContact: { feature: 'contacts', write: true, own: 'saved', run: (backend, a) => backend.updateContact(a.addressBook, a.contact, a.input) },
    deleteContact: { feature: 'contacts', write: true, own: 'deleted', run: (backend, a) => backend.deleteContact(a.addressBook, a.contact) },
    getContactVCard: { feature: 'contacts', run: (backend, a) => backend.getContactVCard(a.addressBook, a.contact) },
    importContacts: { feature: 'contacts', write: true, run: (backend, a, service) => service.importContacts(backend, a) },
    searchContacts: { feature: 'contacts', run: (backend, a) => backend.searchContacts(a.query) },
    getContactPhoto: { feature: 'contacts', run: (backend, a) => backend.getContactPhoto(a.addressBook, a.contact) },
    setContactPhoto: {
        feature: 'contacts',
        write: true,
        run: (backend, a) =>
            backend.setContactPhoto(a.addressBook, a.contact, { contentType: a.input.contentType, content: Buffer.from(a.input.content, 'base64') })
    },
    deleteContactPhoto: { feature: 'contacts', write: true, run: (backend, a) => backend.deleteContactPhoto(a.addressBook, a.contact) },

    listTaskLists: { feature: 'tasks', run: backend => backend.listTaskLists() },
    getTaskList: { feature: 'tasks', run: (backend, a) => backend.getTaskList(a.taskList) },
    createTaskList: { feature: 'tasks', write: true, run: (backend, a) => backend.createTaskList(a.input) },
    updateTaskList: { feature: 'tasks', write: true, run: (backend, a) => backend.updateTaskList(a.taskList, a.input) },
    deleteTaskList: { feature: 'tasks', write: true, run: (backend, a) => backend.deleteTaskList(a.taskList) },
    listTasks: { feature: 'tasks', run: (backend, a) => backend.listTasks(a.taskList, a.query || {}) },
    getTask: { feature: 'tasks', run: (backend, a) => backend.getTask(a.taskList, a.task) },
    createTask: { feature: 'tasks', write: true, own: 'saved', run: (backend, a) => backend.createTask(a.taskList, a.input) },
    updateTask: { feature: 'tasks', write: true, own: 'saved', run: (backend, a) => backend.updateTask(a.taskList, a.task, a.input) },
    deleteTask: { feature: 'tasks', write: true, own: 'deleted', run: (backend, a) => backend.deleteTask(a.taskList, a.task) }
};

// What a binary result is sent back over the RPC as
function serialize(result) {
    if (result && Buffer.isBuffer(result.content)) {
        return Object.assign({}, result, { content: result.content.toString('base64'), encoding: 'base64' });
    }
    return result;
}

// The index as a sync round sees it: refuses every call once the round was cancelled, so a round that
// outlives its account (or its connection) stores nothing
function indexUntil(signal, index) {
    return new Proxy(index, {
        get(target, key) {
            const value = target[key];
            if (typeof value !== 'function') {
                return value;
            }
            return (...args) => {
                signal.throwIfAborted();
                return value.apply(target, args);
            };
        }
    });
}

class PimService {
    /**
     * @param {Object} client - the account's BaseClient (IMAPClient, GmailClient, OutlookClient)
     */
    constructor(client) {
        this.client = client;
        this.account = client.account;
        this.logger = client.logger;
        this.index = new PimIndex(client.redis, client.account);
        this.timers = new Map();
        this.rounds = new AbortController();
        this.running = new Set();
        this.again = new Set();
        // the default calendar and address book, found once per backend
        this.defaults = new Map();
        this.push = new PushManager({ index: this.index, account: this.account, logger: this.logger });
        this.closed = false;
    }

    async accountData() {
        return this.client.accountObject.loadAccountData(this.account, false);
    }

    // The backend, the default collections and the backend kind belong to the login they were built
    // for. An account signed in again as another user keeps its client, so they are dropped here
    useLogin(accountData) {
        const { email, dav, imap, oauth2 } = accountData;
        const login = JSON.stringify([email, dav, imap && [imap.host, imap.auth], oauth2 && [oauth2.provider, oauth2.auth]]);
        if (this.login && this.login !== login) {
            this.forgetBackend();
        }
        this.login = login;
        return login;
    }

    forgetBackend() {
        if (this.backendInstance && this.backendInstance.close) {
            this.backendInstance.close();
        }
        this.backendInstance = null;
        this.kindCache = null;
        this.defaults.clear();
    }

    async oauthApp(accountData) {
        if (accountData._app) {
            return accountData._app;
        }
        const provider = accountData.oauth2 && accountData.oauth2.provider;
        return provider ? oauth2Apps.get(provider) : null;
    }

    /**
     * Which kind of backend the account uses: google, graph or dav. A Gmail API or Graph client
     * says so itself (pimBackendKind()); an IMAP account is Google or Microsoft by its OAuth2
     * application, and CalDAV/CardDAV otherwise
     */
    async kind(accountData) {
        const login = accountData ? this.useLogin(accountData) : this.login;
        if (this.kindCache) {
            return this.kindCache;
        }
        let kind = typeof this.client.pimBackendKind === 'function' ? this.client.pimBackendKind() : null;
        if (!kind) {
            const app = await this.oauthApp(accountData || (await this.accountData()));
            if (app && ['gmail', 'gmailService'].includes(app.provider)) {
                kind = 'google';
            } else if (app && ['outlook', 'outlookService'].includes(app.provider)) {
                kind = 'graph';
            } else {
                kind = 'dav';
            }
        }
        if (login === this.login) {
            this.kindCache = kind;
        }
        return kind;
    }

    // Raw downloads and uploads (a Google photo, a Graph upload session) take the account's own
    // network route, like its API requests
    fetchRaw(accountData) {
        return async (url, init = {}) => {
            const route = await this.client.accountObject.getHttpRoute(accountData);
            return undiciFetch(url, Object.assign({ dispatcher: httpAgent.forRoute(route).fetch }, init));
        };
    }

    async backend(accountData) {
        // releasePush() asks without it
        accountData = accountData || (await this.accountData());
        const login = this.useLogin(accountData);
        if (this.backendInstance) {
            return this.backendInstance;
        }
        const client = this.client;
        const kind = await this.kind(accountData);
        const fetchRaw = this.fetchRaw(accountData);
        const native = typeof client.pimBackendKind === 'function' && client.pimBackendKind() === kind;
        let backend;

        if (kind === 'graph' && native) {
            backend = new GraphBackend({
                request: (path, method, payload, options) => client.request(path, method, payload, options),
                userPath: graphUserPath(accountData, await this.oauthApp(accountData)),
                fetchRaw
            });
        } else if (kind === 'google' && native) {
            backend = new GoogleBackend({ request: (url, method, payload, options) => client.request(url, method, payload, options), fetchRaw });
        } else if (kind === 'google') {
            // a Google account read over IMAP: its own token covers the calendar and people APIs
            backend = new GoogleBackend({
                request: (url, method, payload, options) => client.accountObject.oauth2Request(url, method, payload, options),
                fetchRaw
            });
        } else if (kind === 'graph') {
            // a Microsoft account read over IMAP needs a Graph token of its own
            let oauthClient = null;
            const getOAuthClient = async () => {
                if (!oauthClient) {
                    oauthClient = await oauth2Apps.getClient(accountData.oauth2.provider, {
                        logger: this.logger,
                        route: await client.accountObject.getHttpRoute(accountData)
                    });
                }
                return oauthClient;
            };
            const appData = await this.oauthApp(accountData);
            backend = new GraphBackend({
                request: graphTokenRequest({ accountObject: client.accountObject, getOAuthClient, appData }),
                userPath: graphUserPath(accountData, appData),
                fetchRaw
            });
        } else {
            const { createDavBackend } = require('./backends/dav');
            // invitations a CalDAV server does not send itself go out through the account's own
            // submit queue, like any message it sends
            const mailer = data =>
                client.queueMessage(Object.assign({ from: { name: accountData.name, address: accountData.email } }, data), { source: 'calendar' });
            backend = await createDavBackend({ accountData, logger: this.logger, redis: client.redis, account: this.account, mailer });
        }

        if (login === this.login) {
            this.backendInstance = backend;
        }
        return backend;
    }

    /**
     * What access the account has for a feature: write, read or none
     */
    async access(feature, accountData) {
        accountData = accountData || (await this.accountData());
        if ((await this.kind(accountData)) === 'dav') {
            return accountData.dav && accountData.dav.disabled ? 'none' : 'write';
        }
        const app = await this.oauthApp(accountData);
        if (!app) {
            return 'none';
        }
        if (app.provider === 'outlookService' || app.provider === 'gmailService') {
            // application permissions and domain-wide delegation: what the admin granted is what
            // the application record says
            return accessOf(app, feature);
        }
        const scopes = [].concat((accountData.oauth2 && accountData.oauth2.scope) || []);
        return grantedAccess(
            app.provider,
            scopes.flatMap(scope => String(scope).split(/\s+/)),
            feature
        );
    }

    async assertAccess(feature, write, accountData) {
        const access = await this.access(feature, accountData);
        if (access === 'none') {
            const err = statusError(
                `The account's authorization does not include ${feature} access. Enable it on the OAuth2 application and have the user sign in again`,
                FEATURE_DEFS[feature].accessMissing,
                403
            );
            err.needsConsent = true;
            throw err;
        }
        if (write && access === 'read') {
            throw statusError(`The account has read-only ${feature} access`, 'ReadOnlyAccess', 403);
        }
    }

    /**
     * Runs one operation
     * @param {string} op - a key of OPS
     * @param {Object} args
     */
    async call(op, args = {}) {
        if (!pimFeatureEnabled) {
            throw statusError('Calendar and contacts support is not enabled on this instance', 'FeatureDisabled', 404);
        }
        const def = Object.prototype.hasOwnProperty.call(OPS, op) ? OPS[op] : null;
        if (!def) {
            throw statusError(`Unknown operation "${op}"`, 'UnknownOperation', 400);
        }
        if (!def.feature) {
            return def.run(this, args);
        }
        const accountData = await this.accountData();
        await this.assertAccess(def.feature, def.write, accountData);
        const backend = await this.backend(accountData);
        args = await this.resolveAliases(backend, args);
        const { signal } = this.rounds;
        const result = await def.run(backend, args, this);
        if (def.own && !signal.aborted && this.syncEnabled(def.feature, accountData)) {
            await this.recordOwnChange(def, args, result, signal).catch(err => this.logger.warn({ msg: 'Failed to record own change', op, err }));
        }
        return serialize(result);
    }

    async defaultId(backend, feature) {
        if (!this.defaults.has(feature)) {
            const what = FEATURE_DEFS[feature];
            const list = await what.list(backend);
            const primary = list.find(entry => entry.primary) || list[0];
            if (!primary) {
                throw statusError(`The account has no ${what.name}`, what.notFound, 404);
            }
            this.defaults.set(feature, primary.id);
        }
        return this.defaults.get(feature);
    }

    /**
     * "primary" stands for the default calendar, address book or task list on every backend
     */
    async resolveAliases(backend, args) {
        for (const [feature, { collectionArg }] of Object.entries(FEATURE_DEFS)) {
            if (args[collectionArg] === 'primary') {
                args = Object.assign({}, args, { [collectionArg]: await this.defaultId(backend, feature) });
            }
        }
        return args;
    }

    syncEnabled(feature, accountData) {
        return !!accountData[FEATURE_DEFS[feature].syncFlag];
    }

    emit(event, data) {
        return this.client.notify(null, event, data).catch(err => this.logger.error({ msg: 'Failed to queue webhook', event, err }));
    }

    // Changes made through the API fire the same webhooks as changes made anywhere else
    async recordOwnChange(def, args, result, signal) {
        const { collectionArg, itemArg } = FEATURE_DEFS[def.feature];
        const collection = args[collectionArg];
        const ctx = {
            index: indexUntil(signal, this.index),
            emit: (event, data) => (signal.aborted ? false : this.emit(event, data)),
            feature: def.feature,
            collection
        };
        if (def.own === 'deleted') {
            await recordLocalChange(Object.assign(ctx, { deletedId: (result && result.id) || args[itemArg] }));
        } else if (result && result.id) {
            await recordLocalChange(Object.assign(ctx, { item: result }));
        }
    }

    /**
     * One page of the events of several calendars, or of all of them. Each calendar is read once,
     * however often it is named, and all of them share one limit
     */
    async listEventsPage(backend, { calendars, query, filter }) {
        const named = calendars && calendars.length ? calendars : (await backend.listCalendars()).map(calendar => calendar.id);
        const ids = new Set();
        for (const id of new Set(named)) {
            ids.add(id === 'primary' ? await this.defaultId(backend, 'calendar') : id);
        }
        const queue = [...ids];
        const limit = listingLimit();
        const events = [];
        // a few at a time: one after another would take the whole command timeout
        while (queue.length) {
            const lists = await Promise.all(queue.splice(0, LISTED_AT_ONCE).map(id => backend.listEvents(id, query, limit)));
            for (const event of lists.flat()) {
                events.push(event);
            }
        }
        return filterEvents(events, filter);
    }

    /**
     * Answers an invitation that arrived by email through the calendar: the copy in the calendar
     * gets the answer and the provider (or the CalDAV server) tells the organizer. A CalDAV
     * calendar that does not hold the invitation yet stores it with the answer; Microsoft 365 and
     * Google put invitations in the calendar themselves, so not finding it there means the email
     * reply is all there is
     * @returns {Promise<{calendarUpdated: boolean, emailed: boolean, event?: Object}>}
     */
    async respondToInvitation(backend, args) {
        // A CalDAV server that does not schedule leaves the organizer to the email reply the route
        // sends, threaded under the invitation; every other calendar tells the organizer itself
        const serverTells = backend.service ? !!(await backend.service('caldav')).serverSchedules : true;
        const found = await backend.findEventByUid(args.uid);
        if (found) {
            // The UID is the sender's choice: only the meeting of the same organizer takes the answer
            const stored = await backend.getEvent(found.calendar, found.id);
            const organizer = ((stored.organizer && stored.organizer.address) || '').toLowerCase();
            if (!organizer || organizer !== String(args.organizer || '').toLowerCase()) {
                return { calendarUpdated: false, emailed: false };
            }
            const event = await backend.respondToEvent(found.calendar, found.id, {
                status: args.status,
                comment: args.comment,
                notify: serverTells ? 'all' : 'none'
            });
            return { calendarUpdated: true, emailed: serverTells, event };
        }
        if (backend.storeInvitation && args.status !== 'declined' && args.content) {
            const stored = await backend.storeInvitation(Buffer.from(args.content, 'base64').toString(), args.status);
            return { calendarUpdated: true, emailed: serverTells, event: await backend.getEvent(stored.calendar, stored.id) };
        }
        return { calendarUpdated: false, emailed: false };
    }

    /**
     * Applies the meeting messages of a new email to a CalDAV calendar whose server leaves
     * scheduling to the client (see DavBackend.applyItip() for the rules). The sender is only known by
     * the From header, so spam and mail that failed the check of that header are left out
     * @param {Object} messageInfo
     * @param {Function} loadAttachment
     */
    async handleIncomingMessage(messageInfo, loadAttachment) {
        const accountData = await this.accountData();
        if ((await this.kind(accountData)) !== 'dav' || !this.syncEnabled('calendar', accountData)) {
            return;
        }
        if (NOT_RECEIVED.has(messageInfo.messageSpecialUse) || failsDmarc(messageInfo.headers)) {
            this.logger.info({ msg: 'Meeting message not applied to the calendar', folder: messageInfo.messageSpecialUse, id: messageInfo.id });
            return;
        }
        const backend = await this.backend(accountData);
        const sender = messageInfo.from && messageInfo.from.address;
        // for all parts together: the sender decides how many there are
        const budget = createBudget(MAX_ICAL_TIME);
        const seen = new Set();
        let applied = false;
        for (const part of calendarParts(messageInfo.attachments)) {
            // loaded into a copy: content set on the message's own attachment would end up in the
            // messageNew payload whatever notifyAttachments says
            const copy = Object.assign({}, part);
            await loadAttachment(copy);
            if (!copy.content) {
                continue;
            }
            const text = Buffer.from(copy.content, 'base64').toString();
            let invitation;
            try {
                invitation = budget.run(() => parseInvitation(text));
            } catch {
                continue;
            }
            if (!invitation || !['REPLY', 'REQUEST', 'CANCEL'].includes(invitation.method) || seen.has(invitation.events[0].uid)) {
                continue;
            }
            seen.add(invitation.events[0].uid);
            const result = await backend.applyItip(text, { sender });
            this.logger.info({
                msg: 'Meeting message checked against the calendar',
                method: invitation.method,
                applied: result.applied,
                reason: result.reason
            });
            applied = applied || result.applied;
        }
        if (applied) {
            this.trigger('calendar');
        }
    }

    async importEvent(backend, args) {
        if (backend.importEvent) {
            return backend.importEvent(args.calendar, args.content, args.options || {});
        }
        const [first, ...exceptions] = eventsFromICalendar(Buffer.from(args.content, 'base64'));
        if (exceptions.some(entry => entry.recurrenceId)) {
            throw statusError(
                'Importing a series with changed occurrences is not supported for this account; import the series alone',
                'UnsupportedOperation',
                400
            );
        }
        const input = Object.assign({}, first);
        delete input.uid;
        delete input.status;
        delete input.sequence;
        return backend.createEvent(args.calendar, input, Object.assign({ notify: 'none' }, args.options || {}));
    }

    async importContacts(backend, args) {
        const cards = splitVCards(Buffer.from(args.content, 'base64'));
        const accountData = await this.accountData();
        const created = [];
        for (const card of cards) {
            let contact;
            if (backend.importContact) {
                contact = await backend.importContact(args.addressBook, card);
            } else {
                const input = vcardToContact(card);
                delete input.uid;
                delete input.photo;
                contact = await backend.createContact(args.addressBook, input);
            }
            created.push(contact);
            if (this.syncEnabled('contacts', accountData)) {
                await this.recordOwnChange({ feature: 'contacts', own: 'saved' }, args, contact).catch(() => false);
            }
        }
        return { contacts: created };
    }

    /**
     * The feature states the account page and the account API report
     */
    async status() {
        const accountData = await this.accountData();
        const kind = await this.kind(accountData);
        const out = {};
        for (const feature of FEATURES) {
            const [access, stored] = await Promise.all([this.access(feature, accountData).catch(() => 'none'), this.index.getStatus(feature)]);
            out[feature] = Object.assign({ access, sync: this.syncEnabled(feature, accountData) }, stored || {}, { kind });
        }
        return out;
    }

    /**
     * Applies changed calendar and contacts settings: the backend is built again (new DAV
     * settings) and the rounds follow the sync switches; a switched-off feature drops its index
     */
    async restart() {
        this.forgetBackend();
        // new DAV settings are discovered again
        await this.client.redis.del(`${REDIS_PREFIX}iam:${this.account}:pim:dav`).catch(() => false);
        const accountData = await this.accountData();
        for (const feature of FEATURES) {
            if (!this.syncEnabled(feature, accountData)) {
                this.unschedule(feature);
                await this.index.dropFeature(feature);
            }
        }
        await this.start();
        return { restarted: true };
    }

    // -- sync rounds

    // the environment variable wins over the setting, see lib/env-setting-overrides.js
    async intervalFor(feature) {
        const key = FEATURE_DEFS[feature].interval;
        return (await getOverridableSettings(key))[key] * 1000;
    }

    /**
     * Starts the sync rounds of the features enabled on the account
     */
    async start() {
        if (!pimFeatureEnabled || this.closed) {
            return;
        }
        const accountData = await this.accountData();
        for (const feature of FEATURES) {
            if (this.syncEnabled(feature, accountData)) {
                this.schedule(feature, 2000 + Math.random() * 3000);
            } else {
                this.unschedule(feature);
            }
        }
    }

    schedule(feature, delay) {
        this.unschedule(feature);
        if (this.closed) {
            return;
        }
        const timer = setTimeout(() => {
            this.timers.delete(feature);
            this.runRound(feature).catch(err => this.logger.error({ msg: 'Sync round failed', feature, err }));
        }, delay);
        timer.unref();
        this.timers.set(feature, timer);
    }

    unschedule(feature) {
        if (this.timers.has(feature)) {
            clearTimeout(this.timers.get(feature));
            this.timers.delete(feature);
        }
    }

    /**
     * Runs a round now, for a push notification. A round already running gets one more after it
     */
    trigger(feature) {
        if (this.running.has(feature)) {
            this.again.add(feature);
            return;
        }
        this.schedule(feature, 500);
    }

    /**
     * A push notification: the provider says a collection of the feature changed, or (renew) that a
     * subscription has to be renewed or recreated
     * @param {Object} args - { feature, renew }
     */
    notify({ feature, renew } = {}) {
        if (!FEATURES.includes(feature)) {
            throw statusError('Unknown feature', 'InputValidationError', 400);
        }
        if (renew) {
            this.push.renewNext.add(feature);
        }
        this.trigger(feature);
        return { queued: true };
    }

    /**
     * Removes the push subscriptions of every feature, ahead of the account's deletion: the
     * requests need the account's token. Never throws
     * @returns {Promise<boolean>} whether anything was removed
     */
    async releasePush() {
        const removed = await Promise.all(FEATURES.map(feature => this.push.stop(feature, () => this.backend())));
        return removed.some(Boolean);
    }

    // A round of an account whose authorization lacks the feature reports that once, not every round
    async reportMissingConsent(feature) {
        const previous = await this.index.getStatus(feature);
        if (!previous || previous.state !== 'needsConsent') {
            await this.index.setStatus(feature, { state: 'needsConsent' });
            await this.emit(PIM_EVENTS.SCOPES_MISSING, { feature });
        }
    }

    // Records a failed round; answers the delay to the next one, or null when sync has to stop
    async recordFailure(feature, err, next) {
        this.logger.warn({ msg: 'Calendar or contacts sync failed', feature, err });
        const stopped = err.code === 'IndexLimitExceeded';
        await this.index.setStatus(feature, { state: stopped ? 'stopped' : 'error', error: err.message, code: err.code || null });
        if (stopped) {
            await this.emit(PIM_EVENTS.SYNC_ERROR, { feature, code: err.code, error: err.message });
            return null;
        }
        return Math.min(next, RETRY_DELAY * 5);
    }

    // An account that signs in as somebody else, or came to read a shared mailbox, starts a new index
    async claimIndex(accountData) {
        const { oauth2, imap, dav, email } = accountData;
        const userPath = graphUserPath(accountData, await this.oauthApp(accountData));
        const login = (dav && dav.auth && dav.auth.user) || (oauth2 && oauth2.auth && oauth2.auth.user) || (imap && imap.auth && imap.auth.user) || email || '';
        // before 2.100.2 a shared mailbox could be indexed from the calendar of the person who signed in
        await this.index.claim(JSON.stringify([await this.kind(accountData), userPath, login.toLowerCase()]), userPath !== 'me');
    }

    async runRound(feature) {
        if (this.closed || this.running.has(feature)) {
            return;
        }
        const { signal } = this.rounds;
        const accountData = await this.accountData();
        if (signal.aborted) {
            return;
        }
        if (!this.syncEnabled(feature, accountData)) {
            await this.push.stop(feature, () => this.backend(accountData));
            await this.index.dropFeature(feature);
            return;
        }
        this.running.add(feature);
        let next = (await this.intervalFor(feature)) * (1 - JITTER + Math.random() * 2 * JITTER);
        try {
            const backend = (await this.access(feature, accountData)) === 'none' ? null : await this.backend(accountData);
            if (signal.aborted) {
                return;
            }
            if (!backend) {
                await this.reportMissingConsent(feature);
                return;
            }
            await this.claimIndex(accountData);
            await syncFeature({
                backend,
                index: indexUntil(signal, this.index),
                emit: (event, data) => (signal.aborted ? false : this.emit(event, data)),
                signal,
                feature,
                limit: Number(await settings.get('pimIndexLimit')) || DEFAULT_INDEX_LIMIT,
                logger: this.logger
            });
            if (!signal.aborted && (await this.push.ensure(feature, backend).catch(() => false))) {
                // pushed: the rounds only catch what a notification missed
                next = PUSH_FALLBACK_INTERVAL * (1 - JITTER + Math.random() * 2 * JITTER);
            }
        } catch (err) {
            if (!signal.aborted) {
                next = await this.recordFailure(feature, err, next);
            }
        } finally {
            this.running.delete(feature);
            if (next !== null && !this.closed) {
                this.schedule(feature, this.again.delete(feature) ? 500 : next);
            }
        }
    }

    close() {
        this.closed = true;
        // a round in progress stores and reports nothing more
        this.rounds.abort();
        this.rounds = new AbortController();
        for (const feature of FEATURES) {
            this.unschedule(feature);
        }
        if (this.backendInstance && this.backendInstance.close) {
            this.backendInstance.close();
        }
    }
}

module.exports = { PimService, OPS, FEATURES };
