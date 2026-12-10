'use strict';

// Admin pages for calendars, contacts and tasks (lib/pim): a read-only browser of the account's
// calendars, address books and task lists, with the raw iCalendar and vCard of events and contacts.
// The card on the account page and its form are in lib/ui-routes/account-routes.js.
// Registered only while the feature switch is on (lib/pim/feature.js). Everything goes through
// Account.pimCall(), so the pages see what the API sees, from the worker that holds the account.

const Joi = require('joi');

const { redis } = require('../db');
const { Account } = require('../account');
const getSecret = require('../get-secret');
const { failAction } = require('../tools');
const { accountIdSchema } = require('../schemas');
const { pimFeatureEnabled } = require('../pim/feature');
const { adminUrl, throwAsBoom, windowedPageLinks } = require('./route-helpers');
const listPage = require('./pim-list-page');
const { agendaStart, safeColor, eventView, taskView, compareTasks, browseNav, lastDayOf, startOf } = require('../pim/ui-format');

const AGENDA_DAYS = 30;
const DAY = 24 * 3600 * 1000;
const PAGE_SIZE = 50;

const idParam = Joi.string().max(1024).required();

const validate = (params, extra) =>
    Object.assign(
        {
            options: { stripUnknown: true, abortEarly: false, convert: true },
            failAction,
            params: Joi.object(Object.assign({ account: accountIdSchema.required() }, params || {}))
        },
        extra || {}
    );

/**
 * Loads the account (a 404 for one that does not exist) and runs one operation on it
 * @returns {Promise<{accountObject: Object, accountData: Object, result: *}>}
 */
async function pimCall(request, call, op, args) {
    const accountObject = new Account({ redis, account: request.params.account, call, secret: await getSecret() });
    try {
        const accountData = await accountObject.loadAccountData();
        return { accountObject, accountData, result: op ? await accountObject.pimCall(op, args) : null };
    } catch (err) {
        throwAsBoom(err);
    }
}

function registerCalendarPages(server, call) {
    server.route({
        method: 'GET',
        path: '/admin/accounts/{account}/calendars',
        handler: (request, h) =>
            listPage(request, h, call, 'listCalendars', 'calendars', async ({ accountObject, accountData, result }) => {
                // a CalDAV collection that holds only tasks is a task list, shown on the Tasks page
                const calendars = result.filter(calendar => !calendar.components || calendar.components.includes('event'));
                const selected = calendars.filter(calendar => !request.query.calendar || calendar.id === request.query.calendar);
                // the window starts on the day asked for, today by default, and pages by AGENDA_DAYS
                const start = agendaStart(request.query.from);
                const end = new Date(start.getTime() + AGENDA_DAYS * DAY);
                const windowHref = offset => {
                    const params = new URLSearchParams({ from: new Date(start.getTime() + offset * AGENDA_DAYS * DAY).toISOString().slice(0, 10) });
                    if (request.query.calendar) {
                        params.set('calendar', request.query.calendar);
                    }
                    return adminUrl`/admin/accounts/${accountData.account}/calendars` + `?${params}`;
                };
                const lists = await Promise.all(
                    selected.map(calendar =>
                        accountObject
                            .pimCall('listEvents', { calendar: calendar.id, query: { start: start.toISOString(), end: end.toISOString(), expand: true } })
                            .then(events => events.map(event => Object.assign({ calendarName: calendar.name }, event)))
                            .catch(err => {
                                request.logger.warn({ msg: 'Failed to list calendar events', account: accountData.account, calendar: calendar.id, err });
                                return [];
                            })
                    )
                );
                const events = lists
                    .flat()
                    .filter(event => event.status !== 'cancelled')
                    .sort((a, b) => startOf(a) - startOf(b))
                    .map(event =>
                        Object.assign(event, {
                            lastDay: lastDayOf(event),
                            href: adminUrl`/admin/accounts/${accountData.account}/calendar/${event.calendar}/event/${event.id}`
                        })
                    );
                return h.view('accounts/calendars', {
                    pageTitle: `Calendars - ${accountData.email}`,
                    menuAccounts: true,
                    account: accountData,
                    // a provider's colour goes into a style attribute, so only a plain hex colour does
                    browseNav: browseNav(accountData.account, 'calendars'),
                    calendars: calendars.map(calendar => Object.assign({}, calendar, { color: safeColor(calendar.color) })),
                    selectedCalendar: request.query.calendar || null,
                    events,
                    agendaDays: AGENDA_DAYS,
                    windowStart: start.toISOString(),
                    // the last day shown: the window's end is exclusive
                    windowEnd: new Date(end.getTime() - DAY).toISOString(),
                    earlierHref: windowHref(-1),
                    laterHref: windowHref(1)
                });
            }),
        options: {
            validate: validate(null, {
                query: Joi.object({
                    calendar: Joi.string().max(1024).empty(''),
                    from: Joi.string()
                        .pattern(/^\d{4}-\d{2}-\d{2}$/)
                        .empty('')
                })
            })
        }
    });

    server.route({
        method: 'GET',
        path: '/admin/accounts/{account}/calendar/{calendar}/event/{event}',
        async handler(request, h) {
            const args = { calendar: request.params.calendar, event: request.params.event };
            const { accountObject, accountData } = await pimCall(request, call);
            const [event, ics] = await Promise.all([
                accountObject.pimCall('getEvent', args).catch(throwAsBoom),
                accountObject.pimCall('getEventICalendar', args).catch(() => null)
            ]);
            return h.view('accounts/calendar-event', {
                pageTitle: `${event.title || 'Event'} - ${accountData.email}`,
                menuAccounts: true,
                account: accountData,
                event: eventView(event),
                raw: ics
            });
        },
        options: { validate: validate({ calendar: idParam, event: idParam }) }
    });
}

function registerContactPages(server, call) {
    server.route({
        method: 'GET',
        path: '/admin/accounts/{account}/contacts',
        handler: (request, h) =>
            listPage(request, h, call, 'listAddressBooks', 'contacts', async ({ accountObject, accountData, result: addressBooks }) => {
                const current = addressBooks.find(book => book.id === request.query.addressBook) || addressBooks.find(book => book.primary) || addressBooks[0];
                const contacts = current ? await accountObject.pimCall('listContacts', { addressBook: current.id }).catch(throwAsBoom) : [];
                const query = (request.query.query || '').toLowerCase();
                const matching = contacts.filter(
                    contact => !query || JSON.stringify([contact.name, contact.emails, contact.organization]).toLowerCase().includes(query)
                );
                const params = current ? Object.assign({ addressBook: current.id }, request.query.query ? { query: request.query.query } : {}) : {};
                const paged = pageOf(matching, request.query.page, adminUrl`/admin/accounts/${accountData.account}/contacts`, params);
                return h.view(
                    'accounts/contacts',
                    Object.assign(paged.paging, {
                        pageTitle: `Contacts - ${accountData.email}`,
                        menuAccounts: true,
                        account: accountData,
                        browseNav: browseNav(accountData.account, 'contacts'),
                        addressBooks: addressBooks.map(book => Object.assign({ selected: current && book.id === current.id }, book)),
                        current,
                        query: request.query.query || '',
                        total: matching.length,
                        contacts: paged.items.map(contact =>
                            Object.assign({ href: adminUrl`/admin/accounts/${accountData.account}/addressbook/${current.id}/contact/${contact.id}` }, contact)
                        )
                    })
                );
            }),
        options: {
            validate: validate(null, {
                query: Joi.object({
                    addressBook: Joi.string().max(1024).empty(''),
                    query: Joi.string().max(256).empty(''),
                    page: Joi.number().integer().min(0).default(0)
                })
            })
        }
    });

    server.route({
        method: 'GET',
        path: '/admin/accounts/{account}/addressbook/{addressBook}/contact/{contact}',
        async handler(request, h) {
            const args = { addressBook: request.params.addressBook, contact: request.params.contact };
            const { accountObject, accountData } = await pimCall(request, call);
            const [contact, vcard] = await Promise.all([
                accountObject.pimCall('getContact', args).catch(throwAsBoom),
                accountObject.pimCall('getContactVCard', args).catch(() => null)
            ]);
            return h.view('accounts/contact', {
                pageTitle: `${(contact.name && contact.name.full) || 'Contact'} - ${accountData.email}`,
                menuAccounts: true,
                account: accountData,
                addressBook: request.params.addressBook,
                contact,
                raw: vcard
            });
        },
        options: { validate: validate({ addressBook: idParam, contact: idParam }) }
    });
}

/**
 * One page of a list and the ui/pagination context for it
 * @param {Array} list
 * @param {number} requested - the page asked for, from 0
 * @param {string} base - the page's path
 * @param {Object} params - the query arguments every page link keeps
 * @returns {{items: Array, paging: Object}}
 */
function pageOf(list, requested, base, params) {
    const pages = Math.max(1, Math.ceil(list.length / PAGE_SIZE));
    const page = Math.min(requested, pages - 1);
    const href = number => `${base}?${new URLSearchParams(Object.assign({}, params, { page: String(number) }))}`;
    return {
        items: list.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE),
        // ui/pagination; the page links count from 1, the page argument from 0
        paging: {
            showPaging: pages > 1,
            prevPage: page > 0 ? href(page - 1) : null,
            nextPage: page < pages - 1 ? href(page + 1) : null,
            pageLinks: windowedPageLinks(pages, page, number => href(number - 1))
        }
    };
}

function registerTaskPages(server, call) {
    server.route({
        method: 'GET',
        path: '/admin/accounts/{account}/tasks',
        handler: (request, h) =>
            listPage(request, h, call, 'listTaskLists', 'tasks', async ({ accountObject, accountData, result: taskLists }) => {
                const current = taskLists.find(list => list.id === request.query.taskList) || taskLists.find(list => list.primary) || taskLists[0];
                const tasks = current ? await accountObject.pimCall('listTasks', { taskList: current.id }).catch(throwAsBoom) : [];
                const today = new Date().toISOString().slice(0, 10);
                const shown = tasks
                    .map(task => taskView(task, today))
                    .filter(task => request.query.completed || !task.done)
                    .sort(compareTasks);
                const params = current ? Object.assign({ taskList: current.id }, request.query.completed ? { completed: 'true' } : {}) : {};
                const paged = pageOf(shown, request.query.page, adminUrl`/admin/accounts/${accountData.account}/tasks`, params);
                const toggle = current
                    ? new URLSearchParams(Object.assign({ taskList: current.id }, request.query.completed ? {} : { completed: 'true' }))
                    : '';
                return h.view(
                    'accounts/tasks',
                    Object.assign(paged.paging, {
                        pageTitle: `Tasks - ${accountData.email}`,
                        menuAccounts: true,
                        account: accountData,
                        browseNav: browseNav(accountData.account, 'tasks'),
                        taskLists: taskLists.map(list => Object.assign({ selected: current && list.id === current.id }, list)),
                        current,
                        showCompleted: !!request.query.completed,
                        toggleHref: adminUrl`/admin/accounts/${accountData.account}/tasks` + `?${toggle}`,
                        // how many completed and cancelled tasks the default view leaves out
                        hiddenDone: tasks.length - shown.length,
                        total: shown.length,
                        tasks: paged.items
                    })
                );
            }),
        options: {
            validate: validate(null, {
                query: Joi.object({
                    taskList: Joi.string().max(1024).empty(''),
                    completed: Joi.boolean().truthy('true', '1').default(false),
                    page: Joi.number().integer().min(0).default(0)
                })
            })
        }
    });
}

function init({ server, call }) {
    if (!pimFeatureEnabled) {
        return;
    }
    registerCalendarPages(server, call);
    registerContactPages(server, call);
    registerTaskPages(server, call);
}

module.exports = init;
