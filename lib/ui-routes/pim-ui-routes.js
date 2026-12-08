'use strict';

// Admin pages for calendars and contacts (lib/pim): the card on the account page, its two forms
// (the sync switches and the CalDAV/CardDAV settings of an IMAP account), and a read-only browser
// of the account's calendars and address books with the raw iCalendar and vCard of each item.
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
const { safeColor, eventView, lastDayOf, startOf } = require('../pim/ui-format');

const AGENDA_DAYS = 30;
const DAY = 24 * 3600 * 1000;
const CONTACTS_PAGE_SIZE = 50;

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
        async handler(request, h) {
            const { accountObject, accountData, result: calendars } = await pimCall(request, call, 'listCalendars');
            const selected = calendars.filter(calendar => !request.query.calendar || calendar.id === request.query.calendar);
            // the window starts on the day asked for, today by default, and pages by AGENDA_DAYS
            const start = request.query.from ? new Date(`${request.query.from}T00:00:00Z`) : new Date();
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
        },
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
        async handler(request, h) {
            const { accountObject, accountData, result: addressBooks } = await pimCall(request, call, 'listAddressBooks');
            const current = addressBooks.find(book => book.id === request.query.addressBook) || addressBooks.find(book => book.primary) || addressBooks[0];
            const contacts = current ? await accountObject.pimCall('listContacts', { addressBook: current.id }).catch(throwAsBoom) : [];
            const query = (request.query.query || '').toLowerCase();
            const matching = contacts.filter(
                contact => !query || JSON.stringify([contact.name, contact.emails, contact.organization]).toLowerCase().includes(query)
            );
            const pages = Math.max(1, Math.ceil(matching.length / CONTACTS_PAGE_SIZE));
            const page = Math.min(request.query.page, pages - 1);
            const pageHref = number => contactsPageHref(accountData.account, current, request.query.query, number);
            return h.view('accounts/contacts', {
                pageTitle: `Contacts - ${accountData.email}`,
                menuAccounts: true,
                account: accountData,
                addressBooks: addressBooks.map(book => Object.assign({ selected: current && book.id === current.id }, book)),
                current,
                query: request.query.query || '',
                total: matching.length,
                contacts: matching
                    .slice(page * CONTACTS_PAGE_SIZE, (page + 1) * CONTACTS_PAGE_SIZE)
                    .map(contact =>
                        Object.assign({ href: adminUrl`/admin/accounts/${accountData.account}/addressbook/${current.id}/contact/${contact.id}` }, contact)
                    ),
                // ui/pagination; the page links count from 1, the page argument from 0
                showPaging: pages > 1,
                prevPage: page > 0 ? pageHref(page - 1) : null,
                nextPage: page < pages - 1 ? pageHref(page + 1) : null,
                pageLinks: windowedPageLinks(pages, page, number => pageHref(number - 1))
            });
        },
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

function contactsPageHref(account, book, query, page) {
    const params = new URLSearchParams({ addressBook: book.id, page: String(page) });
    if (query) {
        params.set('query', query);
    }
    return adminUrl`/admin/accounts/${account}/contacts` + `?${params}`;
}

function init({ server, call }) {
    if (!pimFeatureEnabled) {
        return;
    }
    registerCalendarPages(server, call);
    registerContactPages(server, call);
}

module.exports = init;
