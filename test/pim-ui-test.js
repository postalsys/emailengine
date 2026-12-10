'use strict';

// The admin pages of calendars and contacts (lib/ui-routes/pim-ui-routes.js and its views): what
// the account page card shows for each backend and state, and the read-only browser pages,
// rendered from the real templates.

const test = require('node:test');
const assert = require('node:assert').strict;

const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const exitWhenStandalone = require('./helpers/exit-standalone');
const { compileView } = require('./helpers/admin-templates');
const { agendaStart, startOf, safeColor, safeHttpUrl, lastDayOf, pimAccountView, eventView: eventShape } = require('../lib/pim/ui-format');

registerRedisTeardown(redis);
exitWhenStandalone();

const fakeAccount = answer => ({
    async pimCall(op) {
        assert.equal(op, 'status');
        if (answer instanceof Error) {
            throw answer;
        }
        return answer;
    }
});

const status = (kind, calendar, contacts) => ({
    calendar: Object.assign({ kind, sync: true }, calendar),
    contacts: Object.assign({ kind, sync: false }, contacts)
});

test('pimAccountView()', async t => {
    await t.test('describes each feature of a Graph account', async () => {
        const view = await pimAccountView(
            fakeAccount(status('graph', { access: 'write', state: 'synced', collections: 3, updated: '2027-01-01T00:00:00.000Z' }, { access: 'read' })),
            { account: 'a1', calendarSync: true, oauth2: { provider: 'app' } }
        );
        assert.equal(view.isDav, false);
        assert.equal(view.needsConsent, false);
        const [calendar, contacts] = view.features;
        assert.deepEqual(
            [calendar.enabled, calendar.accessLabel, calendar.state, calendar.collections, calendar.browseHref],
            [true, 'Read and write', { label: 'Synced', variant: 'success' }, 3, '/admin/accounts/a1/calendars']
        );
        assert.deepEqual([contacts.enabled, contacts.accessLabel, contacts.state], [false, 'Read only', null]);
    });

    await t.test('asks for consent when a synced feature has no access', async () => {
        const view = await pimAccountView(fakeAccount(status('google', { access: 'none', state: 'needsConsent' }, { access: 'none' })), {
            account: 'a1',
            calendarSync: true,
            oauth2: { provider: 'app' }
        });
        assert.equal(view.needsConsent, true);
        assert.equal(view.features[0].browseHref, null, 'nothing to browse without access');
    });

    await t.test('offers the DAV settings of an IMAP account and never its password', async () => {
        const view = await pimAccountView(fakeAccount(status('dav', { access: 'write' }, { access: 'write' })), {
            account: 'a/2',
            dav: { caldavUrl: 'https://dav.example.com/', auth: { user: 'ann', pass: 'secret' } }
        });
        assert.equal(view.isDav, true);
        assert.deepEqual(view.dav, { caldavUrl: 'https://dav.example.com/', carddavUrl: '', user: 'ann', hasPass: true, disabled: false });
        assert.equal(view.features[0].browseHref, '/admin/accounts/a%2F2/calendars');
    });

    await t.test('says so when the worker does not answer', async () => {
        const view = await pimAccountView(fakeAccount(new Error('No active handler for requested account')), { account: 'a1' });
        assert.equal(view.statusError, 'No active handler for requested account');
        assert.equal(view.isDav, true, 'an account without OAuth2 is a DAV account');
        assert.deepEqual(
            view.features.map(entry => entry.access),
            [null, null, null]
        );
    });
});

test('taskView() and browseNav()', () => {
    const { taskView, browseNav } = require('../lib/pim/ui-format');
    const late = taskView({ status: 'needsAction', due: { date: '2027-01-01' }, priority: 'high' }, '2027-01-05');
    assert.deepEqual([late.overdue, late.done, late.statusBadge.label, late.priorityBadge.label], [true, false, 'Open', 'High']);
    const done = taskView({ status: 'completed', due: { dateTime: '2027-01-01T10:00:00Z' } }, '2027-01-05');
    assert.deepEqual([done.overdue, done.done, done.priorityBadge], [false, true, null], 'a completed task is never overdue');
    assert.deepEqual(
        browseNav('a/1', 'tasks').map(tab => [tab.label, tab.href, tab.active]),
        [
            ['Calendars', '/admin/accounts/a%2F1/calendars', false],
            ['Contacts', '/admin/accounts/a%2F1/contacts', false],
            ['Tasks', '/admin/accounts/a%2F1/tasks', true]
        ]
    );
});

test('helpers', () => {
    assert.equal(safeColor('#0b8043'), '#0b8043');
    for (const color of ['red', '#12', 'url(x)', '#fff;background:url(x)', null]) {
        assert.equal(safeColor(color), null, String(color));
    }
    assert.ok(startOf({ start: { date: '2027-01-02' } }) > startOf({ start: { dateTime: '2027-01-01T23:00:00Z' } }));
    assert.equal(startOf({}), 0);
    assert.equal(safeHttpUrl('https://meet.example.com/x'), 'https://meet.example.com/x');
    for (const url of ['javascript:alert(1)', 'data:text/html,x', 'not a url', null]) {
        assert.equal(safeHttpUrl(url), null, String(url));
    }
    assert.equal(lastDayOf({ allDay: true, end: { date: '2027-03-01' } }), '2027-02-28', 'the end date of an all-day event is exclusive');
    assert.equal(lastDayOf({ allDay: false, end: { dateTime: '2027-03-01T10:00:00Z' } }), null);
    // the agenda starts at the beginning of the day, so this morning's events are still listed
    assert.equal(agendaStart(null, new Date('2027-01-05T16:24:00Z')).toISOString(), '2027-01-05T00:00:00.000Z');
    assert.equal(agendaStart('2027-02-01', new Date('2027-01-05T16:24:00Z')).toISOString(), '2027-02-01T00:00:00.000Z');
});

test('views', async t => {
    const card = compileView('partials/pim_account_card.hbs');
    const calendarsView = compileView('accounts/calendars.hbs');
    const eventView = compileView('accounts/calendar-event.hbs');
    const contactsView = compileView('accounts/contacts.hbs');
    const contactView = compileView('accounts/contact.hbs');
    const account = { account: 'a1', email: 'ann@example.com' };

    await t.test('the card shows each feature and the servers of an IMAP account, and links to the edit page', async () => {
        const pim = await pimAccountView(fakeAccount(status('dav', { access: 'write', state: 'error', error: 'Login <refused>' }, { access: 'write' })), {
            account: 'a1',
            calendarSync: true,
            dav: { caldavUrl: 'https://dav.example.com/', auth: { user: 'ann', pass: 'secret' } }
        });
        const html = card({ pim, account, crumb: 'c' });
        assert.match(html, /Login &lt;refused&gt;/);
        assert.match(html, /https:\/\/dav\.example\.com\//);
        assert.match(html, /Discovered from the email domain/, 'no CardDAV server set');
        assert.match(html, /href="\/admin\/accounts\/a1\/edit#ee-edit-pim"/);
        assert.doesNotMatch(html, /<form|secret/, 'read-only, and never the password');
        assert.doesNotMatch(card({ pim: Object.assign({}, pim, { isDav: false }), account, crumb: 'c' }), /CalDAV server/);
    });

    await t.test('the edit page section posts the switches, and the DAV settings of an IMAP account', () => {
        const section = compileView('partials/pim_edit_card.hbs');
        const html = section({ pimEdit: { isDav: true, hasPass: true }, values: { calendarSync: true, dav_auth_user: 'ann' }, errors: {} });
        assert.match(html, /name="pim_section" value="true"/);
        assert.match(html, /<input[^>]*id="calendarSync"[^>]*checked/);
        assert.doesNotMatch(html, /<input[^>]*id="contactSync"[^>]*checked/);
        assert.match(html, /placeholder="Stored - leave empty to keep"/);
        assert.doesNotMatch(section({ pimEdit: { isDav: false }, values: {}, errors: {} }), /dav_caldavUrl/);
        assert.equal(section({ pimEdit: null, values: {}, errors: {} }).trim(), '');
    });

    await t.test('the agenda lists events and escapes what the provider sent', () => {
        const html = calendarsView({
            account,
            agendaDays: 30,
            windowStart: '2027-01-01T00:00:00.000Z',
            windowEnd: '2027-01-30T00:00:00.000Z',
            earlierHref: '/e',
            laterHref: '/l',
            calendars: [{ id: 'c1', name: 'Work', primary: true, color: '#0b8043' }],
            events: [
                {
                    title: '<b>Planning</b>',
                    href: '/admin/accounts/a1/calendar/c1/event/e1',
                    start: { dateTime: '2027-01-12T09:00:00Z' },
                    end: { dateTime: '2027-01-12T10:00:00Z' },
                    calendarName: 'Work'
                }
            ]
        });
        assert.match(html, /&lt;b&gt;Planning&lt;\/b&gt;/);
        assert.match(html, /background-color: #0b8043/);
        assert.match(calendarsView({ account, agendaDays: 30, calendars: [], events: [] }), /No events/);
    });

    await t.test('a list page that cannot read its provider names the reason and the way to fix it', () => {
        const html = compileView('accounts/pim-unavailable.hbs')({
            account: { account: 'a/1' },
            title: 'Contacts',
            icon: 'icon-[tabler--address-book]',
            noun: 'contacts',
            reason: 'No CardDAV server was found for the account. <b>x</b>',
            browseNav: []
        });
        assert.match(html, /Cannot read the contacts of this account/);
        assert.match(html, /No CardDAV server was found for the account. &lt;b&gt;x&lt;\/b&gt;/, 'the reason is escaped');
        assert.match(html, /href="\/admin\/accounts\/a%2F1\/edit#ee-edit-pim"/);
    });

    await t.test('an event shows its people and its iCalendar', () => {
        const html = eventView({
            account,
            event: eventShape({
                id: 'e1',
                title: 'Planning',
                start: { dateTime: '2027-01-12T09:00:00Z' },
                end: { dateTime: '2027-01-12T10:00:00Z' },
                organizer: { name: 'Bob', address: 'bob@example.com' },
                attendees: [{ name: 'Ann', address: 'ann@example.com', status: 'accepted' }],
                conference: { url: 'javascript:alert(1)' }
            }),
            raw: 'BEGIN:VCALENDAR\r\nEND:VCALENDAR'
        });
        assert.match(html, /bob@example.com/);
        assert.match(html, /Accepted/);
        assert.match(html, /BEGIN:VCALENDAR/);
        assert.doesNotMatch(html, /javascript:/, 'only an http(s) meeting link');
        assert.doesNotMatch(html, /confirmed/, 'a confirmed event shows no status badge');
    });

    await t.test('contacts page and filter, and one contact with its vCard', () => {
        const list = contactsView({
            account,
            current: { id: 'b1' },
            addressBooks: [{ id: 'b1', name: 'Contacts', primary: true, selected: true }],
            contacts: [{ href: '/x', name: { full: 'Ann Example' }, emails: [{ address: 'ann@example.com' }], phones: [], organization: { name: 'ACME' } }],
            total: 1,
            showPaging: true,
            nextPage: '/admin/accounts/a1/contacts?addressBook=b1&page=1',
            pageLinks: [{ url: '/x', title: 1, active: true }]
        });
        assert.match(list, /Ann Example/);
        assert.match(list, /name="addressBook" value="b1"/);
        assert.match(list, /page&#x3D;1/);
        assert.match(list, /1 contact</);
        const one = contactView({
            account,
            addressBook: 'b1',
            contact: { id: 'k1', name: { full: 'Ann' }, emails: [{ address: 'ann@example.com', type: 'work' }] },
            raw: 'BEGIN:VCARD'
        });
        assert.match(one, /BEGIN:VCARD/);
        assert.match(one, /addressBook&#x3D;b1/);
    });
});

test('the OAuth2 app form offers the calendar and contacts access and keeps the stored choice', () => {
    const { oauth2ProviderData } = require('../lib/oauth2-apps');
    const { scopesPreviewContext, accessFormContext } = require('../lib/ui-routes/oauth-form-context');
    const form = compileView('partials/oauth_form.hbs');
    const context = (provider, baseScopes = 'api', extra = {}) => {
        const values = { provider, baseScopes, calendarAccess: 'read' };
        const create = extra.actionCreate !== false;
        return Object.assign(
            {
                [`active${oauth2ProviderData(provider).caseName}`]: true,
                providerData: oauth2ProviderData(provider),
                values,
                errors: {},
                pubSubApps: [],
                baseScopesApi: baseScopes === 'api',
                baseScopesPubsub: baseScopes === 'pubsub',
                azureClouds: [],
                mainServiceUrl: 'https://ee.example.com',
                actionCreate: create
            },
            scopesPreviewContext(Object.assign({}, values, baseScopes === 'pubsub' ? { baseScopes: 'imap' } : {}), oauth2ProviderData(provider)),
            accessFormContext(values, { create, hidden: create && baseScopes === 'pubsub' }),
            extra
        );
    };
    const html = form(context('outlook'));
    assert.match(html, /<input[^>]*id="calendarAccessRead"[^>]*checked/);
    assert.match(html, /<input[^>]*id="contactsAccessNone"[^>]*checked/, 'an app that never chose starts with no access');
    // a Cloud Pub/Sub app reaches no mailbox: the create form keeps the card hidden for its script to
    // show again when another base scope is chosen, and a stored Pub/Sub app's form leaves it out
    const card = html => (html.match(/<div class="card [^"]*" id="oauth-access"/) || [])[0];
    assert.match(card(form(context('gmailService', 'pubsub'))), /\bhidden\b/);
    assert.doesNotMatch(form(context('gmailService', 'pubsub', { actionCreate: false })), /calendarAccess/);
    assert.ok(card(form(context('gmailService'))));
    assert.doesNotMatch(card(form(context('gmailService'))), /\bhidden\b/);
});

test('pimEditUpdates() turns the edit form section into the account update', () => {
    const { pimEditUpdates } = require('../lib/pim/ui-format');
    assert.deepEqual(pimEditUpdates({}, {}), {}, 'nothing when the section was not on the page');
    assert.deepEqual(pimEditUpdates({ pim_section: true, calendarSync: true }, { oauth2: { provider: 'app' } }), {
        calendarSync: true,
        contactSync: false,
        taskSync: false
    });

    const stored = { dav: { caldavUrl: 'https://dav.example.com/', auth: { user: 'ann', pass: 'secret' } } };
    const same = { pim_section: true, dav_caldavUrl: 'https://dav.example.com/', dav_auth_user: 'ann' };
    assert.ok(!('dav' in pimEditUpdates(same, stored)), 'an untouched section does not rewrite the DAV settings');
    assert.deepEqual(pimEditUpdates(Object.assign({}, same, { dav_auth_pass: 'new' }), stored).dav.auth, { user: 'ann', pass: 'new' });
    assert.deepEqual(pimEditUpdates(Object.assign({}, same, { dav_carddavUrl: 'https://cards.example.com/' }), stored).dav, {
        caldavUrl: 'https://dav.example.com/',
        carddavUrl: 'https://cards.example.com/',
        disabled: false,
        auth: { user: 'ann' }
    });
});
