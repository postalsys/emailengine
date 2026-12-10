'use strict';

// The calendar, contacts and tasks pages of the admin UI (lib/ui-routes/pim-ui-routes.js), on by
// default: the calendar, contacts and tasks access of an OAuth2 application, and the Calendars,
// contacts and tasks card on an account page with its sync switches
// and CalDAV and CardDAV settings. The account is an IMAP account the worker cannot reach, so the
// card shows the worker's refusal; browsing a real calendar is covered by the unit tier against a
// CalDAV server.
//
// Shares the Playwright webServer and Redis db 14 with the other specs (files run alphabetically
// with one worker).

const { test, expect } = require('./helpers/test');
const { useAdminSession, ensureAdminSession, createApiToken, dismissTokenReveal, trackConsoleErrors, BASE_URL } = require('./helpers/bootstrap');

const RUN = Date.now().toString(36);
const ACCOUNT = `e2e-calendar-${RUN}`;

test.describe('calendar and contacts pages', () => {
    useAdminSession(test, 'calendar');

    let auth;

    test.beforeAll(async ({ browser, request }) => {
        const page = await browser.newPage({ storageState: undefined });
        await ensureAdminSession(page);
        const token = await createApiToken(page, `e2e calendar ${RUN}`);
        await dismissTokenReveal(page);
        await page.close();

        auth = { Authorization: `Bearer ${token}` };
        // port 9 refuses at once, so the account sits in a connection error without dialling out
        const created = await request.post('/v1/account', {
            headers: auth,
            data: {
                account: ACCOUNT,
                name: 'Calendar E2E',
                email: `calendar-${RUN}@example.com`,
                imap: { host: '127.0.0.1', port: 9, secure: false, auth: { user: 'u', pass: 'p' } },
                smtp: false
            }
        });
        expect(created.ok(), `POST /v1/account -> ${created.status()} ${await created.text()}`).toBeTruthy();
    });

    test.afterAll(async ({ request }) => {
        await request.delete(`/v1/account/${ACCOUNT}`, { headers: auth }).catch(() => {});
    });

    test('an OAuth2 application stores the calendar and contacts access it asks for', async ({ page }) => {
        const errors = trackConsoleErrors(page);
        await page.goto(`${BASE_URL}/admin/config/oauth/new?provider=outlook`);

        await page.fill('#name', `E2E Calendar App ${RUN}`);
        await page.fill('#clientId', '00000000-0000-0000-0000-000000000001');
        await page.fill('#clientSecret', 'secret');
        // each level is a radio inside the row's level menu (ui/level-menu): open it, pick the level
        const pick = async (name, level) => {
            await page.locator(`#${name}Toggle`).click();
            await page.locator(`label[for="${name}${level}"]`).click();
            await expect(page.locator(`#${name}Toggle`)).toHaveAttribute('aria-expanded', 'false');
        };
        await expect(page.locator('#calendarAccessNone')).toBeChecked();
        await pick('calendarAccess', 'Read');
        await pick('contactsAccess', 'Write');
        await expect(page.locator('#tasksAccessNone')).toBeChecked();
        await pick('tasksAccess', 'Write');
        await expect(page.locator('#tasksAccessToggle')).toHaveText('Read and write');
        // the scopes beside the rows follow the choices before anything is saved
        await expect(page.locator('#oauth-access tr[data-permission="calendar"]')).toContainText('Calendars.Read');
        await page.getByRole('button', { name: 'Register app' }).click();

        await expect(page).toHaveURL(/\/admin\/config\/oauth\/app\//);
        // the Access card lists each feature with its access and the Graph permissions to grant
        const permissions = page.locator('#oauth-access');
        const row = feature => permissions.locator(`tr[data-permission="${feature}"]`);
        await expect(row('calendar').locator('td[data-label="Access"]')).toHaveText('Read only');
        await expect(row('calendar')).toContainText('Calendars.Read');
        await expect(row('contacts').locator('td[data-label="Access"]')).toHaveText('Read and write');
        await expect(row('contacts')).toContainText('Contacts.ReadWrite');
        await expect(row('tasks').locator('td[data-label="Access"]')).toHaveText('Read and write');
        await expect(row('tasks')).toContainText('Tasks.ReadWrite');

        await page.getByRole('link', { name: 'Edit app' }).click();
        await expect(page.locator('#calendarAccessRead')).toBeChecked();
        await expect(page.locator('#contactsAccessWrite')).toBeChecked();
        await expect(page.locator('#tasksAccessWrite')).toBeChecked();

        expect(errors).toEqual([]);
    });

    test('the edit page switches sync on and keeps the CalDAV and CardDAV settings, the account card shows them', async ({ page, request }) => {
        const errors = trackConsoleErrors(page);
        await page.goto(`${BASE_URL}/admin/accounts/${ACCOUNT}`);

        // the card is read-only and links to the edit page section
        const card = page.locator('#calendar-contacts');
        await expect(card.getByRole('heading', { name: 'Calendars, contacts and tasks' })).toBeVisible();
        await card.getByRole('link', { name: 'Change sync and servers' }).click();
        await expect(page).toHaveURL(new RegExp(`/admin/accounts/${ACCOUNT}/edit#ee-edit-pim`));

        await page.locator('#calendarSync').check();
        await page.locator('#taskSync').check();
        await page.locator('#dav_caldavUrl').fill('https://dav.example.com/caldav/');
        await page.locator('#dav_auth_user').fill('ann@example.com');
        await page.locator('#dav_auth_pass').fill('app-password');
        await page.getByRole('button', { name: 'Save changes' }).click();
        await expect(page).toHaveURL(new RegExp(`/admin/accounts/${ACCOUNT}$`));

        await expect(card.getByText('https://dav.example.com/caldav/')).toBeVisible();
        await expect(card.getByText('ann@example.com')).toBeVisible();

        const stored = await (await request.get(`/v1/account/${ACCOUNT}`, { headers: auth })).json();
        expect(stored.calendarSync).toBe(true);
        expect(stored.contactSync).toBeFalsy();
        expect(stored.taskSync).toBe(true);
        expect(stored.dav.caldavUrl).toBe('https://dav.example.com/caldav/');
        expect(stored.dav.auth).toEqual({ user: 'ann@example.com', pass: '******' });

        // an untouched save keeps the stored password
        await page.goto(`${BASE_URL}/admin/accounts/${ACCOUNT}/edit`);
        await expect(page.locator('#calendarSync')).toBeChecked();
        await expect(page.locator('#taskSync')).toBeChecked();
        await expect(page.locator('#dav_auth_pass')).toHaveAttribute('placeholder', /Stored/);
        await page.getByRole('button', { name: 'Save changes' }).click();
        const again = await (await request.get(`/v1/account/${ACCOUNT}`, { headers: auth })).json();
        expect(again.dav.auth).toEqual({ user: 'ann@example.com', pass: '******' });

        expect(errors).toEqual([]);
    });

    test('a list page whose provider cannot be read says why and keeps its tabs', async ({ page }) => {
        // the account cannot connect, so there is nothing to read; the page says so in place of
        // the generic error page and points at the settings that fix it
        await page.goto(`${BASE_URL}/admin/accounts/${ACCOUNT}/calendars`);
        await expect(page.getByText('Cannot read the calendars of this account')).toBeVisible();
        await expect(page.getByRole('link', { name: 'Change sync and servers' })).toHaveAttribute('href', `/admin/accounts/${ACCOUNT}/edit#ee-edit-pim`);
        await page.getByRole('navigation', { name: 'Calendars, contacts and tasks' }).getByRole('link', { name: 'Tasks' }).click();
        await expect(page.getByText('Cannot read the tasks of this account')).toBeVisible();
    });
});
