'use strict';

// The webhook route form's code-free filter in a browser: condition rows added and removed, the
// "what to send" choice, a template example, the filter test asking the server, the saved route
// read back over the REST API and summarized on its page, a form error per section, and the
// deprecation notices a script route carries on the list and on its own page.
//
// Shares the Playwright webServer and Redis db 14 with the other specs (files run alphabetically
// with one worker); the `pages-` prefix keeps it after happy-path.spec.js.

const { test, expect } = require('./helpers/test');
const { useAdminSession, ensureAdminSession, createApiToken, dismissTokenReveal, trackConsoleErrors } = require('./helpers/bootstrap');

const RUN = Date.now().toString(36);

test.describe('webhook route filter form', () => {
    useAdminSession(test, 'webhook-routes');

    let auth;
    const created = [];

    test.beforeAll(async ({ browser }) => {
        const page = await browser.newPage({ storageState: undefined });
        await ensureAdminSession(page);
        auth = { Authorization: `Bearer ${await createApiToken(page, `e2e routes api ${RUN}`)}` };
        await dismissTokenReveal(page);
        await page.close();
    });

    test.afterAll(async ({ request }) => {
        for (const id of created) {
            await request.delete(`/v1/webhookRoutes/webhookRoute/${id}`, { headers: auth });
        }
    });

    test('conditions and a template are built, tested and saved', async ({ page, request }) => {
        const errors = trackConsoleErrors(page);
        const name = `E2E conditions ${RUN}`;

        await page.goto('/admin/webhooks/new');
        await page.fill('#inputName', name);
        await page.fill('#inputTargetUrl', 'https://hooks.example.com/e2e');
        await page.check('#filterEvent_messageNew');

        // scripts are deprecated silently: a new route offers no Scripts tab and says nothing about them
        await expect(page.locator('#routeModeScripts')).toHaveCount(0);
        await expect(page.getByText(/deprecated/i)).toHaveCount(0);

        // a new route starts without conditions, and says every event passes
        await expect(page.locator('.condition-row')).toHaveCount(0);
        await expect(page.locator('#condition-empty')).toBeVisible();
        await page.click('#condition-add');
        await expect(page.locator('#condition-empty')).toBeHidden();
        await page.fill('#conditionField_0', 'data.from.address');
        await page.selectOption('#conditionOp_0', 'endsWith');
        await page.fill('#conditionValues_0', '@ops.example.com');

        await page.click('#condition-add');
        await page.fill('#conditionField_1', 'data.subject');
        await page.selectOption('#conditionOp_1', 'contains');
        await page.fill('#conditionValues_1', 'urgent\ncritical');
        await page.locator('.condition-row').nth(1).locator('select[name="conditionCase"]').selectOption('match');

        // a valueless test hides its values; a third row added and removed again leaves no trace
        await page.click('#condition-add');
        await page.selectOption('#conditionOp_2', 'notExists');
        await expect(page.locator('.condition-row').nth(2).locator('.condition-values')).toBeHidden();
        await page.locator('.condition-row').nth(2).locator('.condition-remove').click();
        await expect(page.locator('.condition-row')).toHaveCount(2);

        await page.check('#outputTemplate');
        await expect(page.locator('#output-template')).toBeVisible();
        await expect(page.locator('#output-fields')).toBeHidden();
        await page.click('.template-example[data-example="flat"]');
        expect(JSON.parse(await page.inputValue('#filterTemplate')).subject).toBe('{{data.subject}}');

        // the filter test: the example event fails the first condition, then passes once edited
        await page.click('summary:has-text("Test the filter")');
        await page.click('#filter-test-run');
        await expect(page.locator('#filter-test-verdict')).toContainText('condition 1 does not hold: data.from.address ends with "@ops.example.com"');

        const payload = JSON.parse(await page.inputValue('#filter-test-payload'));
        payload.data.from.address = 'alerts@ops.example.com';
        payload.data.subject = 'URGENT: disk';
        await page.fill('#filter-test-payload', JSON.stringify(payload));
        await page.click('#filter-test-run');
        await expect(page.locator('#filter-test-verdict')).toContainText('condition 2 does not hold', { timeout: 10000 });
        payload.data.subject = 'urgent: disk';
        await page.fill('#filter-test-payload', JSON.stringify(payload));
        await page.click('#filter-test-run');
        await expect(page.locator('#filter-test-verdict')).toHaveText('The route sends this event. The receiver gets this body:');
        const body = JSON.parse(await page.locator('#filter-test-body').textContent());
        expect(body).toMatchObject({ event: 'messageNew', from: 'alerts@ops.example.com', subject: 'urgent: disk' });

        // a tested body can be posted to the target, which needs a target URL first
        const targetUrl = await page.inputValue('#inputTargetUrl');
        await page.fill('#inputTargetUrl', '');
        await page.click('#filter-test-send-btn');
        await expect(page.locator('#filter-test-send-result')).toHaveText('Enter the target URL first.');
        await page.fill('#inputTargetUrl', targetUrl);
        // and a new verdict withdraws the offer made for the previous body
        payload.data.subject = 'calm';
        await page.fill('#filter-test-payload', JSON.stringify(payload));
        await page.click('#filter-test-run');
        await expect(page.locator('#filter-test-verdict')).toContainText('condition 2 does not hold');
        await expect(page.locator('#filter-test-send')).toBeHidden();

        await page.click('button[type="submit"]:has-text("Create webhook route")');
        await expect(page.locator('.card-title')).toContainText(name);
        const id = page.url().split('/').pop();
        created.push(id);

        // the page summarizes the conditions and the body
        const conditions = page.locator('dd').filter({ has: page.locator('ul li') });
        await expect(conditions.locator('li').nth(0)).toHaveText('data.from.address ends with @ops.example.com');
        await expect(conditions.locator('li').nth(1)).toHaveText('data.subject contains urgent or critical (case must match)');
        await expect(page.getByText('A custom JSON body:')).toBeVisible();

        // stored as the API describes it
        const stored = await request.get(`/v1/webhookRoutes/webhookRoute/${id}`, { headers: auth });
        expect(stored.status()).toBe(200);
        const route = await stored.json();
        expect(route.filter.conditions).toEqual([
            { field: 'data.from.address', op: 'endsWith', values: ['@ops.example.com'] },
            { field: 'data.subject', op: 'contains', values: ['urgent', 'critical'], caseSensitive: true }
        ]);
        expect(route.filter.template.messageId).toBe('{{data.id}}');

        // the edit form opens with the same rows and choice
        await page.goto(`/admin/webhooks/webhook/${id}/edit`);
        await expect(page.locator('.condition-row')).toHaveCount(2);
        await expect(page.locator('#conditionField_1')).toHaveValue('data.subject');
        await expect(page.locator('#outputTemplate')).toBeChecked();

        expect(errors).toHaveLength(0);
    });

    test('a choice made before the page script starts still shows its section', async ({ page }) => {
        const errors = trackConsoleErrors(page);
        // The form script starts at DOMContentLoaded, which waits for ace.js. Holding that back
        // opens the window in which a quick click (or the browser restoring the form on Back)
        // changes a radio with no listener attached yet. This used to leave the field list hidden,
        // and made the admin spec's webhook test time out now and then in CI
        let releaseAce;
        const aceHeld = new Promise(resolve => (releaseAce = resolve));
        await page.route('**/static/js/ace/ace.js', async route => {
            await aceHeld;
            await route.continue();
        });

        await page.goto('/admin/webhooks/new', { waitUntil: 'commit' });
        await page.locator('#outputFields').check({ force: true });
        await expect(page.locator('#output-fields')).toBeHidden();

        releaseAce();
        await page.waitForLoadState('load');
        await expect(page.locator('#output-fields')).toBeVisible();
        await expect(page.locator('#output-template')).toBeHidden();
        await page.unroute('**/static/js/ace/ace.js');

        expect(errors, errors.join('\n')).toHaveLength(0);
    });

    test('a choice the browser restores on Back shows its section', async ({ page }) => {
        const errors = trackConsoleErrors(page);
        // Chromium restores form controls after DOMContentLoaded, when the form script has
        // already synced, so the restored choice used to sit beside the server-rendered section
        await page.goto('/admin/webhooks/new');
        await page.locator('#outputTemplate').check({ force: true });
        await page.goto('/admin/webhooks');
        await page.goBack();
        await expect(page.locator('#outputTemplate')).toBeChecked();
        await expect(page.locator('#output-template')).toBeVisible();
        await expect(page.locator('#output-fields')).toBeHidden();

        expect(errors, errors.join('\n')).toHaveLength(0);
    });

    test('a broken condition and a broken template are both reported', async ({ page }) => {
        const errors = trackConsoleErrors(page);
        await page.goto('/admin/webhooks/new');
        await page.fill('#inputName', `E2E broken ${RUN}`);
        await page.check('#filterEvent_messageNew');
        await page.click('#condition-add');
        await page.fill('#conditionField_0', 'data subject');
        await page.fill('#conditionValues_0', 'x');
        await page.check('#outputTemplate');
        await page.fill('#filterTemplate', '{"a": "{{data.subject}"');
        await page.click('button[type="submit"]:has-text("Create webhook route")');

        await expect(page.locator('#filterConditions-error')).toContainText('"data subject" is not a field path');
        await expect(page.locator('#output-template')).toContainText('This is not valid JSON');
        // the values typed are kept
        await expect(page.locator('#conditionField_0')).toHaveValue('data subject');
        expect(errors).toHaveLength(0);
    });

    test('a route with scripts is marked deprecated on the list and on its page', async ({ page, request }) => {
        const errors = trackConsoleErrors(page);
        const name = `E2E script route ${RUN}`;
        const res = await request.post('/v1/webhookRoutes', {
            headers: auth,
            data: { name, targetUrl: 'https://hooks.example.com/script', enabled: false, content: { fn: 'return true;' } }
        });
        expect(res.status()).toBe(200);
        const { id } = await res.json();
        created.push(id);

        await page.goto('/admin/webhooks');
        await expect(page.getByText('JavaScript filter or map functions.')).toBeVisible();
        await expect(page.locator('tr', { hasText: name }).getByText('Uses scripts')).toBeVisible();
        // a code-free route carries no badge
        const plain = page.locator('tr', { hasText: `E2E conditions ${RUN}` });
        if (await plain.count()) {
            await expect(plain.getByText('Uses scripts')).toHaveCount(0);
        }

        await page.goto(`/admin/webhooks/webhook/${id}`);
        await expect(page.getByText('This route runs JavaScript filter and map functions, which are deprecated.')).toBeVisible();
        await page.goto(`/admin/webhooks/webhook/${id}/edit`);
        await expect(page.locator('label[for="routeModeScripts"]')).toContainText('Scripts (deprecated)');
        await expect(page.getByText('Scripts are deprecated and stop running after')).toBeVisible();
        // switching to the event filter shows its section in place of the scripts
        await page.click('label[for="routeModeFilter"]');
        await expect(page.locator('#route-mode-filter')).toBeVisible();
        await expect(page.locator('#route-mode-scripts')).toBeHidden();

        // a script in use brings back the script variables it reads, editor and all
        await page.goto('/admin/config/webhooks');
        await expect(page.locator('#script_settings')).toBeVisible();
        await expect(page.locator('#editor-env .ace_content')).toBeAttached();

        // a new route is never offered scripts, whatever other routes run
        await page.goto('/admin/webhooks/new');
        await expect(page.locator('#routeModeScripts')).toHaveCount(0);
        await expect(page.locator('#route-mode-scripts')).toHaveCount(0);
        expect(errors).toHaveLength(0);
    });

    test('a default webhook set by a restricted token says so until the page is saved', async ({ page, request }) => {
        const errors = trackConsoleErrors(page);
        const post = data => request.post('/v1/settings', { headers: auth, data });
        const previous = await (await request.get('/v1/settings?webhookRouteTargetHosts=true', { headers: auth })).json();

        try {
            await post({ webhookRouteTargetHosts: ['hooks.example.com'], webhooksCustomHeaders: [] });
            const minted = await request.post('/v1/tokens', {
                headers: auth,
                data: { description: `e2e target ${RUN}`, scopes: ['api'], permissions: { grants: [{ action: 'write', group: 'webhook-target' }] } }
            });
            expect(minted.status()).toBe(200);
            const { token } = await minted.json();
            const setTarget = targetUrl => request.put('/v1/webhooks/target', { headers: { Authorization: `Bearer ${token}` }, data: { targetUrl } });

            expect((await setTarget('https://other.example.com/in')).status()).toBe(403);
            expect((await setTarget('https://hooks.example.com/in')).status()).toBe(200);

            const notice = page.getByText('This URL was set by an access token with limited permissions.');
            await page.goto('/admin/config/webhooks');
            await expect(page.locator('#settingsWebhooks')).toHaveValue('https://hooks.example.com/in');
            await expect(notice).toBeVisible();

            await page.click('#settings-form button[type="submit"]:has-text("Save changes")');
            await expect(page.locator('#settingsWebhooks')).toHaveValue('https://hooks.example.com/in');
            await expect(notice).toHaveCount(0);
        } finally {
            await post({ webhooks: '', webhookRouteTargetHosts: previous.webhookRouteTargetHosts || [] });
        }
        expect(errors).toHaveLength(0);
    });
});
