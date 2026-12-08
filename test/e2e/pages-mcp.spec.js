'use strict';

// The MCP consent prompt (/admin/mcp/authorize) and the MCP config page's generator, driven in a
// browser: the page starts with instance management at Observe and no mail access, the mail
// levels appear behind their checkbox, the tool count follows both sections, and approving mints
// a token whose scopes are the sections that were not declined.
//
// The consent prompt is the one MCP surface a person reaches from outside the admin app, so its
// starting position is what an operator who reads nothing else ends up approving - which is why
// the defaults are asserted here and not only in the unit tier.
//
// Shares the Playwright webServer and Redis db 14 with the other specs (files run alphabetically
// with one worker). The `pages-` prefix matters: a spec sorting before happy-path.spec.js breaks its
// fresh-instance assertions, and only in CI.
//
// Run once:  npm run test:e2e:install
// Run suite: npm run test:e2e

const { test, expect } = require('./helpers/test');
const { useAdminSession, createApiToken, trackConsoleErrors, setPickedAccount, BASE_URL } = require('./helpers/bootstrap');

const REDIRECT_URI = 'https://claude.ai/api/mcp/auth_callback';

// A PKCE challenge of the right shape; the code is never exchanged here, so its verifier is not
// needed
const CODE_CHALLENGE = 'a'.repeat(43);

test.describe('MCP consent and generator pages', () => {
    useAdminSession(test, 'mcp');

    let apiToken;
    let clientId;

    test.beforeAll(async ({ browser, request }) => {
        const page = await browser.newPage();
        apiToken = await createApiToken(page, 'e2e mcp pages');
        await page.close();

        // The OAuth flow needs the endpoint on, OAuth sign-in on, and a Service URL to publish
        const settings = await request.post(`${BASE_URL}/v1/settings`, {
            headers: { Authorization: `Bearer ${apiToken}` },
            data: { mcpEnabled: true, mcpOAuthEnabled: true, serviceUrl: BASE_URL }
        });
        expect(settings.ok()).toBeTruthy();

        const registration = await request.post(`${BASE_URL}/mcp/oauth/register`, {
            data: { redirect_uris: [REDIRECT_URI], client_name: 'e2e consent client' }
        });
        expect(registration.status()).toBe(201);
        clientId = (await registration.json()).client_id;
    });

    const authorizeUrl = extra => {
        const params = new URLSearchParams(
            Object.assign(
                {
                    client_id: clientId,
                    redirect_uri: REDIRECT_URI,
                    response_type: 'code',
                    state: 'e2e-state',
                    code_challenge: CODE_CHALLENGE,
                    code_challenge_method: 'S256'
                },
                extra || {}
            )
        );
        return `${BASE_URL}/admin/mcp/authorize?${params.toString()}`;
    };

    test('the consent prompt starts with management at Observe and mail declined', async ({ page }) => {
        const errors = trackConsoleErrors(page);
        await page.goto(authorizeUrl());

        await expect(page.getByRole('heading', { name: /An MCP client wants to connect/ })).toBeVisible();
        // The verified return address leads; the name the client gave itself is labelled
        await expect(page.getByText('https://claude.ai', { exact: true })).toBeVisible();
        await expect(page.getByText('e2e consent client')).toBeVisible();
        await expect(page.getByText('Unverified')).toBeVisible();
        await expect(page.locator('#manage_observe')).toBeChecked();
        await expect(page.locator('#mail_none')).toBeChecked();

        // One grant sentence per selected level, and only that one
        await expect(page.locator('[data-section="manage"][data-level="observe"]')).toBeVisible();
        await expect(page.locator('[data-section="manage"][data-level="operate"]')).toBeHidden();
        await expect(page.locator('[data-section="mail"]:visible')).toHaveCount(0);

        // The count follows the sections: the management observe tools, none of the mail ones
        const count = page.locator('#consentToolCount');
        await expect(count).toContainText('MCP tools available');
        await expect(count).toContainText('get_instance_stats');
        await expect(count).not.toContainText('list_messages');
        const observeOnly = (await count.textContent()).match(/(\d+) of (\d+) MCP tools available/);

        // Picking a mail level brings the mail sentence and the mail tools in
        await page.locator('#mail_read').check();
        await expect(page.locator('[data-section="mail"][data-level="read"]')).toBeVisible();
        await expect(count).toContainText('list_messages');
        const withMail = (await count.textContent()).match(/(\d+) of (\d+) MCP tools available/);
        expect(Number(withMail[1])).toBeGreaterThan(Number(observeOnly[1]));
        expect(Number(withMail[2])).toBeGreaterThan(Number(observeOnly[2]));

        // and a wider management level changes the sentence shown
        await page.locator('#manage_operate').check();
        await expect(page.locator('[data-section="manage"][data-level="operate"]')).toBeVisible();
        await expect(page.locator('[data-section="manage"][data-level="observe"]')).toBeHidden();

        expect(errors).toEqual([]);
    });

    test('a client asking for the mail scope starts with mail on and no management', async ({ page }) => {
        await page.goto(authorizeUrl({ scope: 'mcp' }));

        await expect(page.locator('#mail_read')).toBeChecked();
        await expect(page.locator('#manage_none')).toBeChecked();
    });

    test('approving sends the client a code, and declining everything does not', async ({ page }) => {
        // Approving redirects to the client's callback, a real site. A route on the callback would not
        // catch it (a route does not apply to the request a redirect leads to, and a glob's * stops at
        // the query string), so the browser would reach claude.ai. The prompt's own POST is answered
        // here instead: EmailEngine's response is fetched without following it, its redirect target
        // recorded, and the browser given an empty 204, which keeps it on the consent page
        let callback = null;
        await page.route(
            url => url.pathname === '/admin/mcp/authorize',
            async route => {
                if (route.request().method() !== 'POST') {
                    return route.continue();
                }
                const response = await route.fetch({ maxRedirects: 0 });
                const location = response.headers().location || '';
                if (location.startsWith(REDIRECT_URI)) {
                    callback = new URL(location);
                    return route.fulfill({ status: 204, body: '' });
                }
                return route.fulfill({ response });
            }
        );

        await page.goto(authorizeUrl());
        await page.locator('#manage_none').check();
        await page.getByRole('button', { name: 'Approve' }).click();

        // Nothing to mint: the page says so and stays put
        await expect(page.getByText('Choose at least one kind of access')).toBeVisible();
        expect(page.url()).toContain('/admin/mcp/authorize');
        expect(callback).toBeNull();
        // and the count says there is nothing, rather than "0 of 0 MCP tools available"
        await expect(page.locator('#consentToolCount')).toContainText('No MCP tools available');

        await page.locator('#manage_operate').check();
        await page.locator('#mail_read').check();
        await page.getByRole('button', { name: 'Approve' }).click();

        await expect.poll(() => callback && callback.href).toBeTruthy();
        const url = callback;
        expect(url.searchParams.get('code')).toMatch(/^[A-Za-z0-9_-]{20,}$/);
        expect(url.searchParams.get('state')).toBe('e2e-state');
        expect(url.searchParams.get('iss')).toBe(BASE_URL);
    });

    test('the generator says how many tools the chosen sections leave', async ({ page }) => {
        // The count is uiMcpToolCount(), shared with the access-token form and the consent prompt,
        // auto-wired here from both section radio groups and the account field. What it predicts
        // is asserted against the real tools/list rule in test/mcp-tools-test.js; this covers the
        // other half - that the wiring on the page actually follows every control.
        const errors = trackConsoleErrors(page);
        await page.goto(`${BASE_URL}/admin/config/mcp`);
        await page.locator('#mcp-connect-tab').click();

        const count = page.locator('#mcpGenToolCount');
        const counted = async () => {
            await expect(count).toContainText('MCP tools available');
            const match = (await count.textContent()).match(/(\d+) of (\d+) MCP tools available/);
            expect(match).not.toBeNull();
            return { available: Number(match[1]), offered: Number(match[2]) };
        };

        // Observe-only management with mail declined is the starting position, so the count is
        // there before anything is touched, and it is a strict subset of the catalog
        const observe = await counted();
        expect(observe.available).toBeGreaterThan(0);
        expect(observe.available).toBeLessThan(observe.offered);

        // The names are folded behind the count, and stay open across a repaint once opened
        const names = count.locator('details');
        await expect(names).not.toHaveAttribute('open', '');
        await count.getByText('Show tool names').click();
        await expect(names).toHaveAttribute('open', '');
        await expect(count.getByText('get_instance_stats')).toBeVisible();

        // Adding read-only mail brings the mailbox tools in
        await page.locator('#mcpGen_mail_read').check();
        const withMail = await counted();
        expect(withMail.available).toBeGreaterThan(observe.available);

        // The widest choice of both sections still leaves out nothing but the tools no MCP
        // surface offers; every tool on the page survives
        await page.locator('#mcpGen_manage_administer').check();
        await page.locator('#mcpGen_mail_full').check();
        // calendars and contacts, while that feature is on, as it is by default
        await page.locator('#mcpGen_calendar_full').check();
        const everything = await counted();
        expect(everything.available).toBe(everything.offered);
        await expect(count.locator('details')).toHaveAttribute('open', '');

        // And limiting the client to one account takes the instance-wide tools away from it
        await setPickedAccount(page, '#mcpGenAccount', 'some-account');
        await expect(count).toContainText('the instance-wide tools are not offered');
        await expect(count).toContainText('list_accounts');

        expect(errors).toEqual([]);
    });

    test('the generator mints a token for the sections chosen, management first', async ({ page, request }) => {
        const errors = trackConsoleErrors(page);
        await page.goto(`${BASE_URL}/admin/config/mcp`);
        await page.locator('#mcp-connect-tab').click();

        await expect(page.locator('#mcpGen_manage_observe')).toBeChecked();
        await expect(page.locator('#mcpGen_mail_none')).toBeChecked();

        const count = page.locator('#mcpGenToolCount');
        await expect(count).toContainText('MCP tools available');
        await expect(count).not.toContainText('list_messages');

        const description = `e2e generator ${Date.now()}`;
        await page.locator('#mcpGenLabel').fill(description);
        await page.locator('#mcpGen_mail_read').check();
        await page.locator('#mcpGen_manage_operate').check();

        await page.locator('#mcpGenSubmit').click();
        await expect(page.locator('#mcpGenResult')).toBeVisible({ timeout: 15000 });
        await expect(page.locator('#mcpGenJsonCfg')).toContainText('Authorization');

        // One setup per client, every one carrying the same freshly minted token
        const claudeCmd = page.locator('#mcpGenClaudeCmd');
        await expect(claudeCmd).toBeVisible();
        await expect(claudeCmd).toContainText('claude mcp add --transport http emailengine');
        const minted64 = ((await claudeCmd.textContent()).match(/Bearer ([0-9a-f]{64})/) || [])[1];
        expect(minted64).toBeTruthy();

        await page.locator('#mcpGenClientCursor-tab').click();
        const cursorCfg = JSON.parse(await page.locator('#mcpGenCursorCfg').textContent());
        expect(cursorCfg.mcpServers.emailengine.url).toMatch(/\/mcp$/);
        expect(cursorCfg.mcpServers.emailengine.headers.Authorization).toBe(`Bearer ${minted64}`);

        await page.locator('#mcpGenClientClaudeApps-tab').click();
        await expect(page.locator('#mcpGenClientClaudeApps')).toContainText('custom connector');

        await page.locator('#mcpGenClientOther-tab').click();
        await expect(page.locator('#mcpGenGenericCfg')).toContainText(`Authorization: Bearer ${minted64}`);
        await expect(page.locator('#mcpGenCurlCheck')).toContainText('"method":"initialize"');
        // The manual block shows the same snippets with a placeholder, never a real token
        await expect(page.locator('#mcpManualClaudeCmd')).toContainText('Bearer <access token>');

        // A second press mints a second token, and the button now says so
        await expect(page.locator('#mcpGenSubmit')).toHaveText('Generate another token');

        // What reached Redis: both scopes, and the union of the two levels as an explicit list
        const listing = await request.get(`${BASE_URL}/v1/tokens?query=${encodeURIComponent(description)}`, {
            headers: { Authorization: `Bearer ${apiToken}` }
        });
        expect(listing.ok()).toBeTruthy();
        const minted = (await listing.json()).tokens.find(entry => entry.description === `MCP: ${description}`);
        expect(minted).toBeTruthy();
        expect(minted.scopes).toEqual(['mcp-manage', 'mcp']);
        expect(minted.permissions.grants.some(grant => grant.action === 'write' && grant.group === 'settings')).toBe(true);
        expect(minted.permissions.grants.some(grant => grant.action === 'read' && grant.group === 'message')).toBe(true);
        expect(minted.permissions.grants.some(grant => grant.action === 'write' && grant.group === 'message')).toBe(false);

        expect(errors).toEqual([]);
    });

    test('the send safeguards are offered beside a mail level that can send', async ({ page }) => {
        const errors = trackConsoleErrors(page);
        await page.goto(authorizeUrl());
        const block = page.locator('#consentSendRestrictions');

        await expect(block).toBeHidden();
        await page.locator('#mail_read').check();
        await expect(block).toBeHidden();
        // Drafts only saves drafts and sends nothing
        await page.locator('#mail_drafts').check();
        await expect(page.locator('[data-section="mail"][data-level="drafts"]')).toContainText('cannot send email');
        await expect(block).toBeHidden();

        await page.locator('#mail_mail').check();
        await expect(block).toBeVisible();
        await expect(page.locator('#consentReplyOnly')).not.toBeChecked();
        await expect(page.locator('#consentSendLimitEnabled')).not.toBeChecked();
        await page.locator('#consentSendLimitEnabled').check();
        await expect(page.locator('#consentSendLimitMax')).toHaveValue('20');

        expect(errors).toEqual([]);
    });

    test('the generator mints the send safeguards it offers', async ({ page, request }) => {
        const errors = trackConsoleErrors(page);
        await page.goto(`${BASE_URL}/admin/config/mcp`);
        await page.locator('#mcp-connect-tab').click();

        const block = page.locator('#mcpGenSendRestrictions');
        await expect(block).toBeHidden();
        await page.locator('#mcpGen_mail_mail').check();
        await expect(block).toBeVisible();

        await page.locator('#mcpGenReplyOnly').check();
        await page.locator('#mcpGenSendLimitEnabled').check();
        await page.locator('#mcpGenSendLimitWindow').selectOption('86400');

        const description = `e2e generator safeguards ${Date.now()}`;
        await page.locator('#mcpGenLabel').fill(description);
        await page.locator('#mcpGenSubmit').click();
        await expect(page.locator('#mcpGenResult')).toBeVisible({ timeout: 15000 });

        const listing = await request.get(`${BASE_URL}/v1/tokens?query=${encodeURIComponent(description)}`, {
            headers: { Authorization: `Bearer ${apiToken}` }
        });
        const minted = (await listing.json()).tokens.find(entry => entry.description === `MCP: ${description}`);
        expect(minted.restrictions.replyOnly).toBe(true);
        expect(minted.restrictions.sendRateLimit).toEqual({ maxMessages: 20, timeWindow: 86400 });

        expect(errors).toEqual([]);
    });

    test('a signed-out admin is told why the sign-in stands before the consent prompt', async ({ browser }) => {
        // Where the session gate sends a signed-out admin, asked for directly
        const context = await browser.newContext();
        const page = await context.newPage();
        const next = new URL(authorizeUrl());
        await page.goto(`${BASE_URL}/admin/login?next=${encodeURIComponent(next.pathname + next.search)}`);
        // Without an admin password (a standalone run) the login page sends everyone straight on
        test.skip(!new URL(page.url()).pathname.startsWith('/admin/login'), 'this instance has no admin password, so it shows no login page');
        await expect(page.getByText('Sign in to continue authorizing an MCP client')).toBeVisible();

        await page.goto(`${BASE_URL}/admin/login?next=${encodeURIComponent('/admin/accounts')}`);
        await expect(page.getByText('Sign in to continue authorizing an MCP client')).toHaveCount(0);
        await context.close();
    });
});
