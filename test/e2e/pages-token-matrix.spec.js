'use strict';

// Access tokens minted through the admin form, then used. pages-tokens.spec.js checks the form
// itself (presets, warnings, the listing labels); this spec checks that what the form posts is the
// credential the operator asked for: every choice the form offers gets a request the minted token
// must be allowed to make and the smallest step past the choice that it must be refused. The same
// axes over the REST API, with the restrictions only the API can set, are in
// test/integration/token-matrix-test.js.
//
// Requests chosen to change nothing when allowed: a malformed payload (validation runs after
// authentication, so a 400 means the token got through), an id that does not exist, or a read.
// The send limit and reply-only cases send real mail to the e2e Ethereal mailbox's own address,
// which happy-path.spec.js registers; they are skipped under EE_E2E_STANDALONE.
//
// Run suite: npm run test:e2e

const crypto = require('node:crypto');
const { request: playwrightRequest } = require('@playwright/test');
const { test, expect } = require('./helpers/test');
const { useAdminSession, createApiToken, dismissTokenReveal, trackConsoleErrors, BASE_URL } = require('./helpers/bootstrap');

const RUN = Date.now();
const BOUND_ACCOUNT = 'e2e-token-matrix';
const OTHER_ACCOUNT = 'e2e-token-matrix-other';
// Registered by happy-path.spec.js, the one mailbox in the run that can send
const MAIL_ACCOUNT = 'e2e-ethereal';

const SCOPE_BOXES = { api: '#scopesAPI', smtp: '#scopesSMTP', 'imap-proxy': '#scopesImapProxy', metrics: '#scopesMetrics' };

// The template section: one probe per action, each harmless when allowed
const TEMPLATE_PROBES = {
    read: api => api.get('/v1/templates'),
    write: api => api.post('/v1/templates/template', { data: {} }),
    destructive: api => api.delete(`/v1/templates/template/e2e-no-such-template-${RUN}`)
};

// Fills the form and mints. `scopes` lists the scope boxes to leave ticked; `actions` and `groups`
// switch the narrowing on and tick exactly those boxes. Returns the token value.
async function mintThroughForm(page, opts) {
    await page.goto(`${BASE_URL}/admin/tokens/new`);
    await page.locator('#description').fill(`e2e matrix ${opts.label} ${RUN}`);

    if (opts.scopes) {
        for (const [scope, selector] of Object.entries(SCOPE_BOXES)) {
            await page.locator(selector).setChecked(opts.scopes.includes(scope));
        }
    }

    if (opts.account) {
        await page.locator('#account-search').fill(opts.account);
        await page.locator('#account-results [role="option"]', { hasText: opts.account }).click();
        await expect(page.locator('#account')).toHaveValue(opts.account);
    }

    if (opts.actions || opts.groups) {
        await page.locator('#permissionsEnabled').check();
        for (const box of await page.locator('input.permission-action, input.permission-group').all()) {
            await box.setChecked(false);
        }
        for (const action of opts.actions || []) {
            await page.locator(`#permissionAction_${action}`).check();
        }
        for (const group of opts.groups || []) {
            await page.locator(`#permissionGroup_${group}`).check();
        }
    }

    if (opts.replyOnly) {
        await page.locator('#tokenReplyOnly').check();
    }
    if (opts.sendLimit) {
        await page.locator('#tokenSendLimitEnabled').check();
        await page.locator('#tokenSendLimitMax').fill(String(opts.sendLimit));
    }
    if (opts.expiresIn) {
        await page.locator('#tokenExpiresIn').selectOption(opts.expiresIn);
    }
    if (opts.expiresAt) {
        await page.locator('#tokenExpiresIn').selectOption('custom');
        await page.locator('#tokenExpiresAt').fill(opts.expiresAt);
    }

    await page.getByRole('button', { name: 'Create access token' }).click();
    await expect(page.locator('#showTokenValue')).toHaveValue(/^[0-9a-f]{64}$/, { timeout: 15000 });
    const token = await page.locator('#showTokenValue').inputValue();
    await dismissTokenReveal(page);
    return token;
}

// The id a token is listed and read under (tokens.tokenId())
const tokenId = token => crypto.createHash('sha256').update(Buffer.from(token, 'hex')).digest('hex');

// Playwright's request context with one token on every call
function client(request, token) {
    const headers = { Authorization: `Bearer ${token}` };
    const call =
        method =>
        (url, options = {}) =>
            request[method](url, Object.assign({}, options, { headers: Object.assign({}, options.headers, headers) }));
    return { get: call('get'), post: call('post'), put: call('put'), delete: call('delete') };
}

async function expectAllowed(response, label) {
    expect([401, 403, 429], `${label}: ${response.status()} ${await response.text()}`).not.toContain(response.status());
}

async function expectRefused(response, label, status, message) {
    const text = await response.text();
    expect(response.status(), `${label}: ${text}`).toBe(status);
    if (message) {
        expect(JSON.parse(text).message, label).toBe(message);
    }
}

test.describe('access tokens minted on the form, used over the API', () => {
    useAdminSession(test, 'token-matrix');

    // A full token for setup and cleanup, minted once. The request fixture belongs to one test, so
    // the client that carries it is rebuilt for each
    let rootToken;
    let root;
    const minted = [];

    test.beforeEach(async ({ page, request }) => {
        if (!rootToken) {
            rootToken = await createApiToken(page, `e2e matrix setup ${RUN}`);
            await dismissTokenReveal(page);
        }
        root = client(request, rootToken);
    });

    test.afterAll(async () => {
        if (!rootToken) {
            return;
        }
        const context = await playwrightRequest.newContext({ baseURL: BASE_URL });
        const cleanup = client(context, rootToken);
        // the setup token last, it deletes the others
        for (const token of minted.concat(rootToken)) {
            await cleanup.delete(`/v1/tokens/${token}`).catch(() => {});
        }
        await cleanup.delete(`/v1/account/${BOUND_ACCOUNT}`).catch(() => {});
        await context.dispose();
    });

    const mint = async (page, opts) => {
        const token = await mintThroughForm(page, opts);
        minted.push(token);
        return token;
    };

    for (const action of Object.keys(TEMPLATE_PROBES)) {
        test(`"${action}" on Templates reaches that one action, and nothing beside it`, async ({ page, request }) => {
            const errors = trackConsoleErrors(page);
            const api = client(request, await mint(page, { label: action, actions: [action], groups: ['template'] }));

            for (const [probeAction, probe] of Object.entries(TEMPLATE_PROBES)) {
                if (probeAction === action) {
                    await expectAllowed(await probe(api), `${probeAction} with ${action}`);
                } else {
                    const res = await probe(api);
                    await expectRefused(res, `${probeAction} with ${action}`, 403, 'Unauthorized permission');
                }
            }
            // the neighbouring section on the same form
            await expectRefused(await api.get('/v1/settings'), 'settings', 403, 'Unauthorized permission');
            await expectRefused(await api.get('/v1/stats'), 'diagnostics', 403, 'Unauthorized permission');
            expect(errors).toEqual([]);
        });
    }

    test('"send" on Sending reaches the submit route, and reading mail stays out of reach', async ({ page, request }) => {
        const api = client(request, await mint(page, { label: 'send', actions: ['send'], groups: ['submit'] }));
        await expectAllowed(await api.post(`/v1/account/${BOUND_ACCOUNT}/submit`, { data: { to: 'not a list' } }), 'submit');
        await expectRefused(await api.get(`/v1/account/${BOUND_ACCOUNT}/messages?path=INBOX`), 'messages', 403, 'Unauthorized permission');
        await expectRefused(await api.get('/v1/templates'), 'templates', 403, 'Unauthorized permission');
    });

    test('two sections with one action: each section, and still only that action', async ({ page, request }) => {
        const api = client(request, await mint(page, { label: 'read two', actions: ['read'], groups: ['template', 'diagnostics'] }));
        await expectAllowed(await api.get('/v1/templates'), 'templates');
        await expectAllowed(await api.get('/v1/stats'), 'diagnostics');
        await expectRefused(await api.post('/v1/templates/template', { data: {} }), 'template write', 403, 'Unauthorized permission');
        await expectRefused(await api.get('/v1/outbox'), 'outbox', 403, 'Unauthorized permission');
    });

    test('the Read only preset mints a token that reads and does not change', async ({ page, request }) => {
        await page.goto(`${BASE_URL}/admin/tokens/new`);
        await page.locator('#description').fill(`e2e matrix preset ${RUN}`);
        await page.locator('#permissionsEnabled').check();
        await page.getByRole('button', { name: 'Read only' }).click();
        await page.getByRole('button', { name: 'Create access token' }).click();
        await expect(page.locator('#showTokenValue')).toHaveValue(/^[0-9a-f]{64}$/, { timeout: 15000 });
        const token = await page.locator('#showTokenValue').inputValue();
        minted.push(token);
        await dismissTokenReveal(page);

        const api = client(request, token);
        await expectAllowed(await api.get('/v1/accounts'), 'account list');
        await expectRefused(await api.post(`/v1/account/${BOUND_ACCOUNT}/mailbox`, { data: {} }), 'folder create', 403, 'Unauthorized permission');
        await expectRefused(await api.put(`/v1/account/${BOUND_ACCOUNT}/messages/delete`, { data: {} }), 'bulk delete', 403, 'Unauthorized permission');
        await expectRefused(await api.post(`/v1/account/${BOUND_ACCOUNT}/submit`, { data: {} }), 'send', 403, 'Unauthorized permission');
    });

    test('scopes: API reaches the REST API, SMTP or IMAP proxy alone do not', async ({ page, request }) => {
        await expectAllowed(await client(request, await mint(page, { label: 'api', scopes: ['api'] })).get('/v1/stats'), 'api scope');
        for (const scope of ['smtp', 'imap-proxy']) {
            const res = await client(request, await mint(page, { label: scope, scopes: [scope] })).get('/v1/stats');
            await expectRefused(res, `${scope} scope`, 403, 'Unauthorized scope');
        }
    });

    test('an account picked on the form: that account, no other, nothing instance-wide', async ({ page, request }) => {
        await root.delete(`/v1/account/${BOUND_ACCOUNT}`).catch(() => {});
        const created = await root.post('/v1/account', {
            data: { account: BOUND_ACCOUNT, name: 'E2E Token Matrix', email: 'e2e-token-matrix@ethereal.email' }
        });
        expect(created.ok(), await created.text()).toBeTruthy();

        const api = client(request, await mint(page, { label: 'bound', account: BOUND_ACCOUNT }));
        await expectAllowed(await api.get(`/v1/account/${BOUND_ACCOUNT}`), 'own account');
        await expectRefused(await api.get(`/v1/account/${OTHER_ACCOUNT}`), 'another account', 403, 'Unauthorized account');
        await expectRefused(await api.get('/v1/accounts'), 'account list', 403, 'Unauthorized account');
        await expectRefused(await api.get('/v1/stats'), 'instance stats', 403, 'Unauthorized account');

        // bound and narrowed together
        const reader = client(request, await mint(page, { label: 'bound reader', account: BOUND_ACCOUNT, actions: ['read'], groups: ['account'] }));
        await expectAllowed(await reader.get(`/v1/account/${BOUND_ACCOUNT}`), 'bound reader, own account');
        await expectRefused(await reader.get(`/v1/account/${OTHER_ACCOUNT}`), 'bound reader, other account', 403, 'Unauthorized account');
        await expectRefused(await reader.get(`/v1/account/${BOUND_ACCOUNT}/mailboxes`), 'bound reader, folders', 403, 'Unauthorized permission');
    });

    test('expiry: the date the form names is the date on the token', async ({ page }) => {
        const day = new Date(Date.now() + 3 * 24 * 3600 * 1000).toISOString().slice(0, 10);
        const custom = await mint(page, { label: 'custom expiry', expiresAt: day });
        const record = await (await root.get(`/v1/tokens/${tokenId(custom)}`)).json();
        expect(record.expires, JSON.stringify(record)).toBeTruthy();
        const expires = new Date(record.expires).getTime();
        // the end of the chosen day in some timezone: within a day either side of its start
        expect(Math.abs(expires - new Date(`${day}T00:00:00Z`).getTime())).toBeLessThanOrEqual(48 * 3600 * 1000);

        const thirty = await mint(page, { label: '30d expiry', expiresIn: '30d' });
        const thirtyRecord = await (await root.get(`/v1/tokens/${tokenId(thirty)}`)).json();
        const days = (new Date(thirtyRecord.expires).getTime() - Date.now()) / (24 * 3600 * 1000);
        expect(days).toBeGreaterThan(29);
        expect(days).toBeLessThanOrEqual(30.01);

        const never = await mint(page, { label: 'no expiry' });
        expect((await (await root.get(`/v1/tokens/${tokenId(never)}`)).json()).expires).toBeFalsy();
    });

    test.describe('the send safeguards over real mail', () => {
        let ownAddress;
        let storedMessage;

        test.beforeEach(async () => {
            const account = await root.get(`/v1/account/${MAIL_ACCOUNT}`);
            if (account.status() !== 200) {
                test.skip(!!process.env.EE_E2E_STANDALONE, 'no mailbox registered (EE_E2E_STANDALONE run)');
                throw new Error('happy-path.spec.js registers the mailbox earlier in the run; check why it failed');
            }
            ownAddress = (await account.json()).email;
            if (!storedMessage) {
                const listing = await (await root.get(`/v1/account/${MAIL_ACCOUNT}/messages?path=INBOX&pageSize=1`)).json();
                storedMessage = listing.messages && listing.messages[0] && listing.messages[0].id;
            }
        });

        test('a send limit of one: one message, then 429, and reads still work', async ({ page, request }) => {
            const api = client(request, await mint(page, { label: 'send limit', account: MAIL_ACCOUNT, sendLimit: 1 }));
            const message = n => ({ data: { to: [{ address: ownAddress }], subject: `e2e token matrix ${RUN} ${n}`, text: 'send limit' } });

            // refused by validation: spends nothing
            expect((await api.post(`/v1/account/${MAIL_ACCOUNT}/submit`, { data: { to: 'not a list' } })).status()).toBe(400);

            const first = await api.post(`/v1/account/${MAIL_ACCOUNT}/submit`, message(1));
            expect(first.status(), await first.text()).toBe(200);
            expect((await first.json()).queueId).toBeTruthy();

            const second = await api.post(`/v1/account/${MAIL_ACCOUNT}/submit`, message(2));
            expect(second.status(), await second.text()).toBe(429);
            expect((await second.json()).code).toBe('SendRateLimited');

            await expectAllowed(await api.get(`/v1/account/${MAIL_ACCOUNT}`), 'a read');
        });

        test('reply-only: a reply goes out, a new message or an added recipient does not', async ({ page, request }) => {
            test.skip(!storedMessage, 'the mailbox has no message to reply to');
            const api = client(request, await mint(page, { label: 'reply only', account: MAIL_ACCOUNT, replyOnly: true }));
            const submit = data => api.post(`/v1/account/${MAIL_ACCOUNT}/submit`, { data });
            const reply = { reference: { message: storedMessage, action: 'reply' }, text: `e2e token matrix reply ${RUN}` };

            const sent = await submit(reply);
            expect(sent.status(), await sent.text()).toBe(200);

            for (const [label, data] of Object.entries({
                'a new message': { to: [{ address: ownAddress }], subject: 'x', text: 'x' },
                'a forward': Object.assign({}, reply, { reference: { message: storedMessage, action: 'forward' } }),
                'a reply with a recipient': Object.assign({}, reply, { cc: [{ address: 'someone@example.com' }] })
            })) {
                const res = await submit(data);
                expect(res.status(), `${label}: ${await res.text()}`).toBe(403);
                expect((await res.json()).code, label).toBe('ReplyOnly');
            }
        });
    });
});
