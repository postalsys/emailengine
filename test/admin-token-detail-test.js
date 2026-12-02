'use strict';

// The access token pages added with the send restrictions (lib/ui-routes/token-routes.js,
// lib/ui-routes/token-form.js): the create form's defaults, expiry presets and send restrictions,
// the token detail page with its audit trail, the Created column and the details link on the
// list, and the login page note for an admin signing in on the way to the MCP consent prompt.
// Handlers run against a recording server with the real token store on the test Redis; views are
// rendered from the real templates.

const test = require('node:test');
const assert = require('node:assert').strict;

const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const { compileView } = require('./helpers/admin-templates');
const settings = require('../lib/settings');
const tokens = require('../lib/tokens');
const tokenAuditLog = require('../lib/token-audit-log');
const msgpack = require('../lib/msgpack');
const tokenRoutes = require('../lib/ui-routes/token-routes');
const { webhooks } = require('../lib/webhooks');
const { parseTokenExpiry, sendRestrictionsRecord, consentRestrictionsFor, sendRestrictionsView, EXPIRY_PRESETS } = require('../lib/ui-routes/token-form');
const { MCP_SECTIONS, mcpLevel } = require('../lib/token-permission-view');

const created = [];
registerRedisTeardown(redis, async () => {
    for (const token of created) {
        await tokens.delete(token).catch(() => false);
    }
});

// The tokenAuditLog setting as the detail page reads it, for one test: stubbed rather than
// stored, because the setting is instance-wide and other test files share this database
function stubAuditSetting(t, value) {
    const original = settings.get;
    settings.get = async key => (key === 'tokenAuditLog' ? value : original.call(settings, key));
    t.after(() => {
        settings.get = original;
    });
}

const logger = { trace() {}, debug() {}, info() {}, warn() {}, error() {} };
const DAY = 24 * 3600 * 1000;

function routeFinder() {
    const routes = [];
    const server = new Proxy({ route: cfg => routes.push(...[].concat(cfg)) }, { get: (target, prop) => (prop in target ? target[prop] : () => {}) });
    tokenRoutes({ server });
    return (method, path) => routes.find(cfg => cfg.path === path && cfg.method === method);
}

function toolkit() {
    const answers = { views: [], redirects: [] };
    return {
        answers,
        view(template, context) {
            answers.views.push({ template, context });
            return { template, context };
        },
        redirect(url) {
            answers.redirects.push(url);
            return { redirect: url, takeover() {} };
        }
    };
}

function request(overrides) {
    return Object.assign(
        {
            query: {},
            params: {},
            headers: {},
            logger,
            app: { ip: '198.51.100.23' },
            auth: { isAuthenticated: true, credentials: { user: 'admin' }, artifacts: {} },
            async flash() {}
        },
        overrides
    );
}

test('token form parsing', async t => {
    const NOW = Date.UTC(2026, 0, 15, 12, 0, 0);

    await t.test('the presets', () => {
        assert.deepEqual(
            EXPIRY_PRESETS.map(preset => preset.value),
            ['never', '30d', '90d', '1y', 'custom']
        );
        assert.equal(parseTokenExpiry({}, NOW), null);
        assert.equal(parseTokenExpiry({ expiresIn: 'never' }, NOW), null);
        assert.equal(parseTokenExpiry({ expiresIn: '30d' }, NOW).getTime(), NOW + 30 * DAY);
        assert.equal(parseTokenExpiry({ expiresIn: '90d' }, NOW).getTime(), NOW + 90 * DAY);
        assert.equal(parseTokenExpiry({ expiresIn: '1y' }, NOW).getTime(), NOW + 365 * DAY);
    });

    await t.test('a custom date expires at the end of that day, UTC', () => {
        assert.equal(parseTokenExpiry({ expiresIn: 'custom', expiresAt: '2026-01-15' }, NOW).toISOString(), '2026-01-15T23:59:59.999Z');
        assert.equal(parseTokenExpiry({ expiresIn: 'custom', expiresAt: '2027-02-28' }, NOW).toISOString(), '2027-02-28T23:59:59.999Z');
    });

    await t.test('a custom date that is missing, impossible or past is refused with 400', () => {
        for (const expiresAt of [undefined, '', 'tomorrow', '2026-02-30', '2026-13-01', '2026-01-14']) {
            assert.throws(
                () => parseTokenExpiry({ expiresIn: 'custom', expiresAt }, NOW),
                err => err.output.statusCode === 400,
                String(expiresAt)
            );
        }
        assert.throws(
            () => parseTokenExpiry({ expiresIn: '2y' }, NOW),
            err => err.output.statusCode === 400
        );
    });

    await t.test('the send restriction records keep only what was turned on', () => {
        assert.equal(sendRestrictionsRecord(null), null);
        assert.equal(sendRestrictionsRecord({ replyOnly: false, sendRateLimit: null, addresses: null }), null);
        assert.deepEqual(sendRestrictionsRecord({ replyOnly: true, addresses: ['1.2.3.4'] }), { replyOnly: true });
        assert.deepEqual(sendRestrictionsRecord({ sendRateLimit: { maxMessages: 5, timeWindow: 60 } }), { sendRateLimit: { maxMessages: 5, timeWindow: 60 } });

        const full = mcpLevel(MCP_SECTIONS.mail, 'full');
        assert.equal(consentRestrictionsFor(full, { replyOnly: false, sendLimitEnabled: false, sendLimitMax: 20, sendLimitWindow: 3600 }), null);
        assert.deepEqual(consentRestrictionsFor(full, { replyOnly: false, sendLimitEnabled: true, sendLimitMax: 20, sendLimitWindow: 3600 }), {
            sendRateLimit: { maxMessages: 20, timeWindow: 3600 }
        });

        const posted = { replyOnly: true, sendLimitEnabled: false };
        assert.deepEqual(consentRestrictionsFor(mcpLevel(MCP_SECTIONS.mail, 'full'), posted), { replyOnly: true });
        assert.equal(consentRestrictionsFor(mcpLevel(MCP_SECTIONS.mail, 'drafts'), posted), null, 'a level that cannot send restricts nothing');
        assert.equal(consentRestrictionsFor(null, posted), null);
    });
});

test('the send limit window shows the posted choice, or the suggested hour', () => {
    const selected = view => view.sendLimitWindows.filter(entry => entry.selected).map(entry => entry.value);
    assert.deepEqual(selected(sendRestrictionsView(false)), [3600]);
    assert.deepEqual(selected(sendRestrictionsView(false, { sendLimitWindow: 86400 })), [86400]);
    assert.deepEqual(selected(sendRestrictionsView(false, { sendLimitWindow: '60' })), [60]);

    const html = compileView('partials/send_restrictions.hbs')(Object.assign({ prefix: 'x' }, sendRestrictionsView(true, { sendLimitWindow: 86400 })));
    assert.match(html, /<option value="86400" selected>per day<\/option>/);
    assert.doesNotMatch(html, /<option value="3600" selected>/);
});

test('POST /admin/tokens/new', async t => {
    const route = routeFinder()('POST', '/admin/tokens/new');
    const validate = payload => {
        const { value, error } = route.options.validate.payload.validate(payload, route.options.validate.options);
        assert.ifError(error);
        return value;
    };

    const originalProvision = tokens.provision;
    let provisioned = [];
    t.beforeEach(() => {
        provisioned = [];
        tokens.provision = async opts => {
            provisioned.push(opts);
            return 'b'.repeat(64);
        };
    });
    t.afterEach(() => {
        tokens.provision = originalProvision;
    });

    await t.test('mints the send restrictions and the expiry the form posted', async () => {
        const payload = validate({
            description: 'Support agent',
            scopes: ['api'],
            permissions: null,
            account: '',
            restrictions: { replyOnly: true, sendRateLimit: { maxMessages: 20, timeWindow: 3600 } },
            expiresIn: '30d'
        });
        const result = await route.handler(request({ payload }));
        assert.equal(result.success, true);
        assert.deepEqual(provisioned[0].restrictions, { replyOnly: true, sendRateLimit: { maxMessages: 20, timeWindow: 3600 } });
        assert.ok(provisioned[0].expires instanceof Date);
        assert.ok(Math.abs(provisioned[0].expires.getTime() - (Date.now() + 30 * DAY)) < 60000);
    });

    await t.test('a token with nothing turned on carries no restrictions and no expiry', async () => {
        const payload = validate({ description: 'Plain', scopes: ['api'], restrictions: null });
        await route.handler(request({ payload }));
        assert.equal(provisioned[0].restrictions, undefined);
        assert.equal(provisioned[0].expires, undefined);
    });

    await t.test('reply-only with the SMTP scope is refused', async () => {
        for (const scopes of [['api', 'smtp'], ['*']]) {
            const payload = validate({ description: 'x', scopes, restrictions: { replyOnly: true } });
            const result = await route.handler(request({ payload }));
            assert.equal(result.success, false);
            assert.match(result.message, /SMTP scope/);
        }
        assert.equal(provisioned.length, 0);
    });

    await t.test('a past custom expiry is refused', async () => {
        const payload = validate({ description: 'x', scopes: ['api'], expiresIn: 'custom', expiresAt: '2020-01-01' });
        const result = await route.handler(request({ payload }));
        assert.equal(result.success, false);
        assert.match(result.message, /in the future/);
    });
});

test('GET /admin/tokens/new starts from the API scope', async () => {
    const route = routeFinder()('GET', '/admin/tokens/new');
    const h = toolkit();
    await route.handler(request({ query: { account: null } }), h);
    const ctx = h.answers.views[0].context;
    assert.deepEqual(ctx.values, { scopesAPI: true, account: null });
    assert.deepEqual(
        ctx.expiryPresets.map(preset => preset.value),
        ['never', '30d', '90d', '1y', 'custom']
    );
    assert.deepEqual(ctx.defaultSendLimit, { maxMessages: 20, timeWindow: 3600 });

    const html = compileView('tokens/new.hbs')(Object.assign({ canProvision: true }, ctx));
    assert.match(html, /id="scopesAPI"[^>]*checked/);
    assert.doesNotMatch(html, /id="scopesAll"[^>]*checked/);
    assert.match(html, /id="tokenExpiresIn"/);
    assert.match(html, /id="tokenSendRestrictions"[^>]*/);
    assert.match(html, /id="tokenReplyOnlySmtpNote"/);
    assert.match(html, /id="tokenSendLimitMax"[^>]*value="20"/);
});

test('the token detail page', async t => {
    const find = routeFinder();
    const route = find('GET', '/admin/tokens/token/{token}');
    const template = compileView('tokens/token.hbs');

    await t.test('an unknown token redirects to the list', async () => {
        const h = toolkit();
        await route.handler(request({ params: { token: 'c'.repeat(64) }, query: { page: 1 } }), h);
        assert.deepEqual(h.answers.redirects, ['/admin/tokens']);
    });

    await t.test('shows the record, its restrictions and the empty states with the audit log off', async t => {
        stubAuditSetting(t, false);
        const token = await tokens.provision({
            description: 'Detail page agent',
            scopes: ['api'],
            permissions: { actions: ['read', 'send'], groups: ['message', 'submit'] },
            restrictions: { replyOnly: true, sendRateLimit: { maxMessages: 20, timeWindow: 3600 }, addresses: ['10.0.0.0/8'] },
            expires: Date.now() + DAY,
            nolog: true
        });
        created.push(token);

        const h = toolkit();
        await route.handler(request({ params: { token: tokens.tokenId(token) }, query: { page: 1 } }), h);
        const ctx = h.answers.views[0].context;

        assert.equal(h.answers.views[0].template, 'tokens/token');
        assert.equal(ctx.token.description, 'Detail page agent');
        assert.equal(ctx.auditLogEnabled, false);
        assert.deepEqual(ctx.createdRoutes, [], 'the hook for the webhook routes a token creates');
        assert.deepEqual(
            ctx.token.restrictions.map(row => row.label),
            ['Allowed addresses', 'Send limit', 'Reply-only']
        );
        assert.equal(ctx.token.expired, false);
        assert.ok(ctx.token.expiresStr);

        const html = template(ctx);
        assert.match(html, /20 messages per hour/);
        assert.match(html, /The access token audit log is off/);
        assert.match(html, /href="\/admin\/config\/security"/);
        assert.match(html, /Webhook routes created by this token/);
        assert.match(html, /No webhook routes/);
        assert.match(html, /name="token" value="[0-9a-f]{64}"/, 'the delete confirmation posts the token id');
    });

    await t.test('lists the webhook routes the token created, also once it is gone', async t => {
        stubAuditSetting(t, false);
        const token = await tokens.provision({ description: 'Route agent', scopes: ['api'], nolog: true });
        created.push(token);
        const tokenId = tokens.tokenId(token);

        const webhookRoute = await webhooks.create(
            { name: 'Agent route', enabled: false, targetUrl: 'https://hooks.example.com/in', account: 'acc-x', createdBy: tokenId, createdByToken: tokenId },
            { filter: { events: ['*'] } }
        );
        t.after(() => webhooks.del(webhookRoute.id));

        const h = toolkit();
        await route.handler(request({ params: { token: tokenId }, query: { page: 1 } }), h);
        const ctx = h.answers.views[0].context;
        assert.deepEqual(ctx.createdRoutes, [{ id: webhookRoute.id, name: 'Agent route', enabled: false, account: 'acc-x', targetHost: 'hooks.example.com' }]);

        const html = template(ctx);
        assert.ok(html.includes(`href="/admin/webhooks/webhook/${webhookRoute.id}"`));
        assert.match(html, /hooks\.example\.com/);
        assert.doesNotMatch(html, /No webhook routes/);

        // the route outlives its token
        assert.deepEqual(
            (await webhooks.listByToken(tokenId)).map(entry => entry.id),
            [webhookRoute.id]
        );
    });

    await t.test('lists the audit log newest first with the setting on', async t => {
        stubAuditSetting(t, true);
        const token = await tokens.provision({ description: 'Logged', scopes: ['api'], nolog: true });
        created.push(token);
        const tokenId = tokens.tokenId(token);

        // Written the way lib/token-audit-log.js stores them, oldest first, so the test does not
        // switch the instance-wide setting on under the other test files sharing this database
        for (const entry of [
            {
                time: Date.now() - 1000,
                ip: '198.51.100.1',
                method: 'get',
                path: '/v1/stats',
                action: 'read',
                group: 'diagnostics',
                account: null,
                status: 'allowed',
                reason: null
            },
            {
                time: Date.now(),
                ip: '198.51.100.2',
                method: 'post',
                path: '/v1/account/{account}/submit',
                action: 'send',
                group: 'submit',
                account: 'a1',
                status: 'denied',
                reason: 'group'
            }
        ]) {
            await redis.lpushBuffer(tokenAuditLog.logKey(tokenId), msgpack.encode(entry));
        }

        const h = toolkit();
        await route.handler(request({ params: { token: tokenId }, query: { page: 1 } }), h);
        const ctx = h.answers.views[0].context;
        assert.equal(ctx.auditLogEnabled, true);
        assert.equal(ctx.log.total, 2);
        assert.equal(ctx.log.entries[0].path, '/v1/account/{account}/submit', 'newest first');
        assert.equal(ctx.log.entries[0].denied, true);

        const html = template(ctx);
        assert.match(html, /Refused/);
        assert.match(html, /Allowed/);
        assert.match(html, /2 recorded requests/);
        assert.doesNotMatch(html, /audit log is off/);
    });
});

test('the token list links each row to its details and shows when it was created', () => {
    const html = compileView('tokens/index.hbs')({
        data: {
            tokens: [
                {
                    id: 'a'.repeat(64),
                    idShort: 'aaaaaaaa',
                    description: 'Row',
                    access: {},
                    scopes: false,
                    createdStr: '2026-01-01T00:00:00.000Z',
                    detailHref: `/admin/tokens/token/${'a'.repeat(64)}`,
                    sendSummary: 'Replies only; at most 20 messages per hour'
                }
            ],
            total: 1
        },
        canProvision: true,
        filterBar: { active: false }
    });
    assert.match(html, /<th>Created<\/th>/);
    assert.match(html, /data-label="Created"[\s\S]*data-time="2026-01-01T00:00:00.000Z"/);
    assert.match(html, /href="\/admin\/tokens\/token\/a{64}">View details<\/a>/);
    assert.match(html, /Replies only; at most 20 messages per hour/);
});

test('the login page explains a sign-in on the way to the MCP consent prompt', () => {
    const template = compileView('account/login.hbs');
    assert.match(template({ values: { next: '/admin/mcp/authorize?client_id=x' } }), /Sign in to continue authorizing an MCP client/);
    assert.doesNotMatch(template({ values: { next: '/admin/accounts' } }), /authorizing an MCP client/);
    assert.doesNotMatch(template({ values: {} }), /authorizing an MCP client/);
});
