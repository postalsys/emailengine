'use strict';

// Admin UI route handlers from lib/ui-routes/, driven directly with a fake request and toolkit:
// the error paths of the webhook, template, OAuth2 app and account forms, the listings, the
// hosted-form success redirect, the unsubscribe form and the export download. Storage is stubbed
// on the shared module objects the handlers call through; what is left touches Redis db 13 only
// through keys unique to this run.

process.env.EENGINE_SECRET = process.env.EENGINE_SECRET || 'ui-routes-handlers-test-secret';

const test = require('node:test');
const assert = require('node:assert').strict;
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const pathlib = require('node:path');
const { finished } = require('node:stream/promises');

const tools = require('../lib/tools');
const settings = require('../lib/settings');
const { Account } = require('../lib/account');
const { Export } = require('../lib/export');
const { webhooks } = require('../lib/webhooks');
const { templates } = require('../lib/templates');
const { lists } = require('../lib/lists');
const { oauth2Apps } = require('../lib/oauth2-apps');
const { gt } = require('../lib/translations');
const getSecret = require('../lib/get-secret');
const { redis } = require('../lib/db');
const { REDIS_PREFIX, NONCE_BYTES } = require('../lib/consts');
const registerRedisTeardown = require('./helpers/redis-teardown');

const RUN = crypto.randomBytes(6).toString('hex');
const SECRET = 'ui-routes-handlers-test-service-secret';

registerRedisTeardown(redis, async () => {
    let cursor = '0';
    do {
        let [next, keys] = await redis.scan(cursor, 'MATCH', `${REDIS_PREFIX}*${RUN}*`, 'COUNT', 1000);
        cursor = next;
        if (keys.length) {
            await redis.del(...keys);
        }
    } while (cursor !== '0');
});

const logger = { trace() {}, debug() {}, info() {}, warn() {}, error() {} };

// Registers one lib/ui-routes module on a recording server and returns a route finder
function capture(modulePath, call = async () => ({})) {
    const routes = [];
    const server = new Proxy(
        { route: cfg => routes.push(...[].concat(cfg)), auth: { settings: { default: 'session' }, default() {} } },
        { get: (target, prop) => (prop in target ? target[prop] : () => {}) }
    );
    require(modulePath)({ server, call });
    return (method, path) => {
        const found = routes.find(cfg => cfg.path === path && [].concat(cfg.method).includes(method));
        assert.ok(found, `${method} ${path} is registered`);
        return found;
    };
}

function makeToolkit() {
    const answers = { views: [], redirects: [] };
    const takeover = function () {
        this.tookOver = true;
        return this;
    };
    return {
        answers,
        view(template, context, options) {
            const res = { template, context, options, takeover };
            answers.views.push(res);
            return res;
        },
        redirect(url) {
            const res = { redirect: url, takeover };
            answers.redirects.push(url);
            return res;
        },
        response(source) {
            const res = { source, headers: {} };
            res.type = () => res;
            res.header = (key, value) => {
                res.headers[key] = value;
                return res;
            };
            return res;
        }
    };
}

function makeRequest({ payload, query, params } = {}) {
    const flashes = [];
    return {
        flashes,
        payload,
        query: query || {},
        params: params || {},
        headers: { 'user-agent': 'test-agent' },
        info: { remoteAddress: '10.0.0.1' },
        logger,
        app: { gt, ip: '198.51.100.23' },
        auth: { isAuthenticated: true, credentials: { user: 'admin' }, artifacts: {} },
        async flash(message) {
            flashes.push(message);
        }
    };
}

// Replaces methods on shared module objects for one test, restoring them afterwards
function stub(t, target, methods) {
    const original = {};
    for (const [name, fn] of Object.entries(methods)) {
        original[name] = target[name];
        target[name] = fn;
    }
    t.after(() => Object.assign(target, original));
}

test('accounts listing', async t => {
    const route = capture('../lib/ui-routes/account-routes', async ({ cmd }) => (cmd === 'runIndex' ? 1 : {}));

    await t.test('a row whose account fails to load keeps its id, name and address', async t => {
        stub(t, Account.prototype, {
            async listAccounts() {
                return { total: 1, page: 0, pages: 1, accounts: [{ account: 'broken-1', name: 'Broken', email: 'broken@example.com', state: 'connected' }] };
            },
            async loadAccountData() {
                throw new Error('Delegated account loop');
            }
        });

        const h = makeToolkit();
        await route('GET', '/admin/accounts').handler(makeRequest({ query: { page: 1, pageSize: 20 } }), h);

        const row = h.answers.views[0].context.accounts[0];
        assert.equal(row.account, 'broken-1');
        assert.equal(row.name, 'Broken');
        assert.equal(row.email, 'broken@example.com');
        assert.equal(row.delegationError, 'Delegated account loop');
    });

    await t.test('a long listing renders a window of page links, not one per page', async t => {
        stub(t, Account.prototype, {
            async listAccounts() {
                return { total: 100000, page: 2499, pages: 5000, accounts: [] };
            }
        });

        const h = makeToolkit();
        await route('GET', '/admin/accounts').handler(makeRequest({ query: { page: 2500, pageSize: 20 } }), h);

        const links = h.answers.views[0].context.pageLinks;
        assert.ok(links.length <= 9, `saw ${links.length} entries`);
        assert.deepEqual(
            links.map(link => (link.gap ? '...' : link.title)),
            [1, '...', 2498, 2499, 2500, 2501, 2502, '...', 5000]
        );
        assert.equal(links.find(link => link.active).title, 2500);
    });
});

test('account page', async t => {
    const route = capture('../lib/ui-routes/account-routes', async ({ cmd }) => (cmd === 'runIndex' ? 1 : cmd === 'subconnections' ? [] : {}));
    stub(t, tools, { getServiceSecret: async () => SECRET });
    stub(t, webhooks, {
        async list() {
            return { webhooks: [] };
        },
        async getFilterInfo() {
            return new Map();
        }
    });

    // Several renders share one subtest, so the loader stand-in is put back after each
    const render = async accountData => {
        const original = Account.prototype.loadAccountData;
        Account.prototype.loadAccountData = async () => accountData;
        try {
            const h = makeToolkit();
            await route('GET', '/admin/accounts/{account}').handler(makeRequest({ params: { account: `page-${RUN}` } }), h);
            return h.answers.views[0].context;
        } finally {
            Account.prototype.loadAccountData = original;
        }
    };

    const base = extra => Object.assign({ account: `page-${RUN}`, name: 'Page', email: 'page@example.com', state: 'connected' }, extra);

    await t.test('EHLO AUTH lines become described mechanisms and leave the extension list', async t => {
        const context = await render(
            base({
                smtp: { host: 'smtp.example.com' },
                smtpServerEhlo: ['PIPELINING', 'AUTH LOGIN PLAIN', 'SIZE 1000', 'auth xoauth2 OAuthBearer login', 'AUTH', 'AUTH CRAM-MD5 PLAIN']
            })
        );

        assert.deepEqual(context.account.smtpServerEhlo, ['PIPELINING', 'SIZE 1000']);
        // Lines are read last to first and a repeated mechanism keeps its first place
        assert.deepEqual(context.account.smtpAuthMechanisms, [
            'CRAM-MD5',
            { auth: 'PLAIN', rfc: 'RFC4616', url: 'https://www.rfc-editor.org/rfc/rfc4616.html' },
            { auth: 'xoauth2', rfc: 'xoauth2-protocol', url: 'https://developers.google.com/gmail/imap/xoauth2-protocol#smtp_protocol_exchange' },
            { auth: 'OAuthBearer', rfc: 'RFC7628', url: 'https://www.rfc-editor.org/rfc/rfc7628.html' },
            { auth: 'login', rfc: 'draft-murchison-sasl-login', url: 'https://datatracker.ietf.org/doc/html/draft-murchison-sasl-login' },
            { auth: 'LOGIN', rfc: 'draft-murchison-sasl-login', url: 'https://datatracker.ietf.org/doc/html/draft-murchison-sasl-login' }
        ]);
    });

    await t.test('an account without EHLO lines gets no mechanism list', async t => {
        assert.equal((await render(base({ smtpServerEhlo: [] }))).account.smtpAuthMechanisms, undefined);
        assert.equal((await render(base({}))).account.smtpAuthMechanisms, undefined);
    });

    await t.test('a support URL that is not http(s) is dropped from the server info', async t => {
        const unsafe = await render(base({ imapServerInfo: { name: 'Server', 'support-url': 'javascript:alert(1)' } }));
        assert.deepEqual(unsafe.account.imapServerInfo, { name: 'Server' });

        const safe = await render(base({ imapServerInfo: { name: 'Server', 'support-url': 'HTTPS://help.example.com' } }));
        assert.equal(safe.account.imapServerInfo['support-url'], 'HTTPS://help.example.com');
    });

    await t.test('the Gmail watch card', async t => {
        assert.equal((await render(base({}))).gmailWatch, false);

        const future = Date.now() + 3600 * 1000;
        const active = await render(base({ watchResponse: { expiration: String(future) }, lastWatch: new Date('2026-01-01T00:00:00Z') }));
        assert.deepEqual(active.gmailWatch, {
            lastCheckStr: '2026-01-01T00:00:00.000Z',
            expiresStr: new Date(future).toISOString(),
            active: true,
            stateLabel: 'Active',
            error: false
        });

        const expired = await render(base({ watchResponse: { expiration: '1000' } }));
        assert.equal(expired.gmailWatch.stateLabel, 'Expired');
        assert.equal(expired.gmailWatch.active, false);
        assert.equal(expired.gmailWatch.lastCheckStr, null);

        const failed = await render(
            base({
                watchFailure: {
                    time: Date.parse('2026-02-01T00:00:00Z'),
                    err: 'Topic not found',
                    req: { url: 'https://gmail.googleapis.com/watch', status: 404, contentType: 'application/json', response: '{}', extra: 'dropped' }
                }
            })
        );
        assert.deepEqual(failed.gmailWatch, {
            lastCheckStr: '2026-02-01T00:00:00.000Z',
            expiresStr: false,
            active: false,
            stateLabel: 'Failed',
            error: 'Topic not found',
            request: { url: 'https://gmail.googleapis.com/watch', status: 404, contentType: 'application/json', response: '{}' }
        });

        const unnamed = await render(base({ watchFailure: {} }));
        assert.equal(unnamed.gmailWatch.error, 'Failed to set up Gmail pubsub watch');
        assert.equal('request' in unnamed.gmailWatch, false);

        // An application without a Pub/Sub app has no watch, whatever an earlier one left behind
        assert.equal((await render(base({ watchFailure: { err: 'old' }, _app: {} }))).gmailWatch, false);
    });

    await t.test('the top-of-page alert', async t => {
        const healthy = await render(base({}));
        assert.equal(healthy.accountAlert, null);
        assert.equal(healthy.accountParked, false);

        const parked = await render(
            base({ state: 'authenticationError', imap: { disabled: true }, _authFailureDisabledAt: '2026-03-01T00:00:00.000Z', syncError: { path: 'INBOX' } })
        );
        assert.deepEqual(parked.accountAlert, {
            title: 'Syncing was switched off',
            message:
                'EmailEngine stopped connecting this account after repeated authentication failures. Re-authenticating it turns syncing back on; "Resume syncing" retries with the stored credentials.',
            timeLabel: 'Switched off',
            time: '2026-03-01T00:00:00.000Z'
        });
        assert.equal(parked.accountParked, true);

        const failing = await render(base({ state: 'authenticationError', syncError: { path: 'INBOX' } }));
        assert.equal(failing.accountAlert.title, failing.account.stateLabel.name);
        assert.equal(failing.accountAlert.message, failing.account.stateLabel.error);
        assert.deepEqual(Object.keys(failing.accountAlert), ['title', 'message']);
        assert.equal(failing.account.stateLabel.type, 'error');

        const stalled = await render(base({ syncError: { path: 'Archive', error: { responseText: 'NO [LIMIT]', error: 'other' } } }));
        assert.deepEqual(stalled.accountAlert, { title: 'Sync stalled', path: 'Archive', message: 'NO [LIMIT]' });

        const stalledPlain = await render(base({ syncError: { path: 'Archive', error: { error: 'Timeout' } } }));
        assert.equal(stalledPlain.accountAlert.message, 'Timeout');

        const stalledBare = await render(base({ syncError: { path: 'Archive' } }));
        assert.equal(stalledBare.accountAlert.message, null);
    });

    await t.test('webhook routing reads the account, the global settings and the deliverable routes', async t => {
        const filterLookups = [];
        stub(t, settings, {
            async getMulti(...keys) {
                assert.deepEqual(keys, ['webhooksEnabled', 'webhooks', 'webhookEvents', 'inboxNewOnly', 'webhooksCustomHeaders', 'webhooksRestrictedTarget']);
                return {
                    webhooksEnabled: true,
                    webhooks: 'https://hooks.example.com/global',
                    webhookEvents: ['messageNew'],
                    inboxNewOnly: true,
                    webhooksCustomHeaders: [{ key: 'X-A', value: '1' }]
                };
            }
        });
        stub(t, webhooks, {
            async list(page, pageSize) {
                assert.deepEqual([page, pageSize], [0, 1000]);
                return {
                    webhooks: [
                        { id: 'r1', name: 'One', enabled: true, targetUrl: 'https://one.example.com' },
                        { id: 'r2', name: 'Two', enabled: false, targetUrl: 'https://two.example.com' },
                        { id: 'r3', name: 'Three', enabled: true, targetUrl: 'https://three.example.com' }
                    ]
                };
            },
            async getFilterInfo(ids) {
                filterLookups.push(ids);
                return new Map([
                    ['r1', true],
                    ['r3', false]
                ]);
            }
        });

        const context = await render(
            base({
                webhooks: 'https://hooks.example.com/account',
                webhooksCustomHeaders: [
                    { key: 'X-B', value: '2' },
                    { key: 'X-C', value: '3' }
                ]
            })
        );
        assert.deepEqual(filterLookups, [['r1', 'r3']], 'only deliverable routes are probed for a filter');
        assert.deepEqual(context.webhookRouting, {
            enabled: true,
            defaultRoute: {
                url: 'https://hooks.example.com/account',
                source: 'account',
                events: ['messageNew'],
                allEvents: false,
                inboxNewOnly: true,
                customHeadersLabel: '2 account-specific'
            },
            customRoutes: [
                { id: 'r1', name: 'One', targetUrl: 'https://one.example.com', missingFilter: false },
                { id: 'r3', name: 'Three', targetUrl: 'https://three.example.com', missingFilter: true }
            ]
        });
    });

    await t.test('the path list and the advanced section', async t => {
        assert.equal((await render(base({ path: '*' }))).account.path, null);
        assert.equal((await render(base({}))).account.path, null);
        const scoped = await render(base({ path: ['INBOX', 'Sent'] }));
        assert.deepEqual(scoped.account.path, ['INBOX', 'Sent']);
        assert.deepEqual(scoped.showAdvanced, ['INBOX', 'Sent']);
    });
});

test('hosted form success page', async t => {
    const route = capture('../lib/ui-routes/account-routes');
    stub(t, tools, { getServiceSecret: async () => SECRET });

    await t.test('without a redirect URL it points at the account page with the id encoded', async t => {
        stub(t, Account.prototype, {
            async create() {
                return { account: 'o"brien#/x', state: 'new' };
            }
        });

        const n = crypto.randomBytes(NONCE_BYTES).toString('base64url') + RUN;
        const { data, signature } = tools.getSignedFormDataSync(SECRET, { n, t: Date.now() }, true);

        const h = makeToolkit();
        await route('POST', '/accounts/new/imap/server').handler(
            makeRequest({
                payload: {
                    data,
                    sig: signature,
                    email: 'user@example.com',
                    imap_host: 'imap.example.com',
                    imap_port: 993,
                    smtp_host: 'smtp.example.com',
                    smtp_port: 465
                }
            }),
            h
        );

        assert.equal(h.answers.views[0].template, 'redirect');
        assert.equal(h.answers.views[0].context.httpRedirectUrl, '/admin/accounts/o%22brien%23%2Fx');
    });
});

test('webhook route forms', async t => {
    const route = capture('../lib/ui-routes/admin-entities-routes');

    await t.test('malformed filter JSON re-renders the new form with the field error', async t => {
        let created = false;
        stub(t, webhooks, {
            async create() {
                created = true;
            }
        });

        const h = makeToolkit();
        const request = makeRequest({ payload: { name: 'Route', routeMode: 'scripts', contentFnJson: '{not json', contentMapJson: '', customHeaders: '' } });
        await route('POST', '/admin/webhooks/new').handler(request, h);

        assert.equal(created, false);
        assert.equal(h.answers.views[0].template, 'webhooks/new');
        assert.deepEqual(h.answers.views[0].context.errors, { contentFnJson: 'Invalid JSON' });
    });

    await t.test('malformed map JSON re-renders the edit form with the field error', async t => {
        stub(t, webhooks, {
            async update() {
                throw new Error('not reached');
            },
            async get(id) {
                return { id, name: 'Route' };
            }
        });

        const h = makeToolkit();
        const request = makeRequest({
            payload: { webhook: 'w1', name: 'Route', routeMode: 'scripts', contentFnJson: '', contentMapJson: '"x', customHeaders: '' }
        });
        await route('POST', '/admin/webhooks/edit').handler(request, h);

        assert.equal(h.answers.views[0].template, 'webhooks/edit');
        assert.deepEqual(h.answers.views[0].context.errors, { contentMapJson: 'Invalid JSON' });
    });

    await t.test('the event filter is the default, and stores plain data with the admin as author', async t => {
        let stored = null;
        stub(t, webhooks, {
            async create(meta, content) {
                stored = { meta, content };
                return { id: 'w9' };
            }
        });

        const schema = route('POST', '/admin/webhooks/new').options.validate.payload;
        const { value, error } = schema.validate(
            {
                name: 'Route',
                targetUrl: 'https://hooks.example.com/in',
                filterEvents: ['messageNew', 'messageBounce'],
                filterAccounts: 'acc1\n\nacc2\n',
                filterPaths: 'INBOX',
                filterFields: 'data.subject'
            },
            { stripUnknown: true }
        );
        assert.equal(error, undefined);
        assert.equal(value.routeMode, 'filter');

        const h = makeToolkit();
        await route('POST', '/admin/webhooks/new').handler(makeRequest({ payload: value }), h);
        assert.deepEqual(h.answers.redirects, ['/admin/webhooks/webhook/w9']);
        assert.deepEqual(stored.content, {
            filter: { events: ['messageNew', 'messageBounce'], accounts: ['acc1', 'acc2'], paths: ['INBOX'], fields: ['data.subject'] }
        });
        assert.equal(stored.meta.createdBy, 'admin');
        assert.equal(stored.meta.updatedBy, 'admin');
    });

    await t.test('an event filter with no events re-renders with the field error', async t => {
        stub(t, webhooks, {
            async create() {
                throw new Error('not reached');
            }
        });
        const h = makeToolkit();
        await route('POST', '/admin/webhooks/new').handler(makeRequest({ payload: { name: 'Route', routeMode: 'filter', customHeaders: '' } }), h);
        assert.equal(h.answers.views[0].template, 'webhooks/new');
        assert.ok(h.answers.views[0].context.errors.filterEvents);
        // the form keeps the filter section selected
        assert.equal(h.answers.views[0].context.routeModeFilter, true);
    });

    await t.test('an invalid field path is reported on its field', async t => {
        stub(t, webhooks, {
            async create() {
                throw new Error('not reached');
            }
        });
        const h = makeToolkit();
        await route('POST', '/admin/webhooks/new').handler(
            makeRequest({ payload: { name: 'Route', routeMode: 'filter', filterAll: true, filterFields: 'data.a.b.c.d', customHeaders: '' } }),
            h
        );
        assert.ok(h.answers.views[0].context.errors.filterFields);
    });

    await t.test('editing a bound route refuses a filter naming another account, and an operator retarget clears the restricted marker', async t => {
        let saved = null;
        stub(t, webhooks, {
            async getMeta() {
                return { id: 'w1', account: 'acc1', targetUrl: 'https://hooks.example.com/old', restrictedTarget: true };
            },
            async get(id) {
                return { id, name: 'Route', account: 'acc1' };
            },
            async update(id, meta, content) {
                saved = { id, meta, content };
            }
        });
        const payload = extra =>
            Object.assign(
                { webhook: 'w1', name: 'Route', routeMode: 'filter', filterAll: true, targetUrl: 'https://other.example.com/new', customHeaders: '' },
                extra
            );

        let h = makeToolkit();
        await route('POST', '/admin/webhooks/edit').handler(makeRequest({ payload: payload({ filterAccounts: 'acc2' }) }), h);
        assert.equal(saved, null);
        assert.match(h.answers.views[0].context.errors.filterAccounts, /bound to the account "acc1"/);

        h = makeToolkit();
        await route('POST', '/admin/webhooks/edit').handler(makeRequest({ payload: payload() }), h);
        assert.deepEqual(saved.content, { filter: { events: ['*'] } });
        assert.equal(saved.meta.updatedBy, 'admin');
        assert.ok('restrictedTarget' in saved.meta);
        assert.equal(saved.meta.restrictedTarget, undefined);
        assert.ok(!('account' in saved.meta), 'the admin form leaves the binding alone');
    });

    await t.test('the edit form opens on the section the route uses', async t => {
        for (const [content, mode] of [
            [{ fn: 'return true;', map: null }, 'scripts'],
            [{ filter: { events: ['messageNew'], paths: ['INBOX'] } }, 'filter']
        ]) {
            stub(t, webhooks, {
                async get(id) {
                    return { id, name: 'Route', content };
                }
            });
            const h = makeToolkit();
            await route('GET', '/admin/webhooks/webhook/{webhook}/edit').handler(makeRequest({ params: { webhook: 'w1' } }), h);
            const ctx = h.answers.views[0].context;
            assert.equal(ctx.values.routeMode, mode);
            assert.equal(ctx.routeModeScripts, mode === 'scripts');
            // the deprecated mode is offered only to a route that still has scripts
            assert.equal(ctx.scriptsOffered, mode === 'scripts');
            if (mode === 'filter') {
                assert.equal(ctx.values.filterPaths, 'INBOX');
                assert.equal(ctx.eventGroups.flatMap(group => group.events).find(option => option.name === 'messageNew').checked, true);
            }
        }
    });

    await t.test('a new route is only offered the event filter, with the compact pickers', async () => {
        const h = makeToolkit();
        await route('GET', '/admin/webhooks/new').handler(makeRequest({}), h);
        const { template, context } = h.answers.views[0];
        assert.equal(context.scriptsOffered, false);
        assert.deepEqual(context.selectedAccounts, []);

        const { compileView } = require('./helpers/admin-templates');
        const html = compileView(`${template}.hbs`)(Object.assign({ crumb: 'c', cspNonce: 'n' }, context));
        assert.match(html, /<input type="hidden" name="routeMode" value="filter">/);
        assert.doesNotMatch(html, /id="routeModeScripts"/);
        assert.doesNotMatch(html, /id="editor-fn"/);
        // the filter test reads its example events from its own input, not the script editor's
        assert.match(html, /<input type="hidden" id="filter-test-examples" value="/);
        // events: one category row each, the first open on an empty form, the rest closed
        assert.match(html, /data-event-picker data-all="filterAll"/);
        assert.match(html, /aria-label="All Messages events"/);
        assert.match(html, /<div id="filterEvent_group-0" class="[^"]*" data-event-group-list>/);
        assert.match(html, /<div id="filterEvent_group-1" class="[^"]*" hidden data-event-group-list>/);
        assert.match(html, /id="filterEvent_messageNew" name="filterEvents" value="messageNew"/);
        // accounts and folders are multiple pickers posting one id or path per line
        assert.match(html, /data-picker="account" data-multiple="true" data-input="filterAccounts"/);
        assert.match(html, /data-picker="folder" data-multiple="true" data-input="filterPaths"/);
    });

    await t.test('a form posted without the headers field validates to an empty header list', () => {
        for (const path of ['/admin/webhooks/new', '/admin/webhooks/edit']) {
            const schema = route('POST', path).options.validate.payload;
            const { value, error } = schema.validate({ webhook: 'w1', name: 'Route' }, { stripUnknown: true });
            assert.equal(error, undefined);
            assert.equal(value.customHeaders, '', path);
        }
    });
});

test('webhook route target hosts on the Webhooks configuration page', async t => {
    const { targetHostsFromForm } = require('../lib/ui-routes/webhook-route-form');

    await t.test('one host per line, blank lines and duplicates dropped', () => {
        assert.deepEqual(targetHostsFromForm('hooks.example.com\n\n*.example.net\r\nhooks.example.com\ncrm.example.org:8443\n'), [
            'hooks.example.com',
            '*.example.net',
            'crm.example.org:8443'
        ]);
        assert.deepEqual(targetHostsFromForm(''), []);
    });

    await t.test('an entry that is not a host is reported on the field', () => {
        assert.throws(
            () => targetHostsFromForm('hooks.example.com\nhttps://evil.example.com/x'),
            err => /https:\/\/evil/.test(err.details.webhookRouteTargetHosts)
        );
    });

    await t.test('the setting is privileged', () => {
        assert.ok(settings.privilegedKeys.includes('webhookRouteTargetHosts'));
    });
});

test('template forms', async t => {
    const route = capture('../lib/ui-routes/admin-entities-routes');

    await t.test('creating a template for an unknown account is refused before it is stored', async t => {
        let created = false;
        stub(t, templates, {
            async create() {
                created = true;
                return { id: 'x' };
            }
        });

        const h = makeToolkit();
        const request = makeRequest({ payload: { account: `missing-${RUN}`, name: 'T', format: 'html', subject: 's', contentHtml: '<p>x</p>' } });
        await route('POST', '/admin/templates/new').handler(request, h);

        assert.equal(created, false);
        assert.deepEqual(h.answers.redirects, ['/admin/templates']);
        assert.match(request.flashes[0].message, /No account found/);
    });

    await t.test('a template whose account is gone still opens', async t => {
        stub(t, templates, {
            async get(id) {
                return { id, account: `gone-${RUN}`, name: 'T', format: 'html', content: { subject: 's' } };
            }
        });

        for (const path of ['/admin/templates/template/{template}', '/admin/templates/template/{template}/edit']) {
            const h = makeToolkit();
            await route('GET', path).handler(makeRequest({ params: { template: 'tpl1' } }), h);
            assert.equal(h.answers.views.length, 1, path);
            assert.equal(h.answers.views[0].context.account, undefined, path);
            assert.equal(h.answers.views[0].context.accountTemplatesLink, '/admin/templates', path);
        }
    });
});

test('worker account page', async t => {
    const threads = [{ threadId: 3, type: 'imap', description: 'IMAP worker', accounts: 2 }];
    const route = capture('../lib/ui-routes/internals-routes', async ({ cmd }) => {
        switch (cmd) {
            case 'threads':
                return threads;
            case 'worker-accounts':
                return { accounts: ['present-1', 'deleted-1'], total: 2, page: 1, pages: 1 };
            case 'runIndex':
                return 1;
        }
        return {};
    });

    await t.test('an assigned account that no longer exists gets a placeholder row', async t => {
        stub(t, Account.prototype, {
            async loadAccountData() {
                if (this.account === 'deleted-1') {
                    const err = new Error('Account record was not found for requested ID');
                    err.output = { statusCode: 404 };
                    throw err;
                }
                return { account: this.account, name: 'Present', email: 'p@example.com', state: 'connected' };
            }
        });

        const h = makeToolkit();
        await route('GET', '/admin/internals/thread/{threadId}').handler(makeRequest({ params: { threadId: 3 }, query: { page: 1, pageSize: 20 } }), h);

        const rows = h.answers.views[0].context.accounts;
        assert.deepEqual(
            rows.map(row => row.account),
            ['present-1', 'deleted-1']
        );
        assert.equal(rows[1].stateLabel.name, 'Unknown');
    });
});

test('workers page', async t => {
    await t.test('shows the longest event loop delay of each thread', async () => {
        const threads = [
            { threadId: 0, type: 'main', isMain: true, online: Date.now(), heapUsed: 1000, eventLoopDelay: { max: 12.6, p99: 9, mean: 2 } },
            { threadId: 3, type: 'imap', online: Date.now(), heapUsed: 1000, accounts: 2, eventLoopDelay: null },
            { threadId: 4, type: 'imap', online: Date.now(), resourceUsageError: { error: 'Timeout', unresponsive: true }, eventLoopDelay: { max: 5 } }
        ];
        const route = capture('../lib/ui-routes/internals-routes', async ({ cmd }) => (cmd === 'threads' ? threads : {}));

        const h = makeToolkit();
        await route('GET', '/admin/internals').handler(makeRequest(), h);

        const rows = h.answers.views[0].context.groups.flatMap(group => group.threads);
        const byId = Object.fromEntries(rows.map(row => [row.threadId, row.eventLoopDelayMax]));
        assert.deepEqual(byId, { 0: 13, 3: undefined, 4: undefined }, 'no reading yet, and an unresponsive thread, show no value');
    });
});

// All five special-use folder overrides have to survive the edit form. Only sentMailPath was in the
// loop that copies the submitted values onto the account, so the other four were settable over
// PUT /v1/account/{account} alone - and a form that offered them while the loop ignored four would
// have been worse than not offering them at all.
//
// Every payload here goes through the route's OWN joi schema first, as hapi does. That is not a detail:
// the first version of these fields carried `.default(null)`, so joi inserted a null for every input
// the browser had not sent, and a save made from a page that does not show them - the IMAP section is
// hidden for an account whose IMAP the operator switched off - wiped all five. A test that handed the
// handler a raw payload could not see it.
test('account edit form stores every special-use folder override', async t => {
    const account = `edit-paths-${RUN}`;
    const route = capture('../lib/ui-routes/account-routes', async ({ cmd }) => (cmd === 'runIndex' ? 1 : {}));
    const editRoute = route('POST', '/admin/accounts/{account}/edit');

    // What hapi hands the handler after validation
    const validated = payload => {
        const { value, error } = editRoute.options.validate.payload.validate(payload, editRoute.options.validate.options);
        assert.ifError(error);
        return value;
    };

    // The same field-encryption secret the handler resolves through getSecret(), or the stored
    // password it reads back cannot be decrypted and every load logs a failure
    const accountObject = new Account({ redis, account, secret: await getSecret(), call: async ({ cmd }) => (cmd === 'runIndex' ? 1 : {}), logger });
    await accountObject.create({
        account,
        name: 'Folders',
        email: 'folders@example.com',
        imap: { host: 'imap.example.com', port: 993, secure: true, auth: { user: 'u', pass: 'p' } },
        smtp: { host: 'smtp.example.com', port: 465, secure: true, auth: { user: 'u', pass: 'p' } }
    });
    t.after(() => accountObject.delete().catch(() => false));

    const submitted = {
        sentMailPath: 'Sent Items',
        draftsMailPath: 'Drafts/Mine',
        junkMailPath: 'Spam',
        trashMailPath: 'Deleted Items',
        archiveMailPath: 'Archive/2026'
    };

    // What the browser posts for an account whose IMAP section is shown
    const formFields = {
        name: 'Folders',
        email: 'folders@example.com',
        customHeaders: '',
        imap: 'on',
        imap_auth_user: 'u',
        imap_host: 'imap.example.com',
        imap_port: 993,
        imap_secure: 'on',
        imap_disabled: ''
    };

    const save = async payload => {
        const h = makeToolkit();
        await editRoute.handler(makeRequest({ params: { account }, payload: validated(payload) }), h);
        return h;
    };

    const h = await save(Object.assign({}, formFields, Object.fromEntries(Object.entries(submitted).map(([key, value]) => [`imap_${key}`, value]))));
    assert.deepEqual(h.answers.redirects, [`/admin/accounts/${account}`], 'the save redirects to the account page');

    const stored = await accountObject.loadAccountData();
    for (const [key, value] of Object.entries(submitted)) {
        assert.equal(stored.imap[key], value, `imap.${key} was not stored`);
    }

    // An emptied input unsets the override, which is the only way to remove one from the form
    await save(
        Object.assign({}, formFields, Object.fromEntries(Object.keys(submitted).map(key => [`imap_${key}`, key === 'junkMailPath' ? '' : submitted[key]])))
    );

    const cleared = await accountObject.loadAccountData();
    assert.ok(!cleared.imap.junkMailPath, 'an emptied override is unset');
    assert.equal(cleared.imap.sentMailPath, submitted.sentMailPath, 'the others are untouched');

    // A save from a page that never showed the inputs leaves every override alone. This is the case
    // `.default(null)` broke: joi filled in five nulls and an unrelated save wiped the lot.
    await save(Object.assign({}, formFields, { name: 'Renamed', imap_disabled: 'on' }));

    const afterUnrelatedSave = await accountObject.loadAccountData();
    for (const [key, value] of Object.entries(submitted)) {
        if (key === 'junkMailPath') {
            continue;
        }
        assert.equal(afterUnrelatedSave.imap[key], value, `imap.${key} was wiped by a save that never showed it`);
    }
    assert.equal(afterUnrelatedSave.name, 'Renamed', 'the save itself went through');
});

test('account edit form stores the IDLE restart interval in milliseconds', async t => {
    const account = `edit-idle-${RUN}`;
    const route = capture('../lib/ui-routes/account-routes', async ({ cmd }) => (cmd === 'runIndex' ? 1 : {}));
    const editRoute = route('POST', '/admin/accounts/{account}/edit');

    const validate = payload => editRoute.options.validate.payload.validate(payload, editRoute.options.validate.options);

    const accountObject = new Account({ redis, account, secret: await getSecret(), call: async ({ cmd }) => (cmd === 'runIndex' ? 1 : {}), logger });
    await accountObject.create({
        account,
        name: 'Idle',
        email: 'idle@example.com',
        imap: { host: 'imap.example.com', port: 993, secure: true, auth: { user: 'u', pass: 'p' } }
    });
    t.after(() => accountObject.delete().catch(() => false));

    const formFields = {
        name: 'Idle',
        email: 'idle@example.com',
        customHeaders: '',
        imap: 'on',
        imap_auth_user: 'u',
        imap_host: 'imap.example.com',
        imap_port: 993,
        imap_secure: 'on',
        imap_disabled: ''
    };

    const save = async payload => {
        const { value, error } = validate(payload);
        assert.ifError(error);
        const h = makeToolkit();
        await editRoute.handler(makeRequest({ params: { account }, payload: value }), h);
        assert.deepEqual(h.answers.redirects, [`/admin/accounts/${account}`]);
    };

    await save(Object.assign({}, formFields, { imap_maxIdleTime: '120' }));
    assert.equal((await accountObject.loadAccountData()).imap.maxIdleTime, 120 * 1000, 'seconds in the form, milliseconds stored');

    // A save from a page that never showed the input leaves the interval alone
    await save(Object.assign({}, formFields, { name: 'Renamed', imap_disabled: 'on' }));
    assert.equal((await accountObject.loadAccountData()).imap.maxIdleTime, 120 * 1000);

    // An emptied input goes back to the default
    await save(Object.assign({}, formFields, { imap_maxIdleTime: '' }));
    assert.ok(!(await accountObject.loadAccountData()).imap.maxIdleTime, 'an emptied input unsets the interval');

    // The same bounds as the API field
    assert.ok(validate(Object.assign({}, formFields, { imap_maxIdleTime: '5' })).error, 'below the floor is refused');
    assert.ok(validate(Object.assign({}, formFields, { imap_maxIdleTime: '3600' })).error, 'above the ceiling is refused');
});

// The rest of the account edit form: the SMTP section, the stored passwords, a save that changes
// nothing, and the form coming back when the save fails
test('account edit form saves the connection sections without touching what was not changed', async t => {
    const account = `edit-conn-${RUN}`;
    const call = async ({ cmd }) => (cmd === 'runIndex' ? 1 : {});
    const route = capture('../lib/ui-routes/account-routes', call);
    const editRoute = route('POST', '/admin/accounts/{account}/edit');

    const validated = payload => {
        const { value, error } = editRoute.options.validate.payload.validate(payload, editRoute.options.validate.options);
        assert.ifError(error);
        return value;
    };

    const accountObject = new Account({ redis, account, secret: await getSecret(), call, logger });
    await accountObject.create({
        account,
        name: 'Connections',
        email: 'conn@example.com',
        // No `disabled` key: the form always submits that checkbox, and an untouched save must not
        // add the key, since any imap diff forces a reconnect
        imap: { host: 'imap.example.com', port: 993, secure: true, auth: { user: 'iu', pass: 'ip' }, tls: { rejectUnauthorized: false } },
        smtp: { host: 'smtp.example.com', port: 465, secure: true, auth: { user: 'su', pass: 'sp' } }
    });
    t.after(() => accountObject.delete().catch(() => false));

    // What the edit page posts for this account when nothing is changed: every input shown, both
    // password inputs empty, the checkboxes as the page renders them from the stored account
    const untouchedForm = {
        name: 'Connections',
        email: 'conn@example.com',
        customHeaders: '',
        imap: 'on',
        imap_auth_user: 'iu',
        imap_host: 'imap.example.com',
        imap_port: 993,
        imap_secure: 'on',
        imap_tls_ignoreCertErrors: 'on',
        imap_requireTLS: 'on',
        imap_disabled: '',
        smtp: 'on',
        smtp_auth_user: 'su',
        smtp_host: 'smtp.example.com',
        smtp_port: 465,
        smtp_secure: 'on',
        smtp_requireTLS: 'on'
    };

    const save = async payload => {
        const h = makeToolkit();
        const request = makeRequest({ params: { account }, payload: validated(payload) });
        await editRoute.handler(request, h);
        return { h, request };
    };

    await t.test('an untouched save leaves both connection objects as they were', async () => {
        const before = await accountObject.loadAccountData();

        const { h } = await save(untouchedForm);

        assert.deepEqual(h.answers.redirects, [`/admin/accounts/${account}`]);
        const after = await accountObject.loadAccountData();
        assert.deepEqual(after.imap, before.imap, 'no key added to or changed in imap');
        assert.deepEqual(after.smtp, before.smtp, 'no key added to or changed in smtp');
    });

    await t.test('the SMTP section is saved and an empty password input keeps the stored passwords', async () => {
        await save(Object.assign({}, untouchedForm, { smtp_host: 'mail.example.org', smtp_port: 587, smtp_secure: '', smtp_auth_user: 'su2' }));

        const stored = await accountObject.loadAccountData();
        assert.equal(stored.smtp.host, 'mail.example.org');
        assert.equal(stored.smtp.port, 587);
        assert.equal(stored.smtp.secure, false);
        assert.deepEqual(stored.smtp.auth, { user: 'su2', pass: 'sp' }, 'the stored SMTP password is kept');
        assert.deepEqual(stored.imap.auth, { user: 'iu', pass: 'ip' }, 'the stored IMAP password is kept');
    });

    await t.test('a submitted password replaces the stored one and the checkboxes write their keys', async () => {
        await save(
            Object.assign({}, untouchedForm, {
                imap_auth_pass: 'ip2',
                smtp_auth_pass: 'sp2',
                imap_tls_ignoreCertErrors: '',
                imap_requireTLS: '',
                smtp_tls_ignoreCertErrors: 'on',
                imap_disableIMAP4rev2: 'on',
                imap_resyncDelay: '600'
            })
        );

        const stored = await accountObject.loadAccountData();
        assert.equal(stored.imap.auth.pass, 'ip2');
        assert.equal(stored.smtp.auth.pass, 'sp2');
        assert.deepEqual(stored.imap.tls, { rejectUnauthorized: true });
        assert.equal(stored.imap.requireTLS, false);
        assert.equal(stored.imap.disableIMAP4rev2, true);
        assert.equal(stored.imap.resyncDelay, 600);
        assert.deepEqual(stored.smtp.tls, { rejectUnauthorized: false });
        assert.ok(!('requireTLS' in stored.smtp), 'an unchanged checkbox writes no key');
    });

    await t.test('a failed save renders the form again from the submitted values', async t => {
        stub(t, Account.prototype, {
            async update() {
                throw new Error('storage refused');
            }
        });

        const { h, request } = await save(Object.assign({}, untouchedForm, { name: 'Not saved', imap_auth_pass: 'secret', smtp_auth_pass: 'secret' }));

        assert.deepEqual(h.answers.redirects, []);
        assert.deepEqual(request.flashes, [{ type: 'danger', message: `Couldn't save account settings. Try again.` }]);
        const view = h.answers.views[0];
        assert.equal(view.template, 'accounts/edit');
        assert.equal(view.options.layout, 'app');
        assert.equal(view.context.account, account);
        assert.equal(view.context.values.name, 'Not saved', 'the submitted values come back');
        assert.equal(view.context.values.imap_auth_pass, '', 'a submitted password is never rendered back');
        assert.equal(view.context.values.smtp_auth_pass, '');
        assert.equal(view.context.values.oauth2, false);
        assert.equal(view.context.hasIMAPPass, true);
        assert.equal(view.context.hasSMTPPass, true);
        assert.equal(view.context.pageTitle, 'Accounts - conn@example.com');
    });
});

test('unsubscribe form', async t => {
    const route = capture('../lib/ui-routes/unsubscribe-routes');
    stub(t, tools, { getServiceSecret: async () => SECRET });

    await t.test('records the client address, not the proxy in front of it', async t => {
        const added = [];
        stub(t, lists, {
            async add(listId, recipient, meta) {
                added.push(meta);
                return false;
            }
        });
        stub(t, Account.prototype, {
            async loadAccountData() {
                return { account: this.account };
            }
        });

        const { data, signature } = tools.getSignedFormDataSync(
            SECRET,
            { act: 'unsub', acc: 'acc-1', list: 'news', rcpt: 'r@example.com' },
            true,
            'unsubscribe'
        );
        const h = makeToolkit();
        await route('POST', '/unsubscribe/address').handler(makeRequest({ payload: { data, sig: signature, action: 'unsubscribe' } }), h);

        assert.equal(added.length, 1);
        assert.equal(added[0].remoteAddress, '198.51.100.23');
    });
});

test('OAuth2 app forms', async t => {
    const route = capture('../lib/ui-routes/oauth-config-routes');
    stub(t, oauth2Apps, {
        async list() {
            return { apps: [] };
        }
    });

    const payload = () => ({
        provider: 'gmailService',
        name: 'Service app',
        authMethod: 'externalAccount',
        externalAccount: '{"type":"external_account","credential_source":{"url":"http://metadata"}}',
        serviceKey: '-----BEGIN PRIVATE KEY-----',
        clientSecret: 'secret',
        extraScopes: '',
        skipScopes: ''
    });

    await t.test('a failed create does not echo the submitted credentials', async t => {
        stub(t, oauth2Apps, {
            async create() {
                throw new Error('Storage failure');
            }
        });

        const h = makeToolkit();
        await route('POST', '/admin/config/oauth/new').handler(makeRequest({ payload: payload() }), h);

        const context = h.answers.views[0].context;
        assert.equal(context.values.externalAccount, '');
        assert.equal(context.values.serviceKey, '');
        assert.equal(context.values.clientSecret, '');
        assert.equal(context.values.name, 'Service app');
        assert.equal(context.actionCreate, true);
    });

    // The Gmail API forms link here to register a Pub/Sub app, and the link has to land on that mode
    await t.test('the new app form preselects the Pub/Sub base scope for a service account only', async () => {
        const newRoute = route('GET', '/admin/config/oauth/new');
        const query = q => newRoute.options.validate.query.validate(q, newRoute.options.validate.options);

        const pubsub = query({ provider: 'gmailService', baseScopes: 'pubsub' });
        assert.ifError(pubsub.error);
        let h = makeToolkit();
        await newRoute.handler(makeRequest({ query: pubsub.value }), h);
        assert.equal(h.answers.views[0].context.baseScopesPubsub, true);
        assert.equal(h.answers.views[0].context.baseScopesImap, false);

        // an interactive Gmail app has no Pub/Sub mode, so the hint is ignored there
        h = makeToolkit();
        await newRoute.handler(makeRequest({ query: query({ provider: 'gmail', baseScopes: 'pubsub' }).value }), h);
        assert.equal(h.answers.views[0].context.baseScopesPubsub, false);
        assert.equal(h.answers.views[0].context.baseScopesImap, true);

        assert.ok(query({ provider: 'gmailService', baseScopes: 'imap' }).error, 'only the Pub/Sub preselect is accepted');
    });

    // The detection itself is covered in test/oauth-gmail-api-mode-test.js against the pure
    // isSendOnlyGmailApp(); what this asserts is that the page actually carries the answer
    await t.test('the app page reports a send-only service account', async t => {
        stub(t, oauth2Apps, {
            async get(id) {
                // What the form's send-only preset stores: the send scope, and a skipScopes entry that
                // takes the api-mode default (gmail.modify) back out of the requested list
                return { id, provider: 'gmailService', baseScopes: 'api', extraScopes: ['gmail.send'], skipScopes: ['gmail.modify'], name: 'App' };
            },
            async listAccounts() {
                return { accounts: [], total: 0, pages: 0, page: 0 };
            }
        });

        const h = makeToolkit();
        await route('GET', '/admin/config/oauth/app/{app}').handler(makeRequest({ params: { app: 'app-1' }, query: {} }), h);

        assert.equal(h.answers.views[0].context.isSendOnlyGmail, true);
    });

    await t.test('the edit form keeps the authentication method locked on a validation error', async t => {
        stub(t, oauth2Apps, {
            async get(id) {
                return { id, provider: 'gmailService', authMethod: 'serviceKey', serviceKey: 'stored' };
            }
        });

        const h = makeToolkit();
        const request = makeRequest({ payload: Object.assign(payload(), { app: 'app-1' }) });
        const res = await route('POST', '/admin/config/oauth/edit').options.validate.failAction(request, h, { details: [{ path: 'name', message: 'bad' }] });

        assert.equal(res.tookOver, true);
        const context = h.answers.views[0].context;
        assert.equal(context.authMethodLocked, true);
        assert.equal(context.authMethodIsServiceKey, true, 'the stored method, not the submitted one');
        assert.equal(context.values.externalAccount, '');
        assert.deepEqual(context.errors, { name: 'bad' });
    });

    await t.test('the edit handler and its failAction render the same context', async t => {
        stub(t, oauth2Apps, {
            async get(id) {
                return { id, provider: 'gmailService', authMethod: 'serviceKey', serviceKey: 'stored' };
            },
            async update() {
                throw new Error('Storage failure');
            }
        });

        const viaHandler = makeToolkit();
        await route('POST', '/admin/config/oauth/edit').handler(makeRequest({ payload: Object.assign(payload(), { app: 'app-1' }) }), viaHandler);
        const viaFail = makeToolkit();
        await route('POST', '/admin/config/oauth/edit').options.validate.failAction(
            makeRequest({ payload: Object.assign(payload(), { app: 'app-1' }) }),
            viaFail,
            {}
        );

        const strip = context => Object.assign({}, context, { errors: undefined });
        assert.deepEqual(strip(viaHandler.answers.views[0].context), strip(viaFail.answers.views[0].context));
    });

    const interactiveApp = { provider: 'gmail', name: 'App', clientId: 'cid', clientSecret: 'sec', redirectUrl: 'http://localhost/cb', baseScopes: 'imap' };

    // A POST without the scope fields used to fail with "Cannot read properties of undefined
    // (reading 'split')" before the app was stored
    await t.test('a request without the scope fields creates the app with no custom scopes', async t => {
        let created;
        stub(t, oauth2Apps, {
            async create(data) {
                created = data;
                return { id: 'app-1' };
            }
        });

        const fields = interactiveApp;
        const newRoute = route('POST', '/admin/config/oauth/new');
        const { error, value } = newRoute.options.validate.payload.validate(fields, newRoute.options.validate.options);
        assert.ifError(error);

        const h = makeToolkit();
        await newRoute.handler(makeRequest({ payload: value }), h);

        assert.deepEqual(created.extraScopes, []);
        assert.deepEqual(created.skipScopes, []);
        assert.equal(h.answers.redirects.length, 1);
    });

    await t.test('an edit without the scope fields keeps the stored scopes', async t => {
        let updates;
        stub(t, oauth2Apps, {
            async get(id) {
                return { id, provider: 'gmail', extraScopes: ['stored'] };
            },
            async update(id, data) {
                updates = data;
                return { id };
            }
        });

        const fields = { ...interactiveApp, app: 'app-1', extraScopes: 'one  two\nthree' };
        const editRoute = route('POST', '/admin/config/oauth/edit');
        const { error, value } = editRoute.options.validate.payload.validate(fields, editRoute.options.validate.options);
        assert.ifError(error);

        await editRoute.handler(makeRequest({ payload: value }), makeToolkit());

        assert.deepEqual(updates.extraScopes, ['one', 'two', 'three']);
        assert.equal('skipScopes' in updates, false, 'an absent field is not written');
    });

    await t.test("the Access card's mail level is stored as the scope lists it stands for", async t => {
        let created;
        let updates;
        stub(t, oauth2Apps, {
            async create(data) {
                created = data;
                return { id: 'app-2' };
            },
            async get(id) {
                return {
                    id,
                    provider: 'gmail',
                    baseScopes: 'api',
                    extraScopes: ['https://www.googleapis.com/auth/gmail.send'],
                    skipScopes: ['https://www.googleapis.com/auth/gmail.modify']
                };
            },
            async update(id, data) {
                updates = data;
                return { id };
            }
        });

        const newRoute = route('POST', '/admin/config/oauth/new');
        const fields = {
            ...interactiveApp,
            baseScopes: 'api',
            mailAccess: 'read',
            extraScopes: 'https://www.googleapis.com/auth/drive.readonly',
            skipScopes: ''
        };
        const parsed = newRoute.options.validate.payload.validate(fields, newRoute.options.validate.options);
        assert.ifError(parsed.error);
        await newRoute.handler(makeRequest({ payload: parsed.value }), makeToolkit());
        assert.deepEqual(created.extraScopes, [
            'https://www.googleapis.com/auth/gmail.readonly',
            'https://www.googleapis.com/auth/gmail.labels',
            'https://www.googleapis.com/auth/drive.readonly'
        ]);
        assert.deepEqual(created.skipScopes, ['https://www.googleapis.com/auth/gmail.modify']);
        assert.equal('mailAccess' in created, false, 'the level itself is not stored');

        // switching a stored send-only app to full access drops the send-only scopes
        const editRoute = route('POST', '/admin/config/oauth/edit');
        const edit = editRoute.options.validate.payload.validate(
            { ...interactiveApp, app: 'app-2', mailAccess: 'full', extraScopes: '', skipScopes: '' },
            editRoute.options.validate.options
        );
        assert.ifError(edit.error);
        await editRoute.handler(makeRequest({ payload: edit.value }), makeToolkit());
        assert.deepEqual(updates.extraScopes, []);
        assert.deepEqual(updates.skipScopes, []);
        assert.equal('mailAccess' in updates, false);
    });

    await t.test('the Change notifications choice: No Pub/Sub clears the link, a service account can set one up', async t => {
        const created = [];
        const updates = [];
        stub(t, oauth2Apps, {
            async create(data) {
                created.push(data);
                return { id: `app-${created.length}` };
            },
            async get(id) {
                return {
                    id,
                    name: 'Workspace',
                    provider: 'gmailService',
                    baseScopes: 'api',
                    googleProjectId: 'proj-1',
                    authMethod: 'serviceKey',
                    serviceClient: '1042',
                    serviceClientEmail: 'sa@proj-1.iam.gserviceaccount.com'
                };
            },
            async update(id, data) {
                updates.push([id, data]);
                return { id };
            }
        });
        const newRoute = route('POST', '/admin/config/oauth/new');
        const submit = async fields => {
            const { error, value } = newRoute.options.validate.payload.validate(fields, newRoute.options.validate.options);
            assert.ifError(error);
            return newRoute.handler(makeRequest({ payload: value }), makeToolkit());
        };

        await submit({ ...interactiveApp, baseScopes: 'api', googleProjectId: 'proj-1', pubSubMode: 'poll', pubSubApp: 'AAAB' });
        assert.equal(created[0].pubSubApp, '', 'No Pub/Sub stores no link');
        assert.equal('pubSubMode' in created[0], false);

        const serviceApp = {
            provider: 'gmailService',
            name: 'Workspace',
            baseScopes: 'api',
            googleProjectId: 'proj-1',
            serviceClient: '1042',
            serviceClientEmail: 'sa@proj-1.iam.gserviceaccount.com',
            serviceKey: '-----BEGIN PRIVATE KEY-----\nkey\n-----END PRIVATE KEY-----',
            pubSubMode: 'pubsub',
            pubSubAutoCreate: 'true'
        };
        await submit(serviceApp);
        const companion = created[2];
        assert.equal(companion.baseScopes, 'pubsub');
        assert.equal(companion.googleProjectId, 'proj-1');
        assert.equal(companion.serviceKey, serviceApp.serviceKey, 'the same credentials');
        assert.equal(companion.name, 'Workspace Pub/Sub');
        assert.deepEqual(updates.at(-1), ['app-2', { pubSubApp: 'app-3' }], 'and linked');
    });

    // The form's scope list is the app page's, rendered from the fields the browser posts
    await t.test('the scope preview renders what the form values would ask for', async () => {
        // the fragment renders with the helpers and partials of the handlebars singleton, which a
        // running server registers there
        require('./helpers/admin-templates').registerViewEnvironment(require('handlebars'));
        const previewRoute = route('POST', '/admin/config/oauth/scopes-preview');
        const preview = async fields => {
            const { error, value } = previewRoute.options.validate.payload.validate(fields, previewRoute.options.validate.options);
            assert.ifError(error);
            return previewRoute.handler(makeRequest({ payload: value }), makeToolkit());
        };

        const graph = await preview({
            provider: 'outlook',
            baseScopes: 'api',
            calendarAccess: 'write',
            extraScopes: 'https://graph.microsoft.com/Files.Read',
            skipScopes: 'Mail.Send',
            actionCreate: 'true'
        });
        assert.match(graph.html, /<tr data-permission="calendar">[\s\S]*?Calendars\.ReadWrite/);
        assert.match(graph.html, /<tr data-permission="custom">[\s\S]*?Files\.Read/);
        assert.match(graph.html, /<tr data-permission="skip">[\s\S]*?Mail\.Send/);
        assert.doesNotMatch(graph.html, /sign in again/, 'a new app has no accounts to sign in again');

        // a mail level is previewed as the scope lists it is stored as
        const readOnly = await preview({ provider: 'outlook', baseScopes: 'api', mailAccess: 'read', skipScopes: 'Mail.Send' });
        assert.match(readOnly.html, /<div data-live="scopes-mail">\s*<ul[^>]*>\s*<li><code[^>]*>Mail\.Read<\/code><\/li>\s*<\/ul>/);

        // a Pub/Sub app is granted a role, not scopes
        assert.equal((await preview({ provider: 'gmailService', baseScopes: 'pubsub' })).html, '');

        // a project ID still being typed is left out instead of failing the request
        const typing = await preview({ provider: 'gmail', baseScopes: 'api', googleProjectId: 'pr' });
        assert.doesNotMatch(typing.html, /project=/);

        const invalid = previewRoute.options.validate.payload.validate({ provider: 'nope' }, previewRoute.options.validate.options);
        assert.ok(invalid.error, 'an unknown provider is refused');
    });
});

test('webhook settings form', async t => {
    const route = capture('../lib/ui-routes/admin-config-routes');
    const webhooksRoute = route('POST', '/admin/config/webhooks');
    const submit = async fields => {
        let written;
        stub(t, settings, {
            async setMulti(data) {
                written = data;
            },
            async clear() {}
        });
        const { error, value } = webhooksRoute.options.validate.payload.validate(fields, webhooksRoute.options.validate.options);
        assert.ifError(error);
        const h = makeToolkit();
        await webhooksRoute.handler(makeRequest({ payload: value }), h);
        return { written, h };
    };

    await t.test('parses the custom headers', async () => {
        const { written } = await submit({ webhooksEnabled: 'true', customHeaders: 'Authorization: Bearer x\nX-Empty' });
        assert.deepEqual(written.webhooksCustomHeaders, [
            { key: 'Authorization', value: 'Bearer x' },
            { key: 'X-Empty', value: '' }
        ]);
    });

    // A POST without the field used to fail with "Cannot read properties of undefined (reading 'split')"
    await t.test('a request without the custom headers field saves and keeps the stored headers', async () => {
        const { written, h } = await submit({ webhooksEnabled: 'true' });
        assert.ok(written, 'the settings were saved');
        assert.equal('webhooksCustomHeaders' in written, false);
        assert.deepEqual(h.answers.redirects, ['/admin/config/webhooks']);
    });

    await t.test('the retry fields are written in milliseconds, and cleared fields fall back to the defaults', async () => {
        const { written } = await submit({ webhooksEnabled: 'true', webhooksDeliveryAttempts: '4', webhooksRetryDelay: '30' });
        assert.equal(written.webhooksDeliveryAttempts, 4);
        assert.equal(written.webhooksRetryDelay, 30000, 'seconds on the form, milliseconds in the setting');

        const cleared = await submit({ webhooksEnabled: 'true', webhooksDeliveryAttempts: '', webhooksRetryDelay: '' });
        assert.equal(cleared.written.webhooksDeliveryAttempts, null);
        assert.equal(cleared.written.webhooksRetryDelay, null);
    });

    // The script variables are on the page only while a script uses them (scripts are deprecated
    // silently), so a save without the field must keep them, and an emptied field still clears them
    await t.test('the script variables are written only when the page sent them', async () => {
        assert.equal('scriptEnv' in (await submit({ webhooksEnabled: 'true' })).written, false);
        assert.equal((await submit({ webhooksEnabled: 'true', scriptEnv: '' })).written.scriptEnv, '');
        assert.equal((await submit({ webhooksEnabled: 'true', scriptEnv: '{"token":"x"}' })).written.scriptEnv, '{"token":"x"}');
    });

    await t.test('the script variables card shows only while a route or the AI filter runs a script', async t => {
        const getRoute = route('GET', '/admin/config/webhooks');
        let routeIds = new Set();
        let aiScript = null;
        stub(t, webhooks, {
            async getScriptRouteIds() {
                return routeIds;
            }
        });
        stub(t, settings, {
            async get(key) {
                return key === 'openAiPreProcessingFn' ? aiScript : null;
            },
            async getMulti(...keys) {
                return Object.fromEntries(keys.map(key => [key, null]));
            }
        });
        const render = async () => {
            const h = makeToolkit();
            await getRoute.handler(makeRequest({}), h);
            return h.answers.views[0].context.scriptsInUse;
        };

        assert.equal(await render(), false);
        routeIds = new Set(['route-1']);
        assert.equal(await render(), true);
        routeIds = new Set();
        aiScript = 'return true;';
        assert.equal(await render(), true);
    });

    await t.test('out-of-range retry values are refused by the form schema', () => {
        for (const fields of [
            { webhooksDeliveryAttempts: '0' },
            { webhooksDeliveryAttempts: '101' },
            { webhooksRetryDelay: '0' },
            { webhooksRetryDelay: '3601' }
        ]) {
            const { error } = webhooksRoute.options.validate.payload.validate(
                Object.assign({ webhooksEnabled: 'true' }, fields),
                webhooksRoute.options.validate.options
            );
            assert.ok(error, JSON.stringify(fields));
        }
    });
});

test('export download', async t => {
    const route = capture('../lib/ui-routes/export-routes');

    await t.test('a read error on an encrypted export ends the response stream', async t => {
        const missing = pathlib.join(os.tmpdir(), `ee-missing-export-${RUN}.ndjson.gz`);
        assert.equal(fs.existsSync(missing), false);
        stub(t, Export, {
            async getFile() {
                return { filePath: missing, filename: 'export.ndjson.gz', isEncrypted: true };
            }
        });

        const res = await route('GET', '/admin/accounts/{account}/export/{exportId}/download').handler(
            makeRequest({ params: { account: 'a', exportId: 'exp_1' } }),
            makeToolkit()
        );

        // Before, the read error was only logged and the decrypt stream was never ended, so hapi
        // held the response open until the socket timed out
        await assert.rejects(
            Promise.race([finished(res.source), new Promise((resolve, reject) => setTimeout(() => reject(new Error('stream left open')), 2000))]),
            err => err.code === 'ENOENT'
        );
    });
});

test('the hosted form keeps a rejected email address to correct, and never the password', async () => {
    const route = capture('../lib/ui-routes/account-routes');
    const h = makeToolkit();
    const request = makeRequest({ payload: { name: 'Ann', email: 'not-an-address', password: 'secret', data: 'abc', sig: 'def' } });
    await route('POST', '/accounts/new/imap').options.validate.failAction(request, h, { details: [{ path: ['email'], message: 'bad' }] });

    const { values } = h.answers.views[0].context;
    assert.equal(values.email, 'not-an-address', 'the typed address is there to correct');
    assert.equal(values.name, 'Ann');
    assert.equal(values.password, undefined, 'the password is never echoed back');
});
