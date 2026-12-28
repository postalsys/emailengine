'use strict';

// The access token pages: the list, the create form and its POST (also what the MCP configuration
// page's generator posts to), the detail page, and deletion. Moved out of admin-entities-routes.js
// when the detail page came in. The parsing the create form needs (expiry presets, send
// restrictions) lives in token-form.js, shared with the MCP consent prompt.

const Boom = require('@hapi/boom');
const Joi = require('joi');

const settings = require('../settings');
const tokens = require('../tokens');
const tokenAuditLog = require('../token-audit-log');
const { redis } = require('../db');
const { failAction, formatPartialSecretKey } = require('../tools');
const { accountIdSchema, tokenPermissionsSchema, fixedMessages } = require('../schemas');
const tokenPermissionView = require('../token-permission-view');
const { PRIVILEGED_SETTINGS_SUMMARY } = require('../privileged-settings');
const { Account, accountExists, accountSummary } = require('../account');
const { isMcpEnabled } = require('../mcp');
const { replyOnlyScopeConflict, describeSendLimit, describeWindow, hasSendLimit } = require('../send-restrictions');
const { listPageView } = require('./list-filters');
const { registerPostTokensBulk } = require('./token-bulk');
const { ADMIN_TOKEN_SCOPES, TOKEN_SCOPE_LABELS, LIST_FILTER_QUERY, LIST_FILTERS } = require('./entity-list-filters');
const { authAwareLevel, resolveKnownAccounts, mcpToolGrants, accountPickerEntry } = require('./route-helpers');
const { EXPIRY_PRESETS, expiryFields, sendRestrictionsSchema, parseTokenExpiry, sendRestrictionsRecord, sendRestrictionsView } = require('./token-form');

const { DEFAULT_PAGE_SIZE } = require('../consts');
const { webhooks } = require('../webhooks');
const { targetHost } = require('../webhook-routing');

const isoString = value => (value && typeof value.toISOString === 'function' && !isNaN(value) ? value.toISOString() : null);

function registerGetTokens(server) {
    server.route({
        method: 'GET',
        path: '/admin/tokens',
        async handler(request, h) {
            // The pill and the note only show who the account is; a deleted one reads as its id
            const [summary, data] = await Promise.all([
                accountSummary(redis, request.query.account),
                tokens.list(request.query.account, request.query.page - 1, request.query.pageSize, request.query.query, {
                    // Every token on the instance, not just the unbound ones. A bound token lives in its
                    // account's index, so without this the page that manages access tokens was the one
                    // place a bound token could not be seen - and the form can now issue one directly.
                    all: !request.query.account,
                    // The deep-link filter the MCP pages use ("which agents are connected"), general
                    // over every scope because the listing search cannot answer it - scopes are not
                    // among the fields it matches
                    scope: request.query.scope
                })
            ]);
            const accountData = summary || undefined;

            // A token outlives the account it was bound to: deleting an account drops that account's
            // token index but not the token records, and such a token still authenticates. So the
            // binding column has to tell a live account from a gone one rather than link every row
            // and let some of them lead to a 404.
            //
            // That column is the only reader of accountKnown, so the probe follows the same flag the
            // view renders on: an account-filtered page names one account, already loaded above, and
            // shows no column to put the answer in.
            const showAccountColumn = !accountData;
            const knownAccounts = showAccountColumn ? await resolveKnownAccounts(data.tokens) : new Map();

            data.tokens.forEach(entry => {
                entry.accountKnown = knownAccounts.get(entry.account);
                entry.access = entry.access || {};
                entry.access.timeStr = isoString(entry.access.time);
                entry.idShort = entry.id ? entry.id.slice(0, 8) : '';
                entry.createdStr = isoString(entry.created);
                entry.detailHref = `/admin/tokens/token/${entry.id}`;
                // Short-lived tokens (the API reference mints one-hour ones) have to be
                // distinguishable here, otherwise the list implies every token is permanent
                entry.expiresStr = isoString(entry.expires);
                // Named as the form and the scope filter name them; the slug rides along as a
                // tooltip for whoever is matching the row against an API response, and is the name
                // of a scope the list does not know (a record from an older release)
                entry.scopes = entry.scopes
                    ? entry.scopes.map((scope, i) => ({
                          name: TOKEN_SCOPE_LABELS.get(scope) || scope,
                          slug: scope,
                          first: !i
                      }))
                    : false;
                // A narrowed token looks identical to a full one in a list that only shows scopes,
                // which is the opposite of what the narrowing is for
                entry.permissionSummary = tokenPermissionView.summarize(entry.permissions);
                entry.sendSummary = sendRestrictionsSummary(entry.restrictions);
            });

            const listView = listPageView({ path: '/admin/tokens', current: request.query, filters: LIST_FILTERS.tokens(accountData), data });

            let newLink = new URL('/admin/tokens/new', 'http://localhost');
            if (request.query.account) {
                newLink.searchParams.append('account', request.query.account);
            }

            return h.view(
                'tokens/index',
                {
                    pageTitle: 'Access Tokens',
                    menuTokens: true,
                    data,

                    // Redundant in the account-filtered listing, where the card header above the
                    // table already names the one account every row belongs to
                    showAccountColumn,

                    searchTarget: '/admin/tokens',
                    searchPlaceholder: 'Search for access tokens…',
                    query: request.query.query,
                    // The create button leads to a form that cannot submit without an admin session
                    canProvision: request.auth.isAuthenticated,
                    total: data.total,

                    account: accountData,

                    ...listView,

                    newLink: newLink.pathname + newLink.search
                },
                {
                    layout: 'app'
                }
            );
        },

        options: {
            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                async failAction(request, h /*, err*/) {
                    return h.redirect('/admin/tokens').takeover();
                },

                query: Joi.object({
                    account: LIST_FILTER_QUERY.account,
                    page: Joi.number().integer().min(1).max(1000000).default(1),
                    pageSize: Joi.number().integer().min(1).max(250).default(DEFAULT_PAGE_SIZE),
                    // Trimmed like the /v1/tokens listing: an untrimmed whitespace-only value is a
                    // query to the route and no query at all to the filter, so the listing would
                    // read every record on the instance and then match all of them
                    query: Joi.string().empty('').trim().example('prometheus').description('Filter by search term'),
                    // The vocabulary the token form accepts, so the filter cannot name a scope
                    // no token could carry. Repeatable (?scope=a&scope=b), because the MCP pages
                    // ask for the tokens of both MCP scopes at once.
                    scope: LIST_FILTER_QUERY.tokenScope
                })
            }
        }
    });
}

function registerGetTokensNew(server) {
    server.route({
        method: 'GET',
        path: '/admin/tokens/new',
        async handler(request, h) {
            let accountTokensLink = new URL('/admin/tokens', 'http://localhost');

            let accountData;
            if (request.query.account) {
                let accountObject = new Account({ redis, account: request.query.account });
                accountData = await accountObject.loadAccountData();
                accountTokensLink.searchParams.append('account', request.query.account);
            }

            const permissionModel = tokenPermissionView.formModel();

            // What an mcp-scoped token would actually be able to call, per (action, group) grant.
            // The form counts the surviving tools against the selected narrowing, which is the only
            // answer a reader of the two axes cannot work out for themselves: the MCP surface reaches
            // six of the thirteen sections, so a section ticked here can add nothing at all to it.
            // From the registry the endpoint itself dispatches through, like the MCP config page's
            // catalog, so the count cannot describe a tool set that has since changed.
            const mcpTools = mcpToolGrants(server, request.logger);

            return h.view(
                'tokens/new',
                {
                    pageTitle: 'Access Tokens',
                    menuTokens: true,
                    // API only: the general-purpose credential, and the narrowest of the scope
                    // choices that is still useful. "All scopes" is a decision to make, not a default
                    values: {
                        scopesAPI: true,
                        account: request.query.account
                    },
                    expiryPresets: EXPIRY_PRESETS,
                    ...sendRestrictionsView(await settings.get('tokenAuditLog')),
                    // Same expression the POST gate uses, so the form and the thing it submits to
                    // cannot disagree. A token is never invalidated once minted, so one handed to a
                    // caller that reached this page without authenticating would keep working - which
                    // is why the mint is refused rather than merely discouraged. Rendering the form
                    // anyway meant filling it in and losing the work to a 403.
                    canProvision: request.auth.isAuthenticated,
                    // The settings a restricted token is refused, in the words every description
                    // of that rule uses, rendered from the list the rule reads
                    privilegedSettingsSummary: PRIVILEGED_SETTINGS_SUMMARY,
                    ...permissionModel,
                    // Handed to the page as data rather than restated in its script
                    permissionSurfacesJson: JSON.stringify(permissionModel.permissionSurfaces),
                    mcpTools,
                    // The same two access sections the OAuth consent prompt and the MCP config
                    // page offer, from the same table, rendered through the same partial. An MCP
                    // token is minted from three places and the levels have to mean the same
                    // thing in all of them.
                    mcpSections: tokenPermissionView.MCP_SECTIONS,
                    // Whether the endpoint an mcp-scoped token would talk to is actually serving.
                    // Both halves of the gate, because a token minted against either one being off
                    // is a credential for nothing, and the form is the last place to say so.
                    mcpReady: await isMcpEnabled(),
                    account: accountData,
                    // The account picker's starting state, from the record already loaded above:
                    // arriving from an account's own token list pre-binds the form, and the picker
                    // shows that as the account it names rather than as a raw id
                    selectedAccount: accountData ? accountPickerEntry(accountData) : null,
                    accountTokensLink: accountTokensLink.pathname + accountTokensLink.search
                },
                {
                    layout: 'app'
                }
            );
        },

        options: {
            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                async failAction(request, h /*, err*/) {
                    return h.redirect('/admin/tokens').takeover();
                },

                query: Joi.object({
                    account: accountIdSchema.default(null)
                })
            }
        }
    });
}

function registerPostTokensNew(server) {
    server.route({
        method: 'POST',
        path: '/admin/tokens/new',

        async handler(request) {
            try {
                // Nothing invalidates an access token once it is minted, so a token handed out while
                // this route is reachable without a login keeps working afterwards. The route is only
                // protected by `server.auth.default('session')`, which workers/api.js applies
                // conditionally - and only in the API worker that observes the password being set, so
                // it is NOT reliably in force just because a password now exists in Redis (the CLI
                // `emailengine password` path and sibling API workers never apply it until restart).
                // So gate on whether THIS request actually carries an authenticated admin session
                // rather than on the global secured-state: an unauthenticated caller must not mint a
                // lasting token, and an authenticated admin always may.
                if (!request.auth.isAuthenticated) {
                    throw Boom.forbidden('Can not provision an access token without an authenticated admin session');
                }

                let data = {
                    ip: request.app.ip,
                    remoteAddress: request.app.ip,
                    description: request.payload.description,
                    scopes: request.payload.scopes
                };

                // Reply-only and the SMTP scope can not go together: the SMTP server refuses a
                // reply-only token at login, so the combination would mint a scope that never works
                const conflict = replyOnlyScopeConflict(request.payload.scopes, request.payload.restrictions);
                if (conflict) {
                    throw Boom.badRequest(conflict);
                }

                const restrictions = sendRestrictionsRecord(request.payload.restrictions);
                if (restrictions) {
                    data.restrictions = restrictions;
                }

                const expires = parseTokenExpiry(request.payload);
                if (expires) {
                    data.expires = expires;
                }

                if (request.payload.permissions) {
                    // An axis that lists nothing is refused by tokenPermissionsSchema, so both mint
                    // paths give the same answer rather than this one carrying its own copy of the rule
                    data.permissions = request.payload.permissions;
                }

                if (request.payload.account) {
                    // Existence probe rather than a full account load: nothing here reads the record,
                    // only whether the ID names one. The ID is typed into the form now rather than
                    // carried over from an account page, so a typo is the likely cause and the answer
                    // has to name the value that was not found.
                    if (!(await accountExists(redis, request.payload.account))) {
                        throw Boom.badRequest(`No account found with ID "${request.payload.account}"`);
                    }
                    data.account = request.payload.account;
                }

                let token = await tokens.provision(data);

                return {
                    success: true,
                    token
                };
            } catch (err) {
                request.logger[authAwareLevel(err)]({
                    msg: 'Failed to generate token',
                    err,
                    remoteAddress: request.app.ip,
                    description: request.payload.description
                });
                if (Boom.isBoom(err)) {
                    return Object.assign({ success: false }, err.output.payload);
                }
                return { success: false, error: err.code || 'Error', message: err.message };
            }
        },
        options: {
            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                failAction,

                payload: Joi.object({
                    description: Joi.string().empty('').trim().max(1024).required().example('Token description').description('Token description'),
                    // At least one: a token holding no scope authenticates and is then refused
                    // on every surface, so minting one only hands out a credential that does
                    // nothing. The form says so before posting; this keeps any other caller honest.
                    scopes: Joi.array()
                        .items(Joi.string().valid(...ADMIN_TOKEN_SCOPES))
                        .min(1)
                        .required()
                        .label('Scopes')
                        .messages(fixedMessages({ 'array.min': 'Select at least one scope' })),
                    // Null when the restriction is off, which is what "not narrowed" means on the
                    // record - distinct from an empty object, which tokenPermissionsSchema refuses
                    permissions: tokenPermissionsSchema.default(null),
                    account: accountIdSchema.default(null),
                    // Only the send restrictions are offered on the admin pages; see token-form.js
                    restrictions: sendRestrictionsSchema,
                    ...expiryFields
                })
            }
        }
    });
}

function registerPostTokensDelete(server) {
    server.route({
        method: 'POST',
        path: '/admin/tokens/delete',
        async handler(request, h) {
            try {
                let deleted = await tokens.delete(request.payload.token, { remoteAddress: request.app.ip });
                if (deleted) {
                    await request.flash({ type: 'info', message: `Token deleted` });
                } else {
                    await request.flash({ type: 'danger', message: `Requested token was not found` });
                }

                return h.redirect('/admin/tokens');
            } catch (err) {
                await request.flash({ type: 'danger', message: `Couldn't delete token. Try again.` });
                // Only log a partial value: the payload is usually a token id, but it can also be a
                // raw access token, which must never land in the log whole
                request.logger.error({
                    msg: 'Failed to delete access token',
                    err,
                    token: request.payload.token ? formatPartialSecretKey(request.payload.token) : null,
                    remoteAddress: request.app.ip
                });
                return h.redirect('/admin/tokens');
            }
        },
        options: {
            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                async failAction(request, h, err) {
                    await request.flash({ type: 'danger', message: `Couldn't delete token. Try again.` });
                    request.logger.debug({ msg: 'Failed to delete access token', err });

                    return h.redirect('/admin/tokens').takeover();
                },

                payload: Joi.object({
                    token: Joi.string()
                        .length(64)
                        .hex()
                        .required()
                        .example('1bc12baf7f0d5e51fe0a4e0eda06e1be5b8d6cc2c66b95dc0fbe4d2e9f5d5e1a')
                        .description('Access token')
                })
            }
        }
    });
}

// The send restrictions in a few words, for the list and the detail page; null when there are none
function sendRestrictionsSummary(restrictions) {
    const parts = [];
    if (restrictions && restrictions.replyOnly) {
        parts.push('Replies only');
    }
    if (hasSendLimit(restrictions)) {
        parts.push(`${parts.length ? 'at most' : 'At most'} ${describeSendLimit(restrictions.sendRateLimit)}`);
    }
    return parts.length ? parts.join('; ') : null;
}

// Every restriction a token record carries, in words, for the detail page
function restrictionRows(restrictions) {
    restrictions = restrictions || {};
    const rows = [];
    if (restrictions.addresses && restrictions.addresses.length) {
        rows.push({ label: 'Allowed addresses', value: restrictions.addresses.join(', ') });
    }
    if (restrictions.referrers && restrictions.referrers.length) {
        rows.push({ label: 'Allowed referrers', value: restrictions.referrers.join(', ') });
    }
    if (restrictions.rateLimit && restrictions.rateLimit.maxRequests) {
        rows.push({
            label: 'Request limit',
            value: `${restrictions.rateLimit.maxRequests} requests per ${describeWindow(restrictions.rateLimit.timeWindow)}`
        });
    }
    if (hasSendLimit(restrictions)) {
        rows.push({ label: 'Send limit', value: describeSendLimit(restrictions.sendRateLimit) });
    }
    if (restrictions.replyOnly) {
        rows.push({ label: 'Reply-only', value: 'Can only send replies to stored messages, to the original recipients' });
    }
    return rows;
}

// The detail page's view of one token record and its audit trail
async function tokenDetailView(tokenData, page) {
    const [auditLogEnabled, access, accountData] = await Promise.all([
        settings.get('tokenAuditLog'),
        tokens.getAccess(tokenData.id),
        tokenData.account ? accountSummary(redis, tokenData.account) : null
    ]);

    // Read whatever is stored even with the setting off: entries recorded while it was on are
    // still the token's history
    const log = await tokenAuditLog.list(tokenData.id, { page, pageSize: DEFAULT_PAGE_SIZE });
    const logView = listPageView({ path: `/admin/tokens/token/${tokenData.id}`, current: {}, filters: [], data: log });

    const expiresStr = isoString(tokenData.expires ? new Date(tokenData.expires) : null);

    return {
        token: {
            id: tokenData.id,
            idShort: tokenData.id.slice(0, 8),
            description: tokenData.description || '',
            account: tokenData.account || null,
            accountName: accountData ? accountData.name || accountData.email : null,
            accountKnown: !!accountData,
            scopes: tokenData.scopes
                ? tokenData.scopes.map(scope => ({ name: TOKEN_SCOPE_LABELS.get(scope) || scope, slug: scope }))
                : [{ name: 'All scopes', slug: '*' }],
            permissionSummary: tokenPermissionView.summarize(tokenData.permissions),
            restrictions: restrictionRows(tokenData.restrictions),
            createdStr: isoString(tokenData.created),
            expiresStr,
            expired: !!(tokenData.expires && Number(tokenData.expires) <= Date.now()),
            lastUsedStr: isoString(access.time),
            lastUsedIp: access.ip,
            createdFrom: tokenData.remoteAddress || tokenData.ip || null
        },
        auditLogEnabled: !!auditLogEnabled,
        log: {
            total: log.total,
            entries: log.entries.map(entry => Object.assign({}, entry, { timeStr: isoString(entry.time), denied: entry.status === 'denied' })),
            showPaging: logView.showPaging,
            prevPage: logView.prevPage,
            nextPage: logView.nextPage,
            pageLinks: logView.pageLinks
        },
        // Webhook routes this token created through the API. A route outlives its token, so a
        // revoked token's page still names them
        createdRoutes: (await webhooks.listByToken(tokenData.id)).map(route => ({
            id: route.id,
            name: route.name,
            enabled: route.enabled,
            account: route.account,
            targetHost: targetHost(route.targetUrl)
        }))
    };
}

function registerGetTokenDetail(server) {
    server.route({
        method: 'GET',
        path: '/admin/tokens/token/{token}',
        async handler(request, h) {
            let tokenData;
            try {
                // By id, and an expired token stays inspectable: it is the record someone opens to
                // find out why a credential stopped working
                tokenData = await tokens.get(request.params.token, true, { allowExpired: true });
            } catch (err) {
                if (err.code !== 'UnknownToken' && err.code !== 'InvalidToken') {
                    throw err;
                }
                await request.flash({ type: 'danger', message: 'Requested access token was not found' });
                return h.redirect('/admin/tokens');
            }

            return h.view(
                'tokens/token',
                Object.assign(
                    {
                        pageTitle: 'Access Tokens',
                        menuTokens: true
                    },
                    await tokenDetailView(tokenData, request.query.page - 1)
                ),
                {
                    layout: 'app'
                }
            );
        },

        options: {
            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                async failAction(request, h /*, err*/) {
                    return h.redirect('/admin/tokens').takeover();
                },

                params: Joi.object({
                    token: Joi.string().length(64).hex().required().description('Token id')
                }),

                query: Joi.object({
                    page: Joi.number().integer().min(1).max(1000000).default(1)
                })
            }
        }
    });
}

function init({ server }) {
    registerGetTokens(server);
    registerGetTokensNew(server);
    registerPostTokensNew(server);
    registerGetTokenDetail(server);
    registerPostTokensDelete(server);
    registerPostTokensBulk(server);
}

module.exports = init;
