'use strict';

// Everything that lets somebody in or sends data out, in one list: what an operator goes through after
// a suspected break-in, without a running server. No secret, no token value and no script leaves this
// module; an id is only what the page of the record or revokeAccess() needs.

const msgpack = require('../msgpack');
const passkeys = require('../passkeys');
const tokens = require('../tokens');
const tokenPermissionView = require('../token-permission-view');
const { ACCOUNTS_KEY } = require('../account-cap');
const { REDIS_PREFIX } = require('../consts');
const { decryptAsync } = require('../encrypt');
const { OAUTH_PROVIDERS, SERVICE_ACCOUNT_PROVIDERS } = require('../oauth2-apps');
const { accountDataKey } = require('../redis-keys');
const { describeSendLimit, hasSendLimit } = require('../send-restrictions');
const { hasScripts } = require('../webhook-filter');
const { getAdminStatus } = require('./admin');
const { isLocalHost } = require('./connection');
const { secretFormat } = require('./encryption');
const { consoleError } = require('./portable');
const { scanSet, scanHash, pipelined, chunked, progressCounter, throwIfAborted } = require('./scan');

const RECENT = 7 * 24 * 3600 * 1000;
// Targets of single accounts that are listed. Accounts that share one are one entry
const MAX_ACCOUNT_TARGETS = 1000;

const SETTINGS_KEY = `${REDIS_PREFIX}settings`;
const TOKENS_KEY = `${REDIS_PREFIX}tokens`;
const ROUTES_KEY = `${REDIS_PREFIX}wh:c`;
const APPS_KEY = `${REDIS_PREFIX}oapp:c`;
const PENDING_CLIENTS_KEY = `${REDIS_PREFIX}mcp:oauth:pending-clients`;

const PASSKEY_PREFIX = 'passkey:';
const TOKEN_ID = /^[0-9a-f]{64}$/;

const item = fields => ({ id: '', name: '', detail: '', created: null, lastUsed: null, ip: null, warning: null, revocable: false, where: null, ...fields });

const toDate = value => {
    const date = value ? new Date(value) : null;
    return date && !isNaN(date) ? date : null;
};
const isRecent = date => !!date && Date.now() - date.getTime() < RECENT;
const sentences = list => list.filter(Boolean).join('. ') || null;
/** Newest first, and what has no date after the rest */
const newestFirst = items => [...items].sort((a, b) => (b.created || 0) - (a.created || 0));

function decoded(raw) {
    try {
        const value = raw && msgpack.decode(raw);
        return value && typeof value === 'object' ? value : null;
    } catch (err) {
        return null;
    }
}

async function readSettings(redis, ...keys) {
    const stored = await redis.hmget(SETTINGS_KEY, ...keys);
    return Object.fromEntries(keys.map((key, i) => [key, stored[i]]));
}

function parsed(stored) {
    try {
        return JSON.parse(stored || 'null');
    } catch (err) {
        return null;
    }
}

// ---- where data is sent

/** A stored value in clear, or null when the secret does not open it */
async function opened(stored, secret) {
    if (secretFormat(stored) === 'cleartext') {
        return stored;
    }
    try {
        const value = secret ? await decryptAsync(stored, secret) : null;
        return value && secretFormat(value) === 'cleartext' ? value : null;
    } catch (err) {
        return null;
    }
}

/**
 * How a target is shown: without a login, and without the values of its query, which often hold a key
 * @param {string|null} url - null when it could not be decrypted
 * @returns {{name: string, warning: string|null}}
 */
function describeTarget(url) {
    if (!url) {
        return { name: '(can not be decrypted)', warning: null };
    }
    let target;
    try {
        target = new URL(url);
    } catch (err) {
        return { name: '(not a valid address)', warning: null };
    }
    const local = isLocalHost(target.hostname.replace(/^\[|\]$/g, ''));
    return {
        name: `${target.protocol}//${target.host}${target.pathname}${target.search ? '?...' : ''}`,
        warning: target.protocol === 'http:' && !local ? 'Sent over plain http' : null
    };
}

async function globalTarget(redis, secret) {
    const { webhooks, webhooksEnabled } = await readSettings(redis, 'webhooks', 'webhooksEnabled');
    const stored = webhooks && (await opened(webhooks, secret));
    // An empty address is stored as a JSON string too
    const url = stored && parsed(stored);
    if (!webhooks || (stored && !url)) {
        return [];
    }
    const detail = `all accounts${parsed(webhooksEnabled) ? '' : ', webhooks are switched off'}`;
    return [item({ id: 'global', ...describeTarget(url), detail, where: '/admin/config/webhooks' })];
}

/** The accounts of each target they were given, by the address as it is shown */
async function groupAccountTargets({ redis, secret, signal, progress }) {
    const groups = new Map();
    for await (const accounts of scanSet(redis, ACCOUNTS_KEY, { signal })) {
        const stored = await pipelined(redis, accounts, (pipeline, account) => pipeline.hget(accountDataKey(account), 'webhooks'));
        const own = accounts.map((account, i) => [account, stored[i]]).filter(([, value]) => value);
        const targets = await Promise.all(own.map(async ([account, value]) => [account, describeTarget(await opened(value, secret))]));
        for (const [account, target] of targets) {
            const group = groups.get(target.name) || { ...target, accounts: new Set() };
            groups.set(target.name, group);
            group.accounts.add(account);
        }
        progress(accounts.length);
    }
    return [...groups.values()];
}

async function accountTargets(opts) {
    const groups = await groupAccountTargets(opts);
    const items = groups.slice(0, MAX_ACCOUNT_TARGETS).map(({ name, warning, accounts }) => {
        const [first] = accounts;
        const single = accounts.size === 1;
        return item({
            id: `account:${first}`,
            name,
            warning,
            detail: single ? `account ${first}` : `${accounts.size.toLocaleString('en-US')} accounts`,
            where: single ? `/admin/accounts/${encodeURIComponent(first)}` : '/admin/accounts'
        });
    });
    const left = groups.length - items.length;
    return left ? [...items, item({ id: 'accounts', name: `${left.toLocaleString('en-US')} more targets of accounts`, where: '/admin/accounts' })] : items;
}

async function readRoutes({ redis, signal }) {
    const routes = [];
    const ids = [...new Set(await redis.smembers(`${REDIS_PREFIX}wh:i`))];
    for (const batch of chunked(ids)) {
        throwIfAborted(signal);
        const rows = await redis.hmgetBuffer(ROUTES_KEY, ...batch.flatMap(id => [`${id}:meta`, `${id}:content`]));
        batch.forEach((id, i) => {
            const meta = decoded(rows[2 * i]);
            if (meta) {
                routes.push({ id, meta, content: decoded(rows[2 * i + 1]) });
            }
        });
    }
    return routes;
}

const routePage = id => `/admin/webhooks/webhook/${encodeURIComponent(id)}`;

/** Who made a route, when a token did. A route stays when its token is gone */
const routeAuthor = ({ createdByToken: id }, tokenNames) =>
    id && (tokenNames.has(id) ? `made by the token "${tokenNames.get(id)}"` : 'made by a revoked token');

async function routeTarget({ id, meta }, secret, tokenNames) {
    const { name, warning } = describeTarget(typeof meta.targetUrl === 'string' ? await opened(meta.targetUrl, secret) : null);
    const detail = [
        `route "${meta.name || id}"`,
        meta.account ? `account ${meta.account}` : 'all accounts',
        !meta.enabled && 'switched off',
        routeAuthor(meta, tokenNames)
    ];
    return item({ id: `route:${id}`, name, warning, detail: detail.filter(Boolean).join(', '), created: toDate(meta.created), where: routePage(id) });
}

async function listTargets(opts, { routes, tokenNames }) {
    const { redis, secret } = opts;
    const items = await Promise.all(routes.map(route => routeTarget(route, secret, tokenNames)));
    return [...(await globalTarget(redis, secret)), ...(await serviceTargets(redis, secret)), ...newestFirst(items), ...(await accountTargets(opts))];
}

// ---- who can get in

function passkeyItem({ id, name, user, createdAt, lastUsedAt }) {
    const created = toDate(createdAt);
    return item({
        id: `${PASSKEY_PREFIX}${id}`,
        name: `Passkey "${name || id}"`,
        detail: `signs in as "${user}" without a password`,
        created,
        lastUsed: toDate(lastUsedAt),
        warning: isRecent(created) ? 'Added in the last 7 days' : null,
        revocable: true,
        where: '/admin/account/passkeys'
    });
}

async function listAdmin() {
    const { passwordSet, user, twoFactor } = await getAdminStatus();
    const password = item({
        id: 'password',
        name: 'Password',
        detail: passwordSet ? `for the user "${user || 'admin'}"` : 'not set',
        warning: passwordSet ? null : 'Without a password the admin interface is open to everybody, unless single sign-on is configured',
        where: '/admin/account/password'
    });
    const second = item({ id: 'twoFactor', name: 'Two-factor sign-in', detail: twoFactor ? 'on' : 'off', where: '/admin/account/security' });
    return [password, second, ...newestFirst((await passkeys.getAllCredentials()).map(passkeyItem))];
}

const scopesOf = ({ scopes }) => (Array.isArray(scopes) && scopes.length ? scopes : ['*']);
const isMcp = token => scopesOf(token).some(scope => scope === 'mcp' || scope === 'mcp-manage');
const hasFullAccess = token => !token.account && !token.permissions && scopesOf(token).some(scope => scope === '*' || scope === 'api');

function describePermissions(permissions) {
    if (!permissions) {
        return null;
    }
    const { unreadable, sentence } = tokenPermissionView.summarize(permissions) || {};
    return unreadable ? 'permissions that can not be read' : sentence;
}

function describeRestrictions(restrictions) {
    const { addresses, referrers, rateLimit, replyOnly } = restrictions || {};
    return [
        replyOnly && 'replies only',
        hasSendLimit(restrictions) && `sends at most ${describeSendLimit(restrictions.sendRateLimit)}`,
        addresses && addresses.length && `only from ${addresses.join(', ')}`,
        referrers && referrers.length && 'only from listed web pages',
        rateLimit && rateLimit.maxRequests && 'with a request limit'
    ];
}

function tokenItem(token) {
    // Loaded here: it brings the listings of the admin interface with it
    const { TOKEN_SCOPE_LABELS } = require('../ui-routes/entity-list-filters');
    const { id, account, description, permissions, restrictions, expires } = token;
    const created = toDate(token.created);
    const detail = [
        scopesOf(token)
            .map(scope => TOKEN_SCOPE_LABELS.get(scope) || scope)
            .join(', '),
        account ? `account ${account}` : 'all accounts',
        describePermissions(permissions),
        ...describeRestrictions(restrictions),
        expires && `until ${new Date(expires).toISOString().slice(0, 10)}`
    ];
    return item({
        id,
        name: description || 'Without a description',
        detail: detail.filter(Boolean).join('; '),
        created,
        lastUsed: toDate(token.access.time),
        ip: token.access.ip || null,
        warning: sentences([hasFullAccess(token) && isRecent(created) && 'Full access, made in the last 7 days', !token.access.time && 'Never used']),
        revocable: true,
        where: `/admin/tokens/token/${id}`,
        ...(isMcp(token) ? { mcp: true } : {})
    });
}

/** The tokens that work. Nothing is written: the listing of the server also removes expired ones */
async function readTokens({ redis, signal }) {
    const found = new Map();
    for await (const entries of scanHash(redis, TOKENS_KEY, { signal })) {
        const access = await redis.hmgetBuffer(`${TOKENS_KEY}:access`, ...entries.map(([id]) => id));
        entries.forEach(([id, raw], i) => {
            const token = decoded(raw);
            if (token && !(token.expires && Date.now() >= token.expires)) {
                found.set(id, { ...token, id, access: decoded(access[i]) || {} });
            }
        });
    }
    return [...found.values()];
}

async function listTokens(redis, found) {
    const { disableTokens } = await readSettings(redis, 'disableTokens');
    const open = item({
        id: 'openApi',
        name: 'API without a token',
        detail: 'every request is accepted',
        warning: 'API authentication is switched off',
        where: '/admin/config/security'
    });
    return [...(parsed(disableTokens) ? [open] : []), ...newestFirst(found.map(tokenItem))];
}

async function listApps({ redis, signal }) {
    const items = [];
    for await (const ids of scanSet(redis, `${REDIS_PREFIX}oapp:i`, { signal })) {
        const rows = await redis.hmgetBuffer(APPS_KEY, ...ids.map(id => `${id}:data`));
        ids.forEach((id, i) => {
            const app = decoded(rows[i]);
            if (app) {
                items.push(
                    item({
                        id,
                        name: app.name || id,
                        detail: `${OAUTH_PROVIDERS[app.provider] || app.provider}, ${app.enabled || SERVICE_ACCOUNT_PROVIDERS.has(app.provider) ? 'on' : 'off'}`,
                        created: toDate(app.created),
                        where: `/admin/config/oauth/app/${encodeURIComponent(id)}`
                    })
                );
            }
        });
    }
    return newestFirst([...new Map(items.map(entry => [entry.id, entry])).values()]);
}

async function listScripts(redis, routes) {
    const { openAiPreProcessingFn } = await readSettings(redis, 'openAiPreProcessingFn');
    const filled = value => typeof value === 'string' && value.trim();
    const items = routes
        .filter(({ content }) => hasScripts(content))
        .map(({ id, meta, content }) =>
            item({
                id: `route:${id}`,
                name: `Webhook route "${meta.name || id}"`,
                detail: [filled(content.fn) && 'filter', filled(content.map) && 'mapping'].filter(Boolean).join(' and '),
                created: toDate(meta.created),
                where: routePage(id)
            })
        );
    const ai = item({ id: 'ai', name: 'AI pre-processing', detail: 'filter', where: '/admin/config/ai' });
    return [...newestFirst(items), ...(filled(parsed(openAiPreProcessingFn)) ? [ai] : [])];
}

const mcpClientOf = ({ metadata }) => {
    const { issuer, client } = (typeof metadata === 'string' && parsed(metadata)) || {};
    return issuer === 'mcp-oauth' && typeof client === 'string' ? client : null;
};

/** Programs that registered themselves for the MCP endpoint. What they may do is in their tokens */
async function listMcpClients(redis, found) {
    const { getClient } = require('../mcp/oauth');
    const counts = new Map();
    const waiting = await redis.zrangebyscore(PENDING_CLIENTS_KEY, Date.now(), '+inf');
    waiting.forEach(id => counts.set(id, 0));
    found
        .map(mcpClientOf)
        .filter(Boolean)
        .forEach(id => counts.set(id, (counts.get(id) || 0) + 1));
    const items = await Promise.all(
        [...counts].map(async ([id, count]) => {
            const client = await getClient(id);
            return (
                client &&
                item({
                    id,
                    name: client.client_name || 'Without a name',
                    detail: count ? `${count} access ${count === 1 ? 'token' : 'tokens'}` : 'waits for consent, has no access',
                    created: toDate(client.client_id_issued_at * 1000),
                    where: '/admin/config/mcp'
                })
            );
        })
    );
    return newestFirst(items.filter(Boolean));
}

/**
 * Everything that gives access or sends data out, newest first in each kind
 * @param {Object} opts
 * @param {Object} opts.redis
 * @param {string} [opts.secret] - Opens the addresses of webhooks. Without it they are listed as unreadable
 * @param {Function} [opts.onProgress]
 * @param {AbortSignal} [opts.signal]
 * @returns {Promise<Array<{id: string, label: string, items: Array<Object>}>>} Kinds `admin`, `tokens`, `webhooks`, `oauth2`,
 *   `scripts`, `mcp`. An item is { id, name, detail, created: Date|null, lastUsed: Date|null, ip, warning: string|null,
 *   revocable, where }: `where` is the path of the admin page that changes it. Tokens for the MCP endpoint have `mcp: true`
 */
async function listAccess({ redis, secret, onProgress, signal }) {
    const progress = progressCounter(onProgress, 'accounts', await redis.scard(ACCOUNTS_KEY));
    const opts = { redis, secret, signal, progress };
    throwIfAborted(signal);
    const found = await readTokens(opts);
    const routes = await readRoutes(opts);
    const tokenNames = new Map(found.map(({ id, description }) => [id, description || 'Without a description']));
    return [
        { id: 'admin', label: 'Admin sign-in', items: await listAdmin() },
        { id: 'tokens', label: 'Access tokens', items: await listTokens(redis, found) },
        { id: 'proxies', label: 'SMTP and IMAP', items: await listProxies(redis) },
        { id: 'webhooks', label: 'Webhook targets', items: await listTargets(opts, { routes, tokenNames }) },
        { id: 'oauth2', label: 'OAuth2 apps', items: await listApps(opts) },
        { id: 'scripts', label: 'Scripts', items: await listScripts(redis, routes) },
        { id: 'mcp', label: 'MCP clients', items: await listMcpClients(redis, found) }
    ];
}

const PROXIES = [
    {
        id: 'smtp',
        name: 'SMTP server',
        enabled: 'smtpServerEnabled',
        password: 'smtpServerPassword',
        open: 'smtpServerAuthEnabled',
        where: '/admin/config/smtp'
    },
    { id: 'imap-proxy', name: 'IMAP proxy', enabled: 'imapProxyServerEnabled', password: 'imapProxyServerPassword', where: '/admin/config/imap-proxy' }
];

/** The SMTP server and the IMAP proxy let anybody in to every account who knows their shared password */
async function listProxies(redis) {
    const stored = await readSettings(redis, ...PROXIES.flatMap(({ enabled, password, open }) => [enabled, password, open].filter(Boolean)));
    return PROXIES.filter(({ enabled }) => stored[enabled] !== null).map(({ id, name, enabled, password, open, where }) => {
        const on = parsed(stored[enabled]) === true;
        const shared = !!stored[password] && stored[password] !== 'null';
        const unprotected = !!open && parsed(stored[open]) === false;
        const detail = `${on ? 'on' : 'off'}, ${shared ? 'a shared password signs in to every account' : 'no shared password, access tokens only'}`;
        const warning = on && unprotected ? 'Open without a password' : on && shared ? 'The shared password opens every account' : null;
        return item({ id, name, detail, warning, where });
    });
}

// Settings that send data to an address of their own
const SERVICES = [
    { key: 'authServer', detail: 'authentication server, asked for the credentials of accounts (set over the API)', where: null },
    { key: 'openAiAPIUrl', detail: 'AI provider, gets the text of messages', where: '/admin/config/ai' }
];

async function serviceTargets(redis, secret) {
    const stored = await readSettings(redis, ...SERVICES.map(({ key }) => key));
    const items = await Promise.all(
        SERVICES.map(async ({ key, detail, where }) => {
            const url = stored[key] && parsed(await opened(stored[key], secret));
            return url ? item({ id: key, ...describeTarget(url), detail, where }) : null;
        })
    );
    return items.filter(Boolean);
}

async function revokePasskey(id) {
    const credential = await passkeys.getCredential(id);
    return !!credential && (await passkeys.deleteCredential(id, credential.user));
}

/**
 * Takes one access away: a token or a passkey. Sessions a token opened on a running server end at once;
 * sessions opened with a passkey go on until all sessions are ended (endAdminSessions())
 * @param {Object} opts
 * @param {Object} opts.redis
 * @param {string} opts.kind - Id of the kind from listAccess()
 * @param {string} opts.id - Id of the item
 * @returns {Promise<boolean>} false when it is gone already
 */
async function revokeAccess({ redis, kind, id }) {
    if (kind === 'tokens' && TOKEN_ID.test(id)) {
        // The store also takes the value of a token. Here only a listed id counts
        return !!(await redis.hexists(TOKENS_KEY, id)) && (await tokens.delete(id));
    }
    if (kind === 'admin' && typeof id === 'string' && id.startsWith(PASSKEY_PREFIX)) {
        return await revokePasskey(id.slice(PASSKEY_PREFIX.length));
    }
    throw consoleError('This can only be changed in the admin interface', 'NotRevocable');
}

module.exports = { listAccess, revokeAccess, describeTarget };
