'use strict';

// Shared token validation for the SMTP and IMAP-proxy submission servers. Both
// servers accept a 64-char hex API token as the password and apply the same
// checks (account binding, scope, permissions, IP allowlist). The logic lives here so the two
// auth handlers (lib/smtp-auth.js, lib/imap-proxy-auth.js) cannot drift apart -
// a token security-policy change is made once and applies to both surfaces.

const { duration } = require('./duration-overrides');
const logger = require('./logger');
const tokens = require('./tokens');
const tokenPermissions = require('./token-permissions');
const tokenAuditLog = require('./token-audit-log');
const { SURFACE_GRANTS } = require('./api-routes/permission-map');
const { createHash } = require('crypto');
const { matchIp, budgetAddress } = require('./utils/network');
const { windowBudget, reserveAttempts, releaseAttempts } = require('./rate-limit');
const { surfaceLoginRefusal } = require('./send-restrictions');

// Reason-specific denial messages, shared verbatim by both auth handlers. The
// generic "failed to authenticate" fallback and any protocol-specific error
// decoration are left to each caller.
const REASON_MESSAGES = {
    username: 'Access denied, invalid username',
    scope: 'Access denied, invalid scope',
    ip: 'Access denied, traffic not accepted from this IP',
    permissions: 'Access denied, token permissions do not allow this',
    limited: 'Too many failed authentication attempts, try again later',
    replyOnly: 'Access denied, this token can only send replies through the API'
};

// Failed logins a client address may accumulate against one username before the surface stops
// answering that pair for the rest of the window. The guard exists for the shared server
// password, which is operator-chosen with no entropy requirement and was guessable at the full
// speed of a Redis lookup; the 64-hex API tokens are not guessable at any rate this allows.
//
// Keyed on address AND username on purpose. The submission surfaces are typically driven by one
// application host sending for many accounts, and a single stale credential in that host's
// configuration must not lock its other accounts out. The username buys an attacker nothing:
// a guess needs a real account id either way, and each id they know only adds one more budget.
//
// Only failures count. A busy sender authenticating on every connection would exhaust an
// attempt-based budget by itself.
const AUTH_FAILURE_LIMIT = 20;
const AUTH_FAILURE_WINDOW = Math.ceil(duration('proxyAuthFailureWindow') / 1000); // seconds

// The per-username budget alone does not hold the shared password: that password is checked
// before the account is looked up, so rotating usernames buys a fresh budget per name. A second
// budget per client address, ignoring the username, bounds that. It only counts attempts whose
// password is not shaped like an API token, which is what keeps the property above: a stale
// token for one account never spends it, while a stale shared password breaks every account of
// that host anyway. Larger than the per-username one, as one address can front many accounts.
const AUTH_FAILURE_ADDRESS_LIMIT = 100;

const TOKEN_SHAPE = /^[0-9a-f]{64}$/i;

// what a recheck writes to the per-token trail
const NO_AUDIT = { allowed() {}, denied() {} };

// The username is the client's to choose and may be as long as a command line (about 1 MB), and
// a reserved attempt is a Redis key that lives for the window, so the key carries a digest of it
// rather than the name itself. Fixed length, and nothing a client writes ends up in Redis as it was
const budgetAccount = account => (account ? createHash('sha256').update(String(account)).digest('base64url').slice(0, 22) : '');

const authFailureKey = (remoteAddress, account) => `auth:fail:${budgetAddress(remoteAddress)}:${budgetAccount(account)}`;
const authFailureAddressKey = remoteAddress => `auth:fail-addr:${budgetAddress(remoteAddress)}`;

/**
 * Runs a credential check under the client's failed-login budget.
 *
 * One attempt is reserved atomically before the check and given back when it is accepted, so
 * only a refusal stays counted. Everything `attempt` throws counts as one: the caller decides what
 * belongs inside the budget by what it puts in the function, so a refusal that is about the account
 * rather than the credential (an API-only account on the IMAP proxy) is left outside it.
 *
 * @param {Object} client
 * @param {String} client.remoteAddress - client IP
 * @param {String} client.account - username the client is authenticating as
 * @param {String} [client.password] - the presented password. When given, a password that is not
 *   token-shaped is also counted against the address budget, which ignores the username
 * @param {Function} attempt - async () => result; the credential check
 * @param {Function} limitedError - () => Error; the protocol-specific refusal for a spent budget
 * @returns {Promise<*>} whatever `attempt` resolves with
 */
async function withAuthFailureBudget({ remoteAddress, account, password }, attempt, limitedError) {
    const now = Date.now();
    const budgets = [windowBudget(authFailureKey(remoteAddress, account), AUTH_FAILURE_LIMIT, AUTH_FAILURE_WINDOW, now)];

    if (typeof password === 'string' && !TOKEN_SHAPE.test(password)) {
        budgets.push(windowBudget(authFailureAddressKey(remoteAddress), AUTH_FAILURE_ADDRESS_LIMIT, AUTH_FAILURE_WINDOW, now));
    }

    // Reserved in every budget at once, or in none: INCR and the limit check are one step, so
    // parallel connections cannot all read the same count and each go ahead
    const { admitted, counts } = await reserveAttempts(budgets);
    if (!admitted) {
        logger.warn({
            msg: 'Refusing authentication attempt, failure limit reached',
            remoteAddress,
            account,
            count: counts[0],
            allowed: AUTH_FAILURE_LIMIT,
            addressCount: counts[1]
        });
        throw limitedError();
    }

    // A refusal thrown here keeps its reservation: that is the recorded failure
    const result = await attempt();

    // Not awaited: an accepted login is neither held up by giving its reservation back nor failed
    // by it. A reservation that could not be given back only costs this client one attempt
    releaseAttempts(budgets.map(budget => budget.key)).catch(releaseErr => {
        logger.error({ msg: 'Failed to release authentication attempt', remoteAddress, account, err: releaseErr });
    });

    return result;
}

/**
 * Validates a 64-char hex API token supplied as a server password.
 *
 * Performs the token lookup plus the account-binding, scope, permission and
 * IP-allowlist checks. Does NOT throw - the caller maps the returned reason to
 * its own protocol-specific error (SMTP and IMAP use different response shapes).
 *
 * @param {Object} opts
 * @param {String} opts.password - supplied password (candidate token)
 * @param {String} opts.account - username the client authenticated as
 * @param {String} opts.requiredScope - scope the token must hold ('smtp' | 'imap-proxy')
 * @param {String} opts.remoteAddress - client IP, checked against token restrictions
 * @param {Boolean} [opts.recheck] - the token already opened this session and is being asked
 *   whether it still admits it: neither a use of the token nor an audit entry is recorded
 * @returns {Promise<{authenticated: Boolean, reason: (null|'username'|'scope'|'permissions'|'ip'|'replyOnly'), tokenId: (String|undefined), restrictions: (Object|null|undefined)}>}
 */
async function validateAuthToken({ password, account, requiredScope, remoteAddress, recheck }) {
    if (!/^[0-9a-f]{64}$/i.test(password)) {
        return { authenticated: false, reason: null };
    }

    const audit = recheck ? NO_AUDIT : tokenAuditLog;

    let tokenData;
    try {
        tokenData = await tokens.get(password, false, { log: !recheck, remoteAddress });
    } catch (err) {
        logger.error({ msg: 'Failed to fetch token', err });
    }

    if (!tokenData) {
        return { authenticated: false, reason: null };
    }

    // Built before the first check that can refuse, for the same reason as the HTTP surface: a
    // trail that only held accepted logins would be silent about exactly the ones worth looking at.
    const auditEntry = {
        tokenId: tokenData.id,
        ip: remoteAddress || null,
        method: requiredScope,
        path: requiredScope,
        account
    };

    if (tokenData.account && tokenData.account !== account) {
        // Logged like the refusals below it, rather than only into the per-token trail: a credential
        // presented for someone else's account is the same class of event as a bad scope, and the
        // application log is the record that leaves the instance.
        logger.warn({
            msg: 'Trying to use a token bound to another account',
            tokenAccount: tokenData.account,
            tokenId: tokenData.id,
            account,
            requestedScope: requiredScope
        });
        audit.denied(auditEntry, 'username');
        return { authenticated: false, reason: 'username' };
    }

    if (tokenData.scopes && !tokenData.scopes.includes(requiredScope) && !tokenData.scopes.includes('*')) {
        logger.warn({
            msg: 'Trying to use invalid scope for a token',
            tokenAccount: tokenData.account,
            tokenId: tokenData.id,
            account,
            requestedScope: requiredScope,
            scopes: tokenData.scopes
        });
        audit.denied(auditEntry, 'scope');
        return { authenticated: false, reason: 'scope' };
    }

    // Narrowing below the scope. Checked here rather than in each handler so a policy change cannot
    // land on one submission surface and miss the other, which is why this module exists.
    //
    // An unknown scope resolves to no operation, which denies: a surface this function does not know
    // how to describe must not be reachable by a narrowed token just because nobody mapped it.
    // Object.hasOwn rather than a bare lookup: SCOPE_OPERATIONS['__proto__'] would otherwise return
    // Object.prototype, and Object.values of that is an empty list - which would pass a
    // "does it hold every grant" loop vacuously. A surface nobody mapped must be refused, not waved
    // through, so an unknown scope resolves to no grants at all and denies below.
    const requiredGrants = Object.hasOwn(SURFACE_GRANTS, requiredScope) ? SURFACE_GRANTS[requiredScope] : null;

    // First refusal wins, so the reported reason names a grant the token actually lacks. An unmapped
    // surface has no grants to check, and check() with no operation denies a narrowed token on
    // UNCLASSIFIED - which is why this passes `null` through rather than skipping the loop.
    //
    // `action`/`group` land on the audit entry only in the refusal branch, and the accept path
    // leaves them null on purpose. These surfaces do not perform an operation: they admit a session
    // that may then exercise every grant the surface carries - five of them for the IMAP proxy - so
    // naming one of the five on an accepted login would report a request that was never made. A
    // refusal is the opposite case: exactly one grant decided it, and that one is worth recording.
    let permissionCheck = { allowed: true, reason: null, required: null };
    for (const operation of requiredGrants || [null]) {
        permissionCheck = tokenPermissions.check({ tokenData, operation });
        if (!permissionCheck.allowed) {
            Object.assign(auditEntry, { action: operation && operation.action, group: operation && operation.group });
            break;
        }
    }

    if (!permissionCheck.allowed) {
        logger.warn({
            msg: 'Token permissions do not allow this operation',
            tokenAccount: tokenData.account,
            tokenId: tokenData.id,
            account,
            requestedScope: requiredScope,
            reason: permissionCheck.reason,
            required: permissionCheck.required
        });
        audit.denied(auditEntry, permissionCheck.reason);
        return { authenticated: false, reason: 'permissions' };
    }

    if (tokenData.restrictions && tokenData.restrictions.addresses && !matchIp(remoteAddress, tokenData.restrictions.addresses)) {
        logger.warn({
            msg: 'Trying to use invalid IP for a token',
            tokenAccount: tokenData.account,
            tokenId: tokenData.id,
            account,
            remoteAddress,
            addressAllowlist: tokenData.restrictions.addresses
        });
        audit.denied(auditEntry, 'ip');
        return { authenticated: false, reason: 'ip' };
    }

    // A submission over SMTP names its own recipients, and a message stored over the IMAP proxy can
    // name the recipients of a reply to it, both exactly what a reply-only token is not allowed to
    // choose, so such a token can not log in to either (lib/send-restrictions.js)
    if (surfaceLoginRefusal(requiredScope, tokenData.restrictions)) {
        logger.warn({
            msg: 'Reply-only token refused on a protocol surface',
            surface: requiredScope,
            tokenAccount: tokenData.account,
            tokenId: tokenData.id,
            account
        });
        audit.denied(auditEntry, 'replyOnly');
        return { authenticated: false, reason: 'replyOnly' };
    }

    audit.allowed(auditEntry);

    // The record's id and restrictions ride along so the SMTP server can count each submitted
    // message against the token's send quota
    return { authenticated: true, reason: null, tokenId: tokenData.id, restrictions: tokenData.restrictions || null };
}

module.exports = {
    validateAuthToken,
    withAuthFailureBudget,
    authFailureKey,
    authFailureAddressKey,
    AUTH_FAILURE_LIMIT,
    AUTH_FAILURE_ADDRESS_LIMIT,
    AUTH_FAILURE_WINDOW,
    REASON_MESSAGES
};
