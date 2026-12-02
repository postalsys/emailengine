'use strict';

// SMTP submission-server authentication handler. Extracted from workers/smtp.js
// so the auth logic can be unit tested without booting the worker thread (which
// connects to a parentPort and starts listening at require time).

const logger = require('./logger');
const settings = require('./settings');
const { redis } = require('./db');
const { Account } = require('./account');
const getSecret = require('./get-secret');
const { validateAuthToken, withAuthFailureBudget, REASON_MESSAGES } = require('./auth-token');
const { constantTimeEqual } = require('./tools');
const { reserveSendQuota } = require('./send-restrictions');

/**
 * Builds the SMTP server onAuth handler.
 *
 * @param {Object} deps
 * @param {WeakMap} deps.accountCache - session -> Account cache shared with the worker
 * @param {Function} deps.call - RPC function passed to the Account instance
 * @returns {Function} async onAuth(auth, session)
 */
function createSmtpAuthHandler({ accountCache, call }) {
    // The credential check proper. Everything it throws is a refusal the client caused, which
    // is what the failure budget in onAuth() counts.
    async function authenticate(auth, session) {
        let account = auth.username;

        let smtpPassword = await settings.get('smtpServerPassword');
        if (!smtpPassword || !constantTimeEqual(auth.password, smtpPassword)) {
            // fall back to API token authentication
            let result = await validateAuthToken({
                password: auth.password,
                account: auth.username,
                requiredScope: 'smtp',
                remoteAddress: session.remoteAddress
            });

            if (!result.authenticated) {
                throw new Error(REASON_MESSAGES[result.reason] || 'Failed to authenticate user');
            }

            // Kept on the session (in memory, never stored) so each submission can ask whether
            // the token is still what it was at login: a session can stay open for as long as
            // the client likes, and a token deleted or narrowed in the meantime must not keep
            // sending through it
            // The record's id and restrictions are kept for the per-message send quota
            session.eeTokenAuth = { password: auth.password, account: auth.username, tokenId: result.tokenId, restrictions: result.restrictions };
        }

        let accountObject = new Account({ account, redis, call, secret: await getSecret() });
        let accountData;
        try {
            accountData = await accountObject.loadAccountData();
        } catch (err) {
            let respErr = new Error('Failed to authenticate user');

            if (!err.output || err.output.statusCode !== 404) {
                // only log non-obvious errors
                logger.error({ msg: 'Failed to load account data', account: auth.username, err });
                // smtp-server reads responseCode; 454 tells the client to retry later instead of
                // treating its credentials as wrong (535)
                respErr.responseCode = 454;
            }

            throw respErr;
        }

        if (!accountData) {
            throw new Error('Failed to authenticate user');
        }

        accountCache.set(session, accountObject);
        return { user: accountData.account };
    }

    return async function onAuth(auth, session) {
        if (!session.eeAuthEnabled) {
            throw new Error('Authentication not enabled');
        }

        return await withAuthFailureBudget(
            // The password opts in to the per-address budget, which ignores the username, so a
            // client can not spread its guesses of the global password across account names
            { remoteAddress: session.remoteAddress, account: auth.username, password: auth.password },
            () => authenticate(auth, session),
            () => {
                let err = new Error(REASON_MESSAGES.limited);
                // A temporary failure, so the client retries later instead of concluding that its
                // credentials are wrong
                err.responseCode = 454;
                return err;
            }
        );
    };
}

/**
 * Builds the resolver that finds the Account a submitted message is sent through.
 *
 * Lives beside the auth handler for the same reason it does: the worker can not be required
 * from a test, and this is the other half of the decision of who may submit through which
 * account. An authenticated session submits through the account it logged in as; a session
 * opened while authentication was off names the account with the X-EE-Account header.
 *
 * @param {Object} deps
 * @param {WeakMap} deps.accountCache - session -> Account cache shared with the auth handler
 * @param {Function} deps.call - RPC function passed to the Account instance
 * @returns {Function} async resolveAccount(session, messageMeta) -> Account
 */
function createSmtpAccountResolver({ accountCache, call }) {
    return async function resolveAccount(session, messageMeta) {
        let accountObject;

        if (!session.eeAuthEnabled) {
            // The session decided at connect time that no authentication was required. A client
            // can hold a connection open for as long as it likes, so if the operator has switched
            // authentication on since, the stale decision must not keep admitting submissions.
            if (await settings.get('smtpServerAuthEnabled')) {
                let err = new Error('Authentication required');
                err.responseCode = 530;
                throw err;
            }
        }

        if (!session.eeAuthEnabled && messageMeta.requestedAccount) {
            // Only a loaded account counts as resolved. Keeping the instance after a failed load
            // let an unknown header value through here, to fail later inside the queueing with
            // an error that never named the reason
            let requested = new Account({ account: messageMeta.requestedAccount, redis, call, secret: await getSecret() });
            try {
                // throws if unknown user
                if (await requested.loadAccountData()) {
                    accountObject = requested;
                    accountCache.set(session, accountObject);
                    logger.debug({ msg: 'Resolved requested account', account: messageMeta.requestedAccount });
                }
            } catch (err) {
                logger.warn({ msg: 'Failed to resolve requested account', account: messageMeta.requestedAccount, err });
            }
        } else {
            accountObject = accountCache.get(session);

            if (accountObject && session.eeTokenAuth) {
                // The token that opened this session has to still admit it, see onAuth()
                let result = await validateAuthToken({
                    password: session.eeTokenAuth.password,
                    account: session.eeTokenAuth.account,
                    requiredScope: 'smtp',
                    remoteAddress: session.remoteAddress,
                    recheck: true
                });
                if (!result.authenticated) {
                    accountCache.delete(session);
                    let err = new Error('Authentication required');
                    err.responseCode = 530;
                    throw err;
                }
                // The record as it is now: a send limit is applied as currently stored
                session.eeTokenAuth.tokenId = result.tokenId;
                session.eeTokenAuth.restrictions = result.restrictions;
            }
        }

        if (!session.eeAuthEnabled && !messageMeta.requestedAccount && !accountObject) {
            let err = new Error('Sender account ID not provided, can not send mail');
            err.responseCode = 451;
            throw err;
        }

        if (!accountObject) {
            let err = new Error('Failed to load account');
            err.responseCode = 451;
            throw err;
        }

        return accountObject;
    };
}

/**
 * Counts one submitted message against the send quota of the token that opened the session.
 *
 * Called per message, after resolveAccount() re-checked the token, so the limit applied is the
 * one currently stored. Sessions opened with the shared server password, or with authentication
 * off, carry no token and are not counted.
 *
 * @param {Object} session - the smtp-server session
 * @param {Object} [opts]
 * @param {Function} [opts.reserve] - quota counter, see reserveSendQuota() in lib/send-restrictions.js
 * @returns {Promise<Function>} release(), to give the unit back when queueing then fails
 * @throws {Error} with a 451 responseCode when the quota is spent, so the client retries later
 */
async function reserveSmtpSend(session, opts) {
    const tokenAuth = session && session.eeTokenAuth;
    if (!tokenAuth) {
        return async () => {};
    }
    try {
        return await reserveSendQuota({
            tokenId: tokenAuth.tokenId,
            restrictions: tokenAuth.restrictions,
            count: 1,
            reserve: opts && opts.reserve
        });
    } catch (err) {
        if (err.output && err.output.statusCode === 429) {
            // A temporary refusal: the message is fine, the token has to wait for its window
            let smtpErr = new Error(err.message);
            smtpErr.responseCode = 451;
            throw smtpErr;
        }
        throw err;
    }
}

/**
 * The commands a submission session refuses: the server's own list, plus AUTH while the
 * smtpServerAuthEnabled setting is off. Set on the session from onConnect, so it applies to that
 * connection only (smtp-server reads session.disabledCommands in place of the server option)
 * @param {string[]} serverDisabled - The server's disabledCommands option
 * @param {boolean} authEnabled - The smtpServerAuthEnabled setting
 * @returns {string[]}
 */
function sessionDisabledCommands(serverDisabled, authEnabled) {
    const commands = new Set((serverDisabled || []).map(command => command.toUpperCase()));
    if (authEnabled) {
        commands.delete('AUTH');
    } else {
        commands.add('AUTH');
    }
    return Array.from(commands);
}

module.exports = { createSmtpAuthHandler, createSmtpAccountResolver, reserveSmtpSend, sessionDisabledCommands };
