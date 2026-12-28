'use strict';

// Access tokens for the console: the token store (lib/tokens.js) with the arguments a list view and
// an "issue a token" form have at hand.

const tokens = require('../tokens');
const { accountExists } = require('../account');
const { consoleError } = require('./portable');

/**
 * One page of the access tokens, those of accounts included
 * @param {Object} [opts]
 * @param {number} [opts.page] - From 0
 * @param {number} [opts.pageSize]
 * @param {string} [opts.query] - Matches the id, the description and the account
 * @returns {Promise<{total: number, pages: number, page: number, tokens: Array<{id: string, account: string|null, description: string, scopes: string[], created: Date, expires: Date, access: {time: Date|null, ip: string|null}}>}>}
 */
const listTokens = async ({ page = 0, pageSize = 20, query } = {}) => await tokens.list(null, page, pageSize, query, { all: true });

/**
 * Issues an access token
 * @param {Object} opts
 * @param {Object} opts.redis
 * @param {string} opts.description
 * @param {string[]} opts.scopes - e.g. ['api'], or ['*'] for everything
 * @param {string} [opts.account] - Limits the token to this account
 * @param {Date|number} [opts.expires]
 * @returns {Promise<{token: string, id: string}>} The token is not stored and can not be shown again
 */
async function issueToken({ redis, description, scopes, account, expires }) {
    if (account && !(await accountExists(redis, account))) {
        throw consoleError(`Account "${account}" was not found`, 'AccountNotFound');
    }
    const token = await tokens.provision({ account, description, scopes, expires, nolog: true });
    return { token, id: tokens.tokenId(token) };
}

/**
 * Deletes an access token. Sessions it opened on a running server end at once
 * @param {Object} opts
 * @param {string} opts.id - The id from listTokens()
 * @returns {Promise<boolean>} false when there is no such token
 */
const revokeToken = async ({ id }) => await tokens.delete(id);

module.exports = { listTokens, issueToken, revokeToken };
