'use strict';

// Microsoft Graph requests for calendar and contacts of a Microsoft account whose mail runs over
// IMAP. A Microsoft access token is for one resource, and such an account's token is for
// outlook.office.com, so a Graph token is requested from the same refresh token with the Graph
// scopes and kept until shortly before it expires. (A Google account read over IMAP needs none of
// this: Google tokens are not bound to an API, and Account.oauth2Request() is used as it is.)

const { graphTokenScopes } = require('./scopes');
const { statusError } = require('../utils/status-error');

const RENEW_MARGIN = 5 * 60 * 1000;

/**
 * A request function over a Graph token minted for the account
 * @param {Object} opts - { accountObject, getOAuthClient, appData }
 * @returns {Function} (path, method, payload, options) => response
 */
function graphTokenRequest({ accountObject, getOAuthClient, appData }) {
    let cached = null;
    let pending = null;

    const mint = async () => {
        const client = await getOAuthClient();
        const accountData = await accountObject.loadAccountData(accountObject.account, false);
        const refreshToken = accountData.oauth2 && accountData.oauth2.refreshToken;
        if (!refreshToken) {
            throw statusError('The account has no refresh token to request a Microsoft Graph token with', 'GraphTokenUnavailable', 403);
        }
        const response = await client.refreshToken({ refreshToken, scopes: graphTokenScopes(appData) });
        cached = { accessToken: response.access_token, expires: Date.now() + (Number(response.expires_in) || 3600) * 1000 };
        return cached.accessToken;
    };

    // parallel requests share one refresh rather than each running their own
    const getToken = (force = false) => {
        if (!force && cached && cached.expires > Date.now() + RENEW_MARGIN) {
            return Promise.resolve(cached.accessToken);
        }
        if (!pending) {
            pending = mint().finally(() => {
                pending = null;
            });
        }
        return pending;
    };

    return async (path, method, payload, options = {}) => {
        const client = await getOAuthClient();
        const origin = new URL(client.apiBase).origin;
        const url = /^https:/.test(path) ? path : new URL(`/v1.0${path}`, client.apiBase).href;
        // a link from a Graph response (@odata.nextLink) is only followed on the Graph origin:
        // the bearer token goes with it
        if (new URL(url).origin !== origin) {
            throw statusError('Refusing to follow a Graph link outside the configured API origin', 'InvalidGraphUrl', 502);
        }
        try {
            return await client.request(await getToken(), url, method, payload, options);
        } catch (err) {
            if (err.oauthRequest && err.oauthRequest.status === 401) {
                return client.request(await getToken(true), url, method, payload, options);
            }
            throw err;
        }
    };
}

module.exports = { graphTokenRequest };
