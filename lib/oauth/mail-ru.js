'use strict';

const { USER_AGENT, encodeBody, timedFetch, handleFailedResponse, parseJsonResponse, revokeGrant } = require('./http-request');
const { fetchTokenRequest } = require('./token-fetch');
const { formatPartialSecretKey, formatOAuthRequestBody, formatOAuthResponse, httpAgent, formatTokenError } = require('../tools');

// The scope that lets the token log in over IMAP and SMTP. Mail.ru leaves it out of the grant, without
// an error, when the application's "Access mailbox with IMAP, POP and SMTP" setting is off
const MAIL_RU_MAIL_SCOPE = 'mail.imap';

// offline_access is what makes Mail.ru issue a refresh token, and only together with prompt=consent
// (see generateAuthUrl()). Without it the grant is a single access token that expires in an hour.
const MAIL_RU_OFFLINE_SCOPE = 'offline_access';
const MAIL_RU_SIGN_IN_SCOPE = 'userinfo';
const MAIL_RU_SCOPES = [MAIL_RU_SIGN_IN_SCOPE, MAIL_RU_MAIL_SCOPE, MAIL_RU_OFFLINE_SCOPE];

// The scopes an application cannot leave out: EmailEngine refuses every grant that lacks one of them
// (grantProblem() below), so an app requesting without them could never add an account
const MAIL_RU_REQUIRED_SCOPES = [MAIL_RU_MAIL_SCOPE, MAIL_RU_OFFLINE_SCOPE];

const checkForFlags = err => {
    if (!err || typeof err !== 'object') {
        return false;
    }

    // Mail.ru answers both an unknown client ID and a wrong secret with the RFC 6749 invalid_client
    // error and the same generic description, so the flag cannot say which of the two is wrong.
    if (err.error === 'invalid_client') {
        return {
            message: 'Mail.ru rejected the OAuth client. Please verify the Client ID and Client Secret of your Mail.ru integration.',
            code: 'MAILRU_INVALID_CLIENT'
        };
    }

    return false;
};

/**
 * Why a Mail.ru token response cannot set up a working account, or null when it can. Mail.ru reports
 * neither case as an error: the grant silently lacks mail.imap when the application may not access
 * mailboxes, and lacks a refresh token when offline_access was not granted (the user can untick it on
 * the consent screen), which leaves an account that stops working when its access token expires an
 * hour later.
 * @param {Object} tokenResponse - The answer of the token endpoint to the code exchange
 * @returns {string|null} The reason, for the person setting up the account
 */
function grantProblem(tokenResponse) {
    const scopes = typeof tokenResponse.scope === 'string' ? tokenResponse.scope.split(/\s+/) : null;

    // An answer that names no scopes cannot be checked, and the IMAP login will tell
    if (scopes && !scopes.includes(MAIL_RU_MAIL_SCOPE)) {
        return 'Mail.ru did not grant access to the mailbox. Turn on "Access mailbox with IMAP, POP and SMTP" in the settings of the Mail.ru application, then try again.';
    }

    if (!tokenResponse.refresh_token) {
        // The consent screen lets the user untick offline access, and the application may leave the scope out
        return 'Mail.ru did not issue a refresh token, so the account would stop working within an hour. Try again and keep "Access your data without signing in again (offline access)" selected on the Mail.ru consent screen. If the screen does not offer it, the OAuth2 application in EmailEngine leaves out the "offline_access" scope.';
    }

    return null;
}

class MailRuOauth {
    constructor(opts) {
        // The network route of the account this client acts for (see getAccountHttpRoute()). Every
        // token and API request it makes takes that route; null for an app-level client.
        this.route = opts.route || null;

        this.scopes = [].concat(opts.scopes || MAIL_RU_SCOPES);
        this.clientId = opts.clientId;
        this.clientSecret = opts.clientSecret;
        this.redirectUrl = opts.redirectUrl;

        this.authorizeUrl = 'https://oauth.mail.ru/login';
        this.tokenUrl = 'https://oauth.mail.ru/token';
        // Listed by the discovery document (https://account.mail.ru/.well-known/openid-configuration)
        this.revokeUrl = 'https://o2.mail.ru/api/v1/oauth2/token/revoke';
        this.userInfoUrl = 'https://oauth.mail.ru/userinfo';

        this.logger = opts.logger;

        this.provider = 'mailRu';

        this.setFlag = opts.setFlag;
    }

    generateAuthUrl(opts) {
        opts = opts || {};

        const url = new URL(this.authorizeUrl);
        url.searchParams.set('client_id', this.clientId);
        url.searchParams.set('response_type', 'code');
        url.searchParams.set('scope', this.scopes.join(' '));
        url.searchParams.set('redirect_uri', this.redirectUrl);

        if (opts.state) {
            url.searchParams.set('state', opts.state);
        }

        // prompt=consent shows the consent screen every time, which Mail.ru requires before it honors
        // offline_access. The older prompt_force=1 also showed it, but Mail.ru drops offline_access
        // with it and issues no refresh token.
        url.searchParams.set('prompt', 'consent');

        return url.href;
    }

    getTokenRequest(opts) {
        opts = opts || {};

        if (!opts.code) {
            throw new Error('Authorization code not provided');
        }

        const params = new URLSearchParams();
        params.set('code', opts.code);
        params.set('grant_type', 'authorization_code');
        params.set('redirect_uri', this.redirectUrl);

        return {
            url: this.tokenUrl,
            body: params.toString()
        };
    }

    /**
     * Client authentication for the token and revocation endpoints
     * @returns {Object} Request headers
     */
    clientAuthHeaders() {
        return { Authorization: `Basic ${Buffer.from(`${this.clientId}:${this.clientSecret}`).toString('base64')}` };
    }

    async getToken(code) {
        let tokenRequest = this.getTokenRequest({
            code
        });

        return await this.postTokenRequest({
            fn: 'getToken',
            grant: 'authorization_code',
            body: tokenRequest.body,
            // the code is single use, its start is enough to match a log entry to a request
            errorContext: { code: formatPartialSecretKey(code) }
        });
    }

    async refreshToken(opts) {
        opts = opts || {};
        if (!opts.refreshToken) {
            throw new Error('Refresh token not provided');
        }

        const params = new URLSearchParams();
        params.set('client_id', this.clientId);
        params.set('grant_type', 'refresh_token');
        params.set('refresh_token', opts.refreshToken);

        return await this.postTokenRequest({
            fn: 'refreshToken',
            grant: 'refresh_token',
            body: params.toString()
        });
    }

    /**
     * Posts to the token endpoint, authenticated with the client credentials, and resolves to the
     * issued token. Mail.ru answers almost every refusal (an expired or revoked grant, a wrong code
     * verifier, an unknown client) with HTTP 200 and an OAuth2 error body, so the status alone does
     * not say whether a token was issued: an answer without an access token is a failure, whatever
     * its status. Such a failure keeps the status Mail.ru sent: credential-errors.js reads the OAuth2
     * error code too, so a server_error answered with HTTP 200 is still a transient failure.
     */
    async postTokenRequest({ fn, grant, body, errorContext }) {
        const method = 'post';

        let res = await fetchTokenRequest(
            this.tokenUrl,
            {
                method,
                headers: Object.assign({ 'Content-Type': 'application/x-www-form-urlencoded', 'User-Agent': USER_AGENT }, this.clientAuthHeaders()),
                body
            },
            { grant, provider: this.provider, clientId: this.clientId },
            this.route
        );

        let responseJson;
        try {
            responseJson = await res.json();
        } catch (err) {
            if (this.logger) {
                this.logger.error({ msg: 'Failed to parse JSON response', url: this.tokenUrl, status: res.status, err });
            }
        }

        const success = res.ok && !!responseJson && !responseJson.error && !!responseJson.access_token;

        if (this.logger) {
            this.logger.info({
                msg: 'OAuth2 authentication request',
                action: 'oauth2Fetch',
                fn,
                method,
                url: this.tokenUrl,
                success,
                status: res.status,
                request: formatOAuthRequestBody(body),
                response: formatOAuthResponse(responseJson)
            });
        }

        if (!success) {
            let err = new Error('Token request failed');
            err.code = 'ETokenRefresh';

            err.tokenRequest = Object.assign(
                {
                    url: this.tokenUrl,
                    method,
                    grant,
                    provider: this.provider,
                    status: res.status,
                    clientId: this.clientId,
                    scopes: this.scopes
                },
                errorContext
            );

            err.tokenRequest.response = responseJson || { error: 'Failed to parse response' };

            try {
                let flag = checkForFlags(err.tokenRequest.response);
                if (flag) {
                    await this.setFlag(flag);
                    err.tokenRequest.flag = flag;
                }
            } catch (e) {
                // ignore
            }

            err.message = formatTokenError(this.provider, err.tokenRequest);
            throw err;
        }

        // clear potential auth flag
        await this.setFlag();

        return responseJson;
    }

    /**
     * Asks Mail.ru to revoke a grant. Never throws. Mail.ru confirms a revocation with HTTP 200 and an
     * empty body, and refuses one with an OAuth2 error body, usually with HTTP 200 as well. As RFC 7009
     * allows, it also answers HTTP 200 for a token it does not know, so `revoked` means Mail.ru took
     * the request and the token no longer works, not that a live grant was ended by it.
     * @param {string} token Refresh or access token of the grant
     * @returns {Promise<{revoked: boolean, status?: number, reason?: string, error?: string}>}
     */
    async revokeToken(token) {
        return await revokeGrant(this, { url: this.revokeUrl, token, headers: this.clientAuthHeaders(), invalidErrors: ['invalid_grant', 'invalid_token'] });
    }

    /**
     * The fields that describe an API request in errors
     * @param {string} url - Request URL, without the access token
     * @param {string} method - Request method
     * @param {Response} res - The answer
     * @returns {Object}
     */
    logContext(url, method, res) {
        return { url, method, provider: this.provider, status: res.status, clientId: this.clientId };
    }

    async request(accessToken, url, method, payload, options) {
        method = method || 'get';
        let reqData = {
            method,
            headers: {
                'User-Agent': USER_AGENT,
                // A header rather than the access_token query parameter, which proxies and server logs record
                Authorization: `Bearer ${accessToken}`
            },
            dispatcher: httpAgent.forRoute(this.route).retry
        };

        // An empty Buffer is sent as no body at all: undici's RetryAgent does not repeat a request
        // whose fetch() body has been sent, even an empty one, and a throttled call is only
        // retried when there is nothing to send again
        if (payload && !(Buffer.isBuffer(payload) && payload.length === 0)) {
            // A JSON body is a string rather than a Buffer, so a retry does not meet a detached ArrayBuffer
            encodeBody(reqData, payload, options?.contentType);
            if (Buffer.isBuffer(payload)) {
                // Non-empty buffers use non-retry dispatcher to prevent ArrayBuffer detachment
                reqData.dispatcher = httpAgent.forRoute(this.route).fetch;
            }
        }

        let { res } = await timedFetch(url, reqData);

        if (!res.ok) {
            let err = new Error('OAuth2 request failed');
            err.oauthRequest = Object.assign(this.logContext(url, method, res), { scopes: this.scopes });
            await handleFailedResponse(this, res, err, { checkForFlags, recordFlag: true });
            throw err;
        }

        // clear potential auth flag
        await this.setFlag();

        // Parse JSON response with handling for empty or invalid responses
        let responseText = await res.text();
        return parseJsonResponse(responseText, extra => Object.assign(this.logContext(url, method, res), extra));
    }
}

/**
 * Throws a 400 when a Mail.ru application leaves out a scope EmailEngine cannot work without. The
 * grant would be refused on every sign-in (grantProblem()), so the app could never add an account
 * @param {Object} app - the application record as it will be stored (provider, skipScopes)
 */
function assertRequiredScopes(app) {
    if (!app || app.provider !== 'mailRu') {
        return;
    }
    const skipped = [].concat(app.skipScopes || []);
    const missing = MAIL_RU_REQUIRED_SCOPES.filter(scope => skipped.includes(scope));
    if (!missing.length) {
        return;
    }
    const names = missing.map(scope => `"${scope}"`).join(' and ');
    const err = new Error(`${names} cannot be left out: EmailEngine refuses a Mail.ru account that signs in without ${missing.length > 1 ? 'them' : 'it'}`);
    err.code = 'RequiredScopeLeftOut';
    err.statusCode = 400;
    throw err;
}

module.exports.MailRuOauth = MailRuOauth;
module.exports.assertRequiredScopes = assertRequiredScopes;
module.exports.MAIL_RU_SCOPES = MAIL_RU_SCOPES;
module.exports.MAIL_RU_SIGN_IN_SCOPE = MAIL_RU_SIGN_IN_SCOPE;
module.exports.MAIL_RU_REQUIRED_SCOPES = MAIL_RU_REQUIRED_SCOPES;
module.exports.checkForFlags = checkForFlags;
module.exports.grantProblem = grantProblem;
