'use strict';

const { formatPartialSecretKey, formatSecretHint, formatOAuthRequestBody, formatOAuthResponse, httpAgent, formatTokenError } = require('../tools');

const { USER_AGENT, encodeRequest, timedFetch, buildRequestFailure, handleFailedResponse, parseJsonResponse } = require('./http-request');
const { fetchTokenRequest } = require('./token-fetch');
const { providerUrl } = require('../provider-endpoints');

// Individual MS Graph API scope names for detection
// These are the scope names extracted from full MS Graph API scope URLs
// For example: 'https://graph.microsoft.com/Mail.Send' -> 'Mail.Send'
// Plain scope names like 'offline_access' are passed through as-is
// Used to normalize and compare scopes across different Microsoft cloud environments
const OUTLOOK_API_SCOPES = {
    send: 'Mail.Send',
    read: 'Mail.Read',
    readWrite: 'Mail.ReadWrite',
    userRead: 'User.Read',
    offlineAccess: 'offline_access'
};

const outlookScopes = cloud => {
    switch (cloud) {
        case 'gcc-high':
            return {
                imap: ['https://outlook.office365.us/IMAP.AccessAsUser.All', 'https://outlook.office365.us/SMTP.Send', 'offline_access', 'openid', 'profile'],
                api: [
                    'https://graph.microsoft.us/Mail.ReadWrite',
                    'https://graph.microsoft.us/Mail.Send',
                    'offline_access',
                    'https://graph.microsoft.us/User.Read'
                ]
            };
        case 'dod':
            return {
                imap: ['https://outlook.office365.us/IMAP.AccessAsUser.All', 'https://outlook.office365.us/SMTP.Send', 'offline_access', 'openid', 'profile'],
                api: [
                    'https://dod-graph.microsoft.us/Mail.ReadWrite',
                    'https://dod-graph.microsoft.us/Mail.Send',
                    'offline_access',
                    'https://dod-graph.microsoft.us/User.Read'
                ]
            };
        case 'china':
            return {
                // no idea what the actual scope endpoints are for IMAP and SMTP
                imap: ['https://partner.outlook.cn/IMAP.AccessAsUser.All', 'https://partner.outlook.cn/SMTP.Send', 'offline_access', 'openid', 'profile'],
                api: [
                    'https://microsoftgraph.chinacloudapi.cn/Mail.ReadWrite',
                    'https://microsoftgraph.chinacloudapi.cn/Mail.Send',
                    'offline_access',
                    'https://microsoftgraph.chinacloudapi.cn/User.Read'
                ]
            };
        case 'global':
        default:
            return {
                imap: ['https://outlook.office.com/IMAP.AccessAsUser.All', 'https://outlook.office.com/SMTP.Send', 'offline_access', 'openid', 'profile'],
                api: [
                    'https://graph.microsoft.com/Mail.ReadWrite',
                    'https://graph.microsoft.com/Mail.Send',
                    'offline_access',
                    'https://graph.microsoft.com/User.Read'
                ]
            };
    }
};

const EXPOSE_PARTIAL_SECRET_KEY_REGEX = /Invalid client secret is provided|The provided client secret keys are expired/i;

const checkForFlags = err => {
    if (!err || typeof err !== 'object') {
        return false;
    }

    const { error, error_description: description } = err;

    if (error === 'invalid_client' && /AADSTS7000222/i.test(description)) {
        return {
            message: 'The Outlook OAuth Client Secret is either expired or not yet valid. Please update your secret accordingly.',
            code: 'OUTLOOK_CLIENT_SECRET_EXPIRED_OR_NOT_VALID',
            description
        };
    }

    if (error === 'invalid_client' && /AADSTS700016/i.test(description)) {
        return {
            message: 'The Outlook OAuth Application ID provided is invalid. Please verify your Application ID configuration.',
            code: 'OUTLOOK_APP_ID_INVALID'
        };
    }

    if (error === 'invalid_client' && /AADSTS7000215/i.test(description)) {
        return {
            message: 'The Outlook OAuth Client Secret is invalid. Please verify the secret and try again.',
            code: 'OUTLOOK_CLIENT_SECRET_INVALID'
        };
    }

    return false;
};

const checkForUserFlags = err => {
    if (!err || typeof err !== 'object') {
        return false;
    }

    const { error, error_description: description } = err;

    if (error === 'invalid_grant' && /user might have changed or reset their password/i.test(description)) {
        return {
            message:
                "The user's password may have been changed or reset, causing the OAuth2 grant to be revoked. Please ask the user to re-authenticate their account.",
            code: 'OUTLOOK_USER_PASSWORD_CHANGED',
            description
        };
    }

    if (error === 'invalid_grant') {
        return {
            message: 'Failed to renew the Outlook access token for the user. Please have the user sign in again to reauthorize access.',
            code: 'OUTLOOK_TOKEN_RENEWAL_FAILED',
            description
        };
    }

    return false;
};

// The secrets are masked whether or not raw logging is on: EENGINE_LOG_RAW is for the protocol
// traffic, and the application's client secret and the refresh tokens of every account are not
// something a debug switch should put in the log in full

class OutlookOauth {
    constructor(opts) {
        // The network route of the account this client acts for (see getAccountHttpRoute()). Every
        // token and API request it makes takes that route; null for an app-level client.
        this.route = opts.route || null;

        this.cloud = opts.cloud || 'global';

        const defaultBaseScopes = (opts.baseScopes && outlookScopes(this.cloud)[opts.baseScopes]) || outlookScopes(this.cloud).imap;

        this.scopes = [].concat(opts.scopes || defaultBaseScopes);

        this.clientId = opts.clientId;
        this.clientSecret = opts.clientSecret;
        this.authority = opts.authority;
        this.redirectUrl = opts.redirectUrl;

        this.logger = opts.logger;

        this.useClientCredentials = !!opts.useClientCredentials;
        this.provider = opts.provider || 'outlook';

        this.setFlag = opts.setFlag;

        switch (opts.cloud) {
            case 'gcc-high':
                this.entraEndpoint = 'https://login.microsoftonline.us';
                this.apiBase = 'https://graph.microsoft.us';
                break;

            case 'dod':
                this.entraEndpoint = 'https://login.microsoftonline.us';
                this.apiBase = 'https://dod-graph.microsoft.us';
                break;

            case 'china':
                this.entraEndpoint = 'https://login.chinacloudapi.cn';
                this.apiBase = 'https://microsoftgraph.chinacloudapi.cn';
                break;

            case 'global':
            default:
                this.entraEndpoint = 'https://login.microsoftonline.com';
                this.apiBase = 'https://graph.microsoft.com';
        }

        // Client credentials use a single .default scope; override whatever was set above
        if (this.useClientCredentials) {
            this.scopes = [`${this.apiBase}/.default`];
        }
    }

    generateAuthUrl(opts) {
        if (this.useClientCredentials) {
            throw new Error('Client credentials flow does not support interactive authorization');
        }

        opts = opts || {};

        const url = new URL(providerUrl(`${this.entraEndpoint}/${this.authority}/oauth2/v2.0/authorize`));

        url.searchParams.set('client_id', this.clientId);
        url.searchParams.set('response_type', 'code');
        url.searchParams.set('redirect_uri', this.redirectUrl);
        url.searchParams.set('response_mode', 'query');
        url.searchParams.set('client_info', '1');
        url.searchParams.set('prompt', 'select_account');

        if (opts.email) {
            url.searchParams.set('login_hint', opts.email);
        }

        url.searchParams.set('scope', this.scopes.join(' '));

        if (opts.state) {
            url.searchParams.set('state', opts.state);
        }

        return url.href;
    }

    getTokenRequest(opts) {
        opts = opts || {};

        if (!opts.code) {
            throw new Error('Authorization code not provided');
        }

        const url = new URL(`${this.entraEndpoint}/${this.authority}/oauth2/v2.0/token`);

        url.searchParams.set('code', opts.code);

        url.searchParams.set('client_id', this.clientId);

        url.searchParams.set('scope', this.scopes.join(' '));

        url.searchParams.set('redirect_uri', this.redirectUrl);
        url.searchParams.set('grant_type', 'authorization_code');
        url.searchParams.set('client_secret', this.clientSecret);

        return {
            url: url.origin + url.pathname,
            body: url.searchParams.toString()
        };
    }

    async getToken(code) {
        let tokenRequest = this.getTokenRequest({
            code
        });

        let requestUrl = tokenRequest.url;
        let method = 'post';

        let res = await fetchTokenRequest(
            tokenRequest.url,
            {
                method,
                headers: {
                    'Content-Type': 'application/x-www-form-urlencoded',
                    'User-Agent': USER_AGENT
                },
                body: tokenRequest.body
            },
            { grant: 'authorization_code', provider: this.provider, clientId: this.clientId, authority: this.authority },
            this.route
        );

        let responseJson;
        try {
            responseJson = await res.json();
        } catch (err) {
            if (this.logger) {
                this.logger.error({ msg: 'Failed to parse JSON response', url: requestUrl, status: res.status, err });
            }
        }

        if (this.logger) {
            this.logger.info({
                msg: 'OAuth2 authentication request',
                action: 'oauth2Fetch',
                fn: 'getToken',
                method,
                url: requestUrl,
                success: !!res.ok,
                status: res.status,
                request: formatOAuthRequestBody(tokenRequest.body),
                response: formatOAuthResponse(responseJson)
            });
        }

        if (!res.ok) {
            let err = new Error('Token request failed');
            err.code = 'ETokenRefresh';

            err.statusCode = res.status;
            err.tokenRequest = {
                url: requestUrl,
                method,
                authority: this.authority,
                grant: 'authorization_code',
                provider: this.provider,
                status: res.status,
                clientId: this.clientId,
                scopes: this.scopes,
                code: formatPartialSecretKey(code)
            };
            try {
                err.tokenRequest.response = responseJson || { error: 'Failed to parse response' };

                if (EXPOSE_PARTIAL_SECRET_KEY_REGEX.test(err.tokenRequest.response?.error_description)) {
                    // the key might have been invalidated or renewed. On the error rather than in
                    // tokenRequest, which the API error payload and the webhook carry verbatim
                    err.clientSecretHint = formatSecretHint(this.clientSecret);
                }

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

    async refreshToken(opts) {
        if (this.useClientCredentials) {
            return this.getClientCredentialsToken();
        }

        opts = opts || {};
        if (!opts.refreshToken) {
            throw new Error('Refresh token not provided');
        }

        const url = new URL(`${this.entraEndpoint}/${this.authority}/oauth2/v2.0/token`);

        url.searchParams.set('refresh_token', opts.refreshToken);

        url.searchParams.set('client_id', this.clientId);

        // Note: scope and redirect_uri parameters are normally left out of refresh token requests:
        // the token is then for the resource of the scopes originally granted. `opts.scopes` asks for
        // a token for another resource the user consented to (a Graph token for calendar and
        // contacts access of an account read over IMAP, see lib/pim/tokens.js)
        if (Array.isArray(opts.scopes) && opts.scopes.length) {
            url.searchParams.set('scope', opts.scopes.join(' '));
        }

        url.searchParams.set('grant_type', 'refresh_token');
        url.searchParams.set('client_secret', this.clientSecret);

        let requestUrl = url.origin + url.pathname;
        let method = 'post';

        const bodyString = url.searchParams.toString();
        let res = await fetchTokenRequest(
            requestUrl,
            {
                method,
                headers: {
                    'Content-Type': 'application/x-www-form-urlencoded',
                    'User-Agent': USER_AGENT
                },
                body: bodyString
            },
            { grant: 'refresh_token', provider: this.provider, clientId: this.clientId, authority: this.authority },
            this.route
        );

        let responseJson;
        try {
            responseJson = await res.json();
        } catch (err) {
            if (this.logger) {
                this.logger.error({ msg: 'Failed to parse JSON response', url: requestUrl, status: res.status, err });
            }
        }

        if (this.logger) {
            this.logger.info({
                msg: 'OAuth2 authentication request',
                action: 'oauth2Fetch',
                fn: 'refreshToken',
                method,
                url: requestUrl,
                success: !!res.ok,
                status: res.status,
                request: formatOAuthRequestBody(url.searchParams),
                response: formatOAuthResponse(responseJson)
            });
        }

        if (!res.ok) {
            let err = new Error('Token request failed');
            err.code = 'ETokenRefresh';

            err.statusCode = res.status;
            err.tokenRequest = {
                url: requestUrl,
                method,
                authority: this.authority,
                grant: 'refresh_token',
                provider: this.provider,
                status: res.status,
                clientId: this.clientId,
                scopes: this.scopes
            };
            try {
                err.tokenRequest.response = responseJson || { error: 'Failed to parse response' };

                if (EXPOSE_PARTIAL_SECRET_KEY_REGEX.test(err.tokenRequest.response?.error_description)) {
                    // the key might have been invalidated or renewed. On the error rather than in
                    // tokenRequest, which the API error payload and the webhook carry verbatim
                    err.clientSecretHint = formatSecretHint(this.clientSecret);
                }

                let flag = checkForFlags(err.tokenRequest.response);

                if (flag) {
                    await this.setFlag(flag);
                }

                let userFlag = checkForUserFlags(err.tokenRequest.response);
                if (userFlag) {
                    err.tokenRequest.userFlag = userFlag;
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

    async getClientCredentialsToken() {
        const url = new URL(`${this.entraEndpoint}/${this.authority}/oauth2/v2.0/token`);

        url.searchParams.set('client_id', this.clientId);
        url.searchParams.set('client_secret', this.clientSecret);
        url.searchParams.set('scope', this.scopes.join(' '));
        url.searchParams.set('grant_type', 'client_credentials');

        let requestUrl = url.origin + url.pathname;
        let method = 'post';

        const bodyString = url.searchParams.toString();
        let res = await fetchTokenRequest(
            requestUrl,
            {
                method,
                headers: {
                    'Content-Type': 'application/x-www-form-urlencoded',
                    'User-Agent': USER_AGENT
                },
                body: bodyString
            },
            { grant: 'client_credentials', provider: this.provider, clientId: this.clientId, authority: this.authority },
            this.route
        );

        let responseJson;
        try {
            responseJson = await res.json();
        } catch (err) {
            if (this.logger) {
                this.logger.error({ msg: 'Failed to parse JSON response', url: requestUrl, status: res.status, err });
            }
        }

        if (this.logger) {
            this.logger.info({
                msg: 'OAuth2 authentication request',
                action: 'oauth2Fetch',
                fn: 'getClientCredentialsToken',
                method,
                url: requestUrl,
                success: !!res.ok,
                status: res.status,
                request: formatOAuthRequestBody(url.searchParams),
                response: formatOAuthResponse(responseJson)
            });
        }

        if (!res.ok) {
            let err = new Error('Token request failed');
            err.code = 'ETokenRefresh';

            err.statusCode = res.status;
            err.tokenRequest = {
                url: requestUrl,
                method,
                authority: this.authority,
                grant: 'client_credentials',
                provider: this.provider,
                status: res.status,
                clientId: this.clientId,
                scopes: this.scopes
            };
            try {
                err.tokenRequest.response = responseJson || { error: 'Failed to parse response' };

                if (EXPOSE_PARTIAL_SECRET_KEY_REGEX.test(err.tokenRequest.response?.error_description)) {
                    // see getToken()
                    err.clientSecretHint = formatSecretHint(this.clientSecret);
                }

                let flag = checkForFlags(err.tokenRequest.response);
                if (flag) {
                    await this.setFlag(flag);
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
     * The fields that describe an API request in errors and log entries
     * @param {string} url - Request URL
     * @param {string} method - Request method
     * @param {Response} res - The answer
     * @returns {Object}
     */
    logContext(url, method, res) {
        return {
            url,
            method,
            provider: this.provider,
            status: res.status,
            clientId: this.clientId
        };
    }

    async request(accessToken, url, method, payload, options) {
        options = options || {};

        method = method || 'get';
        let reqData = {
            // Request will fail if using 'patch' instead of 'PATCH'
            method: method.toUpperCase(),
            headers: {
                Authorization: `Bearer ${accessToken}`,
                'User-Agent': USER_AGENT
            },
            // Sent exactly once. Which failures are worth repeating depends on the method and on
            // what Graph answered, and that is decided by the request layer above this one
            // (lib/email-client/api-retry.js); a transport that retried on its own replayed sends
            // after a socket drop (a repeated draft /send then failed with 404, reporting a sent
            // message as failed) and multiplied throttled calls
            dispatcher: httpAgent.forRoute(this.route).fetch
        };

        if (options.headers) {
            reqData.headers = Object.assign({}, options.headers, reqData.headers);
        }

        url = encodeRequest(reqData, url, method, payload, options);

        let { res, reqTime } = await timedFetch(url, reqData);

        if (!res.ok) {
            let err = buildRequestFailure(res, Object.assign(this.logContext(url, method, res), { scopes: this.scopes, reqTime }));
            await handleFailedResponse(this, res, err, {
                checkForFlags,
                exposeSecret: response => EXPOSE_PARTIAL_SECRET_KEY_REGEX.test(response.error_description),
                logger: this.logger
            });
            throw err;
        }

        if (this.logger) {
            this.logger.debug(Object.assign({ msg: 'External API request completed' }, this.logContext(url, method, res), { reqTime }));
        }

        // clear potential auth flag
        await this.setFlag();

        if (options.returnBuffer) {
            // Raw MIME ($value endpoints) is bytes, not text: decoding it as UTF-8 would turn every
            // 8-bit byte of a legacy charset into U+FFFD
            return Buffer.from(await res.arrayBuffer());
        }

        if (options.returnText) {
            return await res.text();
        }

        // Parse JSON response with handling for empty or invalid responses
        // Microsoft Graph API may occasionally return 200 OK with empty body
        let responseText = await res.text();
        return parseJsonResponse(responseText, extra => Object.assign(this.logContext(url, method, res), { reqTime }, extra), {
            statusCode: res.status,
            logger: this.logger
        });
    }
}

module.exports.OutlookOauth = OutlookOauth;
module.exports.outlookScopes = outlookScopes;
module.exports.OUTLOOK_API_SCOPES = OUTLOOK_API_SCOPES;
// Exported for unit testing the auth error-to-flag mapping.
module.exports.checkForFlags = checkForFlags;
module.exports.checkForUserFlags = checkForUserFlags;
