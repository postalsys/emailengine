'use strict';

// The Mail.ru OAuth2 client against a local stand-in for its endpoints. What it pins came from a live
// test against Mail.ru in December 2026: a refresh token is issued only for offline_access requested
// with prompt=consent (prompt_force=1 drops the scope without a word), refusals arrive as HTTP 200
// with an OAuth2 error body, a grant lacks mail.imap when the application may not access mailboxes,
// and a revocation is answered with HTTP 200 and an empty body.

const test = require('node:test');
const assert = require('node:assert').strict;
const http = require('node:http');

const { MailRuOauth, MAIL_RU_SCOPES, grantProblem, assertRequiredScopes } = require('../lib/oauth/mail-ru');
const { isTransientCredentialError } = require('../lib/email-client/credential-errors');
const exitWhenStandalone = require('./helpers/exit-standalone');

exitWhenStandalone();

let handler;
let received;

const server = http.createServer((req, res) => {
    let chunks = [];
    req.on('data', chunk => chunks.push(chunk));
    req.on('end', () => {
        received.push({ method: req.method, url: req.url, headers: req.headers, body: Buffer.concat(chunks).toString() });
        handler(req, res);
    });
});

let baseUrl;

test.before(async () => {
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;
});

test.after(() => new Promise(resolve => server.close(resolve)));

test.beforeEach(() => {
    received = [];
    respond(200, '');
});

function respond(status, body) {
    handler = (req, res) => {
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end(typeof body === 'string' ? body : JSON.stringify(body));
    };
}

const BASIC = `Basic ${Buffer.from('client-id:client-secret').toString('base64')}`;

const TOKEN = {
    refresh_token: 'refresh-token-value',
    access_token: 'access-token-value',
    token_type: 'Bearer',
    expires_in: 3600,
    scope: 'mail.imap userinfo openid profile email offline_access'
};

function createClient(extra) {
    const flags = [];
    const client = new MailRuOauth(
        Object.assign(
            {
                clientId: 'client-id',
                clientSecret: 'client-secret',
                redirectUrl: 'https://ee.example.com/oauth',
                setFlag: async flag => flags.push(flag)
            },
            extra
        )
    );
    client.tokenUrl = `${baseUrl}/token`;
    client.revokeUrl = `${baseUrl}/revoke`;
    return { client, flags };
}

async function rejection(promise) {
    try {
        await promise;
    } catch (err) {
        return err;
    }
    assert.fail('expected a rejection');
}

test('Mail.ru authorization URL', async t => {
    await t.test('asks for offline access with prompt=consent', () => {
        const { client } = createClient();
        const url = new URL(client.generateAuthUrl({ state: 'account:add:nonce' }));
        assert.strictEqual(url.origin + url.pathname, 'https://oauth.mail.ru/login');
        assert.deepStrictEqual(url.searchParams.get('scope').split(' '), ['userinfo', 'mail.imap', 'offline_access']);
        assert.strictEqual(url.searchParams.get('prompt'), 'consent');
        // Mail.ru drops offline_access when prompt_force=1 is sent
        assert.strictEqual(url.searchParams.has('prompt_force'), false);
        assert.strictEqual(url.searchParams.get('state'), 'account:add:nonce');
        assert.strictEqual(url.searchParams.get('redirect_uri'), 'https://ee.example.com/oauth');
        assert.strictEqual(url.searchParams.get('response_type'), 'code');
    });

    await t.test('offline_access is a default scope', () => {
        assert.ok(MAIL_RU_SCOPES.includes('offline_access'));
        assert.ok(MAIL_RU_SCOPES.includes('mail.imap'));
    });
});

test('Mail.ru code exchange', async t => {
    await t.test('resolves to the issued token', async () => {
        const { client, flags } = createClient();
        respond(200, TOKEN);
        assert.deepStrictEqual(await client.getToken('the-code'), TOKEN);
        assert.strictEqual(received[0].method, 'POST');
        assert.strictEqual(received[0].url, '/token');
        assert.strictEqual(received[0].headers.authorization, BASIC);
        assert.deepStrictEqual(Object.fromEntries(new URLSearchParams(received[0].body)), {
            code: 'the-code',
            grant_type: 'authorization_code',
            redirect_uri: 'https://ee.example.com/oauth'
        });
        assert.deepStrictEqual(flags, [undefined]);
    });

    await t.test('an error answered with HTTP 200 is a failure', async () => {
        const { client } = createClient();
        respond(200, { error: 'invalid_grant', error_description: 'code verifier is invalid', error_code: 6 });
        const err = await rejection(client.getToken('the-code'));
        assert.strictEqual(err.code, 'ETokenRefresh');
        assert.strictEqual(err.tokenRequest.status, 200);
        assert.strictEqual(err.tokenRequest.grant, 'authorization_code');
        assert.strictEqual(err.tokenRequest.response.error, 'invalid_grant');
        assert.notStrictEqual(err.tokenRequest.code, 'the-code');
        assert.match(err.message, /invalid_grant - code verifier is invalid/);
    });
});

test('Mail.ru token refresh', async t => {
    await t.test('sends the refresh token with the client credentials', async () => {
        const { client } = createClient();
        respond(200, TOKEN);
        assert.deepStrictEqual(await client.refreshToken({ refreshToken: 'refresh-token-value' }), TOKEN);
        assert.strictEqual(received[0].headers.authorization, BASIC);
        assert.deepStrictEqual(Object.fromEntries(new URLSearchParams(received[0].body)), {
            client_id: 'client-id',
            grant_type: 'refresh_token',
            refresh_token: 'refresh-token-value'
        });
    });

    await t.test('a revoked grant answered with HTTP 200 is a refused credential', async () => {
        const { client, flags } = createClient();
        respond(200, { error: 'invalid_grant', error_description: 'token not found', error_code: 6 });
        const err = await rejection(client.refreshToken({ refreshToken: 'gone' }));
        assert.strictEqual(err.code, 'ETokenRefresh');
        assert.strictEqual(err.tokenRequest.grant, 'refresh_token');
        assert.strictEqual(err.tokenRequest.status, 200);
        assert.strictEqual(err.statusCode, undefined);
        assert.strictEqual(isTransientCredentialError(err), false);
        // a per-account refusal is no reason to flag the whole application
        assert.deepStrictEqual(flags, []);
    });

    await t.test('a server error answered with HTTP 200 is transient', async () => {
        const { client } = createClient();
        for (const error of ['server_error', 'temporarily_unavailable']) {
            respond(200, { error });
            const err = await rejection(client.refreshToken({ refreshToken: 'r' }));
            // the status stays the one Mail.ru sent, the OAuth2 error code decides
            assert.strictEqual(err.tokenRequest.status, 200, error);
            assert.strictEqual(err.statusCode, undefined, error);
            assert.strictEqual(isTransientCredentialError(err), true, error);
        }
    });

    await t.test('an unknown client flags the application', async () => {
        const { client, flags } = createClient();
        respond(400, { error: 'invalid_client', error_description: 'bad client', error_code: 2 });
        const err = await rejection(client.refreshToken({ refreshToken: 'r' }));
        assert.strictEqual(err.tokenRequest.status, 400);
        assert.strictEqual(flags.length, 1);
        assert.strictEqual(flags[0].code, 'MAILRU_INVALID_CLIENT');
        assert.deepStrictEqual(err.tokenRequest.flag, flags[0]);
    });

    await t.test('an answer without an access token is a failure', async () => {
        const { client } = createClient();
        respond(200, { token_type: 'Bearer' });
        const err = await rejection(client.refreshToken({ refreshToken: 'r' }));
        assert.strictEqual(err.code, 'ETokenRefresh');
        assert.deepStrictEqual(err.tokenRequest.response, { token_type: 'Bearer' });
    });

    await t.test('a body that is not JSON is a failure', async () => {
        const { client } = createClient();
        respond(200, 'not json');
        const err = await rejection(client.refreshToken({ refreshToken: 'r' }));
        assert.deepStrictEqual(err.tokenRequest.response, { error: 'Failed to parse response' });
    });
});

test('Mail.ru revocation', async t => {
    await t.test('an empty HTTP 200 answer is a revocation', async () => {
        const { client } = createClient();
        assert.deepStrictEqual(await client.revokeToken('refresh-token-value'), { revoked: true, status: 200 });
        assert.strictEqual(received[0].method, 'POST');
        assert.strictEqual(received[0].url, '/revoke');
        assert.strictEqual(received[0].headers.authorization, BASIC);
        assert.deepStrictEqual(Object.fromEntries(new URLSearchParams(received[0].body)), { token: 'refresh-token-value' });
    });

    await t.test('an unknown token is TokenInvalid', async () => {
        const { client } = createClient();
        respond(200, { error: 'invalid_grant', error_code: 6 });
        assert.deepStrictEqual(await client.revokeToken('t'), { revoked: false, status: 200, reason: 'TokenInvalid', error: 'invalid_grant' });
    });

    await t.test('another error is ProviderRefused', async () => {
        const { client } = createClient();
        respond(400, { error: 'invalid_client' });
        assert.deepStrictEqual(await client.revokeToken('t'), { revoked: false, status: 400, reason: 'ProviderRefused', error: 'invalid_client' });
    });

    await t.test('an unreachable endpoint is RequestFailed and does not throw', async () => {
        const { client } = createClient();
        client.revokeUrl = 'http://127.0.0.1:1/revoke';
        const revocation = await client.revokeToken('t');
        assert.strictEqual(revocation.revoked, false);
        assert.strictEqual(revocation.reason, 'RequestFailed');
    });
});

test('Mail.ru grant check', async t => {
    await t.test('a grant with mailbox access and a refresh token is usable', () => {
        assert.strictEqual(grantProblem(TOKEN), null);
    });

    await t.test('a grant without mail.imap names the application setting', () => {
        const problem = grantProblem(Object.assign({}, TOKEN, { scope: 'userinfo openid profile email offline_access' }));
        assert.match(problem, /Access mailbox with IMAP, POP and SMTP/);
    });

    await t.test('a grant without a refresh token names offline_access', () => {
        // what Mail.ru answers when the user unticks offline access on the consent screen
        const problem = grantProblem(Object.assign({}, TOKEN, { refresh_token: undefined, scope: 'mail.imap userinfo openid profile email' }));
        assert.match(problem, /offline access\)" selected on the Mail.ru consent screen/);
        assert.match(problem, /offline_access/);
    });

    await t.test('a grant that names no scopes is checked for the refresh token only', () => {
        assert.strictEqual(grantProblem(Object.assign({}, TOKEN, { scope: undefined })), null);
    });
});

test('Mail.ru required scopes', async t => {
    await t.test('an app may leave out the sign-in scope', () => {
        assert.doesNotThrow(() => assertRequiredScopes({ provider: 'mailRu', skipScopes: ['userinfo'] }));
        assert.doesNotThrow(() => assertRequiredScopes({ provider: 'mailRu' }));
    });

    await t.test('an app that leaves out mail.imap or offline_access is refused with a 400', () => {
        assert.throws(
            () => assertRequiredScopes({ provider: 'mailRu', skipScopes: ['offline_access'] }),
            err => err.statusCode === 400 && err.code === 'RequiredScopeLeftOut' && /^"offline_access" cannot be left out/.test(err.message)
        );
        assert.throws(
            () => assertRequiredScopes({ provider: 'mailRu', skipScopes: ['mail.imap', 'offline_access'] }),
            /"mail.imap" and "offline_access" cannot be left out: .* without them$/
        );
    });

    await t.test('other providers are not checked', () => {
        assert.doesNotThrow(() => assertRequiredScopes({ provider: 'outlook', skipScopes: ['offline_access'] }));
    });
});
