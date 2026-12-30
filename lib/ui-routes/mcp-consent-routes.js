'use strict';

// The consent page of the MCP OAuth flow: the one step with a human in it. An MCP client sends
// the operator's browser here; approving mints a single-use authorization code that the client
// exchanges for an mcp-scoped access token at POST /mcp/oauth/token.
//
// Nothing reachable before the human clicks ever redirects off this origin. RFC 6749 4.1.2.1
// only forbids redirecting when the client or the redirect_uri cannot be validated, and an
// earlier revision of this file followed that literally: a validated-but-malformed request
// (wrong response_type, a code_challenge_method missing or other than S256, a resource naming another
// server) bounced straight back to the client's address with ?error=. Client registration is
// open and unauthenticated, so anyone could register their own https redirect_uri and turn that
// into a no-interaction redirect off the admin origin - an open redirector aimed by whoever
// composed the link, which is exactly what the rule exists to prevent. Those cases now render
// the error page instead. The cost is that a misconfigured client gets no callback for them,
// which is the right trade: a conforming client never sends them, and a developer debugging one
// reads the reason on screen.
//
// Only the two outcomes of a human decision redirect: approval carries the code, Deny carries
// error=access_denied.
//
// Approval requires request.auth.isAuthenticated, exactly like the admin token mint
// (lib/ui-routes/admin-entities-routes.js): a token is never invalidated once issued, and the
// session default is applied conditionally, so the gate has to key on the actual request
// principal rather than the global secured-state.

const Boom = require('@hapi/boom');
const Joi = require('joi');

const { redis } = require('../db');
const { accountExists } = require('../account');
const { accountPickerSelection, mcpToolGrants } = require('./route-helpers');
const { failAction } = require('../tools');
const { accountIdSchema } = require('../schemas');
const settings = require('../settings');
const { MCP_SECTIONS, mcpGrantsFor, mcpLevel, mcpLevelNames } = require('../token-permission-view');
const { consentRestrictionFields, consentRestrictionsFor, sendRestrictionsView } = require('./token-form');
const { mcpFeatureEnabled } = require('../mcp');
const { oauthOrigin, getClient, touchClient, createAuthorizationCode, isAcceptableResource, normalizeScopes } = require('../mcp/oauth');

// Both consent routes answer with a redirect to the OAuth client's registered redirect_uri,
// often http://localhost for a native client, and Chrome checks the redirect target of a form
// submission against form-action - so neither carries that directive
const CONSENT_SECURITY_HEADERS = { securityHeaders: { directives: { 'form-action': null } } };

// The OAuth request parameters, carried through the GET render and posted back with the
// decision. state is a client-side value with no format promises; the size bounds are only
// there so the consent form cannot be used to store arbitrary blobs in a hidden field.
const oauthParamsSchema = {
    client_id: Joi.string().hex().length(32).required(),
    redirect_uri: Joi.string().uri().max(2048).required(),
    state: Joi.string().max(4096).allow(''),
    code_challenge: Joi.string()
        .pattern(/^[A-Za-z0-9\-._~]{43,128}$/)
        .required(),
    resource: Joi.string().max(2048).allow('')
};

// The scheme and host the decision is sent back to, or the whole address for an app's own scheme. This is the one thing on the page the
// instance has verified (the address is registered for the client); the client's name is whatever
// it chose to call itself at registration
function redirectOriginOf(redirectUri) {
    try {
        const { origin } = new URL(redirectUri);
        // a private-use scheme has an opaque origin, which serializes to the string "null"
        return origin === 'null' ? redirectUri : origin;
    } catch (err) {
        return redirectUri;
    }
}

function redirectHostOf(redirectUri) {
    try {
        return new URL(redirectUri).host || redirectUri;
    } catch (err) {
        return redirectUri;
    }
}

// Sends the browser back to the client. `state` and the RFC 9207 `iss` marker ride along on
// every authorization response, success and failure alike, so each call site names only what
// is specific to it.
function redirectToClient(h, { redirectUri, state, origin }, params) {
    const url = new URL(redirectUri);
    for (const [key, value] of Object.entries(Object.assign({ state, iss: origin }, params))) {
        if (value !== undefined && value !== null && value !== '') {
            url.searchParams.set(key, value);
        }
    }
    return h.redirect(url.href);
}

// Both render paths use the chrome-free `prompt` layout: the operator lands here from an MCP
// client mid-flow, so the page reads as a consent dialog, not as a place inside the admin app.
// It is still an admin-surface page (admin session gate, admin IP perimeter, FlyonUI) - only
// the navigation chrome is gone.
function renderError(h, message) {
    return h.view(
        'mcp/authorize',
        {
            pageTitle: 'Authorize MCP client',
            errorMessage: message
        },
        { layout: 'prompt' }
    );
}

async function init(args) {
    const { server } = args;

    // The one construction of the consent view context, shared by the GET render and the POST
    // re-render, so the two cannot drift on what the page needs.
    async function renderConsent(h, { client, redirectUri, canProvision, values, errors }) {
        // Only resolved for a render that can actually approve, and only when the form carries an
        // account at all: the picker fetches its own suggestions, so a render costs an account
        // lookup exactly when there is a choice on the form to show back
        const selectedAccount = canProvision && values && values.account ? await accountPickerSelection(values.account, server.logger) : null;

        // Management at Observe and no mail access unless the request or the operator said
        // otherwise; a re-render after a validation error keeps whatever they chose. One value per
        // section, which the template compares against each level itself (the `equals` helper).
        const selectedLevels = {};
        for (const [key, section] of Object.entries(MCP_SECTIONS)) {
            const posted = values && values[key];
            selectedLevels[key] = mcpLevelNames(section).includes(posted) ? posted : section.defaultLevel;
        }

        // From the registry the endpoint dispatches through, so the count under the radios cannot
        // describe a tool set that has since changed
        const mcpTools = mcpToolGrants(server, server.logger);

        return h.view(
            'mcp/authorize',
            {
                pageTitle: 'Authorize MCP client',

                // Self-reported at registration, so the page labels it unverified and leads with
                // the address the answer goes to instead
                clientName: (client && client.client_name) || null,
                redirectOrigin: redirectOriginOf(redirectUri),

                // The send restrictions offered beside a mail level that can send, and whether the
                // audit log that would record what the client does is on
                ...sendRestrictionsView(await settings.get('tokenAuditLog'), values),

                // The two sections and their levels, with what approving each one actually grants
                // in plain words, derived once at load from the same tables the enforcement reads -
                // hand-written prose here would drift the first time the tool set changes. The
                // radio groups render through the shared mcp_access_levels partial.
                mcpSections: MCP_SECTIONS,
                selectedLevels,
                sendRestrictionsHidden: !(mcpLevel(MCP_SECTIONS.mail, selectedLevels.mail) || {}).canSend,

                // The tool count under the sections, through the shared mcp_tool_count partial. The
                // grant sentences above it say what a level allows in the permission vocabulary;
                // this says which tools the client ends up holding, which is the thing the person
                // approving is actually being asked about.
                mcpTools,

                selectedAccount,

                // Mirrors the admin token mint: the form warns instead of letting the operator
                // fill everything in and lose it to a 403
                canProvision,

                values,
                errors
            },
            { layout: 'prompt' }
        );
    }

    if (!mcpFeatureEnabled) {
        // Same shape as the Document Store UI module: with the deployment gate off, the routes
        // do not exist
        return;
    }

    server.route({
        method: 'GET',
        path: '/admin/mcp/authorize',

        async handler(request, h) {
            const origin = await oauthOrigin();
            if (!origin) {
                return renderError(h, 'MCP OAuth sign-in is not enabled on this instance. Enable it under Configuration > MCP.');
            }

            const client = await getClient(request.query.client_id);
            if (!client) {
                return renderError(h, 'Unknown MCP client. The client registration may have expired - ask the client to register again.');
            }

            if (!client.redirect_uris.includes(request.query.redirect_uri)) {
                return renderError(h, 'The redirect address of this request is not registered for the client, so the request cannot be trusted.');
            }

            // Rendered, never redirected: see the note at the top of this file on why a
            // validated redirect_uri is not enough to make an automatic redirect safe here
            if (request.query.response_type !== 'code') {
                return renderError(h, `This client asked for an unsupported response type ("${request.query.response_type}"). Only "code" is supported.`);
            }

            // An absent method is not S256: RFC 7636 defaults it to "plain", which the token
            // endpoint refuses - so a client that omits it would clear consent and only fail at
            // the exchange, where nobody is looking. Required explicitly, the reason renders here.
            if (request.query.code_challenge_method !== 'S256') {
                return renderError(h, 'This client asked for an unsupported PKCE method. Only "S256" is supported.');
            }

            if (!isAcceptableResource(request.query.resource, origin)) {
                return renderError(h, 'This authorization request names a different server as its resource, so it was not meant for this instance.');
            }

            // The registration is not refreshed on a render (anyone can open the link, and that
            // let a registration nobody approved outlive the pending-client cap), only on approval

            // The `scope` parameter is a hint for the starting position of the form, never a
            // grant: a client asking for `mcp` is asking for mail access, so the mail section
            // starts at its narrowest level; one asking only for `mcp` starts with no management
            // access, since it did not ask for any. A request naming no scope starts where the
            // page starts anyway, management at Observe and mail declined. The person still
            // decides.
            const requested = normalizeScopes(request.query.scope);
            const hinted = {};
            // (only the first section of a scope, see hintedByScope: the calendar section starts declined)
            for (const [key, section] of Object.entries(MCP_SECTIONS)) {
                if (requested.includes(section.scope) && section.hintedByScope) {
                    hinted[key] = section.levels[0].value;
                } else if (requested.length) {
                    hinted[key] = 'none';
                }
            }

            return renderConsent(h, {
                client,
                redirectUri: request.query.redirect_uri,
                canProvision: request.auth.isAuthenticated,
                values: {
                    client_id: client.client_id,
                    redirect_uri: request.query.redirect_uri,
                    state: request.query.state,
                    code_challenge: request.query.code_challenge,
                    resource: request.query.resource,
                    ...hinted
                }
            });
        },

        options: {
            plugins: CONSENT_SECURITY_HEADERS,
            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                // A malformed authorization request never reaches a redirect, so the failure
                // renders in place
                failAction: (request, h) => renderError(h, 'This MCP authorization link is malformed or incomplete.').takeover(),

                query: Joi.object(
                    Object.assign({}, oauthParamsSchema, {
                        response_type: Joi.string().max(64).required(),
                        code_challenge_method: Joi.string().max(64),
                        scope: Joi.string().max(1024).allow('')
                    })
                )
            }
        }
    });

    server.route({
        method: 'POST',
        path: '/admin/mcp/authorize',

        async handler(request, h) {
            const origin = await oauthOrigin();
            if (!origin) {
                return renderError(h, 'MCP OAuth sign-in is not enabled on this instance.');
            }

            const client = await getClient(request.payload.client_id);
            if (!client || !client.redirect_uris.includes(request.payload.redirect_uri)) {
                return renderError(h, 'Unknown MCP client or unregistered redirect address. The registration may have expired while this page was open.');
            }

            const authRequest = { redirectUri: request.payload.redirect_uri, state: request.payload.state, origin };

            // Denying is checked before the mint gate, and needs no credential: refusing to hand
            // out a token is not an action that requires the authority to hand one out. With no
            // admin password set the page hides Approve and tells the operator that denying is
            // all they can do, so a 403 on Deny would leave the client waiting for a callback
            // that the only available button could never send.
            if (request.payload.decision !== 'approve') {
                return redirectToClient(h, authRequest, { error: 'access_denied' });
            }

            // The same rule as the admin token mint, for the same reason: this POST creates a
            // lasting credential, so it needs a real authenticated admin session on THIS request
            if (!request.auth.isAuthenticated) {
                throw Boom.forbidden('Can not authorize an MCP client without an authenticated admin session');
            }

            // Re-checked here and not only on the GET, because the POST is where the value is
            // written onto the code record and the GET is not what supplied it - a hand-crafted
            // form can name any resource it likes. Redemption refuses a code whose resource does
            // not name this server, so without this the mint succeeds and the exchange fails,
            // which reads to the operator as an approval that did nothing.
            if (!isAcceptableResource(request.payload.resource, origin)) {
                return renderError(h, 'This authorization request names a different server as its resource, so it was not meant for this instance.');
            }

            const account = request.payload.account || null;
            if (account && !(await accountExists(redis, account))) {
                return renderConsent(h, {
                    client,
                    redirectUri: request.payload.redirect_uri,
                    canProvision: true,
                    values: request.payload,
                    errors: { account: 'No such account' }
                });
            }

            // Management at Observe and no mail access are the defaults here exactly as they are
            // on the admin generator, and for a stronger reason: this flow issues credentials to
            // the least controllable clients on the least controllable devices. The radios always
            // post a value, so the schema defaults only ever fire for a stale or hand-crafted POST
            // - and they mint the narrowest useful token, not the widest.
            const choice = {};
            for (const key of Object.keys(MCP_SECTIONS)) {
                choice[key] = request.payload[key];
            }
            const { scopes, permissions } = mcpGrantsFor(choice);
            const restrictions = consentRestrictionsFor(mcpLevel(MCP_SECTIONS.mail, choice.mail), request.payload);

            if (!scopes.length) {
                // Every section declined is not a narrow token, it is no token: re-rendered with
                // the reason rather than minting a credential that can do nothing
                return renderConsent(h, {
                    client,
                    redirectUri: request.payload.redirect_uri,
                    canProvision: true,
                    values: request.payload,
                    errors: { access: 'Choose at least one kind of access, or deny the request.' }
                });
            }

            // Approved by an authenticated admin: the registration earns its full lifetime now
            await touchClient(client.client_id);

            const code = await createAuthorizationCode({
                clientId: client.client_id,
                redirectUri: request.payload.redirect_uri,
                codeChallenge: request.payload.code_challenge,
                resource: request.payload.resource || null,
                account,
                scopes,
                permissions,
                restrictions,
                description: `MCP: ${client.client_name || redirectHostOf(request.payload.redirect_uri)}${account ? ` (${account})` : ''}`
            });

            request.logger.info({
                msg: 'Approved an MCP OAuth authorization',
                client: client.client_id,
                clientName: client.client_name,
                account,
                levels: choice,
                restrictions
            });

            return redirectToClient(h, authRequest, { code });
        },

        options: {
            plugins: CONSENT_SECURITY_HEADERS,
            validate: {
                options: {
                    stripUnknown: true,
                    abortEarly: false,
                    convert: true
                },

                failAction,

                payload: Joi.object(
                    Object.assign({}, oauthParamsSchema, {
                        decision: Joi.string().valid('approve', 'deny').required(),
                        account: accountIdSchema.allow('').default(null),
                        // Reply-only and the send limit, applied only while the mail level can send
                        ...consentRestrictionFields,
                        // One field per section, validated against the levels the table has plus
                        // `none`, defaulting to the section's own default - the narrowest useful
                        // choice: a payload that names no level (a stale form, a hand-crafted POST)
                        // mints a management token that can only observe, and no mail access
                        ...Object.fromEntries(
                            Object.entries(MCP_SECTIONS).map(([key, section]) => [
                                key,
                                Joi.string()
                                    .valid(...mcpLevelNames(section))
                                    .default(section.defaultLevel)
                            ])
                        )
                    })
                )
            }
        }
    });
}

module.exports = init;
