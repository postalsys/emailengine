'use strict';

// The fetch CalDAV and CardDAV requests go through (the @postalsys/dav-client client takes it from
// the caller). The account's login is sent the way autodiscovery sends an Exchange password
// (.claude/rules/autodiscovery.md): a request first goes out without it, and the login follows
// only after a 401 that offers Basic, only to the origin that issued that challenge, and only over
// https. A discovered server is named by the address domain's DNS, and the first candidates are the
// domain's own website (`/.well-known/caldav`), which is often another party than the mail
// provider; sending the login up front would hand it to whoever answers there, or to wherever they
// redirect. Plain http is allowed only for a server the operator configured for the account.
//
// Every request is held to the egress policy and its redirects are vetted one hop at a time
// (lib/egress-fetch.js), which also drops the Authorization header when a redirect leaves the
// origin.

const { fetch: undiciFetch } = require('undici');
const { httpAgent } = require('../tools');
const { fetchWithVettedRedirects } = require('../egress-fetch');
const { WEBHOOK_EGRESS_POLICY, validateWebhookTarget } = require('../webhook-egress');
const { assertAllowedUrl } = require('../egress-filter');

// Whether a WWW-Authenticate header offers the scheme of an Authorization header
function offersScheme(challenge, authorization) {
    const scheme = String(authorization || '')
        .split(' ')[0]
        .toLowerCase();
    return !!scheme && new RegExp(`(^|[\\s,])${scheme}(\\s|$)`, 'i').test(String(challenge || ''));
}

/**
 * A fetch that sends credentials only where they were asked for
 * @param {Function} baseFetch - (url, init) => Response
 * @param {Object} [opts]
 * @param {Array<string>} [opts.insecureOrigins] - http origins the operator configured, where the
 *   login may go in the clear
 * @returns {Function} (url, init) => Response
 */
function challengeFetch(baseFetch, { insecureOrigins = [] } = {}) {
    // origins that asked for the login with a challenge; later requests there carry it at once
    const challenged = new Set();
    return async (url, init = {}) => {
        const headers = Object.assign({}, init.headers);
        const authorization = headers.Authorization;
        delete headers.Authorization;
        const target = new URL(url);
        const secure = target.protocol === 'https:' || insecureOrigins.includes(target.origin);
        const withLogin = () => baseFetch(url, Object.assign({}, init, { headers: Object.assign({}, headers, { Authorization: authorization }) }));

        if (authorization && secure && challenged.has(target.origin)) {
            return withLogin();
        }
        const res = await baseFetch(url, Object.assign({}, init, { headers }));
        if (!authorization || !secure || res.status !== 401 || !offersScheme(res.headers.get('www-authenticate'), authorization)) {
            return res;
        }
        // a 401 from where a redirect led is that origin's to answer: the caller asks it again
        // (DavClient.discoverHome() moves to the new origin), and the challenge is taken there
        if (res.url && new URL(res.url).origin !== target.origin) {
            return res;
        }
        challenged.add(target.origin);
        return withLogin();
    };
}

/**
 * The fetch of an account's CalDAV and CardDAV requests
 * @param {Object} [opts]
 * @param {Array<string>} [opts.configuredUrls] - the DAV URLs the operator set for the account
 * @param {boolean} [opts.strict] - hold the requests to the `private` egress policy (no RFC1918,
 *   loopback or CGNAT), for a check made from an unauthenticated page on a visitor's input
 * @param {AbortSignal} [opts.signal] - ends every request of the fetch
 * @returns {Function}
 */
function davFetch({ configuredUrls = [], strict = false, signal } = {}) {
    const validateTarget = strict && WEBHOOK_EGRESS_POLICY !== 'off' ? target => assertAllowedUrl(target, { policy: 'private' }) : validateWebhookTarget;
    const base = (url, init) =>
        fetchWithVettedRedirects(undiciFetch, url, Object.assign({}, init, { dispatcher: httpAgent.webhook, validateTarget }, signal ? { signal } : {}));
    const insecureOrigins = configuredUrls.filter(value => /^http:\/\//i.test(String(value || ''))).map(value => new URL(value).origin);
    return challengeFetch(base, { insecureOrigins });
}

module.exports = { davFetch, challengeFetch, offersScheme };
