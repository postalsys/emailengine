'use strict';

// Whether the CalDAV or CardDAV server of a new IMAP account accepts a login, for the hosted setup
// form (lib/pim/hosted-step.js): many providers take the IMAP password for IMAP only and need an
// app password for calendars and contacts, which the form then asks for before the account is
// created rather than the account failing its first sync. Nothing is stored.
//
// The check runs from an unauthenticated page on a visitor's input, so it is held to the `private`
// egress policy, takes its candidates from the address domain only (never from the IMAP host the
// visitor typed) and sends the login only where a server asks for it (lib/pim/dav-fetch.js). The
// candidates are asked together under one deadline, which also ends the requests still open.

const { DavClient, discoverCandidates } = require('@postalsys/dav-client');
const { davFetch } = require('./dav-fetch');

const CHECK_BUDGET = 10 * 1000;
const MAX_CANDIDATES = 6;

/**
 * @param {Object} opts
 * @param {string} opts.email - the account address
 * @param {string} [opts.service] - caldav (default) or carddav
 * @param {string} opts.user
 * @param {string} opts.pass
 * @param {Object} [opts.logger]
 * @param {Function} [opts.fetchFor] - (signal) => fetch, replaceable in tests
 * @param {Function} [opts.candidates] - replaceable in tests
 * @returns {Promise<'ok'|'refused'|'none'>} accepted, a server refused the login, or no server answered
 */
async function checkDavLogin({
    email,
    service = 'caldav',
    user,
    pass,
    logger,
    fetchFor = signal => davFetch({ strict: true, signal }),
    candidates = discoverCandidates
}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), CHECK_BUDGET);
    const fetch = fetchFor(controller.signal);
    let refused = false;
    try {
        const urls = (await candidates({ email, service })).slice(0, MAX_CANDIDATES);
        await Promise.any(
            urls.map(baseUrl =>
                new DavClient({ baseUrl, fetch, auth: { user, pass } }).discoverHome(service).catch(err => {
                    if (err.davStatus === 401) {
                        refused = true;
                    }
                    if (logger) {
                        logger.debug({ msg: 'DAV login check candidate did not answer', baseUrl, err });
                    }
                    throw err;
                })
            )
        );
        return 'ok';
    } catch {
        return refused ? 'refused' : 'none';
    } finally {
        clearTimeout(timer);
        // the candidates that lost, or are still waiting, end here
        controller.abort();
    }
}

module.exports = { checkDavLogin };
