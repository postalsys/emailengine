'use strict';

// Where the CalDAV and CardDAV servers of an email account are, when the account settings do not
// say: RFC 6764 (an SRV record, its TXT path, then /.well-known) on the email domain and on the
// domain of the IMAP host, and a short table of providers whose servers are known. Every candidate
// is only a starting point: the client then asks it for the account's principal, and the first
// one that answers with the account's credentials wins.

const dns = require('dns').promises;
const { getDomain } = require('tldts');

const SERVICES = {
    caldav: { srv: '_caldavs._tcp', insecureSrv: '_caldav._tcp', wellKnown: '/.well-known/caldav' },
    carddav: { srv: '_carddavs._tcp', insecureSrv: '_carddav._tcp', wellKnown: '/.well-known/carddav' }
};

// Providers whose DAV servers are well known but not published in DNS
const KNOWN_PROVIDERS = [
    { domains: ['icloud.com', 'me.com', 'mac.com'], caldav: 'https://caldav.icloud.com/', carddav: 'https://contacts.icloud.com/' },
    { domains: ['fastmail.com', 'fastmail.fm', 'messagingengine.com'], caldav: 'https://caldav.fastmail.com/', carddav: 'https://carddav.fastmail.com/' },
    { domains: ['yahoo.com', 'ymail.com', 'aol.com'], caldav: 'https://caldav.calendar.yahoo.com/', carddav: null },
    { domains: ['gmx.net', 'gmx.de', 'gmx.at', 'gmx.ch'], caldav: 'https://caldav.gmx.net/', carddav: 'https://carddav.gmx.net/' },
    { domains: ['gmx.com', 'gmx.co.uk', 'gmx.fr', 'gmx.es'], caldav: 'https://caldav.gmx.com/', carddav: 'https://carddav.gmx.com/' },
    { domains: ['web.de'], caldav: 'https://caldav.web.de/', carddav: 'https://carddav.web.de/' },
    { domains: ['mailbox.org'], caldav: 'https://dav.mailbox.org/caldav/', carddav: 'https://dav.mailbox.org/carddav/' },
    { domains: ['posteo.de', 'posteo.net'], caldav: 'https://posteo.de:8443/', carddav: 'https://posteo.de:8443/' },
    { domains: ['yandex.ru', 'yandex.com'], caldav: 'https://caldav.yandex.ru/', carddav: 'https://carddav.yandex.ru/' },
    { domains: ['zoho.com'], caldav: 'https://calendar.zoho.com/', carddav: 'https://contacts.zoho.com/' },
    { domains: ['zoho.eu'], caldav: 'https://calendar.zoho.eu/', carddav: 'https://contacts.zoho.eu/' }
];

/**
 * The well-known servers of a provider
 * @param {string} domain
 * @param {string} service - caldav or carddav
 * @returns {string|null}
 */
function knownProviderUrl(domain, service) {
    const entry = KNOWN_PROVIDERS.find(provider => provider.domains.includes(String(domain).toLowerCase()));
    return entry ? entry[service] : null;
}

async function srvCandidates(domain, service, resolver) {
    const def = SERVICES[service];
    const out = [];
    for (const [name, scheme] of [
        [`${def.srv}.${domain}`, 'https'],
        [`${def.insecureSrv}.${domain}`, 'http']
    ]) {
        let records;
        try {
            records = await resolver.resolveSrv(name);
        } catch {
            continue;
        }
        records = records.filter(record => record.name && record.name !== '.').sort((a, b) => a.priority - b.priority || b.weight - a.weight);
        if (!records.length) {
            continue;
        }
        let path = '/';
        try {
            const txt = (await resolver.resolveTxt(name)).map(entry => entry.join(''));
            const pathEntry = txt.find(entry => /^path=/i.test(entry));
            if (pathEntry) {
                path = pathEntry.slice(5) || '/';
            }
        } catch {
            // no TXT record: the context path is found through /.well-known
        }
        const record = records[0];
        const defaultPort = scheme === 'https' ? 443 : 80;
        const host = `${record.name}${record.port && record.port !== defaultPort ? `:${record.port}` : ''}`;
        out.push(`${scheme}://${host}${path.startsWith('/') ? path : `/${path}`}`);
        if (path === '/') {
            out.push(`${scheme}://${host}${SERVICES[service].wellKnown}`);
        }
    }
    return out;
}

/**
 * The domains worth asking: the email domain, and the registered domain of the IMAP host
 */
function domainsFor(email, imapHost) {
    const domains = [];
    const emailDomain = String(email || '')
        .split('@')
        .pop()
        .toLowerCase();
    if (emailDomain && emailDomain.includes('.')) {
        domains.push(emailDomain);
    }
    // the registered domain, which knows that imap.example.co.uk belongs to example.co.uk
    const base = imapHost && getDomain(String(imapHost).toLowerCase());
    if (base && !domains.includes(base)) {
        domains.push(base);
    }
    return domains;
}

/**
 * Candidate base URLs for a service, most likely first
 * @param {Object} opts - { email, imapHost, service, resolver }
 * @returns {Promise<string[]>}
 */
async function discoverCandidates({ email, imapHost, service, resolver = dns }) {
    const candidates = [];
    const add = url => url && !candidates.includes(url) && candidates.push(url);
    const domains = domainsFor(email, imapHost);

    for (const domain of domains) {
        add(knownProviderUrl(domain, service));
    }
    for (const domain of domains) {
        (await srvCandidates(domain, service, resolver)).forEach(add);
    }
    for (const domain of domains) {
        add(`https://${domain}${SERVICES[service].wellKnown}`);
    }
    if (imapHost) {
        add(`https://${imapHost}${SERVICES[service].wellKnown}`);
    }
    return candidates;
}

module.exports = { discoverCandidates, knownProviderUrl, domainsFor };
