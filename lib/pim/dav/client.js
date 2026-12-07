'use strict';

// A small WebDAV client for CalDAV (RFC 4791) and CardDAV (RFC 6352): the requests calendar and
// contacts sync needs and nothing else. Self-contained - it takes its fetch function from the
// caller, so the caller decides the network route, the egress policy and how redirects are
// vetted - which keeps it ready to be published as a package of its own.

const { XMLParser } = require('fast-xml-parser');

const NS = {
    d: 'DAV:',
    c: 'urn:ietf:params:xml:ns:caldav',
    card: 'urn:ietf:params:xml:ns:carddav',
    cs: 'http://calendarserver.org/ns/',
    ical: 'http://apple.com/ns/ical/'
};

const XML_DECL = '<?xml version="1.0" encoding="utf-8"?>';
const NS_ATTRS = Object.entries(NS)
    .map(([prefix, uri]) => `xmlns:${prefix}="${uri}"`)
    .join(' ');

const ARRAY_ELEMENTS = new Set(['response', 'propstat', 'href', 'comp', 'privilege', 'supported-report', 'calendar-user-address-set']);

const parser = new XMLParser({
    removeNSPrefix: true,
    ignoreAttributes: false,
    attributeNamePrefix: '@',
    parseTagValue: false,
    trimValues: true,
    isArray: name => ARRAY_ELEMENTS.has(name)
});

// The largest response body accepted from a DAV server
const MAX_RESPONSE = 32 * 1024 * 1024;

// A path that could make a request leave the server it names: //host, a backslash (which URL
// parsing reads as a slash), or a control character
function isUnsafePath(value) {
    const text = String(value);
    if (text.startsWith('//') || text.includes('\\')) {
        return true;
    }
    for (let i = 0; i < text.length; i++) {
        if (text.charCodeAt(i) < 0x20 || text.charCodeAt(i) === 0x7f) {
            return true;
        }
    }
    return false;
}

class DavError extends Error {
    constructor(message, status, code) {
        super(message);
        this.statusCode = status >= 400 && status < 600 ? (status === 401 || status === 403 ? 403 : status >= 500 ? 502 : status) : 502;
        this.davStatus = status;
        this.code =
            code ||
            (status === 404 ? 'DavNotFound' : status === 412 ? 'DavPreconditionFailed' : status === 401 ? 'DavAuthenticationFailed' : 'DavRequestFailed');
    }
}

const escapeXml = value => String(value).replace(/[<>&'"]/g, char => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', "'": '&apos;', '"': '&quot;' })[char]);

/**
 * A prop element list: ['d:displayname', 'cs:getctag'] becomes <d:displayname/><cs:getctag/>
 */
const propList = props => props.map(prop => `<${prop}/>`).join('');

function textOf(value) {
    if (value === undefined || value === null) {
        return null;
    }
    if (typeof value === 'object') {
        return value['#text'] !== undefined ? String(value['#text']) : null;
    }
    return String(value);
}

/**
 * Reads a multistatus body into one entry per response: its href, the properties that came back
 * with a 2xx status, and the response status itself (sync-collection reports a 404 for removals)
 * @param {string} body
 * @returns {{href: string, props: Object, status: number|null}[]}
 */
function parseMultistatus(body) {
    const doc = parser.parse(body || '');
    const responses = (doc.multistatus && doc.multistatus.response) || [];
    const entries = responses.map(response => {
        const props = {};
        for (const propstat of response.propstat || []) {
            if (!/\s2\d\d\s/.test(` ${textOf(propstat.status) || 'HTTP/1.1 200 OK'} `)) {
                continue;
            }
            Object.assign(props, propstat.prop || {});
        }
        const statusMatch = /\s(\d{3})\s/.exec(` ${textOf(response.status) || ''} `);
        return { href: decodeHref(textOf((response.href || [])[0])), props, status: statusMatch ? Number(statusMatch[1]) : null };
    });
    entries.syncToken = textOf(doc.multistatus && doc.multistatus['sync-token']);
    return entries;
}

// Hrefs are kept decoded and encoded again for each request. Segment by segment, since decodeURI
// leaves reserved characters such as %40 (@, common in a principal path) encoded, and encoding that
// again would ask for a resource that does not exist
function decodeHref(href) {
    if (!href) {
        return href;
    }
    const [path, query] = String(href).split('?');
    const decoded = path
        .split('/')
        .map(segment => {
            try {
                // an encoded slash belongs to the segment and stays encoded
                return decodeURIComponent(segment).replace(/\//g, '%2F');
            } catch {
                return segment;
            }
        })
        .join('/');
    return query === undefined ? decoded : `${decoded}?${query}`;
}

// The path of a decoded href as a request path
function encodeHref(href) {
    const [path, query] = String(href).split('?');
    const encoded = path
        .split('/')
        .map(segment => encodeURIComponent(segment).replace(/%40/g, '@').replace(/%252F/gi, '%2F'))
        .join('/');
    return query === undefined ? encoded : `${encoded}?${query}`;
}

/**
 * The hrefs inside a property such as current-user-principal or calendar-home-set
 */
function hrefsOf(value) {
    if (!value) {
        return [];
    }
    return []
        .concat(value.href || [])
        .map(textOf)
        .filter(Boolean)
        .map(decodeHref);
}

class DavClient {
    /**
     * @param {Object} opts
     * @param {string} opts.baseUrl - the server or context URL
     * @param {Function} opts.fetch - fetch(url, init) => Response; redirects are the caller's
     * @param {Object} [opts.auth] - { user, pass } for Basic, or { bearer } for a token
     * @param {string} [opts.userAgent]
     */
    constructor(opts) {
        this.baseUrl = opts.baseUrl;
        this.fetchImpl = opts.fetch;
        this.auth = opts.auth || null;
        this.userAgent = opts.userAgent || 'EmailEngine';
    }

    /**
     * The URL of an href, on the server's own origin only. A path from a caller or a server
     * response that would leave it (an absolute URL elsewhere, a protocol-relative //host path) is
     * refused: every request carries the account's login
     */
    resolve(href) {
        const base = new URL(this.baseUrl);
        const value = String(href);
        if (isUnsafePath(value)) {
            throw new DavError('Refusing a DAV path that names another host', 400, 'DavInvalidPath');
        }
        const url = /^https?:\/\//i.test(value) ? new URL(value) : new URL(encodeHref(value), base);
        if (url.origin !== base.origin) {
            throw new DavError('Refusing a DAV URL outside the server the account uses', 400, 'DavInvalidPath');
        }
        return url.href;
    }

    authHeader() {
        if (!this.auth) {
            return {};
        }
        if (this.auth.bearer) {
            return { Authorization: `Bearer ${this.auth.bearer}` };
        }
        return { Authorization: `Basic ${Buffer.from(`${this.auth.user}:${this.auth.pass || ''}`).toString('base64')}` };
    }

    /**
     * Sends one request
     * @returns {Promise<{status: number, headers: Headers, body: string, url: string}>}
     */
    async request(method, href, opts = {}) {
        const url = this.resolve(href);
        const headers = Object.assign({ 'User-Agent': this.userAgent }, this.authHeader(), opts.headers || {});
        if (opts.depth !== undefined) {
            headers.Depth = String(opts.depth);
        }
        if (opts.body && !headers['Content-Type']) {
            headers['Content-Type'] = 'application/xml; charset=utf-8';
        }
        const res = await this.fetchImpl(url, { method, headers, body: opts.body });
        const buffer = Buffer.from(await res.arrayBuffer());
        if (buffer.length > MAX_RESPONSE) {
            throw new DavError('The DAV server answered with more data than accepted', 502, 'DavResponseTooLarge');
        }
        const out = { status: res.status, headers: res.headers, body: opts.binary ? buffer : buffer.toString('utf-8'), url: res.url || url };
        if (!opts.allowStatus || !opts.allowStatus.includes(res.status)) {
            if (res.status >= 300) {
                throw new DavError(`${method} ${new URL(url).pathname} failed with status ${res.status}`, res.status);
            }
        }
        return out;
    }

    async propfind(href, props, depth = 0) {
        const body = `${XML_DECL}<d:propfind ${NS_ATTRS}><d:prop>${propList(props)}</d:prop></d:propfind>`;
        const res = await this.request('PROPFIND', href, { depth, body });
        return parseMultistatus(res.body);
    }

    async report(href, body, depth = 1) {
        const res = await this.request('REPORT', href, { depth, body: `${XML_DECL}${body}` });
        return parseMultistatus(res.body);
    }

    /**
     * Which capabilities the server announces in its DAV header (calendar-access, addressbook,
     * calendar-auto-schedule, calendar-managed-attachments, ...)
     */
    async options(href) {
        const res = await this.request('OPTIONS', href, { allowStatus: [200, 204, 404, 405] });
        const header = (res.headers.get('dav') || '')
            .split(',')
            .map(entry => entry.trim().toLowerCase())
            .filter(Boolean);
        return new Set(header);
    }

    /**
     * Finds the principal and its home set for a service: current-user-principal from the
     * context URL, then calendar-home-set or addressbook-home-set from the principal
     * @param {string} service - caldav or carddav
     * @returns {Promise<{principal: string, homeSet: string, addresses: string[]}>}
     */
    async discoverHome(service) {
        // Discovery is where the server may name another host: a .well-known URL commonly
        // redirects to the real server, and a home set may sit on another host of the same
        // provider (iCloud partitions). The client moves there here, and only here; every later
        // request is held to that origin (resolve()). The redirect itself was vetted and lost the
        // login on the way, so the principal is asked for again on the new origin
        const body = `${XML_DECL}<d:propfind ${NS_ATTRS}><d:prop>${propList(['d:current-user-principal'])}</d:prop></d:propfind>`;
        let res = await this.request('PROPFIND', this.baseUrl, { depth: 0, body, allowStatus: [401] });
        if (res.url && new URL(res.url).origin !== new URL(this.baseUrl).origin) {
            this.baseUrl = res.url;
            res = await this.request('PROPFIND', this.baseUrl, { depth: 0, body });
        } else if (res.status === 401) {
            throw new DavError('The DAV server refused the login', 401);
        }
        const [entry] = parseMultistatus(res.body);
        const principal = (entry && hrefsOf(entry.props['current-user-principal'])[0]) || new URL(this.baseUrl).pathname;
        const homeProp = service === 'caldav' ? 'c:calendar-home-set' : 'card:addressbook-home-set';
        const extra = service === 'caldav' ? ['c:calendar-user-address-set', 'c:schedule-outbox-URL'] : [];
        const [principalEntry] = await this.propfind(principal, [homeProp].concat(extra), 0);
        const props = (principalEntry && principalEntry.props) || {};
        const homeHref = hrefsOf(props[service === 'caldav' ? 'calendar-home-set' : 'addressbook-home-set'])[0] || principal;
        const homeSet = /^https?:\/\//i.test(homeHref) ? new URL(homeHref).href : this.resolve(homeHref);
        if (new URL(homeSet).protocol !== new URL(this.baseUrl).protocol && new URL(homeSet).protocol !== 'https:') {
            throw new DavError('The server named a home set that would downgrade the connection', 502, 'DavInvalidPath');
        }
        this.baseUrl = new URL('/', homeSet).href;
        const addresses = [].concat(props['calendar-user-address-set'] || []).flatMap(value => hrefsOf(value));
        return { principal, homeSet, baseUrl: this.baseUrl, addresses, scheduleOutbox: hrefsOf(props['schedule-outbox-URL'])[0] || null };
    }

    async get(href, opts = {}) {
        const res = await this.request('GET', href, { binary: opts.binary });
        return { body: res.body, etag: res.headers.get('etag'), contentType: res.headers.get('content-type') };
    }

    /**
     * Writes a resource. `create` sends If-None-Match: * so an existing resource is not replaced,
     * `etag` sends If-Match so a resource changed elsewhere is not overwritten
     * @returns {Promise<{etag: string|null, location: string}>}
     */
    async put(href, body, contentType, opts = {}) {
        const headers = { 'Content-Type': contentType };
        if (opts.create) {
            headers['If-None-Match'] = '*';
        } else if (opts.etag) {
            headers['If-Match'] = opts.etag;
        }
        const res = await this.request('PUT', href, { headers, body });
        return { etag: res.headers.get('etag'), location: res.headers.get('location') || href };
    }

    async delete(href, opts = {}) {
        const headers = opts.etag ? { 'If-Match': opts.etag } : {};
        await this.request('DELETE', href, { headers, allowStatus: [200, 204, 404] });
    }

    async mkcalendar(href, name) {
        const body = `${XML_DECL}<c:mkcalendar ${NS_ATTRS}><d:set><d:prop><d:displayname>${escapeXml(name)}</d:displayname></d:prop></d:set></c:mkcalendar>`;
        await this.request('MKCALENDAR', href, { body });
    }

    async mkAddressBook(href, name) {
        const body = `${XML_DECL}<d:mkcol ${NS_ATTRS}><d:set><d:prop><d:resourcetype><d:collection/><card:addressbook/></d:resourcetype><d:displayname>${escapeXml(name)}</d:displayname></d:prop></d:set></d:mkcol>`;
        await this.request('MKCOL', href, { body });
    }

    async setDisplayName(href, name) {
        const body = `${XML_DECL}<d:propertyupdate ${NS_ATTRS}><d:set><d:prop><d:displayname>${escapeXml(name)}</d:displayname></d:prop></d:set></d:propertyupdate>`;
        await this.request('PROPPATCH', href, { body });
    }

    /**
     * What changed in a collection since a sync token (RFC 6578). A token the server no longer
     * accepts is reported as `reset`
     * @returns {Promise<{changed: Object[], removed: string[], syncToken: string|null, reset: boolean}>}
     */
    async syncCollection(href, syncToken, props) {
        const body = `<d:sync-collection ${NS_ATTRS}><d:sync-token>${escapeXml(syncToken || '')}</d:sync-token><d:sync-level>1</d:sync-level><d:prop>${propList(props)}</d:prop></d:sync-collection>`;
        let entries;
        try {
            entries = await this.report(href, body, 0);
        } catch (err) {
            if (syncToken && [403, 409, 410].includes(err.davStatus)) {
                return { changed: [], removed: [], syncToken: null, reset: true };
            }
            throw err;
        }
        const collection = new URL(this.resolve(href)).pathname;
        const changed = [];
        const removed = [];
        for (const entry of entries) {
            if (!entry.href || new URL(this.resolve(entry.href)).pathname === collection) {
                continue;
            }
            (entry.status === 404 ? removed : changed).push(entry.status === 404 ? entry.href : entry);
        }
        return { changed, removed, syncToken: entries.syncToken, reset: false };
    }

    /**
     * Fetches the data of several resources of a collection at once (calendar-multiget or
     * addressbook-multiget), in batches
     * @param {string} href - the collection
     * @param {string[]} hrefs
     * @param {string} kind - calendar or addressbook
     * @returns {Promise<Object[]>} entries with props['calendar-data'] / props['address-data']
     */
    async multiget(href, hrefs, kind) {
        const out = [];
        const root = kind === 'calendar' ? 'c:calendar-multiget' : 'card:addressbook-multiget';
        const dataProp = kind === 'calendar' ? '<c:calendar-data/>' : '<card:address-data/>';
        for (let i = 0; i < hrefs.length; i += 50) {
            const list = hrefs
                .slice(i, i + 50)
                .map(entry => `<d:href>${escapeXml(encodeHref(entry))}</d:href>`)
                .join('');
            out.push(...(await this.report(href, `<${root} ${NS_ATTRS}><d:prop><d:getetag/>${dataProp}</d:prop>${list}</${root}>`, 1)));
        }
        return out;
    }
}

module.exports = { DavClient, DavError, isUnsafePath, parseMultistatus, hrefsOf, textOf, escapeXml, decodeHref, encodeHref, NS_ATTRS, XML_DECL };
