'use strict';

// Normalized contacts to and from vCard (3.0 and 4.0), shared by the backends: the raw .vcf route
// and the import route on Graph and Google, and every read and write on CardDAV. A CardDAV write
// patches the stored card (patchVCard) instead of writing a new one, so the properties this model
// does not know (X-ABLabel, item1.-grouped values, IMPP, custom fields of the client that wrote
// it) survive an edit made through EmailEngine.

const ical = require('ical.js');
const { statusError } = require('../utils/status-error');

// The properties the normalized contact owns. On a patch these are replaced as a whole; every
// other property is kept as it was
const MANAGED = new Set(['fn', 'n', 'nickname', 'email', 'tel', 'adr', 'org', 'title', 'bday', 'note', 'url', 'categories', 'uid']);

function typesOf(prop) {
    const type = prop.getParameter('type');
    const list = [].concat(type || []).flatMap(value => String(value).split(','));
    return list.map(value => value.toLowerCase());
}

// The first type that is not a preference marker, as the entry's label
function labelOf(prop) {
    return typesOf(prop).find(type => type !== 'pref' && type !== 'internet' && type !== 'voice') || null;
}

function isPref(prop) {
    return typesOf(prop).includes('pref') || prop.getParameter('pref') === '1' || prop.getParameter('pref') === 1;
}

function text(value) {
    if (value === null || value === undefined) {
        return '';
    }
    return Array.isArray(value) ? value.join(' ') : String(value);
}

function readBirthday(value) {
    if (!value) {
        return null;
    }
    const raw = typeof value.toString === 'function' ? value.toString() : String(value);
    // 1990-04-01, 19900401, --0401 (no year) all appear in practice
    let match = /^(\d{4})-?(\d{2})-?(\d{2})/.exec(raw);
    if (match) {
        return `${match[1]}-${match[2]}-${match[3]}`;
    }
    match = /^--(\d{2})-?(\d{2})/.exec(raw);
    return match ? `--${match[1]}-${match[2]}` : null;
}

/**
 * Reads a vCard into the normalized contact shape
 * @param {string|Buffer} content - one vCard
 * @returns {Object}
 */
function vcardToContact(content) {
    const card = parseCard(content);
    const contact = { uid: card.getFirstPropertyValue('uid') || null };

    const n = card.getFirstPropertyValue('n');
    const fn = card.getFirstPropertyValue('fn');
    const nameParts = Array.isArray(n) ? n.map(text) : [];
    contact.name = clean({
        family: nameParts[0],
        given: nameParts[1],
        middle: nameParts[2],
        prefix: nameParts[3],
        suffix: nameParts[4],
        full: fn ? text(fn) : null
    });

    const nickname = card.getFirstPropertyValue('nickname');
    if (nickname) {
        contact.nickname = text(nickname);
    }

    contact.emails = card
        .getAllProperties('email')
        .map(prop => clean({ type: labelOf(prop), address: text(prop.getFirstValue()).replace(/^mailto:/i, ''), pref: isPref(prop) || undefined }));
    contact.phones = card
        .getAllProperties('tel')
        .map(prop => clean({ type: labelOf(prop), number: text(prop.getFirstValue()).replace(/^tel:/i, ''), pref: isPref(prop) || undefined }));
    contact.addresses = card.getAllProperties('adr').map(prop => {
        const parts = [].concat(prop.getFirstValue() || []).map(text);
        return clean({
            type: labelOf(prop),
            poBox: parts[0],
            extended: parts[1],
            street: parts[2],
            locality: parts[3],
            region: parts[4],
            postalCode: parts[5],
            country: parts[6]
        });
    });
    contact.urls = card.getAllProperties('url').map(prop => clean({ type: labelOf(prop), url: text(prop.getFirstValue()) }));

    const org = card.getFirstPropertyValue('org');
    const title = card.getFirstPropertyValue('title');
    const orgParts = [].concat(org || []).map(text);
    const organization = clean({ name: orgParts[0], department: orgParts[1], title: title ? text(title) : null });
    if (Object.keys(organization).length) {
        contact.organization = organization;
    }

    const birthday = readBirthday(card.getFirstPropertyValue('bday'));
    if (birthday) {
        contact.birthday = birthday;
    }
    const note = card.getFirstPropertyValue('note');
    if (note) {
        contact.notes = text(note);
    }
    const categories = card.getFirstProperty('categories');
    if (categories) {
        contact.groups = categories.getValues().map(text).filter(Boolean);
    }
    contact.photo = card.hasProperty('photo');
    return contact;
}

function clean(object) {
    return Object.fromEntries(Object.entries(object).filter(([, value]) => value !== null && value !== undefined && value !== ''));
}

function parseCard(content) {
    let comp;
    try {
        comp = new ical.Component(ical.parse(content.toString()));
    } catch (err) {
        throw statusError(`Invalid vCard data: ${err.message}`, 'InvalidVCard', 400);
    }
    if (comp.name !== 'vcard') {
        throw statusError('The data is not a vCard', 'InvalidVCard', 400);
    }
    return comp;
}

/**
 * Splits a document holding several vCards (an export of a whole address book) into single ones
 * @param {string|Buffer} content
 * @returns {string[]}
 */
function splitVCards(content) {
    const text = content.toString();
    const cards = [];
    // One pass over the markers: a lazy BEGIN...END match rescans the rest of the text from every BEGIN
    // that has no END after it
    let start = -1;
    for (const { 0: marker, index } of text.matchAll(/(?:BEGIN|END):VCARD/gi)) {
        if (marker.length === 'BEGIN:VCARD'.length) {
            start = start < 0 ? index : start;
        } else if (start >= 0) {
            cards.push(text.slice(start, index + marker.length));
            start = -1;
        }
    }
    if (!cards.length) {
        throw statusError('The data holds no vCard', 'InvalidVCard', 400);
    }
    return cards;
}

function typedProperty(name, value, type, pref) {
    const prop = new ical.Property(name);
    prop.setValue(value);
    const types = [type, pref ? 'pref' : null].filter(Boolean);
    if (types.length) {
        prop.setParameter('type', types.length === 1 ? types[0] : types);
    }
    return prop;
}

function fullName(contact) {
    const name = contact.name || {};
    if (name.full) {
        return name.full;
    }
    const joined = [name.prefix, name.given, name.middle, name.family, name.suffix].filter(Boolean).join(' ');
    if (joined) {
        return joined;
    }
    const email = (contact.emails || [])[0];
    return (contact.organization && contact.organization.name) || (email && email.address) || 'Unnamed';
}

// Which vCard properties carry each field of the normalized contact
const FIELD_PROPERTIES = {
    name: ['fn', 'n'],
    nickname: ['nickname'],
    emails: ['email'],
    phones: ['tel'],
    addresses: ['adr'],
    urls: ['url'],
    organization: ['org', 'title'],
    birthday: ['bday'],
    notes: ['note'],
    groups: ['categories']
};

const sameValue = (a, b) => JSON.stringify(a || null) === JSON.stringify(b || null);

// Writes the managed properties of a contact onto a card, replacing what was there. With `stored`
// (the card's current normalized form) a field whose value did not change is left alone, so its
// properties keep what the model does not carry, such as the item1. group that ties a URL to its
// custom label
function applyContact(card, contact, stored) {
    const keep = new Set();
    if (stored) {
        for (const [field, names] of Object.entries(FIELD_PROPERTIES)) {
            if (sameValue(stored[field], contact[field])) {
                names.forEach(name => keep.add(name));
            }
        }
    }
    const write = name => !keep.has(name);

    for (const name of MANAGED) {
        if ((name === 'uid' && card.hasProperty('uid')) || keep.has(name)) {
            continue;
        }
        card.removeAllProperties(name);
    }

    if (!card.hasProperty('uid') && contact.uid) {
        card.updatePropertyWithValue('uid', contact.uid);
    }

    if (write('fn')) {
        card.updatePropertyWithValue('fn', fullName(contact));
        const name = contact.name || {};
        const n = new ical.Property('n');
        n.setValue([name.family || '', name.given || '', name.middle || '', name.prefix || '', name.suffix || '']);
        card.addProperty(n);
    }
    if (write('nickname') && contact.nickname) {
        card.updatePropertyWithValue('nickname', contact.nickname);
    }
    if (write('email')) {
        for (const email of contact.emails || []) {
            card.addProperty(typedProperty('email', email.address, email.type, email.pref));
        }
    }
    if (write('tel')) {
        for (const phone of contact.phones || []) {
            card.addProperty(typedProperty('tel', phone.number, phone.type, phone.pref));
        }
    }
    if (write('adr')) {
        for (const address of contact.addresses || []) {
            const value = [address.poBox, address.extended, address.street, address.locality, address.region, address.postalCode, address.country].map(
                part => part || ''
            );
            card.addProperty(typedProperty('adr', value, address.type));
        }
    }
    if (write('url')) {
        for (const url of contact.urls || []) {
            card.addProperty(typedProperty('url', url.url, url.type));
        }
    }
    const organization = contact.organization || {};
    if (write('org') && (organization.name || organization.department)) {
        const org = new ical.Property('org');
        org.setValue(organization.department ? [organization.name || '', organization.department] : [organization.name]);
        card.addProperty(org);
    }
    if (write('title') && organization.title) {
        card.updatePropertyWithValue('title', organization.title);
    }
    if (write('bday') && contact.birthday) {
        card.updatePropertyWithValue('bday', contact.birthday);
    }
    if (write('note') && contact.notes) {
        card.updatePropertyWithValue('note', contact.notes);
    }
    if (write('categories') && contact.groups && contact.groups.length) {
        const categories = new ical.Property('categories');
        categories.setValues(contact.groups);
        card.addProperty(categories);
    }
    return card;
}

/**
 * A normalized contact as a vCard 3.0 document (what Google and iCloud read)
 * @param {Object} contact
 * @returns {string}
 */
function contactToVCard(contact) {
    const card = new ical.Component('vcard');
    card.updatePropertyWithValue('version', '3.0');
    card.updatePropertyWithValue('prodid', '-//Postal Systems//EmailEngine//EN');
    return applyContact(card, contact).toString();
}

/**
 * A stored vCard with the managed properties replaced by the contact's, everything else kept
 * @param {string} raw - the stored vCard
 * @param {Object} contact - the full normalized contact to write
 * @returns {string}
 */
function patchVCard(raw, contact) {
    return applyContact(parseCard(raw), contact, vcardToContact(raw)).toString();
}

module.exports = { vcardToContact, contactToVCard, patchVCard, splitVCards };
