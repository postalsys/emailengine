'use strict';

// The short form of a message listing: what a reader needs to pick a message, and nothing that
// only matters once one is picked (the full address lists, header ids, sizes, the text part ids).
//
// Backend independent on purpose: it trims the listing the worker already built, so IMAP, Gmail
// API and Microsoft Graph accounts give the same shape. Every field kept is one the full entry
// documents, so the short form is a subset of the documented response, never a second schema.

// Entry fields carried over as they are
const COMPACT_FIELDS = ['id', 'emailId', 'threadId', 'path', 'date', 'subject', 'from', 'unseen', 'flagged', 'answered', 'draft', 'labels', 'preview'];

// A long recipient list is the largest part of an entry that a reader scanning a folder does not
// need; the first few say who it went to
const MAX_COMPACT_RECIPIENTS = 5;

// The attachment fields that identify one; the rest describe its encoding
const COMPACT_ATTACHMENT_FIELDS = ['id', 'filename', 'contentType'];

function pick(source, fields) {
    const result = {};
    for (const field of fields) {
        if (source[field] !== undefined) {
            result[field] = source[field];
        }
    }
    return result;
}

/**
 * The short form of one listing entry.
 *
 * @param {Object} entry - a message entry as the listing returns it
 * @returns {Object}
 */
function compactMessage(entry) {
    const compact = pick(entry, COMPACT_FIELDS);

    if (Array.isArray(entry.to) && entry.to.length) {
        compact.to = entry.to.slice(0, MAX_COMPACT_RECIPIENTS);
    }

    if (Array.isArray(entry.attachments) && entry.attachments.length) {
        compact.attachments = entry.attachments.map(attachment => pick(attachment, COMPACT_ATTACHMENT_FIELDS));
    }

    return compact;
}

/**
 * A listing with every message entry in its short form. The paging fields are kept as they are.
 *
 * @param {Object} listing - a message listing ({ total, page, pages, messages, ... })
 * @returns {Object}
 */
function compactListing(listing) {
    if (!listing || !Array.isArray(listing.messages)) {
        return listing;
    }
    return Object.assign({}, listing, { messages: listing.messages.map(compactMessage) });
}

module.exports = { compactMessage, compactListing, MAX_COMPACT_RECIPIENTS };
