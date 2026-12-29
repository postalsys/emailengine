'use strict';

// The short form of a message listing: what a reader needs to pick a message, and nothing that
// only matters once one is picked (header ids, sizes, the attachment list, the text part ids).
//
// Backend independent on purpose: it trims the listing the worker already built, so IMAP, Gmail
// API and Microsoft Graph accounts give the same shape. The workers of the last two also ask the
// provider for less when `compact` is set, which is why the short form can not name attachments:
// the Gmail API only does so together with the whole message, at three times the quota cost.

// Entry fields carried over as they are
const COMPACT_FIELDS = [
    'id',
    'emailId',
    'threadId',
    'path',
    'date',
    'subject',
    'from',
    'to',
    'cc',
    'flags',
    'unseen',
    'flagged',
    'answered',
    'draft',
    'labels',
    'hasAttachments',
    'preview'
];

// A long recipient list is the largest part of an entry that an AI agent scanning a folder does
// not need; the first few say who it went to
const MAX_AGENT_RECIPIENTS = 5;

/**
 * Whether a listed message has files attached. Images the text shows in place are not counted
 * @param {Object} entry - a message entry as the worker returns it. `hasAttachments` is set when
 *   the worker knows it without the attachment list, null when it asked and got no answer
 * @returns {boolean|undefined} undefined when it is not known
 */
function hasAttachments(entry) {
    if (entry.hasAttachments === null || entry.error) {
        return undefined;
    }
    if (typeof entry.hasAttachments === 'boolean') {
        return entry.hasAttachments;
    }
    return (entry.attachments || []).some(attachment => !attachment.embedded);
}

function flagEntry(entry) {
    const flagged = Object.assign({}, entry, { hasAttachments: hasAttachments(entry) });
    if (flagged.hasAttachments === undefined) {
        delete flagged.hasAttachments;
    }
    return flagged;
}

/**
 * The short form of one listing entry.
 *
 * @param {Object} entry - a message entry as the worker returns it
 * @returns {Object}
 */
function compactMessage(entry) {
    const source = flagEntry(entry);
    const compact = {};
    for (const field of COMPACT_FIELDS) {
        const value = source[field];
        if (value !== undefined && !(Array.isArray(value) && !value.length)) {
            compact[field] = value;
        }
    }
    return compact;
}

function mapMessages(listing, convert) {
    if (!listing || !Array.isArray(listing.messages)) {
        return listing;
    }
    return Object.assign({}, listing, { messages: listing.messages.map(convert) });
}

/**
 * A message listing as the API returns it: with every entry in its short form, or whole, and with
 * `hasAttachments` either way. The paging fields are kept as they are.
 *
 * @param {Object} listing - a message listing ({ total, page, pages, messages, ... })
 * @param {boolean} [compact] - whether the short form was asked for
 * @returns {Object}
 */
function presentListing(listing, compact) {
    return mapMessages(listing, compact ? compactMessage : flagEntry);
}

/**
 * A compact listing as an AI agent gets it: the first recipients only, and no raw flags, which
 * repeat what `unseen`, `flagged` and the rest say
 *
 * @param {Object} listing - a listing from presentListing()
 * @returns {Object}
 */
function agentListing(listing) {
    return mapMessages(listing, message => {
        const entry = Object.assign({}, message);
        delete entry.flags;
        for (const field of ['to', 'cc']) {
            if (entry[field]) {
                entry[field] = entry[field].slice(0, MAX_AGENT_RECIPIENTS);
            }
        }
        return entry;
    });
}

module.exports = { compactMessage, presentListing, agentListing, MAX_AGENT_RECIPIENTS };
