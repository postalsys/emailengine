'use strict';

const libmime = require('libmime');
const addressparser = require('nodemailer/lib/addressparser');
const { toCamelCase } = require('./utils/to-camel-case');
const { decodeHeaders, capHeaderBlock } = require('./utils/decode-headers');
const { isUnsafeTransformedKey } = require('./utils/unsafe-key');

// The attachment types a complaint is read from: the ARF report itself, and the copy of the
// original message beside it, which some feedback loops send as text/rfc822-headers. Both arrival
// paths gate and download on these lists, and arfDetect() parses every type in them
const FEEDBACK_REPORT_TYPE = 'message/feedback-report';
const ORIGINAL_MESSAGE_TYPES = ['message/rfc822', 'message/rfc822-headers', 'text/rfc822-headers', 'text/rfc822-header'];
const COMPLAINT_ATTACHMENT_TYPES = [FEEDBACK_REPORT_TYPE, ...ORIGINAL_MESSAGE_TYPES];

const ARF_SINGLE = [
    'feedback-type',
    'user-agent',
    'version',
    'original-envelope-id',
    'original-mail-from',
    'abuse-type',
    'arrival-date',
    'received-date',
    'reporting-mta',
    'source-ip',
    'source',
    'subscription-link',
    'incidents'
];

// A feedback report is a handful of short fields and the original headers a few kilobytes. Both
// arrive in attachments bounded only by the message size; decodeHeaders() cuts each block to
// MAX_HEADER_BLOCK_SIZE before it is decoded. No single ARF field is anywhere near this long; a
// longer one is truncated
const MAX_FIELD_LENGTH = 2048;

function capField(value) {
    return value.length > MAX_FIELD_LENGTH ? value.substring(0, MAX_FIELD_LENGTH) : value;
}

// Strips surrounding whitespace and angle brackets. A single linear pass: the regex this replaces,
// /^[\s<]*|[>\s]*$/g, retried the trailing alternative from every position of a long whitespace
// run, which is quadratic.
function stripAngleBrackets(value) {
    let start = 0;
    let end = value.length;
    while (start < end && (value[start] === '<' || /\s/.test(value[start]))) {
        start++;
    }
    while (end > start && (value[end - 1] === '>' || /\s/.test(value[end - 1]))) {
        end--;
    }
    return value.substring(start, end);
}

// Normalizes one field of a feedback report. Returns the [key, value] pair to store, or null for a
// field that is empty or carries an invalid date
function normalizeArfField(key, value) {
    if (!key || !value) {
        return null;
    }

    if (ARF_SINGLE.includes(key)) {
        value = capField(Array.isArray(value) ? value.join(',') : (value || '').toString());
    } else if (!Array.isArray(value)) {
        value = []
            .concat(value || [])
            .map(element => capField((element || '').toString().trim()))
            .filter(element => element);
    } else {
        value = value.map(element => (typeof element === 'string' ? capField(element) : element));
    }

    if (!value || !value.length) {
        return null;
    }

    switch (key) {
        case 'original-mail-from':
            value = stripAngleBrackets(value);
            break;

        case 'arrival-date':
        case 'received-date':
            key = 'arrival-date';
            value = new Date(value);
            if (value.toString() === 'Invalid Date') {
                return null;
            }
            value = value.toISOString();
            break;
    }

    return [key, value];
}

// Most recipients a complaint keeps. A real one names a handful, while the sender decides how many
// parts there are and what they list
const MAX_RECIPIENTS = 1000;

// Adds recipients to the report's list, each address once: before the ones already listed (the
// report's own) or after them (those collected from the original-message copies)
function addRecipients(report, addresses, first) {
    const current = report.arf['original-rcpt-to'] || [];
    const merged = new Set(first ? addresses.concat(current) : current.concat(addresses));
    report.arf['original-rcpt-to'] = Array.from(merged).slice(0, MAX_RECIPIENTS);
}

// The fields of a message/feedback-report attachment. Every field overwrites what an earlier
// attachment stored under the same key, except the recipients, which accumulate whichever order
// the attachments come in: the report's own come first, then the ones collected before it that it
// does not list
function parseFeedbackReport(content, report) {
    const contents = decodeHeaders(content);

    for (const key of Object.keys(contents)) {
        const field = normalizeArfField(key, contents[key]);
        if (!field) {
            continue;
        }
        const [fieldKey, value] = field;
        if (fieldKey === 'original-rcpt-to') {
            addRecipients(report, value, true);
        } else {
            report.arf[fieldKey] = value;
        }
    }
}

// The addresses of an address header, empty ones dropped
const headerAddresses = headerLines =>
    headerLines
        .flatMap(addressparser)
        .map(entry => entry.address)
        .filter(addr => addr);

const addressList = headerLines => {
    const value = headerAddresses(headerLines);
    return value.length ? value : undefined;
};

// How each copied header of the original message is read from its non-empty lines. Returns
// undefined for a header that yields nothing. The first attachment to yield a value keeps it
const HEADER_EXTRACTORS = {
    from: headerLines => {
        const value = addressList(headerLines);
        return value && value.pop();
    },
    to: addressList,
    cc: addressList,
    bcc: addressList,
    subject: headerLines => libmime.decodeWords(headerLines.pop()).trim() || undefined,
    date: headerLines => {
        const value = new Date(headerLines.pop());
        return value.toString() !== 'Invalid Date' ? value.toISOString() : undefined;
    }
};

// The header block of an attachment carrying the original message or its headers
function readOriginalHeaders(content) {
    let contents = capHeaderBlock(content);
    const headerPos = contents.match(/\r?\n\r?\n/);

    if (headerPos) {
        contents = contents.substr(0, headerPos.index);
    }

    return decodeHeaders(contents);
}

// Fills the report from a copy of the original message's headers. Recipients accumulate across
// attachments; every other value is only used when nothing before it set one
function parseOriginalHeaders(headers, report) {
    // Hotmail original recipient X-HmXmrOriginalRecipient
    const addresses = addressparser([].concat(headers['x-hmxmroriginalrecipient'] || []).join(', '))
        .map(addr => addr.address)
        .filter(addr => addr);

    addRecipients(report, addresses, false);

    let messageId = [].concat(headers['message-id'] || []).pop();
    if (messageId && !report.headers['message-id']) {
        report.headers['message-id'] = messageId;
    }

    let sourceIp = [].concat(headers['x-sender-ip'] || []).pop();
    if (sourceIp && !report.arf['source-ip']) {
        report.arf['source-ip'] = sourceIp;
    }

    let originalArrivalTime = [].concat(headers['x-ms-exchange-crosstenant-originalarrivaltime'] || []).pop();
    if (originalArrivalTime && !report.arf['arrival-date']) {
        let originalArrivalTimeDate = new Date(originalArrivalTime);
        if (originalArrivalTimeDate && originalArrivalTimeDate.toString() !== 'Invalid Date') {
            report.arf['arrival-date'] = originalArrivalTimeDate.toISOString();
        }
    }

    for (let [headerKey, extract] of Object.entries(HEADER_EXTRACTORS)) {
        let headerLines = []
            .concat(headers[headerKey] || [])
            .map(val => val && typeof val === 'string' && val.trim())
            .filter(val => val);
        if (!headerLines.length) {
            continue;
        }

        let value = extract(headerLines);
        if (value !== undefined) {
            report.headers[headerKey] = report.headers[headerKey] || value;
        }
    }
}

// The last address of a Return-Path header, undefined when it names none
const lastAddress = header =>
    addressparser([].concat(header || []).join(', '))
        .map(addr => addr.address)
        .filter(addr => addr)
        .pop();

const arfDetect = async messageInfo => {
    const report = {
        arf: {},
        headers: {}
    };

    let returnPath;

    for (let attachment of messageInfo.attachments || []) {
        const contentType = attachment.contentType.toLowerCase();

        if (contentType === FEEDBACK_REPORT_TYPE) {
            // found a feedback report
            parseFeedbackReport(attachment.content, report);
        } else if (ORIGINAL_MESSAGE_TYPES.includes(contentType)) {
            const headers = readOriginalHeaders(attachment.content);
            parseOriginalHeaders(headers, report);
            if (headers['return-path']) {
                returnPath = lastAddress(headers['return-path']);
            }
        }
    }

    let reportDefaults = {
        arf: {},
        headers: {}
    };

    if (!report.source && messageInfo.from && messageInfo.from.address === 'staff@hotmail.com') {
        reportDefaults.arf.source = 'Hotmail';
        reportDefaults.arf['feedback-type'] = reportDefaults.arf['feedback-type'] || 'abuse';
        reportDefaults.arf['abuse-type'] = reportDefaults.arf['abuse-type'] || 'complaint';
        if (returnPath) {
            reportDefaults.arf['original-mail-from'] = returnPath;
        }
    }

    for (let key of Object.keys(reportDefaults)) {
        report[key] = Object.assign(reportDefaults[key], report[key]);
    }

    return report;
};

/**
 * Turns an ARF report into the camelCased shape published in a complaint notification
 *
 * @param {Object} report - Report from arfDetect()
 * @returns {Object} The arf and headers sections with camelCased keys
 */
function camelCaseComplaint(report) {
    let complaint = {};

    for (let subKey of ['arf', 'headers']) {
        for (let key of Object.keys(report[subKey])) {
            // decodeHeaders() dropped the prototype-shaped names at the parse boundary, but
            // toCamelCase() re-creates one out of a name that boundary had no reason to refuse:
            // "_-_proto__" camelCases into "__proto__" (a prototype swap) and "to-string" into
            // "toString" (an own property shadowing the method), hence the transformed-key test
            // covering every Object.prototype member. A feedback report is an attacker-supplied
            // attachment, so the name is theirs to choose.
            let displayKey = toCamelCase(key);
            if (isUnsafeTransformedKey(displayKey)) {
                continue;
            }

            if (!complaint[subKey]) {
                complaint[subKey] = {};
            }
            complaint[subKey][displayKey] = report[subKey][key];
        }
    }

    return complaint;
}

module.exports = { arfDetect, camelCaseComplaint, FEEDBACK_REPORT_TYPE, ORIGINAL_MESSAGE_TYPES, COMPLAINT_ATTACHMENT_TYPES };
