'use strict';

const MimeNode = require('nodemailer/lib/mime-node');

/**
 * Finds the addresses nodemailer refuses to write into a message.
 *
 * nodemailer 11 leaves such an address out of the headers and the envelope. Its own sendMail()
 * reports that, but EmailEngine composes with MailComposer, where nothing does: a recipient would
 * be missing from a send that succeeded, and a refused From would make Reply-To the sender. Not
 * everything the API schemas accept passes, an invisible character inside an address for one.
 *
 * @param {Object[]|Object} list - Address entries ({ name, address }), or a single one
 * @returns {string[]} The refused addresses. An entry with a name only is not one of them
 */
function refusedAddresses(list) {
    const entries = [].concat(list || []).filter(entry => entry && entry.address);
    if (!entries.length) {
        return [];
    }
    return new MimeNode('text/plain')
        .setHeader(
            'To',
            entries.map(({ address }) => ({ address }))
        )
        .getRefusedAddresses().to;
}

/**
 * @param {string[]} addresses - Addresses that can not be used
 * @throws {Error} 400 EENVELOPE that names the first address, when there is one
 */
function assertNoneRefused(addresses) {
    if (!addresses.length) {
        return;
    }
    // JSON escapes no invisible characters, and those are what the reader has to find
    const shown = JSON.stringify(addresses[0]).replace(/[^\x20-\x7e]/g, chr =>
        /[\p{L}\p{M}\p{N}\p{S}]/u.test(chr) ? chr : `\\u${chr.charCodeAt(0).toString(16).padStart(4, '0')}`
    );
    const err = new Error(`Invalid email address ${shown}`);
    err.code = 'EENVELOPE';
    err.statusCode = 400;
    throw err;
}

module.exports = { refusedAddresses, assertNoneRefused };
