'use strict';

// EENGINE_EXTRA_CA_CERTS: certificate authorities (or self-signed server certificates) trusted in addition to the system ones, for every TLS connection
// EmailEngine makes - IMAP, SMTP, and HTTPS (webhooks, OAuth2, Gmail API, MS Graph, license validation). For a
// private CA in front of a mail server, a TLS-inspecting proxy, or a test suite whose fixture servers present
// certificates of their own. A PEM bundle, in the variable or in a file through EENGINE_EXTRA_CA_CERTS_FILE.
//
// The runtime's own NODE_EXTRA_CA_CERTS does the same for Node.js only; this is the setting every EmailEngine
// build reads. It is applied with tls.setDefaultCACertificates(), which a worker thread does not inherit from the
// main thread, so the main thread and every worker call applyExtraCa() as they start. A bundle that does not parse
// stops the start, naming the variable, rather than leaving connections that fail one by one.

const tls = require('tls');
const crypto = require('crypto');
const { readEnvValue } = require('./read-env-value');

const PEM_BLOCK = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;

/**
 * The certificates of a PEM bundle, each checked
 * @param {string} pem - One or more PEM encoded certificates
 * @returns {string[]} The PEM blocks
 * @throws {Error} naming the variable, when the bundle holds no certificate or one that does not parse
 */
function parseCaBundle(pem) {
    const blocks = String(pem).match(PEM_BLOCK) || [];
    if (!blocks.length) {
        throw new Error('EENGINE_EXTRA_CA_CERTS holds no PEM certificate (-----BEGIN CERTIFICATE-----)');
    }
    // anything but certificates (a key pasted along, a TRUSTED CERTIFICATE block) would be dropped silently
    const rest = String(pem)
        .replace(PEM_BLOCK, '')
        .split(/\r?\n/)
        .filter(line => line.trim() && !line.trim().startsWith('#'));
    if (rest.length) {
        throw new Error('EENGINE_EXTRA_CA_CERTS holds something other than CERTIFICATE blocks; only PEM certificates (and # comments) are read');
    }
    // a self-signed server certificate is trusted as it is, so CA and leaf certificates are both fine; each is parsed
    // and handed on as the PEM the parser writes back
    return blocks.map((block, i) => {
        try {
            return new crypto.X509Certificate(block).toString();
        } catch (err) {
            throw new Error(`EENGINE_EXTRA_CA_CERTS: certificate ${i + 1} does not parse: ${err.message}`, { cause: err });
        }
    });
}

let applied = false;

/**
 * Adds the certificates of EENGINE_EXTRA_CA_CERTS to the CAs this thread's TLS clients trust. Once per thread
 * @param {Function} [read] - Reads an environment variable, for tests
 * @returns {number} How many certificates were added
 */
function applyExtraCa(read = readEnvValue) {
    if (applied) {
        return 0;
    }
    const pem = (read('EENGINE_EXTRA_CA_CERTS') || '').toString().trim();
    if (!pem) {
        return 0;
    }
    const extra = parseCaBundle(pem);
    tls.setDefaultCACertificates([...tls.getCACertificates('default'), ...extra]);
    applied = true;
    return extra.length;
}

module.exports = { applyExtraCa, parseCaBundle };
