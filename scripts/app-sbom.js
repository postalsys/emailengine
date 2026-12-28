'use strict';

// Reads the document `npm sbom` prints and writes it with EmailEngine's own version in one place
// only, packages[0].versionInfo. npm repeats it in the document name, the SPDX ids and the package
// URL, and the file is generated with a dependency update, before the release that ships it has a
// version: 2.99.0 went out with an SBOM that named itself 2.98.0. release-please sets the one field
// that is left (`extra-files` in release-please-config.json), test/sbom-version-test.js checks it.

const { name, version } = require('../package.json');

const chunks = [];
process.stdin.on('data', chunk => chunks.push(chunk));
process.stdin.on('end', () => {
    const versioned = new RegExp(`${name}[@-]${version.replace(/[.+]/g, '\\$&')}`, 'g');
    const document = JSON.parse(Buffer.concat(chunks).toString().replace(versioned, name));
    process.stdout.write(`${JSON.stringify(document, null, 2)}\n`);
});
