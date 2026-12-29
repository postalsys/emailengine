'use strict';

// Reads the document `npm sbom` prints for the whole tree and writes the one EmailEngine ships.
//
// Development packages are left out here, by the flags in package-lock.json, because `npm sbom
// --omit dev` also leaves out every runtime package that a development package happens to use:
// nodemailer, smtp-server and 13 others were missing from the SBOM of 2.99.1.
//
// EmailEngine's own version is kept in one place only, packages[0].versionInfo. npm repeats it in the
// document name, the SPDX ids and the package URL, and the file is generated with a dependency
// update, before the release that ships it has a version: 2.99.0 went out with an SBOM that named
// itself 2.98.0. release-please sets the one field that is left (`extra-files` in
// release-please-config.json), test/sbom-test.js checks it.

const { name, version } = require('../package.json');
const { runtimePackages } = require('./runtime-packages');

const chunks = [];
process.stdin.on('data', chunk => chunks.push(chunk));
process.stdin.on('end', () => {
    const versioned = new RegExp(`${name}[@-]${version.replace(/[.+]/g, '\\$&')}`, 'g');
    const document = JSON.parse(Buffer.concat(chunks).toString().replace(versioned, name));

    const runtime = runtimePackages(require('../package-lock.json'));
    document.packages = document.packages.filter((entry, i) => i === 0 || runtime.has(`${entry.name}@${entry.versionInfo}`));

    const ids = new Set([document.SPDXID, ...document.packages.map(entry => entry.SPDXID)]);
    document.relationships = document.relationships.filter(entry => ids.has(entry.spdxElementId) && ids.has(entry.relatedSpdxElement));

    process.stdout.write(`${JSON.stringify(document, null, 2)}\n`);
});
