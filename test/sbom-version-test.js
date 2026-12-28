'use strict';

// The SBOM is generated with a dependency update, before the release that ships it has a version, so
// it has to carry EmailEngine's own version in one field only, the one release-please sets.

const test = require('node:test');
const assert = require('node:assert').strict;
const pathlib = require('node:path');
const { execFileSync } = require('node:child_process');

const packageData = require('../package.json');
const sbom = require('../sbom.json');
const releaseConfig = require('../release-please-config.json');

const SCRIPT = pathlib.join(__dirname, '..', 'scripts', 'app-sbom.js');

test('sbom.json names the version being released, in the field release-please updates', () => {
    assert.equal(sbom.packages[0].name, packageData.name);
    assert.equal(sbom.packages[0].versionInfo, packageData.version);
    assert.equal(sbom.name, packageData.name, 'no second copy of the version, which nothing would update');
    const entry = releaseConfig.packages['.']['extra-files'].find(file => file.path === 'sbom.json');
    assert.deepEqual(entry, { type: 'json', path: 'sbom.json', jsonpath: '$.packages[0].versionInfo' });
});

test('scripts/app-sbom.js leaves the version only there', () => {
    const { name, version } = packageData;
    const generated = {
        name: `${name}@${version}`,
        documentNamespace: `http://spdx.org/spdxdocs/${name}-${version}-1234`,
        packages: [{ name, SPDXID: `SPDXRef-Package-${name}-${version}`, versionInfo: version }]
    };
    const output = JSON.parse(execFileSync(process.execPath, [SCRIPT], { input: JSON.stringify(generated), encoding: 'utf8' }));
    assert.deepEqual(output, {
        name,
        documentNamespace: `http://spdx.org/spdxdocs/${name}-1234`,
        packages: [{ name, SPDXID: `SPDXRef-Package-${name}`, versionInfo: version }]
    });
});
