'use strict';

// The SBOM lists every package an installed EmailEngine loads and no development tooling. It is
// generated with a dependency update, before the release that ships it has a version, so it has to
// carry EmailEngine's own version in one field only, the one release-please sets.

const test = require('node:test');
const assert = require('node:assert').strict;
const pathlib = require('node:path');
const { execFileSync } = require('node:child_process');

const packageData = require('../package.json');
const sbom = require('../sbom.json');
const releaseConfig = require('../release-please-config.json');
const lockfile = require('../package-lock.json');
const { runtimePackages } = require('../scripts/runtime-packages');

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
        packages: [{ name, SPDXID: `SPDXRef-Package-${name}-${version}`, versionInfo: version }],
        relationships: []
    };
    const output = JSON.parse(execFileSync(process.execPath, [SCRIPT], { input: JSON.stringify(generated), encoding: 'utf8' }));
    assert.deepEqual(output, {
        name,
        documentNamespace: `http://spdx.org/spdxdocs/${name}-1234`,
        packages: [{ name, SPDXID: `SPDXRef-Package-${name}`, versionInfo: version }],
        relationships: []
    });
});

test('sbom.json lists every runtime package of the lockfile, and nothing else', () => {
    const listed = new Set(sbom.packages.slice(1).map(entry => `${entry.name}@${entry.versionInfo}`));
    const runtime = runtimePackages(lockfile);

    const missing = [...runtime].filter(([id, required]) => required && !listed.has(id)).map(([id]) => id);
    assert.deepEqual(missing, [], 'missing from sbom.json, run "npm run update" to generate it');

    const unexpected = [...listed].filter(id => !runtime.has(id));
    assert.deepEqual(unexpected, [], 'in sbom.json but not a runtime package of package-lock.json');
});

test('scripts/app-sbom.js leaves out development packages, but not a runtime package they use too', () => {
    const entry = (packageName, versionInfo) => ({ name: packageName, SPDXID: `SPDXRef-Package-${packageName}-${versionInfo}`, versionInfo });
    const installed = packageName => entry(packageName, lockfile.packages[`node_modules/${packageName}`].version);
    const root = entry(packageData.name, packageData.version);
    // imapkit is a development dependency that uses smtp-server, which EmailEngine depends on as well
    const [runtime, development] = [installed('smtp-server'), installed('imapkit')];
    const relation = (from, to, relationshipType) => ({ spdxElementId: from.SPDXID, relatedSpdxElement: to.SPDXID, relationshipType });

    const generated = {
        SPDXID: 'SPDXRef-DOCUMENT',
        packages: [root, runtime, development],
        relationships: [
            { spdxElementId: 'SPDXRef-DOCUMENT', relatedSpdxElement: root.SPDXID, relationshipType: 'DESCRIBES' },
            relation(runtime, root, 'DEPENDENCY_OF'),
            relation(development, root, 'DEV_DEPENDENCY_OF'),
            relation(runtime, development, 'DEPENDENCY_OF')
        ]
    };
    const output = JSON.parse(execFileSync(process.execPath, [SCRIPT], { input: JSON.stringify(generated), encoding: 'utf8' }));
    assert.deepEqual(
        output.packages.map(({ name }) => name),
        [packageData.name, 'smtp-server']
    );
    assert.deepEqual(
        output.relationships.map(({ relationshipType }) => relationshipType),
        ['DESCRIBES', 'DEPENDENCY_OF']
    );
});
