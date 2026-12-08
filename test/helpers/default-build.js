'use strict';

// Helper (not named *-test.js): the published surfaces as an instance with the default
// configuration serves them. The OpenAPI document, the conformance surface and the route tables
// describe what operators actually get - the README, emailengine.dev, Postman and the conformance
// suite read the first two - so a registration switch set in the environment the tests run in
// (EENGINE_CALENDAR_CONTACTS_ENABLED, EENGINE_MCP_ENABLED) must not leak into them. Switches are
// read once when the modules load, so the build runs in a child process without them
// (default-build-probe.js).

const { execFile } = require('node:child_process');
const path = require('node:path');

// The child is a plain script, not a test file: NODE_TEST_CONTEXT, which the runner sets for the
// files it runs, would make it report to a runner that is not listening and never end
function childEnv() {
    const env = Object.assign({}, process.env, { NODE_ENV: 'test' });
    for (const key of ['NODE_TEST_CONTEXT', 'EENGINE_CALENDAR_CONTACTS_ENABLED', 'EENGINE_MCP_ENABLED']) {
        delete env[key];
    }
    return env;
}

/**
 * @param {string} which - 'openapi', 'conformance', 'apiRoutes' or 'coreRoutes'
 * @returns {Promise<Object>}
 */
function buildDefault(which) {
    return new Promise((resolve, reject) => {
        execFile(
            process.execPath,
            [path.join(__dirname, 'default-build-probe.js'), which],
            {
                env: childEnv(),
                maxBuffer: 128 * 1024 * 1024,
                timeout: 120000
            },
            (err, stdout, stderr) => {
                if (err) {
                    return reject(new Error(`${err.message}\n${stderr}`));
                }
                try {
                    resolve(JSON.parse(stdout));
                } catch (parseErr) {
                    reject(parseErr);
                }
            }
        );
    });
}

module.exports = { buildDefault };
