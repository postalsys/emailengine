'use strict';

// Loads `.env` from the working directory into process.env with Node's own parser
// (process.loadEnvFile, Node 21.7+), which replaced the dotenv package. Variables that are
// already set are never overwritten, the same as dotenv did.
//
// Dependency-free on purpose: server.js loads it before it checks the Node.js version, so it has
// to load on any release. On a release without process.loadEnvFile it does nothing, and the
// version check that follows tells the operator to upgrade.

const fs = require('fs');
const pathlib = require('path');
const { parseEnv } = require('util');

/**
 * Loads an env file, if there is one.
 *
 * A missing file is the normal case and is silent. A file that exists but cannot be read is
 * reported on stderr and otherwise ignored, as dotenv ignored it: the instance then starts with
 * the environment it was given rather than not at all.
 *
 * @param {string} [path='.env'] Resolved against the working directory
 * @returns {boolean} Whether a file was loaded
 */
function loadEnvFile(path = '.env') {
    if (typeof process.loadEnvFile !== 'function') {
        return false;
    }
    try {
        process.loadEnvFile(path);
        return true;
    } catch (err) {
        if (err.code !== 'ENOENT') {
            process.stderr.write(`Could not load ${path}: ${err.message}\n`);
        }
        return false;
    }
}

// The variables an EmailEngine configuration is made of. A `.env` of another application says nothing
const OWN_VARIABLE = /^((EENGINE|OIDC|OKTA)_|REDIS_URL$)/;

/**
 * The EmailEngine variables an env file sets and the process does not have
 *
 * @param {string} path - The env file
 * @returns {string[]} Variable names, none for a file that is missing or can not be read
 */
function unsetVariables(path) {
    try {
        return Object.keys(parseEnv(fs.readFileSync(path, 'utf8'))).filter(name => OWN_VARIABLE.test(name) && !(name in process.env));
    } catch {
        return [];
    }
}

/**
 * Makes the application directory the working directory, and says so when that leaves a `.env` file
 * behind: before 2.84.2 the file of the directory EmailEngine was started from was loaded, so an
 * install that still keeps it there starts without its EENGINE_SECRET and on the default Redis.
 * A `.env` in the application directory, or the variables set another way (`node --env-file`, a
 * service manager), mean the file is not missed. Written to stderr, because the logger reads its
 * own settings from the environment
 *
 * @param {string} appDir - The application directory
 */
function enterAppDirectory(appDir) {
    let startDir;
    try {
        startDir = process.cwd();
        process.chdir(appDir);
    } catch {
        // may fail in a packaged binary or a containerized environment, the start directory stays
        return;
    }

    if (process.env.EE_ENV_LOADED || process.cwd() === startDir || fs.existsSync('.env')) {
        return;
    }

    const file = pathlib.join(startDir, '.env');
    const names = unsetVariables(file);
    if (names.length) {
        process.stderr.write(
            `WARNING: ${file} is not loaded, so these variables are not set: ${names.join(', ')}. EmailEngine reads .env from its own directory, ` +
                `${process.cwd()}. Move the file there, or start EmailEngine with node --env-file=${file}\n`
        );
    }
}

/**
 * Loads `.env` once per process, however many modules ask. A worker thread starts with a copy of
 * the main thread's process.env, marker included, so it does not load the file again; the tests set
 * the marker themselves to keep a developer's own .env out of a child process.
 */
function loadEnvOnce() {
    if (!process.env.EE_ENV_LOADED) {
        loadEnvFile();
        process.env.EE_ENV_LOADED = 'true';
    }
}

module.exports = { loadEnvFile, loadEnvOnce, enterAppDirectory };
