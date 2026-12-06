'use strict';

// The two services every instance calls on its own: the Postal Systems license server (license
// validation with its feature beacon, trial activation) and the GitHub release feed (the update
// check). Both can be moved with an environment variable, which is how a test suite points them at
// a fake server that records the requests instead of reaching the internet.
//
// Environment only, never a setting or an API field: a narrowed credential that could move the
// license server would receive the license validation body, and a test-only knob has no business
// in the admin UI. A malformed value is an error, not a fallback to the default, the rule
// EENGINE_GCP_METADATA_HOST follows too.

const { readEnvValue } = require('./read-env-value');

const DEFAULT_LICENSE_SERVER_URL = 'https://postalsys.com';
const DEFAULT_RELEASE_INFO_URL = 'https://api.github.com/repos/postalsys/emailengine/releases/latest';

/**
 * An http(s) URL from the environment, or the default when the variable is not set
 * @param {string} name - Environment variable
 * @param {string} fallback - The URL without the variable
 * @param {Object} [options]
 * @param {boolean} [options.base] - A base URL: the trailing slashes are dropped, and a query or
 *     fragment is refused because paths are appended to it
 * @param {Function} [options.read] - Reads the variable, for tests
 * @returns {string}
 * @throws {Error} naming the variable, when the value is not an http(s) URL
 */
function endpointFromEnv(name, fallback, { base = false, read = readEnvValue } = {}) {
    const raw = (read(name) || '').toString().trim();
    if (!raw) {
        return fallback;
    }
    let url;
    try {
        url = new URL(raw);
    } catch (err) {
        throw new Error(`${name} is not a URL: ${raw}`, { cause: err });
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
        throw new Error(`${name} must be an http:// or https:// URL, not ${url.protocol}`);
    }
    if (url.username || url.password) {
        // fetch refuses a URL with credentials, so the value would fail every request instead
        throw new Error(`${name} can not carry a user name or password`);
    }
    if (base && (url.search || url.hash)) {
        throw new Error(`${name} is a base URL, paths are appended to it: leave out the query and the fragment`);
    }
    return base ? url.href.replace(/\/+$/, '') : url.href;
}

/**
 * The license server, as a base URL without a trailing slash (EENGINE_LICENSE_SERVER_URL)
 * @param {Function} [read] - Reads the variable, for tests
 * @returns {string}
 */
const licenseServerUrl = read => endpointFromEnv('EENGINE_LICENSE_SERVER_URL', DEFAULT_LICENSE_SERVER_URL, { base: true, read });

/**
 * The URL of the latest release's description, for the update check (EENGINE_RELEASE_INFO_URL)
 * @param {Function} [read] - Reads the variable, for tests
 * @returns {string}
 */
const releaseInfoUrl = read => endpointFromEnv('EENGINE_RELEASE_INFO_URL', DEFAULT_RELEASE_INFO_URL, { read });

module.exports = { licenseServerUrl, releaseInfoUrl, endpointFromEnv, DEFAULT_LICENSE_SERVER_URL, DEFAULT_RELEASE_INFO_URL };
