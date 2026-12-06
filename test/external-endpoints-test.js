'use strict';

// The license server and the release feed can be moved with EENGINE_LICENSE_SERVER_URL and
// EENGINE_RELEASE_INFO_URL (lib/external-endpoints.js), which is how the conformance suite points
// them at a fake server. A malformed value is refused, never silently replaced with the default.

const test = require('node:test');
const assert = require('node:assert').strict;

const { licenseServerUrl, releaseInfoUrl, DEFAULT_LICENSE_SERVER_URL, DEFAULT_RELEASE_INFO_URL } = require('../lib/external-endpoints');

const env = values => name => values[name];

test('without the variables the public services are used', () => {
    assert.equal(licenseServerUrl(env({})), DEFAULT_LICENSE_SERVER_URL);
    assert.equal(releaseInfoUrl(env({})), DEFAULT_RELEASE_INFO_URL);
    assert.equal(licenseServerUrl(env({ EENGINE_LICENSE_SERVER_URL: '  ' })), DEFAULT_LICENSE_SERVER_URL);
});

test('the license server is a base URL that paths are appended to', () => {
    assert.equal(licenseServerUrl(env({ EENGINE_LICENSE_SERVER_URL: 'http://127.0.0.1:4100' })), 'http://127.0.0.1:4100');
    assert.equal(licenseServerUrl(env({ EENGINE_LICENSE_SERVER_URL: 'https://license.example/prefix//' })), 'https://license.example/prefix');
    assert.throws(() => licenseServerUrl(env({ EENGINE_LICENSE_SERVER_URL: 'https://license.example/?a=1' })), /base URL/);
    assert.throws(() => licenseServerUrl(env({ EENGINE_LICENSE_SERVER_URL: 'https://license.example/#x' })), /base URL/);
});

test('the release feed is taken as it is', () => {
    assert.equal(releaseInfoUrl(env({ EENGINE_RELEASE_INFO_URL: 'http://127.0.0.1:4100/releases/latest?x=1' })), 'http://127.0.0.1:4100/releases/latest?x=1');
});

test('a malformed value is an error naming the variable', () => {
    assert.throws(() => licenseServerUrl(env({ EENGINE_LICENSE_SERVER_URL: 'not a url' })), /^Error: EENGINE_LICENSE_SERVER_URL is not a URL/);
    assert.throws(() => releaseInfoUrl(env({ EENGINE_RELEASE_INFO_URL: 'file:///etc/passwd' })), /EENGINE_RELEASE_INFO_URL must be an http/);
    // fetch refuses a URL with credentials, so it would fail every request rather than the start
    assert.throws(() => licenseServerUrl(env({ EENGINE_LICENSE_SERVER_URL: 'https://user:pass@license.example' })), /user name or password/);
});
