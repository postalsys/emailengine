'use strict';

// Timers a test suite shortens through the environment (lib/duration-overrides.js): production
// values without the variables, durations with them, and an error naming the variable for a
// malformed value or one below the floor.

const test = require('node:test');
const assert = require('node:assert').strict;
const fs = require('fs');
const pathlib = require('path');

const { duration, changeEventRetryDelays, validateDurations, DURATIONS, DURATION_ENV_NAMES } = require('../lib/duration-overrides');
const { parseDuration } = require('../lib/utils/duration');

const env = values => name => values[name];

test('without the variables every timer keeps its production value', () => {
    assert.equal(duration('imapFullSyncDelay', env({})), 30 * 60 * 1000);
    assert.equal(duration('licenseCheckInterval', env({})), 24 * 3600 * 1000);
    assert.deepEqual(
        changeEventRetryDelays(env({})),
        [1, 4, 16, 60, 60, 60].map(minutes => minutes * 60 * 1000)
    );
    validateDurations(env({}));
});

test('a variable takes a duration or milliseconds', () => {
    assert.equal(duration('submitPenalty', env({ EENGINE_SUBMIT_PENALTY: '5s' })), 5000);
    assert.equal(duration('submitPenalty', env({ EENGINE_SUBMIT_PENALTY: ' 2500 ' })), 2500);
    assert.equal(duration('formTtl', env({ EENGINE_FORM_TTL: '2m' })), 120000);
    assert.deepEqual(changeEventRetryDelays(env({ EENGINE_CHANGE_EVENT_RETRY_DELAYS: '1s, 2s,3000' })), [1000, 2000, 3000]);
});

test('a malformed value or one below the floor is an error naming the variable', () => {
    assert.throws(
        () => duration('smtpSendDeadline', env({ EENGINE_SMTP_SEND_DEADLINE: 'soon' })),
        /^Error: EENGINE_SMTP_SEND_DEADLINE is not a duration: "soon"/
    );
    assert.throws(() => duration('submitPenalty', env({ EENGINE_SUBMIT_PENALTY: '10ms' })), /EENGINE_SUBMIT_PENALTY is 10 ms, below its floor of 1000 ms/);
    assert.throws(() => duration('exportLockDuration', env({ EENGINE_EXPORT_LOCK_DURATION: '2s' })), /below its floor of 5000 ms/);
    assert.throws(() => changeEventRetryDelays(env({ EENGINE_CHANGE_EVENT_RETRY_DELAYS: '1s,,2s' })), /EENGINE_CHANGE_EVENT_RETRY_DELAYS is not a duration/);
    assert.throws(() => validateDurations(env({ EENGINE_FORM_TTL: 'x' })), /EENGINE_FORM_TTL/);
    assert.throws(() => duration('nothing', env({})), /Unknown duration nothing/);
    // only shorter: several feed setTimeout, which overflows past 24.8 days, or depend on each other
    assert.throws(() => duration('licenseCheckInterval', env({ EENGINE_LICENSE_CHECK_INTERVAL: '2d' })), /above the production value of 86400000 ms/);
    assert.throws(() => changeEventRetryDelays(env({ EENGINE_CHANGE_EVENT_RETRY_DELAYS: '1s,2h' })), /above the production value/);
    assert.equal(duration('licenseCheckInterval', env({ EENGINE_LICENSE_CHECK_INTERVAL: '1d' })), 24 * 3600 * 1000);
});

test('every timer has a production value at or above its floor', () => {
    for (const [name, entry] of Object.entries(DURATIONS)) {
        assert.ok(entry.value >= entry.min, name);
        assert.match(entry.env, /^EENGINE_[A-Z_]+$/, name);
    }
});

test('every variable is documented in ENVIRONMENT.md with its default', () => {
    const doc = fs.readFileSync(pathlib.join(__dirname, '..', 'ENVIRONMENT.md'), 'utf-8');
    for (const name of DURATION_ENV_NAMES) {
        const row = doc.split('\n').find(line => line.startsWith(`| \`${name}\``));
        assert.ok(row, `${name} has a row`);
        const documented = (/^\|\s*`[A-Z_]+`\s*\|\s*`([^`]+)`/.exec(row) || [])[1];
        assert.ok(documented, `${name} documents its default`);
        const expected =
            name === 'EENGINE_CHANGE_EVENT_RETRY_DELAYS'
                ? changeEventRetryDelays(env({}))
                : [
                      duration(
                          Object.keys(DURATIONS).find(key => DURATIONS[key].env === name),
                          env({})
                      )
                  ];
        assert.deepEqual(
            documented.split(',').map(part => parseDuration(part)),
            expected,
            `${name} default`
        );
    }
});
