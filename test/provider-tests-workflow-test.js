'use strict';

// The provider tier (test/providers) runs in CI only, so a mistake in how the workflow calls it shows
// as skipped tests, not as a failure. Pinned here: a missing secret is an error in that job, every
// variable the tests ask for is handed to it, its runs do not cancel each other, and no other job gets
// provider credentials. The workflow is read as text, see release-workflow-guardrail-test.js.

const test = require('node:test');
const assert = require('node:assert').strict;
const fs = require('node:fs');
const path = require('node:path');

const { skipUnlessEnv } = require('./integration/helpers');

const ROOT = path.join(__dirname, '..');
const PROVIDER_VARIABLE = /\b(?:GMAIL|OUTLOOK)_[A-Z0-9_]+\b/g;

const workflow = fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'test.yml'), 'utf8');
const [beforeJob, afterStart] = workflow.split(/^ {4}providers:$/m);
const nextJob = afterStart.search(/^ {4}\w+:$/m);
const job = nextJob < 0 ? afterStart : afterStart.slice(0, nextJob);
const otherJobs = beforeJob + (nextJob < 0 ? '' : afterStart.slice(nextJob));

function withEnv(values, fn) {
    const saved = Object.fromEntries(Object.keys(values).map(name => [name, process.env[name]]));
    const apply = env => {
        for (const [name, value] of Object.entries(env)) {
            if (value === undefined) {
                delete process.env[name];
            } else {
                process.env[name] = value;
            }
        }
    };
    apply(values);
    try {
        return fn();
    } finally {
        apply(saved);
    }
}

test('skipUnlessEnv() skips without the credentials, and throws where they are required', () => {
    const missing = { EE_TEST_PRESENT: 'yes', EE_TEST_ABSENT: undefined };
    const check = () => skipUnlessEnv('EE_TEST_PRESENT', 'EE_TEST_ABSENT');

    withEnv({ ...missing, EE_REQUIRE_PROVIDER_CREDENTIALS: undefined }, () => {
        assert.equal(check(), 'provider credentials not set (EE_TEST_ABSENT)');
        assert.equal(skipUnlessEnv('EE_TEST_PRESENT'), false);
    });
    withEnv({ ...missing, EE_REQUIRE_PROVIDER_CREDENTIALS: 'true' }, () => {
        assert.throws(check, /provider credentials not set \(EE_TEST_ABSENT\)/);
        assert.equal(skipUnlessEnv('EE_TEST_PRESENT'), false);
    });
    // what GitHub expands an unknown secret to
    withEnv({ EE_TEST_ABSENT: '', EE_REQUIRE_PROVIDER_CREDENTIALS: 'true' }, () => {
        assert.throws(() => skipUnlessEnv('EE_TEST_ABSENT'), /EE_TEST_ABSENT/);
    });
});

test('the providers job requires the credentials and gets every one the tests use', () => {
    assert.match(job, /^ {18}EE_REQUIRE_PROVIDER_CREDENTIALS: 'true'$/m);
    assert.match(job, /npm run test:providers/);

    const wired = [...job.matchAll(/^ {18}(\w+): \$\{\{ secrets\.\w+ \}\}$/gm)].map(match => match[1]);
    const dir = path.join(ROOT, 'test', 'providers');
    const source = fs
        .readdirSync(dir)
        .map(name => fs.readFileSync(path.join(dir, name), 'utf8').replace(/^\s*\/\/.*$/gm, ''))
        .join('\n');

    // `${prefix}_CLIENT_ID` in the scenario files: the prefix alone is no variable, its uses are
    const named = new Set(source.match(PROVIDER_VARIABLE));
    const unknown = [...named].filter(name => !wired.includes(name) && !wired.some(variable => variable.startsWith(`${name}_`)));
    // timeouts of test-config.js, not credentials
    assert.deepEqual(
        unknown.filter(name => !/_TIMEOUT$/.test(name)),
        []
    );
    assert.ok(wired.length > 40, `${wired.length} secrets`);
});

test('runs of the providers job wait for each other and are not cancelled', () => {
    assert.match(job, /^ {8}concurrency:\n {12}group: provider-mailboxes\n {12}queue: max$/m);
});

test('no other test job gets provider credentials', () => {
    assert.deepEqual(otherJobs.match(/secrets\.\w*(?:GMAIL|OUTLOOK)\w*/g), null);
});
