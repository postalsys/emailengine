'use strict';

// Guardrail for the workflow that signs the release binaries.
//
// binaries.yml keeps two things apart: the jobs that run code from npm, and the jobs that hold the
// signing credentials. A dependency that turns malicious can then break a build, but it can not take
// the Developer ID certificates or the release GPG key along. Nothing fails when a later edit merges
// the two, so it is checked here. The file is read as text: there is no YAML parser among the
// dependencies, and jobs are plain blocks at one fixed indentation.

const test = require('node:test');
const assert = require('node:assert').strict;
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const workflow = fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'binaries.yml'), 'utf8');

// { name: text } of every job, without the comment lines
function readJobs(text) {
    const code = text
        .slice(text.indexOf('\njobs:\n'))
        .split('\n')
        .filter(line => !/^\s*#/.test(line))
        .join('\n');
    const parts = code.split(/^ {4}(\w+):$/m).slice(1);
    return Object.fromEntries(Array.from({ length: parts.length / 2 }, (_, i) => [parts[i * 2], parts[i * 2 + 1]]));
}

// What a job runs: its own text and the scripts of .github/release it calls
function commandsOf(job) {
    const scripts = [...job.matchAll(/\.github\/release\/[\w-]+\.sh/g)].map(match => fs.readFileSync(path.join(ROOT, match[0]), 'utf8'));
    return [job, ...scripts].join('\n');
}

const jobs = readJobs(workflow);
const names = Object.keys(jobs);
const holdsCredentials = name => /secrets\.|id-token: write|environment:/.test(jobs[name]);
const withCredentials = names.filter(holdsCredentials);

test('release signing workflow', async t => {
    await t.test('the jobs are the expected ones', () => {
        assert.deepEqual(names, ['source', 'build', 'sign_macos', 'sign_windows', 'boot_test', 'hashes', 'upload']);
        assert.deepEqual(withCredentials, ['sign_macos', 'sign_windows', 'hashes']);
    });

    await t.test('a job with a credential runs in the protected environment', () => {
        for (const name of withCredentials) {
            assert.match(jobs[name], /^ {8}environment: release-signing$/m, name);
        }
    });

    await t.test('a job with a credential, or that can write to the repository, runs nothing from npm', () => {
        for (const name of [...withCredentials, 'upload']) {
            assert.doesNotMatch(commandsOf(jobs[name]), /\b(npm|yarn|pnpm) (ci|i|install|run|exec|publish)\b|\bnpx \S|\bpkg --|setup-node/, name);
        }
    });

    await t.test('a job with a credential stays on a GitHub-hosted runner', () => {
        for (const name of withCredentials) {
            assert.match(jobs[name], /^ {8}runs-on: (ubuntu|macos|windows)-[\w.-]+$/m, name);
        }
    });

    await t.test('only the upload job can write to the repository, and nothing is granted by default', () => {
        assert.match(workflow, /^permissions: \{\}$/m);
        assert.deepEqual(
            names.filter(name => /contents: write|packages: write|actions: write/.test(jobs[name])),
            ['upload']
        );
    });

    await t.test('no job restores a cache', () => {
        for (const name of names) {
            assert.doesNotMatch(jobs[name], /actions\/cache|^\s+cache: /m, name);
            if (/setup-node/.test(jobs[name])) {
                assert.match(jobs[name], /package-manager-cache: false/, name);
            }
        }
    });

    await t.test('every action is pinned to a commit', () => {
        for (const match of workflow.matchAll(/uses: (\S+)/g)) {
            assert.match(match[1], /@[0-9a-f]{40}$/, match[1]);
        }
    });
});
