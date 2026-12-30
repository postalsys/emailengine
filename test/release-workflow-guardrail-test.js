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
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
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

    await t.test('a job that takes files from another one checks their digests before it uses them', () => {
        for (const name of names.filter(entry => /download-artifact/.test(jobs[entry]))) {
            const [, afterDownload] = jobs[name].split(/uses: actions\/download-artifact(?![\s\S]*uses: actions\/download-artifact)/);
            const check = afterDownload.search(/digests\.sh check|diff - <\(sort <<<"\$DIGESTS"\)/);
            assert.ok(check > 0, name);
            const use = afterDownload.search(/release\/(?!digests)[\w-]+\.sh|gh release|pwsh/);
            assert.ok(use > check, `${name} uses the files before the check`);
        }
        for (const name of names.filter(entry => /upload-artifact/.test(jobs[entry]))) {
            assert.match(jobs[name], /digests\.sh record/, name);
        }
    });

    await t.test('the hashes job checks the directories it signs from, and not what other jobs of the run left', () => {
        assert.match(jobs.hashes, /digests\.sh check artifacts\/source artifacts\/unsigned-\* artifacts\/signed-\*$/m);
    });

    await t.test('the bundler and everything under it comes from the lockfile', () => {
        const directory = path.join(ROOT, '.github', 'release', 'pkg');
        const { dependencies } = JSON.parse(fs.readFileSync(path.join(directory, 'package.json'), 'utf8'));
        const { packages } = JSON.parse(fs.readFileSync(path.join(directory, 'package-lock.json'), 'utf8'));
        assert.match(dependencies['@yao-pkg/pkg'], /^\d+\.\d+\.\d+$/);
        assert.equal(packages['node_modules/@yao-pkg/pkg'].version, dependencies['@yao-pkg/pkg']);
        for (const [name, entry] of Object.entries(packages).filter(([key]) => key)) {
            assert.match(entry.integrity || '', /^sha512-/, name);
            assert.match(entry.resolved, /^https:\/\/registry\.npmjs\.org\//, name);
        }
        for (const file of ['.github/release/build-binary.sh', '.github/workflows/test.yml', '.github/workflows/binaries.yml']) {
            assert.doesNotMatch(fs.readFileSync(path.join(ROOT, file), 'utf8'), /npm (install|i) (-g|--global)/, file);
        }
    });

    await t.test('the release image is built without a cache other workflows can write', () => {
        assert.doesNotMatch(fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'release.yaml'), 'utf8'), /cache-(from|to):/);
    });

    await t.test('the deploy job checks the host key, and runs npm before the SSH key is there', () => {
        const deploy = fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'deploy.yml'), 'utf8');
        assert.doesNotMatch(deploy, /StrictHostKeyChecking|UserKnownHostsFile/);
        assert.match(deploy, /npm install --omit=dev --ignore-scripts/);
        assert.ok(deploy.lastIndexOf('npm install') < deploy.indexOf('secrets.SSH_KEY'));
    });
});

const hasBash = process.platform !== 'win32' && spawnSync('bash', ['-c', 'true']).status === 0;

test('digests.sh', { skip: !hasBash && 'bash is not available' }, async t => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ee-digests-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    fs.mkdirSync(path.join(dir, 'out', 'nested'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'out', 'app one.tar.gz'), 'a');
    fs.writeFileSync(path.join(dir, 'out', 'nested', 'version.txt'), 'b');
    const outputFile = path.join(dir, 'output');
    const run = (args, env) =>
        spawnSync('bash', [path.join(ROOT, '.github', 'release', 'digests.sh'), ...args], {
            cwd: dir,
            encoding: 'utf8',
            env: { PATH: process.env.PATH, GITHUB_OUTPUT: outputFile, ...env }
        });

    const recorded = run(['record', 'linux-x64', 'out']);
    assert.equal(recorded.status, 0, recorded.stderr);
    const DIGESTS = recorded.stdout;
    assert.equal(fs.readFileSync(outputFile, 'utf8'), `linux-x64<<DIGESTS_END\n${DIGESTS}DIGESTS_END\n`);

    await t.test('the recorded files pass, among others', () => {
        const checked = run(['check', 'out'], { DIGESTS: `\n${'0'.repeat(64)}  other\n${DIGESTS}\n` });
        assert.equal(checked.status, 0, checked.stdout);
    });

    await t.test('a missing list, an empty directory, a changed and an added file do not', () => {
        assert.notEqual(run(['check', 'out']).status, 0);
        fs.mkdirSync(path.join(dir, 'empty'));
        assert.notEqual(run(['check', 'empty'], { DIGESTS }).status, 0);
        fs.writeFileSync(path.join(dir, 'out', 'extra'), 'a');
        const added = run(['check', 'out'], { DIGESTS });
        assert.notEqual(added.status, 0);
        assert.match(added.stdout, /extra/);
        fs.rmSync(path.join(dir, 'out', 'extra'));
        fs.writeFileSync(path.join(dir, 'out', 'app one.tar.gz'), 'changed');
        assert.notEqual(run(['check', 'out'], { DIGESTS }).status, 0);
    });
});
