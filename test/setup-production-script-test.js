'use strict';

// setup-production.sh promises that every file it writes is readable by its owner only.

const test = require('node:test');
const assert = require('node:assert').strict;
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const hasBash = process.platform !== 'win32' && spawnSync('bash', ['-c', 'true']).status === 0;
const mode = file => fs.statSync(file).mode & 0o777;

test('setup-production.sh writes an existing .env owner-only', { skip: !hasBash && 'bash is not available' }, t => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ee-setup-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    fs.writeFileSync(path.join(dir, 'docker-compose.yml'), '');
    const env = path.join(dir, '.env');
    fs.writeFileSync(env, 'EENGINE_SECRET=old\n');
    fs.chmodSync(env, 0o644);

    const script = path.join(ROOT, 'setup-production.sh');
    const result = spawnSync('bash', ['-c', 'docker() { :; }; export -f docker; bash "$0"', script], {
        cwd: dir,
        input: 'yn',
        encoding: 'utf8',
        env: { PATH: process.env.PATH }
    });
    assert.equal(result.status, 0, result.stdout + result.stderr);

    assert.doesNotMatch(fs.readFileSync(env, 'utf8'), /^EENGINE_SECRET=old$/m);
    assert.equal(mode(env), 0o600);
    const backup = fs.readdirSync(dir).find(name => name.startsWith('.env.backup.'));
    assert.equal(mode(path.join(dir, backup)), 0o600);
});
