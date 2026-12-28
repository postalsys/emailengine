'use strict';

// Guards the part of install.sh that decides whether a server already has an installation.
//
// The script used to ask systemd whether the service was running. On a server where it was stopped or
// had crashed, a second run was taken for a new installation: it generated a new EENGINE_SECRET over
// the old one, in /etc/emailengine.env and in the credentials file, and every stored credential became
// unreadable. The decision now rests on the files, and these tests run the real functions from the
// script against files in a temporary directory.
//
// bash is what the script is written for, so this file needs it. It is skipped where there is none.

const test = require('node:test');
const assert = require('node:assert').strict;
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const script = fs.readFileSync(path.join(__dirname, '..', 'install.sh'), 'utf8');

const hasBash = process.platform !== 'win32' && spawnSync('bash', ['-c', 'true']).status === 0;

// The source of one top-level function of the script
function functionSource(name) {
    const match = script.match(new RegExp(`^${name} \\(\\) \\{\\n[\\s\\S]*?^\\}`, 'm'));
    assert.ok(match, `install.sh has no function ${name}`);
    return match[0];
}

const UNIT = 'emailengine.service';
const ENV = 'emailengine.env';

const INSTALLER_UNIT = '[Service]\nEnvironmentFile=/etc/emailengine.env\nExecStart=/opt/emailengine\n';
const LEGACY_UNIT = '[Service]\nEnvironment="EENGINE_REDIS=redis://:0ld@127.0.0.1:6379/8"\nEnvironment="EENGINE_SECRET=abc"\nExecStart=/opt/emailengine\n';

function run(t, name, files) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ee-install-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    for (const [file, content] of Object.entries(files)) {
        fs.writeFileSync(path.join(dir, file), content);
    }
    const result = spawnSync('bash', ['-c', `set -e\n${functionSource(name)}\n${name}`], {
        encoding: 'utf8',
        env: { PATH: process.env.PATH, UNIT_FILE: path.join(dir, UNIT), ENV_FILE: path.join(dir, ENV) }
    });
    assert.equal(result.status, 0, result.stderr);
    return result.stdout.trim();
}

test('install.sh', { skip: !hasBash && 'bash is not available' }, async t => {
    const states = [
        ['a clean server', {}, 'none'],
        ['the unit file of the script', { [UNIT]: INSTALLER_UNIT }, 'existing'],
        ['a unit file from before v2.84.2', { [UNIT]: LEGACY_UNIT }, 'existing'],
        ['secrets without a unit file', { [ENV]: 'EENGINE_SECRET=abc\n' }, 'existing'],
        ['a unit file for another binary', { [UNIT]: '[Service]\nExecStart=/usr/local/bin/emailengine\n' }, 'foreign'],
        [
            'a unit file for a source installation',
            { [UNIT]: '[Service]\nWorkingDirectory=/opt/emailengine\nExecStart=/usr/bin/node app/server.js\n' },
            'foreign'
        ]
    ];

    for (const [title, files, expected] of states) {
        await t.test(`takes ${title} for "${expected}"`, st => {
            assert.equal(run(st, 'detect_installation', files), expected);
        });
    }

    await t.test('reads the Redis password from the environment file', st => {
        const files = { [UNIT]: INSTALLER_UNIT, [ENV]: 'EENGINE_REDIS=redis://:n3w@127.0.0.1:6379/8\nEENGINE_SECRET=abc\n' };
        assert.equal(run(st, 'read_redis_password', files), 'n3w');
    });

    await t.test('reads the Redis password from an old unit file', st => {
        assert.equal(run(st, 'read_redis_password', { [UNIT]: LEGACY_UNIT }), '0ld');
    });

    await t.test('does not decide by the state of the service', () => {
        const decision = script.slice(script.indexOf('# Check for existing installation'), script.indexOf('IS_UPGRADE=true'));
        assert.match(decision, /^INSTALLATION=\$\(detect_installation\)$/m);
        assert.match(decision, /^if \[ "\$INSTALLATION" = "existing" \]; then$/m);
    });

    await t.test('generates a secret only for a new installation', () => {
        const generated = [...script.matchAll(/^(\s*)EENGINE_SECRET=\$\(openssl/gm)];
        assert.equal(generated.length, 1);
        const before = script.slice(0, generated[0].index);
        assert.ok(
            before.lastIndexOf('\nif [ "$IS_UPGRADE" = false ]; then') > before.lastIndexOf('\nfi'),
            'the secret must be generated inside the block for new installations'
        );
    });

    // The binary unpacks files into ~/.cache of the user it runs as. With the binary as the home
    // directory, which is what the script used to set, v2.87.0 and newer exited at startup with
    // ENOTDIR on every server the script had set up.
    await t.test('gives the service user a home directory that is not the binary', () => {
        assert.match(script, /^SERVICE_HOME=\/var\/lib\/emailengine$/m);
        assert.match(script, /useradd [^\n]*-d "\$SERVICE_HOME"/);
        assert.match(script, /usermod -d "\$SERVICE_HOME" emailengine/);
        assert.doesNotMatch(script, /(useradd|usermod)[^\n]*-d \/opt\/emailengine/);
    });
});
