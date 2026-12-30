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

    // Every layout an install.sh from before v2.84.2 wrote: the lines around the two values stay as they were
    const legacyUnits = {
        'v2.8.0': ['REDIS=redis://127.0.0.1:6379/8', 'PORT=3000'],
        'v2.22.3': ['REDIS=redis://127.0.0.1:6379/8', 'PORT=3000', 'API_PROXY=true', 'INSTALL_SCRIPT=true'],
        'v2.54.3': ['REDIS=redis://:p4ss@127.0.0.1:6379/8', 'PORT=3000', 'SECRET=abc', 'API_PROXY=true', 'WORKERS=8', 'LOG_LEVEL=info', 'INSTALL_SCRIPT=true'],
        'v2.79.8': ['REDIS=redis://:p4ss@127.0.0.1:6379/8', 'PORT=3000', 'SECRET=abc', 'API_PROXY=true', 'API_PROXY_ADDRESSES=127.0.0.1,::1', 'WORKERS=8']
    };
    const moveSecrets = (st, files, dropIn) => {
        const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ee-install-'));
        st.after(() => fs.rmSync(dir, { recursive: true, force: true }));
        const unit = path.join(dir, UNIT);
        const env = path.join(dir, ENV);
        for (const [file, content] of Object.entries(files)) {
            fs.writeFileSync(path.join(dir, file), content);
        }
        if (dropIn) {
            fs.mkdirSync(`${unit}.d`);
            fs.writeFileSync(path.join(`${unit}.d`, 'override.conf'), dropIn);
        }
        const move = () => {
            const result = spawnSync('bash', ['-c', `set -e\n${functionSource('move_secrets_out_of_unit')}\nmove_secrets_out_of_unit`], {
                encoding: 'utf8',
                env: { PATH: process.env.PATH, UNIT_FILE: unit, ENV_FILE: env }
            });
            assert.equal(result.status, 0, result.stderr);
            return result.stdout;
        };
        const read = file => (fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : null);
        return { move, unit: () => read(unit), env: () => read(env), envFile: env, dir };
    };

    for (const [version, values] of Object.entries(legacyUnits)) {
        await t.test(`moves the secrets of a unit file written by ${version}`, st => {
            const lines = values.map(value => `Environment="EENGINE_${value}"`);
            const unitWith = head =>
                `[Unit]\nDescription=EmailEngine\nAfter=redis-server\n\n[Service]\n${head.join('\n')}\n\nWorkingDirectory=/opt\nExecStart=/opt/emailengine\n\n[Install]\nWantedBy=multi-user.target\n`;
            const server = moveSecrets(st, { [UNIT]: unitWith(lines) });
            const isSecret = line => /EENGINE_(REDIS|SECRET)=/.test(line);

            assert.match(server.move(), /Any local user/);
            assert.equal(server.unit(), unitWith([`EnvironmentFile=${server.envFile}`, ...lines.filter(line => !isSecret(line))]));
            assert.equal(
                server.env(),
                values
                    .filter(value => isSecret(`EENGINE_${value}`))
                    .map(value => `EENGINE_${value}\n`)
                    .join('')
            );
            assert.equal(fs.statSync(server.envFile).mode & 0o777, 0o600);
            assert.equal(server.move(), '', 'a second run changes nothing');
        });
    }

    await t.test('the values the service uses win over an environment file it does not read', st => {
        const server = moveSecrets(st, { [UNIT]: LEGACY_UNIT, [ENV]: 'EENGINE_SECRET=left-over\n' });
        server.move();
        assert.match(server.env(), /^EENGINE_SECRET=abc$/m);
        assert.equal(fs.readdirSync(server.dir).filter(name => name.startsWith(`${ENV}.backup.`)).length, 1);
    });

    await t.test('adds to an environment file without a final line break', st => {
        const files = { [UNIT]: '', [ENV]: 'EENGINE_LOG_LEVEL=info' };
        const server = moveSecrets(st, files);
        fs.writeFileSync(path.join(server.dir, UNIT), `[Service]\nEnvironmentFile=${server.envFile}\nEnvironment="EENGINE_SECRET=abc"\n`);
        server.move();
        assert.equal(server.env(), 'EENGINE_LOG_LEVEL=info\nEENGINE_SECRET=abc\n');
        assert.equal(server.unit(), `[Service]\nEnvironmentFile=${server.envFile}\n`);
    });

    await t.test('of a value set twice the last one is moved, as systemd would use it', st => {
        const server = moveSecrets(st, { [UNIT]: '[Service]\nEnvironment="EENGINE_SECRET=first"\nEnvironment=EENGINE_SECRET=second\n' });
        server.move();
        assert.equal(server.env(), 'EENGINE_SECRET=second\n');
    });

    await t.test('changes nothing and warns when a drop-in sets one of the values', st => {
        const server = moveSecrets(st, { [UNIT]: LEGACY_UNIT }, '[Service]\nEnvironment="EENGINE_SECRET=newer"\n');
        assert.match(server.move(), /NB!/);
        assert.equal(server.unit(), LEGACY_UNIT);
        assert.equal(server.env(), null);
    });

    await t.test('leaves a value it can not move safely, and says so', st => {
        const unit = '[Service]\nEnvironment="EENGINE_SECRET=with space" "EENGINE_PORT=3000"\n';
        const server = moveSecrets(st, { [UNIT]: unit });
        assert.match(server.move(), /still holds/);
        assert.equal(server.unit(), unit);
    });

    await t.test('moves the secrets before the service is restarted', () => {
        const call = script.search(/^move_secrets_out_of_unit$/m);
        assert.ok(call > 0 && call < script.indexOf('\nsystemctl daemon-reload\n'));
    });

    // Root must not run a binary that another user owns. The owner is answered by a stand-in, a test
    // can not create files of root
    for (const [owner, expected, executed] of [
        ['998', 'unknown', false],
        ['', 'unknown', false],
        ['0', '2.80.0', true]
    ]) {
        await t.test(`owner "${owner}" of the installed binary: version ${expected}`, st => {
            const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ee-install-'));
            st.after(() => fs.rmSync(dir, { recursive: true, force: true }));
            const marker = path.join(dir, 'executed');
            const source = `set -e
stat () { echo "${owner}"; }
run_binary () { touch "${marker}"; echo "EmailEngine v2.80.0"; }
APP_FILE=run_binary
${functionSource('installed_version')}
installed_version`;
            const result = spawnSync('bash', ['-c', source], { encoding: 'utf8', env: { PATH: process.env.PATH } });
            assert.equal(result.status, 0, result.stderr);
            assert.equal(result.stdout.trim(), expected);
            assert.equal(fs.existsSync(marker), executed);
        });
    }

    // Without an admin password the admin interface is open to everybody who finds the domain
    for (const { title, exists, help = '', password = 's3cret', status = 0, output, commands } of [
        { title: 'a new database gets a password', exists: '0', output: 's3cret', commands: ['help setup', 'password'] },
        {
            title: 'a version with the setup command gets the address as well',
            exists: '0',
            help: '--service-url  Address of the server',
            output: 's3cret',
            commands: ['help setup', 'setup --service-url https://mail.example.com', 'password']
        },
        { title: 'a database that is in use keeps its password', exists: '1', output: '', commands: [] },
        { title: 'no answer from Redis stops the installation', exists: 'Could not connect', output: '', commands: [], status: 1 },
        { title: 'a password that can not be set stops it as well', exists: '0', password: null, output: '', commands: ['help setup', 'password'], status: 1 }
    ]) {
        await t.test(`first start: ${title}`, st => {
            const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ee-install-'));
            st.after(() => fs.rmSync(dir, { recursive: true, force: true }));
            const log = path.join(dir, 'log');
            const app = path.join(dir, 'app');
            fs.writeFileSync(path.join(dir, ENV), 'EENGINE_REDIS=redis://:pw@127.0.0.1:6379/8\nEENGINE_SECRET=abc\n');
            fs.writeFileSync(
                app,
                `#!/bin/bash
echo "$*" >> "${log}"
[ "$EENGINE_SECRET" = abc ] && [ "$PWD" = / ] || exit 9
case "$1" in
    help) echo "${help}" >&2 ;;
    setup) echo "written" ;;
    password) ${password === null ? 'exit 1' : `echo -n "${password}"`} ;;
esac`,
                { mode: 0o755 }
            );
            const source = `set -e
redis-cli () { [ "$REDISCLI_AUTH" = pw ] && echo "${exists}"; }
REDIS_PASSWORD=pw
DOMAIN_NAME=mail.example.com
APP_FILE="${app}"
ENV_FILE="${path.join(dir, ENV)}"
${functionSource('set_up_new_instance')}
PASSWORD=$(set_up_new_instance) || exit 1
echo -n "$PASSWORD"`;
            const result = spawnSync('bash', ['-c', source], { encoding: 'utf8', env: { PATH: process.env.PATH } });
            assert.equal(result.status, status, result.stderr);
            assert.equal(result.stdout, output);
            assert.deepEqual(fs.existsSync(log) ? fs.readFileSync(log, 'utf8').trim().split('\n') : [], commands);
        });
    }

    await t.test('the password is set before anything can start the service', () => {
        const call = script.search(/^ADMIN_PASSWORD=\$\(set_up_new_instance\) \|\| \{.*exit 1; \}$/m);
        assert.ok(call > script.indexOf('> /etc/emailengine.env)'));
        assert.ok(call < script.indexOf('> /etc/systemd/system/emailengine.service'));
        assert.ok(call < script.search(/^systemctl (restart|start|enable) emailengine/m));
    });

    await t.test('the binary is run from the root directory, and by the installer only through the owner check', () => {
        const [installer, upgrader] = script.split('# Create upgrade script');
        assert.doesNotMatch(installer, /^[^#\n]*\/opt\/emailengine -v/m);
        assert.ok(installer.search(/^cd \/$/m) < installer.indexOf('CURRENT_VERSION=$(installed_version)'));
        assert.ok(upgrader.search(/^cd \/$/m) > 0 && upgrader.search(/^cd \/$/m) < upgrader.indexOf('/opt/emailengine -v'));
    });
});
