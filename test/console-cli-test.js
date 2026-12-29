'use strict';

// The commands on top of lib/console, run as the operator runs them: `export` to a file and the
// `export -a` it left alone, `import`, `accounts`, `doctor` and `password --disable-2fa`.

const { isolate, flush, dump, changedKeys, seed } = require('./helpers/console-instance');
isolate('cli');

const test = require('node:test');
const assert = require('node:assert').strict;
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const { Account } = require('../lib/account');
const settings = require('../lib/settings');
const { REDIS_PREFIX } = require('../lib/consts');
const { typeKeys, stoppable } = require('../lib/cli/output');
const { consoleCommand } = require('../lib/cli/console');
const { optionNote } = require('../lib/console-ui/command-line');
const texts = require('../lib/console-ui/texts');

const CLI = path.join(__dirname, '..', 'bin', 'emailengine.js');
const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'ee-cli-'));
registerRedisTeardown(redis, async () => {
    await flush(redis);
    fs.rmSync(directory, { recursive: true, force: true });
});

// Started in a directory of its own, which relative paths are resolved from
function run(args, { env, input } = {}) {
    const { status, stdout, stderr } = spawnSync(process.execPath, [CLI, ...args], {
        cwd: directory,
        env: Object.assign({}, process.env, { NODE_ENV: 'test' }, env),
        encoding: 'utf8',
        input: input || '',
        timeout: 30000
    });
    return { status, stdout, stderr };
}

const file = name => path.join(directory, name);
const NEW_SERVER = { EENGINE_SECRET: 'the secret of the new server' };

test.before(async () => {
    await flush(redis);
    await seed();
});

test('a passphrase typed on a terminal can be corrected, finished and cancelled', () => {
    assert.deepEqual(typeKeys('', 'ab'), { typed: 'ab', done: false, cancelled: false });
    assert.deepEqual(typeKeys('ab', '\x7f\x7f\x7fc'), { typed: 'c', done: false, cancelled: false });
    assert.deepEqual(typeKeys('pass', 'word\rrest'), { typed: 'password', done: true, cancelled: false });
    assert.deepEqual(typeKeys('pass', '\x03'), { typed: 'pass', done: true, cancelled: true });
});

test('the console asks for a terminal on every system, Windows included', async t => {
    const platform = Object.getOwnPropertyDescriptor(process, 'platform');
    const isTTY = Object.getOwnPropertyDescriptor(process.stdin, 'isTTY');
    t.after(() => {
        Object.defineProperty(process, 'platform', platform);
        if (isTTY) {
            Object.defineProperty(process.stdin, 'isTTY', isTTY);
        } else {
            delete process.stdin.isTTY;
        }
    });
    Object.defineProperty(process.stdin, 'isTTY', { value: false, configurable: true });
    for (const value of ['linux', 'darwin', 'win32']) {
        Object.defineProperty(process, 'platform', { ...platform, value });
        const write = t.mock.method(process.stderr, 'write', () => true);
        const code = await consoleCommand();
        const written = write.mock.calls.map(call => call.arguments[0]).join('');
        write.mock.restore();
        assert.deepEqual({ value, code, written }, { value, code: 1, written: `${texts.noTerminal}\n` });
    }
});

test('an option is suggested with the variable that would be used instead of it', () => {
    assert.equal(optionNote('--dbs.redis', {}), '');
    assert.equal(optionNote('--dbs.redis', { EENGINE_REDIS: '', EENGINE_SECRET: 'a' }), '', 'an empty one is not used');
    assert.match(optionNote('--dbs.redis', { REDIS_URL: 'redis://a' }), /^REDIS_URL is set here/);
    assert.match(optionNote('--dbs.redis', { REDIS_URL: 'redis://a', EENGINE_REDIS: 'redis://b' }), /^EENGINE_REDIS is set here/);
    assert.match(optionNote('--service.secret', { EENGINE_SECRET: 'a' }), /^EENGINE_SECRET is set here/);
});

test('import refuses to write with a secret that is not the one of the server', () => {
    // Empty in both places: the variable falls back to the configuration
    const importWith = EENGINE_SECRET => run(['import', '--file', 'none.json', `--service.secret=${EENGINE_SECRET}`], { env: { EENGINE_SECRET } });
    const other = importWith('another secret');
    assert.deepEqual([other.status, /not the secret that EmailEngine uses/.test(other.stderr)], [1, true]);
    const none = importWith('');
    assert.deepEqual([none.status, /encrypts its credentials/.test(none.stderr)], [1, true]);
});

test('a file can not send control characters to the terminal through an error', () => {
    const sequence = '\x1b]52;c;ZXZpbA==\x07';
    fs.writeFileSync(
        file('crafted.json'),
        JSON.stringify({ format: 'emailengine-export', version: 1, created: new Date(), counts: {}, records: { [sequence]: [] }, emailengine: sequence })
    );
    const { status, stdout, stderr } = run(['import', '--file', 'crafted.json']);
    assert.equal(status, 1);
    assert.match(stderr, /unknown kind of data: \?\]52/);
    assert.ok(!['\x1b', '\x07'].some(character => (stdout + stderr).includes(character)));
});

test('a signal to stop lets a command clean up', async () => {
    const seen = await stoppable(
        signal =>
            new Promise(resolve => {
                signal.addEventListener('abort', () => resolve('cleaned up'));
                process.emit('SIGTERM');
            })
    );
    assert.equal(seen, 'cleaned up');
    assert.equal(process.listeners('SIGHUP').length, 0);
});

test('export -a prints one account as it always did', async () => {
    const expected = await new Account({ redis, account: 'imap1', secret: process.env.EENGINE_SECRET }).loadAccountData('imap1', false);
    for (const args of [
        ['-a', 'imap1'],
        ['--account', 'imap1']
    ]) {
        const { status, stdout, stderr } = run(['export', ...args]);
        assert.deepEqual([status, stdout, stderr], [0, JSON.stringify(expected), '']);
    }
    const missing = run(['export', '-a', 'nobody']);
    assert.deepEqual([missing.status, missing.stdout], [1, '']);
    assert.match(missing.stderr, /Account record was not found/);
});

test('export --file', async t => {
    await t.test('asks for a passphrase or the choice of readable JSON', () => {
        const { status, stderr } = run(['export', '--file', 'refused.eedata']);
        assert.equal(status, 1);
        assert.match(stderr, /--passphrase or EENGINE_EXPORT_PASSPHRASE/);
        assert.match(stderr, /--plain/);
        assert.equal(fs.existsSync(file('refused.eedata')), false);
        assert.match(run(['export', '--all']).stderr, /--file PATH/);
    });

    await t.test('writes an encrypted file next to where the command was started', () => {
        const { status, stdout, stderr } = run(['export', '--file', 'all.eedata', '--passphrase', '0123']);
        assert.deepEqual([status, stderr], [0, '']);
        assert.match(stdout, /Accounts +5/);
        assert.equal(fs.readFileSync(file('all.eedata')).subarray(0, 4).toString(), 'EE01');
        const again = run(['export', '--file', 'all.eedata', '--passphrase', '0123']);
        assert.equal(again.status, 1);
        assert.match(again.stderr, /already exists/);
        assert.equal(run(['export', '--file', 'all.eedata', '--passphrase', '0123', '--force']).status, 0);
    });

    await t.test('takes the passphrase from the environment or standard input', () => {
        assert.equal(run(['export', '--file', 'env.eedata'], { env: { EENGINE_EXPORT_PASSPHRASE: 'from env' } }).status, 0);
        assert.equal(run(['export', '--file', 'stdin.eedata', '--passphrase', '-'], { input: 'from stdin\n' }).status, 0);
        assert.equal(run(['import', '--file', 'stdin.eedata', '--passphrase', 'from stdin']).status, 0);
        assert.equal(run(['import', '--file', 'env.eedata', '--passphrase', '-'], { input: 'from env\n' }).status, 0);
    });

    await t.test('warns about a readable file, and exports what is asked for', () => {
        const { status, stderr } = run(['export', '--file', 'two.json', '--plain', '-a', 'imap1', '-a', 'tenant:x', '--include', 'accounts,gateways']);
        assert.equal(status, 0);
        assert.match(stderr, /Warning: --plain/);
        const document = JSON.parse(fs.readFileSync(file('two.json'), 'utf8'));
        assert.deepEqual(document.counts, { gateways: 1, accounts: 2 });
    });

    await t.test('exports single records, and warns about what they need', () => {
        const { status, stdout, stderr } = run(['export', '--file', 'some.json', '--plain', '--only', 'accounts:shared1', '--only', 'accounts:tenant:x']);
        assert.equal(status, 0, stderr);
        assert.match(stdout, /Accounts +2/);
        assert.match(stderr, /Warning: accounts:shared1 needs accounts:gmail1 \(g1@example\.com\), which is not in the file/);
        assert.match(stderr, /^ {2}--only accounts:gmail1$/m);
        assert.deepEqual(JSON.parse(fs.readFileSync(file('some.json'), 'utf8')).counts, { accounts: 2 });

        const complete = run(['export', '--file', 'one.json', '--plain', '--only', 'accounts:imap1']);
        assert.equal(complete.status, 0);
        assert.doesNotMatch(complete.stderr, /needs/);
    });

    await t.test('refuses a record that does not exist, and options that contradict each other', () => {
        for (const [args, message] of [
            [['--only', 'accounts:nope'], /"accounts:nope" was not found/],
            [['--only', 'imap1'], /Use KIND:ID/],
            [['--only', 'nonsense:1'], /Unknown kind/],
            [['--only', ''], /--only names single records/],
            [['--only', 'accounts:imap1', '--all'], /can not be combined/],
            [['--only', 'accounts:imap1', '-a', 'imap1'], /can not be combined/]
        ]) {
            const { status, stderr } = run(['export', '--file', 'none.json', '--plain', ...args]);
            assert.equal(status, 1, args.join(' '));
            assert.match(stderr, message);
        }
        assert.equal(fs.existsSync(file('none.json')), false);
    });

    await t.test('fails when a record had to be left out', () => {
        const { status, stderr } = run(['export', '--file', 'wrong.json', '--plain'], { env: { EENGINE_SECRET: 'wrong' } });
        assert.equal(status, 1);
        assert.match(stderr, /The export is not complete/);
    });
});

test('import', async t => {
    await flush(redis);

    await t.test('shows the plan and changes nothing without --yes', async () => {
        const { status, stdout, stderr } = run(['import', '--file', 'all.eedata', '--passphrase', '0123'], { env: NEW_SERVER });
        assert.equal(status, 0);
        assert.match(stdout, /Accounts +5 +5 +0 +0 +0/);
        assert.match(stderr, /Nothing was changed. Run the command again with --yes/);
        assert.deepEqual(await dump(redis), {});
    });

    await t.test('refuses a wrong passphrase, and credentials this server could not encrypt', () => {
        assert.match(run(['import', '--file', 'all.eedata', '--passphrase', '123']).stderr, /The passphrase is wrong/);
        // the test configuration has a secret of its own, which the option clears
        const { status, stderr } = run(['import', '--file', 'all.eedata', '--passphrase', '0123', '--yes', '--service.secret='], {
            env: { EENGINE_SECRET: '' }
        });
        assert.equal(status, 1);
        assert.match(stderr, /no secret set/);
    });

    await t.test('imports with --yes, and lists the accounts as paused', async () => {
        const { status, stdout, stderr } = run(['import', '--file', 'all.eedata', '--passphrase', '0123', '--yes'], { env: NEW_SERVER });
        assert.deepEqual([status, stderr], [0, '']);
        assert.match(stdout, /5 accounts imported as paused/);
        assert.match(stdout, /emailengine accounts start --all/);
        assert.equal(run(['accounts', 'paused']).stdout.trim().split('\n').length, 5);
        assert.equal(JSON.parse(run(['accounts', 'paused', '--json']).stdout).length, 5);
    });

    await t.test('never prints a credential, whatever the format', async () => {
        const stored = JSON.parse(await redis.hget(`${REDIS_PREFIX}iad:imap1`, 'imap'));
        stored.auth.pass = 'changed-here';
        await redis.hset(`${REDIS_PREFIX}iad:imap1`, 'imap', JSON.stringify(stored), 'name', 'Changed');
        for (const args of [[], ['--json']]) {
            const { stdout } = run(['import', '--file', 'all.eedata', '--passphrase', '0123', ...args], { env: NEW_SERVER });
            assert.match(stdout, /imap\.auth\.pass/);
            assert.match(stdout, /Changed/);
            assert.doesNotMatch(stdout, /changed-here|imap-pass/);
        }
    });

    await t.test('replaces what is chosen', async () => {
        await redis.hset(`${REDIS_PREFIX}iad:imap1`, 'name', 'Bad\x1b[2J\nname');
        const plan = run(['import', '--file', 'all.eedata', '--passphrase', '0123'], { env: NEW_SERVER });
        assert.match(plan.stdout, /name: Bad\?\[2J\?name -> Imap One/, 'a name can not write to the terminal on its own');

        const { status, stdout } = run(['import', '--file', 'all.eedata', '--passphrase', '0123', '--yes', '--replace', 'accounts:imap1'], { env: NEW_SERVER });
        assert.equal(status, 0);
        assert.match(stdout, /Accounts +0 +1 +0 +0/);
        assert.equal(await redis.hget(`${REDIS_PREFIX}iad:imap1`, 'name'), 'Imap One');
    });
});

test('accounts', () => {
    assert.match(run(['accounts', 'start', '-a', 'imap1']).stdout, /1 account released/);
    const twice = run(['accounts', 'start', '--account', 'imap1']);
    assert.deepEqual([twice.status, twice.stderr], [1, 'Account "imap1" is not paused\n']);
    assert.match(run(['accounts', 'start', '--all']).stdout, /4 accounts released. The server connects them when it starts/);
    assert.match(run(['accounts', 'paused']).stderr, /No accounts are paused/);
    const paused = run(['accounts', 'pause', '-a', 'imap1', '-a', 'nobody']);
    assert.deepEqual([paused.status, paused.stderr], [1, 'Account "nobody" was not found\n']);
    assert.match(paused.stdout, /1 account paused/);
    for (const args of [['start'], ['pause'], ['nope'], []]) {
        assert.equal(run(['accounts', ...args]).status, 1);
    }
});

test('doctor', async t => {
    const doctor = (...args) => run(['doctor', ...args], { env: NEW_SERVER });

    await t.test('ends with 0 while nothing is an error', async () => {
        await redis.hset(`${REDIS_PREFIX}ial:dead`, 'INBOX', 'x');
        const { status, stdout } = doctor('--check', 'account-leftovers,credentials');
        assert.equal(status, 0);
        assert.match(stdout, /^FIX +account-leftovers +1 key left from deleted accounts$/m);
        assert.match(stdout, /^ok +credentials/m);
        assert.match(stdout, /emailengine doctor --repair account-leftovers/);
    });

    await t.test('ends with 1 on an error, as a table or as JSON', () => {
        assert.equal(run(['doctor', '--check', 'credentials'], { env: { EENGINE_SECRET: 'wrong' } }).status, 1);
        const { status, stdout } = run(['doctor', '--json'], { env: { EENGINE_SECRET: 'wrong' } });
        assert.equal(status, 1);
        const { results } = JSON.parse(stdout);
        assert.equal(results.find(({ id }) => id === 'credentials').status, 'error');
    });

    await t.test('repairs with --yes only', async () => {
        const before = await dump(redis);
        const preview = doctor('--repair', 'account-leftovers');
        assert.deepEqual([preview.status, preview.stdout.includes(`Delete ${REDIS_PREFIX}ial:dead`)], [0, true]);
        assert.match(preview.stderr, /add --yes to apply/);
        assert.deepEqual(changedKeys(before, await dump(redis)), []);
        assert.match(doctor('--repair', 'account-leftovers', '--yes').stdout, /1 change made/);
        assert.deepEqual(changedKeys(before, await dump(redis)), [`${REDIS_PREFIX}ial:dead`]);
        assert.match(doctor('--repair', 'account-leftovers').stdout, /nothing to repair/);
        assert.equal(doctor('--repair', 'credentials').status, 1);
    });
});

test('password --end-sessions keeps the password', async () => {
    await flush(redis);
    await seed();
    const before = await settings.get('authData');
    const refused = run(['password', '--end-sessions', '--password', 'another password']);
    assert.equal(refused.status, 1);
    assert.match(refused.stderr, /ends every session as well/);
    const { status, stdout, stderr } = run(['password', '--end-sessions']);
    assert.deepEqual([status, stdout], [0, '']);
    assert.match(stderr, /Every admin session was ended/);
    const after = await settings.get('authData');
    assert.equal(after.password, before.password);
    assert.ok(after.passwordVersion > before.passwordVersion);
    const both = run(['password', '--end-sessions', '--disable-2fa']);
    assert.match(both.stderr, /Two-factor authentication was disabled[^]*Every admin session was ended/);
});

test('password --disable-2fa keeps the password', async () => {
    await flush(redis);
    await seed();
    const before = await settings.get('authData');
    const refused = run(['password', '--disable-2fa', '--password', 'another password']);
    assert.equal(refused.status, 1);
    assert.equal(await settings.get('totpEnabled'), true);

    const { status, stdout, stderr } = run(['password', '--disable-2fa']);
    assert.deepEqual([status, stdout], [0, '']);
    assert.match(stderr, /Two-factor authentication was disabled, the password is unchanged/);
    assert.deepEqual(await settings.get('authData'), before);
    assert.equal(await settings.get('totpEnabled'), false);

    assert.equal(run(['password', '--password', 'short']).status, 1);
    assert.equal(run(['password', '--password', 'long enough']).stdout, 'long enough');
    assert.notEqual((await settings.get('authData')).password, before.password);
});
