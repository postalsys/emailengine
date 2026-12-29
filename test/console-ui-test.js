'use strict';

// Drives the terminal console (lib/console-ui) as a user does: keys go in, the screen comes out as
// text. The tools behind it and the database are the real ones.

const { isolate, seed, flush } = require('./helpers/console-instance');
isolate('console-ui', 'the first secret');

const { test, before, after } = require('node:test');
const assert = require('node:assert').strict;
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { startApp, TestTerminal } = require('textdesk/testing');

require('../lib/logger').level = 'silent';

const tools = require('../lib/console');
const { Console } = require('../lib/console-ui/console');
const texts = require('../lib/console-ui/texts');
const { flattenValue } = require('../lib/console-ui/format');
const settings = require('../lib/settings');
const tokens = require('../lib/tokens');
const pbkdf2 = require('../lib/pbkdf2-phc');
const { writeInstanceRecord } = require('../lib/instance-record');
const { REDIS_PREFIX } = require('../lib/consts');
const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');

registerRedisTeardown(redis, () => flush(redis));

let context;
let instance;
let folder;

const wait = ms => new Promise(resolve => setTimeout(resolve, ms));

/** Waits until a text is on the screen, because the tools take their time */
async function shown(driver, text) {
    for (let i = 0; i < 300; i++) {
        if (driver.shows(text)) {
            return;
        }
        await wait(20);
    }
    assert.fail(`Not on the screen: ${text}\n${driver.screen()}`);
}

async function gone(driver, text) {
    for (let i = 0; i < 300 && driver.shows(text); i++) {
        await wait(20);
    }
    assert.ok(!driver.shows(text), `Still on the screen: ${text}`);
}

const LOCAL = tools.describeConnection({ port: 6379, db: 8 });

async function open(size = [130, 40], options = {}) {
    const driver = await startApp(new Console({ tools, context: { ...context }, connection: LOCAL, terminal: new TestTerminal(...size), ...options }));
    await shown(driver, 'What it does');
    return driver;
}

/** Runs an action by its name, from the list or, for the rare ones, as the menu does */
async function task(driver, name) {
    const { actions } = driver.app;
    actions.value = name;
    if (actions.value === name) {
        actions.focus();
        await driver.press('Enter');
    } else {
        driver.app.execute(name);
        await driver.settle();
    }
}

/** Types the word a dangerous action asks for, and goes on */
async function confirm(driver, word) {
    await shown(driver, `Type ${word} to continue`);
    await driver.type(word);
    await driver.press('Tab', 'Enter');
}

// The question itself is wrapped, so the label of its first button stands for it
const EXPORT_QUESTION = 'Everything...';

const field = (driver, name) => driver.app.desktop.modal.field(name);

before(async () => {
    const setup = await tools.getContext();
    await flush(setup.redis);
    instance = await seed();
    context = setup;
    folder = await fs.mkdtemp(path.join(os.tmpdir(), 'ee-console-'));
});

after(async () => {
    await fs.rm(folder, { recursive: true, force: true });
});

test('Console', async t => {
    await t.test('explains every action at every size, and never shows a secret', async () => {
        const driver = await open([217, 48]);
        for (const [name, { label }] of Object.entries(texts.actions).filter(([, words]) => words && words.label)) {
            driver.app.actions.value = name;
            await driver.settle();
            assert.equal(driver.app.page.title, label);
            assert.ok(driver.app.page.content.length >= 2, name);
        }
        for (const text of [
            'Sign-in',
            'Encryption',
            'Move to another server',
            'Database',
            'This server',
            'password, two-factor',
            'the secret opens the credentials'
        ]) {
            assert.ok(driver.shows(text), text);
        }
        driver.app.actions.value = 'password';
        for (const size of [
            [40, 15],
            [62, 20],
            [80, 25],
            [120, 34],
            [300, 80]
        ]) {
            await driver.resize(...size);
            assert.ok(driver.shows('Reset admin password') && driver.shows('What it does'), size.join(' x '));
        }
        assert.doesNotMatch(driver.terminal.output, /imap-pass|the first secret/);
        await driver.press('F1');
        await shown(driver, 'emailengine console');
        await driver.press('Esc', 'Alt+X');
        await driver.done;
    });

    await t.test('advises by whether EmailEngine is running', async () => {
        const state = running => ({ tools: { ...tools, getStatus: async opts => ({ ...(await tools.getStatus(opts)), running }) } });
        for (const [running, badge, advice, tone] of [
            [true, '● running', 'Stop it first', 'problem'],
            [false, '■ stopped', 'which is right for this', 'good'],
            [null, LOCAL.address, 'does not tell whether', 'strong']
        ]) {
            const driver = await open(undefined, state(running));
            driver.app.actions.value = 'secret';
            await driver.settle();
            assert.ok(driver.shows(badge) && driver.shows(advice), advice);
            assert.equal(driver.app.page.content.find(({ text }) => text.includes(advice)).tone, tone);
            await driver.stop();
        }
    });

    await t.test('says so when Redis does not answer, starts nothing meanwhile, and goes on when it is back', async () => {
        let answer = true;
        const hanging = { ...tools, getStatus: opts => (answer ? tools.getStatus(opts) : new Promise(() => {})) };
        const driver = await open(undefined, { tools: hanging });
        answer = false;
        driver.app.refresh();
        driver.app.lastAnswer -= 60000;
        await shown(driver, 'Redis does not answer');
        assert.match(driver.screen(), /no answer for 6\d s/);
        await driver.press('Enter');
        assert.equal(driver.app.desktop.windows.length, 0, 'no action starts');
        assert.ok(driver.shows('emailengine console --dbs.redis="redis://..."'));
        assert.ok(!driver.shows('is used instead of'), 'no variable is in the way');
        answer = true;
        driver.app.reading = null;
        await driver.app.refresh();
        assert.ok(!driver.shows('Redis does not answer') && driver.shows('What it does'));
        await driver.stop();
    });

    await t.test('does not send commands to a client that has lost its connection', async () => {
        const driver = await open();
        driver.app.context.redis = { status: 'reconnecting' };
        await driver.app.refresh();
        await shown(driver, 'Redis does not answer');
        await driver.stop();
    });

    await t.test('every task has a function, a label and a place in the menu', async () => {
        const driver = await open();
        const inMenu = JSON.stringify(driver.app.menu.menu.items, (key, value) => (typeof value === 'function' ? undefined : value));
        for (const name of Object.keys(texts.tasks)) {
            assert.equal(typeof driver.app.commands[name], 'function', name);
            assert.equal(typeof require('../lib/console-ui/tasks')[name], 'function', name);
            assert.ok(inMenu.includes(`"command":"${name}"`), name);
        }
        await driver.stop();
    });

    await t.test('asks for the secret when an action needs it, and only then', async () => {
        const driver = await open(undefined, { context: { ...context, secret: undefined } });
        assert.ok(driver.shows('you are asked for the secret when needed'));
        await task(driver, 'tokens');
        await shown(driver, 'Access Tokens');
        await driver.press('Esc');

        await task(driver, 'export');
        await shown(driver, texts.needSecret.title);
        await driver.type('not the secret');
        await driver.press('Enter');
        await shown(driver, texts.needSecret.wrong);
        await driver.press('Enter');
        await shown(driver, texts.needSecret.title);
        await driver.press('Esc');
        await gone(driver, texts.needSecret.title);
        assert.ok(!driver.shows(EXPORT_QUESTION), 'nothing starts without it');

        await task(driver, 'export');
        await shown(driver, texts.needSecret.title);
        await driver.type(context.secret);
        assert.ok(!driver.shows(context.secret));
        await driver.press('Enter');
        await shown(driver, EXPORT_QUESTION);
        await driver.press('Esc');
        await shown(driver, 'the secret opens the credentials');
        await task(driver, 'doctor');
        await shown(driver, 'What was checked');
        await driver.stop();
    });

    await t.test('warns when the database holds no EmailEngine, once the connection is open', async t => {
        await flush(context.redis);
        const late = redis.duplicate({ lazyConnect: true });
        t.after(() => late.disconnect());
        const driver = await startApp(new Console({ tools, context: { ...context, redis: late }, connection: LOCAL, terminal: new TestTerminal(100, 34) }));
        assert.ok(!driver.shows(texts.emptyDatabase.title));
        await late.connect();
        await shown(driver, texts.emptyDatabase.title);
        await driver.stop();
    });

    await t.test('warns when the database holds no EmailEngine, and lets a new server go on', async () => {
        await flush(context.redis);
        const driver = await startApp(new Console({ tools, context: { ...context }, connection: LOCAL, terminal: new TestTerminal(100, 34) }));
        await shown(driver, texts.emptyDatabase.title);
        assert.ok(driver.shows(LOCAL.address) && driver.shows('emailengine console --dbs.redis="redis://..."'));
        await driver.press('Enter');
        await gone(driver, texts.emptyDatabase.title);
        await driver.app.refresh();
        assert.ok(!driver.shows(texts.emptyDatabase.title), 'said once');
        assert.ok(driver.shows('no data in this database') && !driver.shows('stopped '));
        await task(driver, 'export');
        await shown(driver, EXPORT_QUESTION);
        await driver.stop();
        instance = await seed();
    });

    await t.test('goes by what the server says about its secret while nothing is encrypted', async () => {
        await flush(context.redis);
        await context.redis.hset(`${REDIS_PREFIX}settings`, 'run', 3);
        await writeInstanceRecord(context.redis, { version: '9.8.7', run: 3 });
        const driver = await open();
        assert.ok(driver.shows('9.8.7, stopped') && driver.shows('EmailEngine runs without the secret given here'));
        await task(driver, 'import');
        await shown(driver, 'could not read what is encrypted');
        await driver.press('Enter');
        assert.equal(driver.app.desktop.windows.length, 0, 'nothing is imported that the server could not read');
        driver.app.context.secret = undefined;
        await driver.app.refresh();
        await shown(driver, 'no secret, credentials are stored readable');
        await writeInstanceRecord(context.redis, { version: '9.8.7', run: 4, secret: 'of the server' });
        await context.redis.hset(`${REDIS_PREFIX}settings`, 'run', 4);
        await driver.app.refresh();
        await shown(driver, 'you are asked for the secret when needed');
        await driver.stop();
        await flush(context.redis);
        instance = await seed();
    });

    await t.test('marks another machine', async () => {
        const connection = tools.describeConnection({ host: 'redis.example.com', port: 6380 });
        const driver = await open(undefined, { connection });
        assert.ok(driver.shows('redis.example.com:6380/0, on another machine'));
        assert.equal(driver.app.menu.badges[0].tone, 'accent');
        await driver.stop();
    });

    await t.test('shows secrets where there are some, until they are hidden or the window is closed', async () => {
        const driver = await open();
        const browse = async () => {
            await task(driver, 'browse');
            await shown(driver, 'iad:');
            await driver.press('F3');
            await driver.type('imap1');
            await driver.press('Enter');
            await shown(driver, texts.hidden);
        };
        const reveal = async () => {
            await driver.press('F4');
            await confirm(driver, 'SHOW');
            await shown(driver, 'imap-pass');
            assert.ok(driver.shows('secrets shown'));
        };
        await browse();
        await reveal();
        await driver.press('F4');
        await gone(driver, 'imap-pass');
        assert.ok(!driver.shows('secrets shown'));
        await reveal();
        await driver.press('Esc');
        assert.ok(!driver.shows('secrets shown'));
        await browse();
        assert.ok(!driver.shows('imap-pass'), 'hidden again in the next window');
        await driver.press('Esc');

        // in the dialog for the secret, a checkbox shows what is in its fields
        await task(driver, 'secret');
        await shown(driver, 'Show these three as text');
        await driver.press('Alt+G');
        const made = field(driver, 'secret').value;
        assert.ok(!driver.shows(made));
        await driver.press('Alt+S');
        assert.ok(driver.shows(made));
        await driver.press('Alt+S');
        assert.ok(!driver.shows(made));
        await driver.stop();
    });

    await t.test('turns off two-factor sign-in only after the word is typed, and keeps the password', async () => {
        const driver = await open();
        const { password } = await settings.get('authData');
        await task(driver, 'twoFactor');
        await shown(driver, 'Type OFF to continue');
        await driver.press('Enter');
        assert.equal(await settings.get('totpEnabled'), true, 'Enter alone cancels');
        await task(driver, 'twoFactor');
        await confirm(driver, 'OFF');
        await shown(driver, 'Two-factor sign-in is off');
        assert.ok(!(await settings.get('totpEnabled')));
        assert.equal((await settings.get('authData')).password, password);
        await driver.press('Enter');
        await task(driver, 'twoFactor');
        await shown(driver, 'is not turned on');
        await driver.stop();
    });

    await t.test('ends all sessions after a question, and keeps the password', async () => {
        const driver = await open();
        const before = await settings.get('authData');
        await task(driver, 'sessions');
        await shown(driver, 'End every session');
        await driver.press('Esc');
        assert.deepEqual(await settings.get('authData'), before);
        await task(driver, 'sessions');
        await shown(driver, 'End every session');
        await driver.press('y');
        await shown(driver, 'All sessions are ended');
        const { passwordVersion, ...rest } = await settings.get('authData');
        assert.ok(passwordVersion > before.passwordVersion);
        assert.deepEqual({ ...rest, passwordVersion: before.passwordVersion }, before);
        await driver.stop();
    });

    await t.test('resets the admin password to a random or a given one', async () => {
        const driver = await open();
        await task(driver, 'password');
        await shown(driver, 'ends every session');
        await driver.press('Alt+R');
        await confirm(driver, 'RESET');
        await shown(driver, 'The new admin password is');
        await driver.press('p');
        const [copied] = driver.terminal.copied;
        assert.ok(await pbkdf2.verify((await settings.get('authData')).password, copied));

        await task(driver, 'password');
        await driver.type('a longer password');
        await driver.press('Tab');
        await driver.type('another password');
        await driver.press('Alt+R');
        await shown(driver, texts.password.differ);
        await driver.press('Enter');
        field(driver, 'repeat').value = 'a longer password';
        await driver.press('Alt+R');
        await confirm(driver, 'RESET');
        await shown(driver, texts.password.changed);
        assert.ok(await pbkdf2.verify((await settings.get('authData')).password, 'a longer password'));
        await driver.stop();
    });

    await t.test('creates and revokes access tokens', async () => {
        const driver = await open();
        await task(driver, 'tokens');
        await shown(driver, 'bound');
        await driver.press('F4');
        await driver.type('from the console');
        await driver.press('Enter');
        await shown(driver, 'The new token is');
        await driver.press('p');
        const token = driver.terminal.copied.at(-1);
        const data = await tokens.get(token);
        assert.deepEqual([data.description, data.scopes], ['from the console', ['api']]);
        await shown(driver, 'from the console');
        await driver.clickText('from the console');
        await driver.press('F8', 'y');
        await gone(driver, 'from the console');
        await assert.rejects(tokens.get(token));
        await driver.press('Esc');
        assert.equal(driver.app.desktop.windows.length, 0);
        await driver.stop();
    });

    await t.test('browses the database with secrets hidden until they are unlocked', async () => {
        const driver = await open();
        await task(driver, 'browse');
        await shown(driver, 'iad:');
        await driver.press('F3');
        await driver.type('imap1');
        await driver.press('Enter');
        await shown(driver, texts.hidden);
        assert.ok(!driver.shows('imap-pass'));
        await driver.press('F4');
        await confirm(driver, 'SHOW');
        await shown(driver, 'imap-pass');
        await driver.stop();
    });

    await t.test('finds and repairs what the doctor knows, after showing every change', async () => {
        await redis.srem(`${REDIS_PREFIX}ia:accounts`, 'tenant:x');
        await redis.hset(`${REDIS_PREFIX}ial:deleted`, 'INBOX', 'x');
        const driver = await open();
        await task(driver, 'doctor');
        await shown(driver, 'left from deleted accounts');
        for (const id of ['account-index', 'account-leftovers']) {
            const window = driver.app.desktop.windows.at(-1);
            window.results.focus();
            await driver.press('Home');
            while (window.results.selected.id !== id) {
                await driver.press('Down');
            }
            await driver.press('F9');
            await confirm(driver, 'REPAIR');
            await shown(driver, 'changes made');
            await driver.press('Enter');
            await gone(driver, texts.doctor.progress);
        }
        assert.equal(await redis.sismember(`${REDIS_PREFIX}ia:accounts`, 'tenant:x'), 1);
        assert.equal(await redis.exists(`${REDIS_PREFIX}ial:deleted`), 0);
        await driver.stop();
    });

    await t.test('changes the encryption secret, and refuses a wrong current one', async () => {
        const driver = await open();
        await task(driver, 'secret');
        await shown(driver, 'This will be encrypted again');
        field(driver, 'current').value = 'not the secret';
        field(driver, 'secret').value = 'the second secret';
        field(driver, 'repeat').value = 'the second secret';
        await driver.press('Alt+H');
        await shown(driver, 'cannot be read with this secret');
        await driver.press('Enter');

        // Stopped after some records: both secrets are named, and the same task finishes the change
        const { reencryptAll } = driver.app.tools;
        driver.app.tools = {
            ...driver.app.tools,
            reencryptAll: async opts => {
                let updated = 0;
                const controller = new AbortController();
                await reencryptAll({
                    ...opts,
                    signal: controller.signal,
                    onEvent: ({ type }) => type === 'updated' && ++updated === 2 && controller.abort()
                }).catch(() => {});
                throw new Error('READONLY');
            }
        };
        await task(driver, 'secret');
        await shown(driver, 'This will be encrypted again');
        await driver.press('Alt+G');
        const next = field(driver, 'secret').value;
        assert.ok(next.length >= 32 && next === field(driver, 'repeat').value);
        await driver.press('Alt+H');
        await shown(driver, 'Save this secret somewhere safe now');
        assert.ok(driver.shows(next), 'a generated secret is shown before anything is changed');
        assert.equal((await tools.verifySecret({ redis: context.redis, secret: context.secret })).ok, true);
        await driver.press('Alt+S');
        await shown(driver, 'CHANGE');

        await confirm(driver, 'CHANGE');
        await shown(driver, 'The change stopped halfway: READONLY');
        assert.ok(driver.shows(next));
        await driver.press('Alt+C');
        assert.equal((await tools.verifySecret({ redis: context.redis, secret: context.secret })).ok, false);
        driver.app.tools = { ...driver.app.tools, reencryptAll };

        await task(driver, 'secret');
        await shown(driver, 'This will be encrypted again');
        field(driver, 'secret').value = next;
        field(driver, 'repeat').value = next;
        await driver.press('Alt+H');
        await confirm(driver, 'CHANGE');
        await shown(driver, 'are encrypted with the new secret');
        assert.equal((await tools.verifySecret({ redis: context.redis, secret: next })).ok, true);
        assert.equal(driver.app.context.secret, next);
        context.secret = next;
        await driver.stop();
    });

    await t.test('removes the encryption, and finishes when it was interrupted', async () => {
        const keep = context.secret;
        const encrypted = async () => {
            const { values, formats } = await tools.countSecrets({ redis: context.redis });
            return values - formats.cleartext;
        };
        const before = await encrypted();
        assert.ok(before > 5);
        const driver = await open();
        const { reencryptAll } = driver.app.tools;
        driver.app.tools = {
            ...driver.app.tools,
            reencryptAll: async opts => {
                let updated = 0;
                const controller = new AbortController();
                const onEvent = ({ type }) => type === 'updated' && ++updated === 2 && controller.abort();
                await reencryptAll({ ...opts, signal: controller.signal, onEvent }).catch(() => {});
                throw new Error('READONLY');
            }
        };
        await task(driver, 'removeSecret');
        await confirm(driver, 'REMOVE');
        await shown(driver, 'This stopped halfway: READONLY');
        const left = await encrypted();
        assert.ok(left > 0 && left < before);
        await driver.press('Enter');
        driver.app.tools = { ...driver.app.tools, reencryptAll };

        await task(driver, 'removeSecret');
        await confirm(driver, 'REMOVE');
        await shown(driver, 'are stored readable');
        assert.equal(await encrypted(), 0);
        await driver.press('Enter');
        await shown(driver, 'no credentials are encrypted');
        assert.equal(driver.app.context.secret, undefined);
        await task(driver, 'removeSecret');
        await shown(driver, 'there is nothing to do');
        await driver.stop();

        // and back, for the steps that follow
        await tools.reencryptAll({ redis: context.redis, encryptSecret: keep });
        assert.equal(await encrypted(), before);
    });

    await t.test('exports chosen records, and warns about what they need without adding it', async () => {
        const file = path.join(folder, 'part.json');
        const driver = await open();
        await task(driver, 'export');
        await shown(driver, EXPORT_QUESTION);
        await driver.press('Tab', 'Enter');
        await shown(driver, 'Accounts: 0 of 5');
        const picker = driver.app.desktop.windows.at(-1);
        const mark = id => picker.records.rows.find(({ key }) => key === id)?.mark;
        const row = async text => {
            await driver.press('F3');
            await driver.type(text);
            await driver.press('Enter');
        };
        await driver.press('F9');
        await shown(driver, texts.export.picker.nothing);
        await driver.press('Enter');

        await row('shared@');
        await driver.press('Space', 'Esc');
        assert.equal(picker.chosen.size, 1);
        assert.equal(mark('accounts:shared1'), '[X]');
        assert.equal(mark('accounts:gmail1'), '[!]');
        await shown(driver, 'shared1 signs in through it');
        await shown(driver, 'shared1 signs in through the account gmail1');

        await row('g1@');
        assert.ok(driver.shows('Otherwise the shared mailbox arrives'), 'the marked record explains itself');
        await driver.press('Space', 'Esc');
        assert.equal(mark('accounts:gmail1'), '[X]');
        assert.ok(driver.shows(`gmail1 signs in with the OAuth2 app Gmail (${instance.apps.gmail})`), 'the ID to compare is shown');
        assert.ok(driver.shows('1 of 2') === false && driver.shows('none !'));

        // it can be saved like this, with the warning once more
        await driver.press('F9');
        await shown(driver, 'Not in the file, but needed: the OAuth2 app Gmail');
        assert.ok(driver.shows('Accounts 2. Messages are not included'));
        field(driver, 'format').value = 'plain';
        field(driver, 'file').value = file;
        await driver.press('Alt+X');
        await confirm(driver, 'READABLE');
        await shown(driver, 'has been written');
        await driver.press('Enter');
        await gone(driver, texts.export.picker.title);
        const { counts, records } = JSON.parse(await fs.readFile(file, 'utf8'));
        assert.deepEqual(counts, { accounts: 2 });
        assert.deepEqual(records.accounts.map(({ id }) => id).sort(), ['gmail1', 'shared1']);
        await driver.stop();
    });

    await t.test('adds what is needed on request, and chooses whole lists', async () => {
        const driver = await open([80, 25]);
        await task(driver, 'export');
        await shown(driver, EXPORT_QUESTION);
        await driver.press('Tab', 'Enter');
        await shown(driver, 'Accounts: 0 of 5');
        const picker = driver.app.desktop.windows.at(-1);
        picker.choose([picker.known.get('accounts:shared1')]);
        await driver.press('F7');
        assert.deepEqual([...picker.chosen].sort(), ['accounts:gmail1', 'accounts:shared1', `oauth2:${instance.apps.gmail}`].sort(), 'and what that needs');
        await driver.press('F7');
        await shown(driver, 'Nothing is missing');
        await driver.press('Enter');

        await driver.press('Ctrl+A');
        assert.ok(driver.shows('Accounts: 5 of 5'));
        await driver.press('/');
        await driver.type('imap');
        await driver.press('Enter', 'Ctrl+A');
        const left = [...picker.chosen].filter(key => key.startsWith('accounts:')).length;
        assert.ok(left > 0 && left < 5, 'only what the filter lists');

        picker.kinds.focus();
        await driver.press('Ctrl+A');
        const inKind = kind => [...picker.chosen].filter(key => key.startsWith(`${kind}:`)).length;
        assert.deepEqual([inKind('accounts'), inKind('admin'), picker.gaps.length], [5, 0, 0]);
        await driver.press('Ctrl+A');
        assert.equal(picker.chosen.size, 0);
        picker.kinds.value = 'admin';
        await driver.press('Space');
        assert.deepEqual([...picker.chosen], ['admin:admin']);
        assert.doesNotMatch(driver.terminal.output, /imap-pass|gmail-secret|pbkdf2/);
        await driver.press('Esc');
        await gone(driver, 'Admin password:');
        await driver.stop();
    });

    await t.test('exports to an encrypted file and imports it into an empty database, with the accounts paused', async () => {
        const file = path.join(folder, 'move.eedata');
        const exporter = await open();
        await task(exporter, 'export');
        await shown(exporter, EXPORT_QUESTION);
        await exporter.press('Enter');
        await shown(exporter, 'Export Data');
        await exporter.press('Alt+X');
        await shown(exporter, texts.export.needed);
        await exporter.press('Enter');
        field(exporter, 'passphrase').value = 'correct horse';
        field(exporter, 'repeat').value = 'correct horse';
        field(exporter, 'file').value = file;
        await exporter.press('Alt+X');
        await shown(exporter, 'has been written');
        assert.ok(exporter.shows('Accounts: 5'));
        await exporter.stop();
        assert.equal((await fs.stat(file)).mode & 0o777, 0o600);
        assert.ok(!(await fs.readFile(file)).includes('imap-pass'));

        await flush(context.redis);
        await settings.set('serviceUrl', 'https://new.example.com');
        const importer = await open();
        const plan = await tools.planImport({ ...context, file, passphrase: 'correct horse' });
        const { ImportWindow } = require('../lib/console-ui/import-window');
        await new ImportWindow(file, plan).show(importer.app);
        await shown(importer, 'serviceUrl');
        assert.ok(importer.shows('https://old.example.com') && importer.shows('https://new.example.com'));
        assert.ok(importer.shows('Skip'));
        const plain = importer.app.desktop.windows.at(-1);
        await importer.press('F4');
        await confirm(importer, 'SHOW');
        assert.equal(importer.app.unlocked, true, 'the comparison can show secrets too');
        await importer.press('F4');
        assert.equal(importer.app.desktop.windows.at(-1), plain);
        await importer.press('Space');
        assert.ok(importer.shows('Replace'));
        await importer.press('Space', 'Ctrl+A');
        assert.equal(importer.app.desktop.windows.at(-1).replace.has('settings:serviceUrl'), false, '"all" leaves the address alone');
        await importer.press('F9');
        await confirm(importer, 'IMPORT');
        await shown(importer, 'accounts are paused');
        await importer.press('Enter');
        assert.equal(await settings.get('serviceUrl'), 'https://new.example.com');
        assert.equal(await tools.countHeldAccounts(context.redis), 5);
        assert.ok(await tokens.get(instance.tokens.root));

        await task(importer, 'paused');
        await shown(importer, 'arrived with an import');
        await importer.press('F9', 'y');
        await shown(importer, '5 released');
        assert.equal(await tools.countHeldAccounts(context.redis), 0);
        await importer.stop();
    });

    await t.test('asks for the passphrase of a file until it is right', async () => {
        const driver = await open();
        const home = os.homedir;
        os.homedir = () => folder;
        try {
            await task(driver, 'import');
            await shown(driver, 'move.eedata');
            await driver.clickText('move.eedata', { clicks: 2 });
            await shown(driver, texts.import.passphrase);
            await driver.type('wrong');
            await driver.press('Enter');
            await shown(driver, texts.import.wrong);
            await driver.press('Enter');
            await driver.type('correct horse');
            await driver.press('Enter');
            await shown(driver, 'Import: move.eedata');
        } finally {
            os.homedir = home;
        }
        await driver.stop();
    });

    await t.test('shows the error of a task and goes on', async () => {
        const broken = { ...tools, getAdminStatus: async () => Promise.reject(new Error('READONLY You can not write')) };
        const driver = await startApp(new Console({ tools: broken, context, connection: LOCAL, terminal: new TestTerminal(120, 34) }));
        await shown(driver, 'What it does');
        await task(driver, 'twoFactor');
        await shown(driver, 'READONLY You can not write');
        await driver.press('Enter');
        assert.equal(driver.app.desktop.windows.length, 0);
        await driver.stop();
    });
});

test('Console formats', () => {
    const decoded = { value: { user: 'u', pass: 'p', nested: { a: [1, 2] }, hidden: { token: 't' } }, secretPaths: ['pass', 'hidden'], unreadable: false };
    const masked = flattenValue('auth', decoded, false);
    assert.deepEqual(
        masked.map(row => [row.field.trim(), row.value]),
        [
            ['auth', ''],
            ['user', 'u'],
            ['pass', texts.hidden],
            ['nested', ''],
            ['a', ''],
            ['0', '1'],
            ['1', '2'],
            ['hidden', texts.hidden]
        ]
    );
    assert.ok(flattenValue('auth', decoded, true).some(row => row.value === 't'));
    assert.equal(flattenValue('secret', { value: 'x', secretPaths: [''] }, false)[0].value, texts.hidden);
});
