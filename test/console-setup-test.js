'use strict';

// The setup of a new server: what is written before its first start (lib/console/setup.js), the dialogs
// that ask for it, and the command. The database is the real one, and empty.

const { isolate, flush, seed } = require('./helpers/console-instance');
isolate('console-setup', 'a secret of the setup');
process.env.EENGINE_SETTINGS = '{}';

const { test, beforeEach } = require('node:test');
const assert = require('node:assert').strict;
const { startApp, TestTerminal } = require('textdesk/testing');

require('../lib/logger').level = 'silent';

const tools = require('../lib/console');
const { Console } = require('../lib/console-ui/console');
const { findProblems } = require('../lib/console-ui/overview');
const { installation } = require('../lib/console-ui/command-line');
const { bytes } = require('../lib/console-ui/units');
const { setupCommand, hasAnswers } = require('../lib/cli/setup');
const texts = require('../lib/console-ui/texts');
const settings = require('../lib/settings');
const tokens = require('../lib/tokens');
const pbkdf2 = require('../lib/pbkdf2-phc');
const { REDIS_PREFIX } = require('../lib/consts');
const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const exitWhenStandalone = require('./helpers/exit-standalone');

registerRedisTeardown(redis, () => flush(redis));
exitWhenStandalone();

const SETTINGS_KEY = `${REDIS_PREFIX}settings`;
const { setup: words } = texts;

const wait = ms => new Promise(resolve => setTimeout(resolve, ms));

async function shown(driver, text) {
    for (let i = 0; i < 300; i++) {
        if (driver.shows(text)) {
            return;
        }
        await wait(20);
    }
    assert.fail(`Not on the screen: ${text}\n${driver.screen()}`);
}

async function open(size = [120, 34], options = {}) {
    const context = await tools.getContext();
    const connection = tools.describeConnection({ port: 6379, db: 8 });
    const driver = await startApp(new Console({ tools, context, connection, installed: 'plain', terminal: new TestTerminal(...size), ...options }));
    await shown(driver, 'EmailEngine');
    return driver;
}

const stepOf = name => words.steps.indexOf(name) + 1;
/** The step is named in the list at the left, or in a line of its own on a narrow terminal */
const atStep = async (driver, name, text) => {
    await shown(driver, text);
    assert.ok(driver.shows(`${stepOf(name)} ${name}`) || driver.shows(words.stepOf(stepOf(name), 6, name)), name);
};

beforeEach(() => flush(redis));

test('applySetup()', async t => {
    await t.test('writes everything a new server needs, and the server only adds to it', async () => {
        const result = await tools.applySetup({
            redis,
            password: 'correct horse',
            settings: {
                serviceUrl: 'https://mail.example.com/some/path',
                locale: 'et',
                timezone: 'Europe/Tallinn',
                webhooks: 'https://u:p@app.example.com/hook'
            },
            token: true
        });
        assert.equal(result.password, null, 'the operator knows it');
        const stored = await settings.getMulti('serviceUrl', 'locale', 'timezone', 'webhooks', 'webhooksEnabled', 'webhookEvents', 'authData');
        assert.ok(await pbkdf2.verify(stored.authData.password, 'correct horse'));
        delete stored.authData;
        assert.deepEqual(stored, {
            serviceUrl: 'https://mail.example.com',
            locale: 'et',
            timezone: 'Europe/Tallinn',
            webhooks: 'https://u:p@app.example.com/hook',
            webhooksEnabled: true,
            webhookEvents: ['*']
        });
        assert.ok(!(await redis.hget(SETTINGS_KEY, 'webhooks')).includes('u:p'), 'encrypted like every address with a login');
        assert.deepEqual((await tokens.get(result.token)).scopes, ['api']);
        assert.equal(await redis.hexists(SETTINGS_KEY, 'run'), 0, 'it does not look started');
    });

    await t.test('makes a random password on request', async () => {
        const { password } = await tools.applySetup({ redis, password: true });
        assert.ok(password.length >= 32);
        assert.ok(await pbkdf2.verify((await settings.get('authData')).password, password));
    });

    await t.test('leaves out what is empty', async () => {
        await tools.applySetup({ redis, settings: { serviceUrl: '', webhooks: undefined, locale: 'en' } });
        assert.deepEqual(await redis.hkeys(SETTINGS_KEY), ['locale']);
    });

    for (const [name, options, code] of [
        ['an address that is none', { settings: { serviceUrl: 'mail.example.com' } }, 'InvalidSetting'],
        ['an unknown time zone', { settings: { timezone: 'Mars/Olympus' } }, 'InvalidSetting'],
        ['an unknown language', { settings: { locale: 'xx' } }, 'InvalidSetting'],
        ['a license key that is none', { license: 'nonsense' }],
        ['a trial without the address of the server', { trial: true }, 'MissingServiceURLSetup'],
        [
            'a trial that can not be requested',
            {
                trial: true,
                deps: {
                    requestTrial: async () => {
                        throw new Error('offline');
                    }
                }
            }
        ],
        [
            'a trial after another one',
            {
                trial: true,
                password: true,
                deps: {
                    requestTrial: async () => 'a key',
                    readLicense: async () => ({ trial: true }),
                    importLicense: async () => {
                        throw Object.assign(new Error('Trial already activated'), { code: 'ETrialActive' });
                    }
                }
            },
            'ETrialActive'
        ]
    ]) {
        await t.test(`writes nothing for ${name}`, async () => {
            await assert.rejects(tools.applySetup({ redis, password: 'correct horse', token: true, ...options }), err => !code || err.code === code);
            assert.equal(await redis.exists(SETTINGS_KEY, `${REDIS_PREFIX}tokens`), 0);
        });
    }

    await t.test('removes what is given empty, and leaves alone what is not given', async () => {
        await tools.applySetup({ redis, settings: { serviceUrl: 'https://a.example.com', webhooks: 'https://b.example.com', timezone: 'Europe/Tallinn' } });
        await tools.applySetup({ redis, settings: { webhooks: null, serviceUrl: '' } });
        const left = await settings.getMulti('webhooks', 'webhooksEnabled', 'webhookEvents', 'serviceUrl', 'timezone');
        assert.deepEqual(left, { webhooks: null, webhooksEnabled: null, webhookEvents: null, serviceUrl: null, timezone: 'Europe/Tallinn' });
    });

    await t.test('refuses a server that starts while the trial is requested', async () => {
        const requestTrial = async () => {
            await redis.hset(SETTINGS_KEY, 'run', 1);
            return 'a key';
        };
        await assert.rejects(tools.applySetup({ redis, password: true, trial: true, deps: { requestTrial, readLicense: async () => ({}) } }), {
            code: 'AlreadyStarted'
        });
        assert.deepEqual(await redis.hkeys(SETTINGS_KEY), ['run']);
    });

    await t.test('does not lose a random password to a later error', async () => {
        const failing = new Proxy(redis, { get: (target, key) => (key === 'hget' ? (...args) => target.hget(...args) : target[key]) });
        const { setMulti } = settings;
        settings.setMulti = async values => (values.serviceUrl ? Promise.reject(new Error('READONLY')) : setMulti(values));
        try {
            const err = await tools.applySetup({ redis: failing, password: true, settings: { serviceUrl: 'https://a.example.com' } }).catch(error => error);
            assert.equal(err.message, 'READONLY');
            assert.ok(await pbkdf2.verify((await settings.get('authData')).password, err.password));
        } finally {
            settings.setMulti = setMulti;
        }
    });

    await t.test('leaves the password and the license to a configuration that sets them', async () => {
        process.env.EENGINE_PREPARED_PASSWORD = 'x';
        process.env.EENGINE_PREPARED_LICENSE = 'y';
        try {
            assert.deepEqual((await tools.getSetup({ redis })).fixed, ['password', 'license']);
            await assert.rejects(tools.applySetup({ redis, password: true }), { code: 'FixedSetting' });
            await assert.rejects(tools.applySetup({ redis, trial: true }), { code: 'FixedSetting' });
            const driver = await open();
            await shown(driver, words.beforeStart);
            await driver.press('Enter');
            await shown(driver, 'EENGINE_PREPARED_PASSWORD');
            await driver.press('Enter');
            await shown(driver, words.address.hint);
            await driver.press('Enter');
            await shown(driver, 'EENGINE_PREPARED_LICENSE');
            await driver.stop();
        } finally {
            delete process.env.EENGINE_PREPARED_PASSWORD;
            delete process.env.EENGINE_PREPARED_LICENSE;
        }
    });

    await t.test('refuses a server that has been started', async () => {
        await redis.hset(SETTINGS_KEY, 'run', 1);
        await assert.rejects(tools.applySetup({ redis, password: 'correct horse' }), { code: 'AlreadyStarted' });
        assert.equal(await settings.get('authData'), null);
    });

    await t.test('knows what EENGINE_SETTINGS decides', async () => {
        process.env.EENGINE_SETTINGS = '{"serviceUrl":"https://fixed.example.com","queueKeep":5}';
        try {
            const { values, fixed } = await tools.getSetup({ redis });
            assert.deepEqual([values.serviceUrl, fixed], ['https://fixed.example.com', ['serviceUrl']]);
            process.env.EENGINE_SETTINGS = 'not json';
            assert.deepEqual((await tools.getSetup({ redis })).fixed, []);
        } finally {
            process.env.EENGINE_SETTINGS = '{}';
        }
    });
});

test('The setup in the console', async t => {
    for (const size of [
        [120, 34],
        [80, 24]
    ]) {
        await t.test(`asks step by step at ${size.join(' x ')}, and writes at the end`, async () => {
            const driver = await open(size);
            await shown(driver, words.beforeStart);
            await driver.press('Enter');
            await atStep(driver, 'Admin password', 'Generate one');
            await driver.press('Enter');
            await shown(driver, words.password.empty);
            await driver.press('Enter');
            await driver.type('correct horse');
            await driver.press('Tab');
            await driver.type('correct mouse');
            await driver.press('Enter');
            await shown(driver, texts.password.differ);
            await driver.press('Enter');
            driver.app.desktop.modal.controls.filter(({ password }) => password)[1].value = 'correct horse';
            await driver.press('Enter');

            await atStep(driver, 'Address and language', words.address.hint);
            await driver.type('mail.example.com');
            await driver.press('Enter');
            await shown(driver, 'must be a valid uri');
            await driver.press('Enter', 'Home');
            await driver.type('https://');
            await driver.press('Enter');

            await atStep(driver, 'License', 'Start a 14-day trial');
            await driver.press('Enter');
            await shown(driver, words.license.empty);
            await driver.press('Enter', 'Alt+L', 'Enter');

            await atStep(driver, 'Webhooks', 'New messages only');
            await driver.press('Alt+K');
            await atStep(driver, 'API access', 'Create an access token');
            await driver.press('Alt+B');
            await atStep(driver, 'Webhooks', 'New messages only');
            await driver.type('https://app.example.com/hook');
            await driver.press('Enter');
            await atStep(driver, 'API access', 'Create an access token');
            await driver.press('Space', 'Enter');

            await atStep(driver, 'Review and write', 'app.example.com, all events');
            for (const text of ['as typed', 'https://mail.example.com', 'none yet', 'one for all accounts', 'OK: evicts nothing']) {
                assert.ok(driver.shows(text), text);
            }
            assert.equal(await redis.exists(SETTINGS_KEY), 0, 'nothing is written until now');
            await driver.press('Enter');
            await shown(driver, words.writtenOnce);
            await driver.press('t');
            const token = driver.terminal.copied.at(-1);
            assert.deepEqual((await tokens.get(token)).scopes, ['api']);
            assert.ok(await pbkdf2.verify((await settings.get('authData')).password, 'correct horse'));

            await shown(driver, words.ready);
            assert.ok(driver.shows('not started') && driver.shows('Change the setup'));
            assert.ok(driver.shows('mail.example.com/admin'));
            assert.doesNotMatch(driver.terminal.output, /correct horse/);

            // a second pass can take something back
            driver.app.start('setup');
            await shown(driver, words.password.isSet.slice(0, 25));
            await driver.press('Enter');
            await shown(driver, words.address.hint);
            await driver.press('Enter');
            await shown(driver, 'Start a 14-day trial');
            await driver.press('Alt+L', 'Enter');
            await shown(driver, 'app.example.com/hook');
            await driver.press('Alt+K');
            await shown(driver, 'Create an access token');
            await driver.press('Enter');
            await shown(driver, 'Redis itself');
            await driver.press('Enter');
            await shown(driver, words.written);
            await driver.press('Enter');
            assert.equal(await settings.get('webhooks'), null);
            assert.equal(await settings.get('serviceUrl'), 'https://mail.example.com');
            assert.ok(await pbkdf2.verify((await settings.get('authData')).password, 'correct horse'), 'the password stays');

            // and it notices the first start
            await redis.hset(SETTINGS_KEY, 'run', 1);
            await driver.app.refresh();
            await shown(driver, 'Needs attention');
            assert.ok(!driver.shows('Change the setup'));
            await driver.stop();
        });
    }

    await t.test('asks before it goes on without a password, and before it is left', async () => {
        const driver = await open();
        await shown(driver, words.notUsed);
        await driver.press('Enter');
        await shown(driver, 'Generate one');
        await driver.press('Alt+K');
        await shown(driver, 'Go on without a password?');
        await driver.press('n');
        await shown(driver, 'Generate one');
        await driver.press('Esc');
        await shown(driver, words.leave);
        await driver.press('n');
        await shown(driver, 'Generate one');
        await driver.press('Esc', 'y');
        await driver.settle();
        assert.equal(driver.app.desktop.modal, null);
        assert.equal(await redis.exists(SETTINGS_KEY), 0);
        await driver.stop();
    });

    await t.test('makes a password and shows it once', async () => {
        const driver = await open();
        await shown(driver, words.notUsed);
        await driver.press('Enter');
        await shown(driver, 'Generate one');
        await driver.press('Alt+G');
        await shown(driver, words.password.generated);
        await driver.press('Enter');
        await shown(driver, words.address.hint);
        await driver.press('Alt+K');
        await shown(driver, 'Start a 14-day trial');
        await driver.press('Alt+L', 'Enter');
        await shown(driver, 'New messages only');
        await driver.press('Alt+K');
        await shown(driver, 'Create an access token');
        await driver.press('Alt+K');
        await shown(driver, 'a random one');
        await driver.press('Enter');
        await shown(driver, 'Admin password, for the user');
        await driver.press('p');
        assert.ok(await pbkdf2.verify((await settings.get('authData')).password, driver.terminal.copied.at(-1)));
        assert.deepEqual(
            (await redis.hkeys(SETTINGS_KEY)).filter(key => ['serviceUrl', 'webhooks', 'license'].includes(key)),
            []
        );
        await driver.stop();
    });

    await t.test('points out a missing secret, and says how EmailEngine is started here', async () => {
        const context = { ...(await tools.getContext()), secret: undefined };
        const driver = await open(undefined, { context, installed: 'container' });
        await shown(driver, words.noSecret);
        await tools.applySetup({ redis, password: 'correct horse' });
        driver.app.actions.value = 'overview';
        await driver.app.refresh();
        await driver.app.refresh();
        await shown(driver, 'docker compose up -d');
        assert.ok(driver.shows(texts.overview.secret.none));
        await driver.stop();
    });

    await t.test('begins with the setup when it was asked for, and only on a new server', async () => {
        const driver = await open(undefined, { start: 'setup' });
        await shown(driver, 'Generate one');
        await driver.stop();
        await seed();
        await redis.hset(SETTINGS_KEY, 'run', 1);
        const used = await open(undefined, { start: 'setup' });
        await shown(used, 'This server');
        assert.equal(used.app.desktop.modal, null);
        await used.stop();
    });
});

test('emailengine setup', async t => {
    const run = async args => {
        const written = [];
        const { write } = process.stdout;
        process.stdout.write = (text, ...rest) => {
            written.push(String(text));
            const done = rest.find(entry => typeof entry === 'function');
            return done ? (done(), true) : true;
        };
        try {
            return { code: await setupCommand({ args, redis }), output: written.join('') };
        } finally {
            process.stdout.write = write;
        }
    };

    await t.test('writes what is given and prints what is new', async () => {
        const { code, output } = await run({ 'service-url': 'https://mail.example.com', 'random-password': true, token: true });
        assert.equal(code, 0);
        const [, password] = output.match(/^Admin password: (\S+)$/m);
        const [, token] = output.match(/^Access token: (\S+)$/m);
        assert.ok(await pbkdf2.verify((await settings.get('authData')).password, password));
        assert.ok(await tokens.get(token));
        assert.equal(await settings.get('serviceUrl'), 'https://mail.example.com');
    });

    await t.test('fails for a wrong value and for a server that has been started', async () => {
        assert.equal((await run({ 'service-url': 'nonsense' })).code, 1);
        assert.equal((await run({ 'service-url': 'https://mail.example.com', license: '' })).code, 1, 'a variable that is not set');
        assert.equal(await redis.exists(SETTINGS_KEY), 0);
        await redis.hset(SETTINGS_KEY, 'run', 1);
        assert.equal((await run({ 'service-url': 'https://mail.example.com' })).code, 1);
        assert.equal(await settings.get('serviceUrl'), null);
    });

    await t.test('asks in the console when nothing is given', () => {
        assert.equal(hasAnswers({ _: ['setup'] }), false);
        assert.equal(hasAnswers({ _: ['setup'], trial: true }), true);
    });
});

test('What needs attention', () => {
    const fine = {
        neverStarted: false,
        admin: { passwordSet: true },
        memory: { used: 1, max: 0 },
        license: { status: 'active' },
        secret: 'opens',
        paused: 0,
        checked: null
    };
    assert.deepEqual(findProblems(fine), []);
    const actions = findProblems({
        ...fine,
        admin: { passwordSet: false },
        memory: { used: 96, max: 100, evicts: true, nearlyFull: true },
        license: { status: 'expired' },
        secret: 'none',
        paused: 2,
        checked: { found: 1, status: 'ok' }
    }).map(({ action }) => action);
    assert.deepEqual(actions, ['password', 'doctor', 'memory', 'license', 'secret', 'accounts', 'doctor']);
    assert.deepEqual(findProblems({ ...fine, neverStarted: true, admin: { passwordSet: false } }), [], 'the setup is about that');
});

test('How EmailEngine is run here', () => {
    const files = (...names) => ({ env: {}, exists: name => names.includes(name) });
    assert.equal(installation(files()), 'plain');
    assert.equal(installation(files('/.dockerenv', '/etc/systemd/system/emailengine.service')), 'container');
    assert.equal(installation(files('/etc/systemd/system/emailengine.service')), 'service');
    assert.equal(installation({ env: { KUBERNETES_SERVICE_HOST: '10.0.0.1' }, exists: () => false }), 'container');
});

test('Sizes', () => {
    assert.deepEqual([0, 900, 1024, 1536, 415236096, 1288490189].map(bytes), ['0 B', '900 B', '1 KB', '1.5 KB', '396 MB', '1.2 GB']);
});
