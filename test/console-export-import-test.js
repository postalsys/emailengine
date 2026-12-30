'use strict';

// lib/console/export.js and import.js: a whole instance moved to a server with another secret, what
// never travels, what an import leaves alone, and the files it must refuse.

const { isolate, flush, dump, changedKeys, seed } = require('./helpers/console-instance');
isolate('eximport');

const test = require('node:test');
const assert = require('node:assert').strict;
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const { Account } = require('../lib/account');
const { decrypt } = require('../lib/encrypt');
const { listHeldAccounts } = require('../lib/account-hold');
const { collectExport, writeExportFile, readExportFile, planImport, applyImport, listExportable, findGaps, checkSelection } = require('../lib/console');
const { validateDocument } = require('../lib/console/import');
const { KIND_NAMES } = require('../lib/console/record-kinds');
const { REDIS_PREFIX } = require('../lib/consts');
const msgpack = require('../lib/msgpack');
const tokens = require('../lib/tokens');

const SECRET_A = process.env.EENGINE_SECRET;
const SECRET_B = 'the secret of the new server';
const ALL = KIND_NAMES.filter(kind => kind !== 'license');

const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'ee-console-'));
registerRedisTeardown(redis, async () => {
    await flush(redis);
    fs.rmSync(directory, { recursive: true, force: true });
});

let instance;
let source;

const loadAccount = (account, secret) => new Account({ redis, account, secret }).loadAccountData(account, false);
const clone = document => structuredClone(document);
const recordOf = (document, kind, id) => document.records[kind].find(record => record.id === id);
const importTo = async (document, secret, choices) => {
    const plan = await planImport({ redis, secret, document: clone(document) });
    return { plan, result: await applyImport(plan, choices) };
};

test.before(async () => {
    await flush(redis);
    instance = await seed();
    source = (await collectExport({ redis, secret: SECRET_A, include: ALL })).document;
});

test('an export holds the configuration in full and nothing bound to the instance', async () => {
    assert.equal(source.format, 'emailengine-export');
    assert.equal(source.version, 1);
    assert.equal(source.emailengine, require('../package.json').version);
    assert.deepEqual(source.counts, { settings: 6, oauth2: 2, gateways: 1, accounts: 5, templates: 2, webhooks: 2, tokens: 2, admin: 1 });

    const account = recordOf(source, 'accounts', 'imap1').data;
    assert.equal(account.imap.auth.pass, 'imap-pass');
    assert.equal(account.webhooks, 'https://u:p@hooks.example.com/x');
    assert.deepEqual(account.webhooksCustomHeaders, [{ key: 'Authorization', value: 'Bearer abc' }]);
    assert.equal(recordOf(source, 'oauth2', instance.apps.gmail).data.clientSecret, 'gmail-secret');
    assert.equal(recordOf(source, 'gateways', 'gw1').data.pass, 'gw-pass');
    assert.equal(recordOf(source, 'webhooks', instance.routes.route).data.meta.targetUrl, 'https://a:b@route.example.com/');

    const text = JSON.stringify(source);
    assert.doesNotMatch(text, /\$wd0/, 'no value is left encrypted');
    for (const runtime of ['the-service-id', 'a cookie password', 'subexp', 'listRegistry', 'stats:count', 'lastErrorState', 'deliveries', '"runIndex"']) {
        assert.ok(!text.includes(runtime), `${runtime} does not travel`);
    }
});

test('the admin account and the license key are only exported when asked for', async () => {
    const { document } = await collectExport({ redis, secret: SECRET_A });
    assert.ok(!('admin' in document.records) && !('license' in document.records));
    await assert.rejects(collectExport({ redis, include: ['nonsense'] }), { code: 'UnknownKind' });
});

test('selected accounts take along what belongs to them', async () => {
    const { document } = await collectExport({ redis, secret: SECRET_A, accounts: ['imap1', 'gmail1'] });
    assert.deepEqual(document.counts, { oauth2: 1, accounts: 2, templates: 1, webhooks: 1, tokens: 1 });
    assert.equal(document.records.oauth2[0].id, instance.apps.gmail);
    await assert.rejects(collectExport({ redis, accounts: ['nope'] }), { code: 'AccountNotFound' });
});

test('single records are exported exactly as chosen', async () => {
    const only = [`oauth2:${instance.apps.gmail}`, 'accounts:tenant:x', 'accounts:shared1', 'accounts:shared1', 'admin:admin'];
    const { document, failures } = await collectExport({ redis, secret: SECRET_A, only });
    assert.deepEqual(document.counts, { oauth2: 1, accounts: 2, admin: 1 }, 'nothing is added, an id may hold a colon');
    assert.deepEqual(document.include, ['oauth2', 'accounts', 'admin']);
    assert.deepEqual(failures, []);

    const gone = await collectExport({ redis, secret: SECRET_A, only: ['accounts:imap1', 'accounts:nope', 'settings:nonsense'] });
    assert.deepEqual(gone.document.counts, { settings: 0, accounts: 1 });
    assert.deepEqual(gone.failures.map(({ kind, id }) => `${kind}:${id}`).sort(), ['accounts:nope', 'settings:nonsense']);

    await assert.rejects(collectExport({ redis, only: ['imap1'] }), { code: 'InvalidRecord' });
    await assert.rejects(collectExport({ redis, only: ['constructor:x'] }), { code: 'UnknownKind' });
    await assert.rejects(collectExport({ redis, only: [] }), { code: 'NothingChosen' }, 'an empty choice is not everything');
});

test('what chosen records need is named, and never added', async t => {
    const list = await listExportable({ redis, secret: SECRET_A });
    const known = new Map(list.flatMap(({ records }) => records.map(record => [record.key, record])));
    const gapsOf = (...keys) =>
        findGaps(
            keys.map(key => known.get(key)),
            known
        ).map(({ key, why, neededBy }) => [why, key, neededBy.map(({ id }) => id)]);
    const gmail = `oauth2:${instance.apps.gmail}`;

    await t.test('the list holds what an export would, and no credentials', () => {
        const byDefault = list.filter(kind => kind.byDefault);
        assert.deepEqual(Object.fromEntries(list.map(({ id, records }) => [id, records.length])), { ...source.counts, license: 0 });
        assert.deepEqual(byDefault.map(({ id }) => id).includes('admin'), false);
        assert.doesNotMatch(JSON.stringify(list), /imap-pass|gmail-secret|g-refresh|gw-pass|Bearer|pbkdf2/);
        assert.equal(known.get(gmail).name, 'Gmail');
    });

    await t.test('OAuth2 app, shared mailbox and owner', () => {
        assert.deepEqual(gapsOf('accounts:imap1'), []);
        assert.deepEqual(gapsOf('accounts:gmail1', 'accounts:shared1'), [['app', gmail, ['gmail1']]]);
        assert.deepEqual(gapsOf('accounts:shared1'), [['login', 'accounts:gmail1', ['shared1']]]);
        assert.deepEqual(gapsOf('accounts:gmail1', gmail), []);
        const [token] = list.find(({ id }) => id === 'tokens').records.filter(({ needs }) => needs.length);
        assert.deepEqual(gapsOf(token.key), [['owner', `accounts:${token.needs[0].id}`, [token.id]]]);
        assert.deepEqual(gapsOf(...known.keys()), [], 'nothing is missing in a full export');
    });

    await t.test('a Gmail app and its Pub/Sub app, and nothing that does not exist here', () => {
        const app = (id, pubSubApp) => ({
            key: `oauth2:${id}`,
            kind: 'oauth2',
            id,
            name: id,
            needs: pubSubApp ? [{ kind: 'oauth2', id: pubSubApp, why: 'notifications' }] : []
        });
        const apps = new Map([app('a', 'b'), app('b'), app('c', 'deleted')].map(entry => [entry.key, entry]));
        assert.deepEqual(
            findGaps(
                [...apps.values()].filter(({ id }) => id !== 'b'),
                apps
            ).map(({ key, why }) => [key, why]),
            [['oauth2:b', 'notifications']]
        );
    });

    await t.test('for records named by hand, which have to exist', async () => {
        const gaps = await checkSelection({ redis, secret: SECRET_A, only: ['accounts:gmail1', 'accounts:tenant:x'] });
        assert.deepEqual(
            gaps.map(({ key, name }) => [key, name]),
            [[gmail, 'Gmail']]
        );
        await assert.rejects(checkSelection({ redis, secret: SECRET_A, only: ['accounts:nope'] }), { code: 'RecordNotFound' });
        await assert.rejects(checkSelection({ redis, secret: SECRET_A, only: ['settings:nonsense'] }), { code: 'RecordNotFound' });
    });
});

test('a record the secret does not open is left out and reported', async () => {
    const { document, failures } = await collectExport({ redis, secret: 'wrong', include: ['accounts', 'gateways'] });
    assert.deepEqual(document.counts, { gateways: 0, accounts: 1 }, 'only the shared mailbox holds no secret');
    assert.deepEqual(failures.map(({ kind, id }) => `${kind}:${id}`).sort(), [
        'accounts:gmail1',
        'accounts:imap1',
        'accounts:other1',
        'accounts:tenant:x',
        'gateways:gw1'
    ]);
});

test('an export file', async t => {
    const file = path.join(directory, 'export.eedata');
    const options = { redis, secret: SECRET_A, file, passphrase: 'open sesame' };

    await t.test('is encrypted, and private to its owner', async () => {
        const result = await writeExportFile(options);
        assert.equal(result.encrypted, true);
        assert.equal(result.size, fs.statSync(file).size);
        const content = fs.readFileSync(file);
        assert.equal(content.subarray(0, 4).toString(), 'EE01');
        assert.ok(!content.includes('imap-pass'));
        if (process.platform !== 'win32') {
            assert.equal(fs.statSync(file).mode & 0o777, 0o600);
        }
        const { document, encrypted } = await readExportFile({ file, passphrase: 'open sesame' });
        assert.equal(encrypted, true);
        assert.deepEqual(document.records.accounts.length, 5);
    });

    await t.test('is not replaced without being asked to', async () => {
        const before = fs.readFileSync(file);
        await assert.rejects(writeExportFile(options), { code: 'FileExists' });
        assert.deepEqual(fs.readFileSync(file), before);
        await writeExportFile({ ...options, force: true });
        assert.notDeepEqual(fs.readFileSync(file), before);
        assert.deepEqual(fs.readdirSync(directory), ['export.eedata'], 'no partial file is left');
    });

    await t.test('needs a passphrase, or an explicit choice of readable JSON', async () => {
        const plain = path.join(directory, 'plain.json');
        await assert.rejects(writeExportFile({ redis, secret: SECRET_A, file: plain }), { code: 'PassphraseRequired' });
        assert.equal(fs.existsSync(plain), false);
        const result = await writeExportFile({ redis, secret: SECRET_A, file: plain, plain: true });
        assert.equal(result.encrypted, false);
        assert.match(fs.readFileSync(plain, 'utf8'), /imap-pass/);
        assert.equal((await readExportFile({ file: plain })).encrypted, false);
    });

    await t.test('leaves nothing behind when it is stopped', async () => {
        const stopped = path.join(directory, 'stopped.eedata');
        const controller = new AbortController();
        controller.abort();
        await assert.rejects(writeExportFile({ ...options, file: stopped, signal: controller.signal }), { code: 'Aborted' });
        assert.deepEqual(
            fs.readdirSync(directory).filter(name => name.startsWith('stopped')),
            []
        );
    });

    await t.test('is only opened with its passphrase, and complete', async () => {
        await assert.rejects(readExportFile({ file }), { code: 'PassphraseRequired' });
        await assert.rejects(readExportFile({ file, passphrase: 'wrong' }), { code: 'PassphraseWrong' });
        const cut = path.join(directory, 'cut.eedata');
        fs.writeFileSync(cut, fs.readFileSync(file).subarray(0, -20));
        await assert.rejects(readExportFile({ file: cut, passphrase: 'open sesame' }), { code: 'InvalidFile' });
    });
});

test('an instance moves to a server with another secret', async t => {
    const accounts = ['imap1', 'tenant:x', 'gmail1', 'other1', 'shared1'];
    const before = new Map();
    for (const account of accounts) {
        before.set(account, await loadAccount(account, SECRET_A));
    }
    await flush(redis);

    await t.test('a plan writes nothing', async () => {
        const plan = await planImport({ redis, secret: SECRET_B, document: clone(source) });
        assert.deepEqual(await dump(redis), {});
        assert.equal(plan.new.length, 21);
        assert.deepEqual([plan.different, plan.invalid, plan.warnings, plan.blocked], [[], [], [], null]);
        assert.doesNotMatch(JSON.stringify(plan), /imap-pass/, 'the credentials of new records are not on the plan');
    });

    const progress = [];
    const plan = await planImport({ redis, secret: SECRET_B, document: clone(source) });
    const result = await applyImport(plan, {}, { onProgress: entry => progress.push(entry) });

    await t.test('every record arrives', async () => {
        assert.deepEqual([result.added, result.replaced, result.skipped, result.failures], [21, 0, 0, []]);
        assert.deepEqual(progress.at(-1), { done: 21, total: 21, step: 'import' });
        assert.equal(result.serverRunning, false);
        const { document } = await collectExport({ redis, secret: SECRET_B, include: ALL });
        const dates = records => records.map(record => ({ ...record, data: { ...record.data, notifyFrom: null } }));
        const byId = (a, b) => (a.id < b.id ? -1 : 1);
        for (const kind of ALL) {
            assert.deepEqual(dates(document.records[kind]).sort(byId), dates(source.records[kind]).sort(byId), kind);
        }
    });

    await t.test('the credentials open with the new secret only', async () => {
        const stored = JSON.parse(await redis.hget(`${REDIS_PREFIX}iad:imap1`, 'imap')).auth.pass;
        assert.equal(decrypt(stored, SECRET_B), 'imap-pass');
        assert.throws(() => decrypt(stored, SECRET_A));
        for (const account of accounts) {
            const [old, moved] = [before.get(account), await loadAccount(account, SECRET_B)];
            for (const field of ['imap', 'smtp', 'oauth2', 'webhooks', 'webhooksCustomHeaders', 'proxy', 'path', 'name', 'email', 'copy', 'logs', 'type']) {
                assert.deepEqual(moved[field], old[field], `${account}: ${field}`);
            }
        }
    });

    await t.test('accounts are paused and announce only what is new since the export', async () => {
        assert.equal(result.pausedAccounts, 5);
        assert.deepEqual(
            (await listHeldAccounts(redis)).map(({ account, reason }) => [account, reason]).sort(),
            accounts.map(account => [account, 'import']).sort()
        );
        const moved = await loadAccount('imap1', SECRET_B);
        assert.equal(moved.state, 'paused');
        assert.equal(moved.notifyFrom.toISOString(), source.created, 'not from 2024, or every message since would be announced again');
        assert.deepEqual(moved.counters, {});
    });

    await t.test('access tokens still validate, with their limits', async () => {
        assert.equal((await tokens.get(instance.tokens.root)).description, 'root');
        const bound = await tokens.get(instance.tokens.bound);
        assert.deepEqual([bound.account, bound.scopes], ['imap1', ['api']]);
        assert.equal(await redis.sismember(`${REDIS_PREFIX}iat:imap1`, bound.id), 1);
    });

    await t.test('the OAuth2 apps know their accounts, routes and templates are listed', async () => {
        const { gmail } = instance.apps;
        assert.deepEqual(await redis.smembers(`${REDIS_PREFIX}oapp:a:${gmail}`), ['gmail1']);
        assert.equal(await redis.hget(`${REDIS_PREFIX}oapp:h:${gmail}`, 'g1@example.com'), 'gmail1');
        assert.deepEqual(await redis.smembers(`${REDIS_PREFIX}wh:a:imap1`), [instance.routes.bound]);
        assert.deepEqual(await redis.smembers(`${REDIS_PREFIX}tpl:imap1:i`), [instance.templates.own]);
    });

    await t.test('importing the same file again changes nothing', async () => {
        const stored = await dump(redis);
        const { plan: again, result: second } = await importTo(source, SECRET_B, { replace: 'all' });
        assert.deepEqual([again.new, again.different], [[], []]);
        assert.deepEqual([second.added, second.replaced], [0, 0]);
        assert.deepEqual(changedKeys(stored, await dump(redis)), []);
    });
});

test('records that differ', async t => {
    await flush(redis);
    await importTo(source, SECRET_B);
    const document = clone(source);
    recordOf(document, 'accounts', 'imap1').data.imap.auth.pass = 'another-pass';
    delete recordOf(document, 'accounts', 'imap1').data.proxy;
    recordOf(document, 'settings', 'serviceUrl').data.value = 'https://other.example.com';
    recordOf(document, 'gateways', 'gw1').data.port = 465;
    recordOf(document, 'accounts', 'gmail1').data.oauth2.accessToken = 'a renewed one';

    await t.test('are listed with both values, secrets marked, and kept by default', async () => {
        const { plan, result } = await importTo(document, SECRET_B);
        assert.deepEqual(
            plan.different.map(({ kind, id, action }) => [kind, id, action]),
            [
                ['settings', 'serviceUrl', 'skip'],
                ['gateways', 'gw1', 'skip'],
                ['accounts', 'imap1', 'skip']
            ]
        );
        assert.deepEqual(plan.different[2].differences, [
            { field: 'proxy', current: 'socks5://pu:pp@10.0.0.1:1080', incoming: null, secret: true },
            { field: 'imap.auth.pass', current: 'imap-pass', incoming: 'another-pass', secret: true }
        ]);
        assert.deepEqual(plan.different[1].differences, [{ field: 'port', current: 587, incoming: 465, secret: false }]);
        assert.equal(plan.different[2].name, 'Imap One');
        assert.equal(result.skipped, 3);
        assert.equal((await loadAccount('imap1', SECRET_B)).imap.auth.pass, 'imap-pass');
    });

    await t.test('are replaced one by one', async () => {
        await assert.rejects(importTo(document, SECRET_B, { replace: ['accounts:nope'] }), { code: 'UnknownRecord' });
        const { result } = await importTo(document, SECRET_B, { replace: [{ kind: 'accounts', id: 'imap1' }] });
        assert.deepEqual([result.replaced, result.skipped], [1, 2]);
        const account = await loadAccount('imap1', SECRET_B);
        assert.equal(account.imap.auth.pass, 'another-pass');
        assert.equal(account.proxy, undefined, 'a field the file does not have is removed');
    });

    await t.test('replacing all leaves the service URL of this server', async () => {
        const { result } = await importTo(document, SECRET_B, { replace: 'all' });
        assert.deepEqual([result.replaced, result.skipped], [1, 1]);
        assert.equal(await redis.hget(`${REDIS_PREFIX}settings`, 'serviceUrl'), '"https://old.example.com"');
        await importTo(document, SECRET_B, { replace: ['settings:serviceUrl'] });
        assert.equal(await redis.hget(`${REDIS_PREFIX}settings`, 'serviceUrl'), '"https://other.example.com"');
    });

    await t.test('one that changed after the plan is not overwritten', async () => {
        const changed = clone(document);
        recordOf(changed, 'gateways', 'gw1').data.host = 'new.example.com';
        const plan = await planImport({ redis, secret: SECRET_B, document: changed });
        await redis.hset(`${REDIS_PREFIX}gateway:gw1`, 'host', msgpack.encode('meanwhile.example.com'));
        const result = await applyImport(plan, { replace: 'all' });
        assert.deepEqual(
            result.failures.map(({ kind, id }) => [kind, id]),
            [['gateways', 'gw1']]
        );
        assert.equal(msgpack.decode(await redis.hgetBuffer(`${REDIS_PREFIX}gateway:gw1`, 'host')), 'meanwhile.example.com');
    });

    await t.test('one added after the plan is not overwritten either', async () => {
        await redis.unlink(`${REDIS_PREFIX}iad:imap1`);
        const plan = await planImport({ redis, secret: SECRET_B, document: clone(source) });
        assert.deepEqual(
            plan.new.map(({ id }) => id),
            ['imap1']
        );
        await redis.hset(`${REDIS_PREFIX}iad:imap1`, 'account', 'imap1', 'name', 'added meanwhile');
        const result = await applyImport(plan);
        assert.equal(result.failures.length, 1);
        assert.equal(await redis.hget(`${REDIS_PREFIX}iad:imap1`, 'name'), 'added meanwhile');
    });
});

test('a webhook target under restrictions stays under them', async () => {
    await flush(redis);
    const document = clone(source);
    recordOf(document, 'settings', 'webhooks').data.restrictedTarget = true;
    await importTo(document, SECRET_B);
    assert.equal(await redis.hget(`${REDIS_PREFIX}settings`, 'webhooksRestrictedTarget'), 'true');
});

test('credentials that were encrypted are not stored readable by accident', async () => {
    await flush(redis);
    const plan = await planImport({ redis, document: clone(source) });
    assert.equal(plan.blocked.code, 'SecretRequired');
    await assert.rejects(applyImport(plan), { code: 'SecretRequired' });
    assert.deepEqual(await dump(redis), {});
    const result = await applyImport(plan, { allowUnencrypted: true });
    assert.equal(result.failures.length, 0);
    assert.equal(JSON.parse(await redis.hget(`${REDIS_PREFIX}iad:imap1`, 'imap')).auth.pass, 'imap-pass');
});

test('a replaced admin password ends the sessions and the passkeys of the old one', async () => {
    await flush(redis);
    await importTo(source, SECRET_B);
    const document = clone(source);
    document.records.admin[0].data = { user: 'admin', password: '$pbkdf2-sha256$i=1$AAAA$BBBB', totpEnabled: false };
    await redis.sadd(`${REDIS_PREFIX}webauthn:creds:admin`, 'key1');
    await redis.hset(`${REDIS_PREFIX}webauthn:cred:key1`, 'id', 'key1');
    const { plan, result } = await importTo(document, SECRET_B, { replace: ['admin:admin'] });
    assert.deepEqual(plan.different[0].fields.sort(), ['password', 'totpEnabled', 'totpSeed']);
    assert.ok(plan.different[0].differences.filter(({ field }) => field !== 'totpEnabled').every(({ secret }) => secret));
    assert.equal(result.replaced, 1);
    const authData = JSON.parse(await redis.hget(`${REDIS_PREFIX}settings`, 'authData'));
    assert.ok(authData.passwordVersion > Date.now() - 60000);
    assert.equal(await redis.exists(`${REDIS_PREFIX}webauthn:creds:admin`, `${REDIS_PREFIX}webauthn:cred:key1`), 0);
});

test('hostile files', async t => {
    await flush(redis);
    const refused = (change, code = 'InvalidFile') => {
        const document = clone(source);
        const changed = change(document) || document;
        assert.throws(() => validateDocument(changed), { code });
    };

    await t.test('another format, a newer version or missing records are refused', () => {
        refused(() => ({ format: 'something else' }));
        refused(() => []);
        refused(document => {
            document.version = 2;
        }, 'UnsupportedVersion');
        refused(document => {
            document.records.accounts.pop();
        });
        refused(document => {
            document.records.keys = [];
            document.counts.keys = 0;
        });
    });

    await t.test('prototype keys are refused wherever they are', () => {
        for (const text of ['{"__proto__":{"polluted":true}}', '{"a":[{"constructor":1}]}', '{"a":{"prototype":{}}}']) {
            refused(document => {
                document.records.accounts[0].data.imap = JSON.parse(text);
            });
        }
        assert.equal({}.polluted, undefined);
    });

    await t.test('a file nested without end is refused', () => {
        refused(document => {
            let nested = {};
            for (let i = 0; i < 100; i++) {
                nested = { nested };
            }
            document.records.accounts[0].data.imap = nested;
        });
    });

    await t.test('records that name what they may not are dropped, and no key outside the expected ones is written', async () => {
        const document = clone(source);
        const add = (kind, record) => {
            document.records[kind].push(record);
            document.counts[kind]++;
        };
        add('settings', { id: 'cookiePassword', data: { value: 'x' } });
        add('settings', { id: 'license', data: { value: 'x' } });
        add('settings', { id: 'smtpServerPort', data: { value: 'not a port' } });
        add('oauth2', { id: 'a:data', data: { provider: 'gmail' } });
        add('webhooks', { id: 'v:meta', data: { meta: { targetUrl: 'https://x' }, content: {} } });
        add('tokens', { id: 'nothex', data: {} });
        add('tokens', { id: 'f'.repeat(64), data: { expires: 'soon' } });
        add('tokens', { id: 'e'.repeat(64), data: { permissions: 'none' } });
        add('tokens', { id: 'd'.repeat(64), data: { account: 'unknown' } });
        add('accounts', { id: 'bad1', data: { state: 'connected' } });
        add('accounts', { id: 'bad2', data: { imap: { host: 'x', port: 'http' } } });
        add('accounts', { id: 'bad3', data: { oauth2: { provider: 'no-such-app', auth: { user: 'x' } } } });
        add('accounts', { id: 'imap1', data: { name: 'twice' } });
        add('accounts', { id: 'bad4', data: { oauth2: { provider: instance.apps.gmail, auth: { user: 'g1@EXAMPLE.com' } } } });
        add('accounts', { id: 5, data: {} });
        add('gateways', { id: 'gw2', data: { host: 'x', port: 25, 'a b': 1 } });
        add('templates', { id: Buffer.from('short').toString('base64url'), data: { meta: {}, content: {} } });

        const { plan } = await importTo(document, SECRET_B);
        assert.equal(plan.invalid.length, 17, JSON.stringify(plan.invalid, null, 1));

        const imported = Object.keys(await dump(redis));
        await flush(redis);
        await importTo(source, SECRET_B);
        assert.deepEqual(imported, Object.keys(await dump(redis)));
    });
});

test('what gives access or runs code is named before it is imported', async () => {
    await flush(redis);
    const document = clone(source);
    document.records.settings.push({ id: 'disableTokens', data: { value: true } }, { id: 'openAiPreProcessingFn', data: { value: 'return true' } });
    document.counts.settings += 2;
    const { notices } = await planImport({ redis, secret: SECRET_B, document });
    const messageOf = code => (notices.find(entry => entry.code === code) || {}).message;
    assert.match(messageOf('OpensApi'), /disableTokens/);
    assert.match(messageOf('Scripts'), /openAiPreProcessingFn/);
    assert.ok(messageOf('InstanceTokens'));

    const harmless = clone(source);
    for (const kind of ['tokens', 'webhooks', 'admin', 'settings']) {
        harmless.records[kind] = [];
        harmless.counts[kind] = 0;
    }
    assert.deepEqual((await planImport({ redis, secret: SECRET_B, document: harmless })).notices, []);
});

test('every privileged setting, account token and webhook route of a file is named', async () => {
    const { PRIVILEGED_SETTINGS_KEYS } = require('../lib/privileged-settings');
    const { settingsSchema } = require('../lib/schemas');
    await flush(redis);
    await importTo(source, SECRET_B);
    await redis.hdel(`${REDIS_PREFIX}settings`, ...PRIVILEGED_SETTINGS_KEYS);

    const samples = [
        'https://example.com/x',
        'socks5://example.com:1080',
        true,
        'text',
        ['example.com'],
        ['127.0.0.1'],
        2525,
        [{ key: 'X-A', value: 'b' }],
        '127.0.0.1',
        'self-signed',
        'off',
        'auto',
        {}
    ];
    const values = PRIVILEGED_SETTINGS_KEYS.map(id => ({ id, data: { value: samples.find(sample => !settingsSchema[id].validate(sample).error) } })).filter(
        ({ data }) => data.value !== undefined
    );
    assert.ok(values.length > 20, 'the list is longer than the usual cut');

    const token = (id, account) => ({ id: id.repeat(64), data: { description: 'x', account, created: 1, scopes: ['*'] } });
    const records = {
        settings: values,
        accounts: [{ id: 'fresh', data: { name: 'Fresh', email: 'f@example.com' } }],
        tokens: [token('a', 'imap1'), token('b', 'fresh')],
        webhooks: [{ id: 'AAABnnnnnnkAAAAB', data: { meta: { name: 'Statistics', enabled: true, targetUrl: 'https://example.com/' }, content: {} } }]
    };
    const document = { ...clone(source), records, counts: Object.fromEntries(Object.entries(records).map(([kind, list]) => [kind, list.length])) };
    const plan = await planImport({ redis, secret: SECRET_B, document });
    const messageOf = code => (plan.notices.find(entry => entry.code === code) || {}).message || '';

    const named = plan.notices.map(({ message }) => message).join('\n');
    assert.deepEqual(
        plan.new.filter(({ kind, id }) => kind === 'settings' && !named.includes(id)).map(({ id }) => id),
        []
    );
    assert.match(messageOf('AccountTokens'), /imap1/);
    assert.doesNotMatch(messageOf('AccountTokens'), /fresh/, 'a token that arrives with its account says nothing new');
    assert.match(messageOf('WebhookRoutes'), /Statistics/);
});

test('a dot inside a key does not read as nesting', () => {
    const { diffRecords } = require('../lib/console/portable');
    assert.deepEqual(
        diffRecords({ a: { b: 1 } }, { 'a.b': 1 }).map(({ field }) => field),
        ['a.b', 'a\\.b']
    );
});

test('an account whose record can not be read keeps its login, and does not stop the import', async () => {
    await flush(redis);
    await importTo(source, SECRET_B);
    await redis.hset(`${REDIS_PREFIX}iad:gmail1`, 'oauth2', '{broken');
    const document = clone(source);
    const record = recordOf(document, 'accounts', 'gmail1');
    record.id = 'gmail-other';
    const { invalid } = await planImport({ redis, secret: SECRET_B, document });
    assert.ok(invalid.some(({ id, reason }) => id === 'gmail-other' && /belongs to the account "gmail1"/.test(reason)));
});

test('an app that is another application under the same id is pointed out', async () => {
    await flush(redis);
    await importTo(source, SECRET_B);
    const document = clone(source);
    recordOf(document, 'oauth2', instance.apps.gmail).data.clientId = 'some other client';
    const plan = await planImport({ redis, secret: SECRET_B, document });
    assert.deepEqual(
        plan.warnings.map(({ code, id }) => [code, id]),
        [['AppDiffers', instance.apps.gmail]]
    );
});

test('an account without its app needs the app under the same id on the other server', async () => {
    await flush(redis);
    const app = `oauth2:${(await seed()).apps.gmail}`;
    const pick = async (...only) => (await collectExport({ redis, secret: SECRET_A, only })).document;
    const [account, both, onlyApp] = [await pick('accounts:gmail1'), await pick('accounts:gmail1', app), await pick(app)];

    await flush(redis);
    const refused = await planImport({ redis, secret: SECRET_B, document: clone(account) });
    assert.deepEqual([refused.new.length, refused.invalid.length], [0, 1]);
    assert.match(refused.invalid[0].reason, /neither in the file nor on this server/);

    await importTo(onlyApp, SECRET_B);
    const { result } = await importTo(account, SECRET_B);
    assert.deepEqual([result.added, result.failures.length], [1, 0], 'the app came with an earlier export');
    const again = await planImport({ redis, secret: SECRET_B, document: both });
    assert.deepEqual([again.new.length, again.kinds.oauth2.same], [0, 1], 'an app that is there already is left as it is');
});

test('only a plan of this process can be applied', async () => {
    await assert.rejects(applyImport({ kinds: {}, new: [], different: [] }), { code: 'InvalidPlan' });
});
