'use strict';

// Limited licenses (the Developer plan and the Starter tier): what a license signed with the limits
// key carries and what each limit does. Licenses here are signed with keys generated in the test and
// handed to decodeLicense() directly; checkLicense() trusts only the production keys, so nothing here
// produces a license an instance would accept.

const test = require('node:test');
const assert = require('node:assert').strict;
const crypto = require('crypto');
const http = require('http');
const zlib = require('zlib');
const msgpack = require('../lib/msgpack');

process.env.EENGINE_REDIS_PREFIX = 'test_license_limits';

const { redis } = require('../lib/db');
const tools = require('../lib/tools');
const { REDIS_PREFIX, COMMUNITY_SENTRY_DSN } = require('../lib/consts');
const registerRedisTeardown = require('./helpers/redis-teardown');
const {
    readLicenseLimits,
    accountCap,
    allowedAccounts,
    poolSize,
    queueConcurrency,
    isSentryForced,
    isBeaconForced,
    hasDeveloperNotice,
    accountLimitMessage,
    heldAccountRefusal,
    UPGRADE_URL
} = require('../lib/license-limits');
const { isPermanentDeliveryError } = require('../lib/delivery-error');
const {
    checkMode,
    beaconAllowed,
    isSubscriptionLicense,
    startupPlan,
    decide,
    uncheckedSuspension,
    subscriptionCheckState,
    UNCHECKED_LIMIT
} = require('../lib/license-subscription');
const settings = require('../lib/settings');
const { applyAccountCap, heldAccounts, heldRefusal } = require('../lib/account-cap');
const { offersEligible, parseOffers, getOffers, CACHE_KEY } = require('../lib/license-offers');
const { trialLicenseCheckIn } = require('../lib/license-validation');
const { accountBucket } = require('../lib/license-beacon');
const { scrubEvent, scrubText, appRelativePath } = require('../lib/sentry-scrub');
const pathlib = require('path');
const { resolveSentryDsn } = require('../lib/sentry');
const { licenseSchema } = require('../lib/schemas');
const { Account } = require('../lib/account');
const { createHealthChecks } = require('../lib/health');

registerRedisTeardown(redis);

const DEVELOPER = { p: 'developer', x: { a: 5, w: 1, s: 1, b: 1, n: 1 } };
const STARTER_MONTHLY = { p: 'starter', x: { a: 25, b: 1 }, i: 'month' };

function signLicense(privateKey, payload) {
    const l = msgpack.encode(payload);
    const sign = crypto.createSign('SHA256');
    sign.write(l);
    sign.end();
    const signed = msgpack.encode({ l, s: sign.sign(privateKey) });
    return zlib.brotliCompressSync(signed).toString('base64url');
}

const basePayload = () => ({ a: '@postalsys/emailengine-app', k: crypto.randomBytes(12), n: 'Test Org', h: 'mail.example.com', c: Date.now() });

// --- decoding ---

test('decodeLicense reads the tier, the limits and the interval under the limits key only', async () => {
    const standard = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const limitsKey = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const keys = [{ key: standard.publicKey }, { key: limitsKey.publicKey, limits: true }];

    const developer = await tools.decodeLicense(signLicense(limitsKey.privateKey, Object.assign(basePayload(), DEVELOPER)), keys);
    assert.equal(developer.tier, 'developer');
    assert.deepEqual(developer.limits, { accounts: 5, singleWorkers: true, forceSentry: true, forceBeacon: true, notice: true });
    assert.equal(developer.billing, undefined, 'the Developer plan has no billing interval');
    assert.equal(isSubscriptionLicense(developer), true, 'no expiry, so it is checked online');

    const starter = await tools.decodeLicense(signLicense(limitsKey.privateKey, Object.assign(basePayload(), STARTER_MONTHLY)), keys);
    assert.equal(starter.tier, 'starter');
    assert.equal(starter.billing, 'monthly');
    assert.deepEqual(starter.limits, { accounts: 25, singleWorkers: false, forceSentry: false, forceBeacon: true, notice: false });

    const yearly = await tools.decodeLicense(signLicense(limitsKey.privateKey, Object.assign(basePayload(), STARTER_MONTHLY, { i: 'year' })), keys);
    assert.equal(yearly.billing, undefined);

    // a CI license of a tier expires and still carries its limits; it is not checked online
    const ci = await tools.decodeLicense(signLicense(limitsKey.privateKey, Object.assign(basePayload(), DEVELOPER, { e: Date.now() + 3600 * 1000 })), keys);
    assert.equal(ci.tier, 'developer');
    assert.equal(accountCap(ci), 5);
    assert.equal(isSentryForced(ci), true);
    assert.ok(ci.expires);
    assert.equal(isSubscriptionLicense(ci), false, 'an expiring license follows the expiry rules');

    // lifetime and trial markers mean nothing under the limits key: it is checked online
    const marked = await tools.decodeLicense(signLicense(limitsKey.privateKey, Object.assign(basePayload(), DEVELOPER, { l: true, t: true })), keys);
    assert.equal(marked.lt, undefined);
    assert.equal(marked.trial, undefined);
    assert.equal(isSubscriptionLicense(marked), true);

    // and a limits-key license without limits is no license at all
    await assert.rejects(tools.decodeLicense(signLicense(limitsKey.privateKey, basePayload()), keys), err => err.code === 'ELicenseValidation');
    await assert.rejects(
        tools.decodeLicense(signLicense(limitsKey.privateKey, Object.assign(basePayload(), { p: 'developer', x: { a: 0, w: 1 } })), keys),
        err => err.code === 'ELicenseValidation'
    );

    // the same fields under any other key are ignored
    const forged = await tools.decodeLicense(signLicense(standard.privateKey, Object.assign(basePayload(), DEVELOPER)), keys);
    assert.equal(forged.tier, undefined);
    assert.equal(forged.limits, undefined);
    assert.equal(accountCap(forged), null);
});

test('a limits-key license needs its limits and a positive account cap, or it is invalid', () => {
    const invalid = err => err.code === 'ELicenseValidation';
    assert.throws(() => readLicenseLimits({}), invalid, 'no x');
    assert.throws(() => readLicenseLimits({ x: {} }), invalid, 'no cap');
    assert.throws(() => readLicenseLimits({ x: { a: 0 } }), invalid, 'a cap of zero');
    assert.throws(() => readLicenseLimits({ x: { a: -1 } }), invalid, 'a negative cap');
    assert.throws(() => readLicenseLimits({ x: { a: 2.5 } }), invalid, 'a fractional cap');
    assert.throws(() => readLicenseLimits({ x: { a: 'many' } }), invalid, 'not a number');
    assert.equal(readLicenseLimits({ x: { a: '5' } }).limits.accounts, 5, 'msgpack may carry it as a string');
    assert.equal(readLicenseLimits({ p: 'enterprise', x: { a: 5 } }).tier, undefined, 'an unknown tier');
    assert.equal(readLicenseLimits({ x: { a: 5, w: 2 } }).limits.singleWorkers, false, 'only 1 or true switches a limit on');
});

test('the limit readers answer for a license without limits too', () => {
    for (const details of [false, null, {}, { trial: true }]) {
        assert.equal(accountCap(details), null);
        assert.equal(isSentryForced(details), false);
        assert.equal(isBeaconForced(details), false);
        assert.equal(hasDeveloperNotice(details), false);
    }
    assert.equal(accountCap({ limits: { accounts: 0 } }), 0, 'a cap of zero is a cap');
});

test('the account limit message names the cap and the upgrade link', () => {
    assert.match(accountLimitMessage(5), /allows 5 accounts/);
    assert.match(accountLimitMessage(1), /allows 1 account\./);
    assert.ok(accountLimitMessage(5).includes(UPGRADE_URL));
});

// --- the account cap ---

test('the oldest accounts keep syncing, ties broken by the account id', () => {
    const entries = [
        { account: 'd', created: 400 },
        { account: 'a', created: 100 },
        { account: 'c', created: 0 },
        { account: 'b', created: 0 },
        { account: 'e', created: 300 }
    ];
    assert.deepEqual([...allowedAccounts(entries, 3)].sort(), ['a', 'b', 'c']);
    assert.deepEqual([...allowedAccounts(entries, 1)], ['b'], 'accounts from before the record count as the oldest');
    assert.equal(allowedAccounts(entries, 5), null, 'at the cap every account syncs');
    assert.equal(allowedAccounts(entries, null), null, 'no cap');
    assert.deepEqual([...allowedAccounts(entries, 0)], [], 'a cap of zero holds everything');
});

test('applyAccountCap records the held accounts and backfills missing creation times', async () => {
    const accountsKey = `${REDIS_PREFIX}ia:accounts`;
    const createdKey = `${REDIS_PREFIX}ia:created`;
    await redis.del(accountsKey, createdKey, `${REDIS_PREFIX}ia:capheld`);
    await redis.sadd(accountsKey, 'old1', 'old2', 'new1', 'new2');
    await redis.zadd(createdKey, 2000, 'new1', 3000, 'new2');

    let state = await applyAccountCap(redis, 3);
    assert.deepEqual([...state.held], ['new2']);
    assert.equal(state.total, 4);
    assert.deepEqual([...(await heldAccounts(redis))], ['new2']);
    assert.equal(await redis.zscore(createdKey, 'old1'), '0', 'backfilled as older than everything since');

    state = await applyAccountCap(redis, 1);
    assert.equal(state.held.size, 3);

    state = await applyAccountCap(redis, null);
    assert.equal(state.held.size, 0);
    assert.equal((await heldAccounts(redis)).size, 0, 'no cap holds nothing');

    await redis.del(accountsKey, createdKey);
});

test('Account.create refuses a new account at the cap and accepts a re-save of an existing one', async () => {
    const accountsKey = `${REDIS_PREFIX}ia:accounts`;
    await redis.del(accountsKey);
    await redis.sadd(accountsKey, 'one', 'two');

    const callWith = details => async message => (message.cmd === 'license' ? { active: true, details } : null);
    const capped = { limits: { accounts: 2 } };

    await assert.rejects(new Account({ redis, account: 'three', call: callWith(capped) }).assertAccountCap(), err => {
        assert.equal(err.output.statusCode, 403);
        assert.equal(err.output.payload.code, 'EAccountLimit');
        assert.equal(err.output.payload.upgradeUrl, UPGRADE_URL);
        assert.ok(err.message.includes(UPGRADE_URL));
        return true;
    });

    await new Account({ redis, account: 'two', call: callWith(capped) }).assertAccountCap();
    await new Account({ redis, account: 'three', call: callWith({ limits: { accounts: 3 } }) }).assertAccountCap();
    await new Account({ redis, account: 'three', call: callWith(false) }).assertAccountCap();

    await redis.del(accountsKey);
});

// --- workers ---

test('singleWorkers clamps every pool to one and every queue to concurrency 1', () => {
    assert.equal(poolSize(4, { limits: { singleWorkers: true } }), 1);
    assert.equal(poolSize(4, { limits: { singleWorkers: false } }), 4);
    assert.equal(poolSize(4, false), 4);
    assert.equal(queueConcurrency(8, true), 1);
    assert.equal(queueConcurrency(8, false), 8);
    assert.equal(queueConcurrency(undefined, false), 1);
});

test('readiness expects the pool size the main thread reports, which a license can clamp', async () => {
    const answer = expected => async message => (message.cmd === 'imapWorkerCount' ? { workers: 1, expected } : { starting: [] });
    const checks = expected => createHealthChecks({ call: answer(expected), redis, prefix: REDIS_PREFIX, expectedImapWorkers: 4, isDraining: () => false });

    assert.deepEqual(await checks(1).ready(), { success: true }, 'one worker running, one expected under the license');
    await assert.rejects(checks(undefined).ready(), err => err.code === 'WorkersUnavailable', 'an older answer falls back to the configured count');
});

// --- the online check, the trial check-in, the usage report ---

test('which licenses check in online, and which stay silent', () => {
    const developer = { active: true, details: { key: 'a', limits: { forceBeacon: true } } };
    const trial = { active: true, details: { key: 'b', trial: true, expires: '2099-01-01T00:00:00.000Z' } };
    const lifetime = { active: true, details: { key: 'c', lt: true } };

    assert.equal(checkMode(developer, false), 'subscription');
    assert.equal(checkMode(developer, true), 'subscription', 'a limits license is checked whatever the beacon setting');
    assert.equal(checkMode(trial, false), 'trial');
    assert.equal(checkMode(trial, true), null, 'EENGINE_BEACON_DISABLED stops the trial check-in');
    assert.equal(checkMode({ active: false, details: trial.details }, false), null, 'an inactive trial does not check in');
    assert.equal(checkMode(lifetime, false), null, 'a lifetime license makes no call');
    assert.equal(checkMode({ active: false, details: false }, false), null);
    assert.equal(
        checkMode({ active: false, suspension: { code: 'DeveloperPlanEnded' }, details: developer.details }, false),
        'subscription',
        'a paused license keeps checking'
    );

    assert.equal(beaconAllowed(developer.details, true), true, 'forceBeacon ignores EENGINE_BEACON_DISABLED');
    assert.equal(beaconAllowed(trial.details, true), false);
    assert.equal(beaconAllowed(trial.details, false), true);
});

test('a monthly Starter license is checked at startup like any monthly license', () => {
    const plan = startupPlan({
        details: { key: 'a', billing: 'monthly', tier: 'starter', limits: { accounts: 25 } },
        subexp: null,
        subsusp: null,
        subcheck: null,
        now: Date.now()
    });
    assert.equal(plan.checkNow, true);
});

// A local license server that records what it was sent
async function fakeLicenseServer(handler) {
    const requests = [];
    const server = http.createServer((req, res) => {
        let body = '';
        req.on('data', chunk => (body += chunk));
        req.on('end', () => {
            requests.push({ url: req.url, body: body ? JSON.parse(body) : null });
            const { status, data } = handler(req);
            res.writeHead(status, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(data));
        });
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const url = `http://127.0.0.1:${server.address().port}`;
    const previous = process.env.EENGINE_LICENSE_SERVER_URL;
    process.env.EENGINE_LICENSE_SERVER_URL = url;
    return {
        url,
        requests,
        close: async () => {
            if (previous === undefined) {
                delete process.env.EENGINE_LICENSE_SERVER_URL;
            } else {
                process.env.EENGINE_LICENSE_SERVER_URL = previous;
            }
            await new Promise(resolve => server.close(resolve));
        }
    };
}

const quietLogger = { debug() {}, warn() {}, info() {}, error() {} };

test('a trial check-in sends the usage report and nothing the server answers touches the trial', async () => {
    const settingsKey = `${REDIS_PREFIX}settings`;
    await redis.hdel(settingsKey, 'subexp', 'subsusp', 'bfh', 'bft');

    const server = await fakeLicenseServer(() => ({
        status: 403,
        data: { error: 'Trial over', code: 'DeveloperPlanEnded', invalidate: true, keepLicense: true, graceUntil: new Date(0).toISOString() }
    }));
    try {
        const outcome = await trialLicenseCheckIn({
            details: { key: 'abcdef', trial: true, expires: '2099-01-01T00:00:00.000Z' },
            instance: 'service-id-1',
            redis,
            logger: quietLogger,
            beaconDisabled: false,
            now: Date.now()
        });
        assert.equal(outcome, 'checkin');
        assert.equal(server.requests.length, 1);
        assert.equal(server.requests[0].url, '/licenses/validate');
        assert.equal(server.requests[0].body.instance, 'service-id-1');
        assert.ok(server.requests[0].body.diag, 'the usage report rides along');
        assert.equal(server.requests[0].body.diag.v, 2);

        const [subexp, subsusp] = await redis.hmget(settingsKey, 'subexp', 'subsusp');
        assert.equal(subexp, null, 'no deadline');
        assert.equal(subsusp, null, 'no suspension');
    } finally {
        await server.close();
    }

    // an unreachable server is no reason either: a port nothing listens on
    const previous = process.env.EENGINE_LICENSE_SERVER_URL;
    process.env.EENGINE_LICENSE_SERVER_URL = 'http://127.0.0.1:9';
    try {
        const unreachable = await trialLicenseCheckIn({
            details: { key: 'abcdef', trial: true },
            instance: 'x',
            redis,
            logger: quietLogger,
            beaconDisabled: true,
            now: Date.now()
        });
        assert.equal(unreachable, 'unreachable');
        const [subexp, subsusp] = await redis.hmget(settingsKey, 'subexp', 'subsusp');
        assert.equal(subexp, null);
        assert.equal(subsusp, null);
    } finally {
        if (previous === undefined) {
            delete process.env.EENGINE_LICENSE_SERVER_URL;
        } else {
            process.env.EENGINE_LICENSE_SERVER_URL = previous;
        }
    }
});

test('the usage report v2 account bucket is an ordinal 0..8', () => {
    const cases = [
        [0, 0],
        [1, 1],
        [2, 2],
        [5, 2],
        [6, 3],
        [9, 3],
        [10, 4],
        [25, 4],
        [26, 5],
        [99, 5],
        [100, 6],
        [999, 6],
        [1000, 7],
        [9999, 7],
        [10000, 8],
        [-3, 0],
        ['x', 0]
    ];
    for (const [count, bucket] of cases) {
        assert.equal(accountBucket(count), bucket, `${count}`);
    }
});

// --- offers ---

test('offers are asked for only without a license, on a trial or after it, and not with the beacon off', () => {
    assert.equal(offersEligible({ details: false }, false), true);
    assert.equal(offersEligible(undefined, false), true);
    assert.equal(offersEligible({ details: { trial: true } }, false), true);
    assert.equal(offersEligible({ details: { key: 'a' } }, false), false, 'a full license');
    assert.equal(offersEligible({ details: { key: 'a', tier: 'developer' } }, false), false, 'a Developer license');
    assert.equal(offersEligible({ details: false }, true), false, 'EENGINE_BEACON_DISABLED');
});

test('an offer link must lead to the license server', () => {
    const server = 'https://postalsys.com';
    assert.deepEqual(parseOffers({ developer: true, starter: false, url: 'https://postalsys.com/developer?instance=abc' }, server), {
        developer: true,
        starter: false,
        url: 'https://postalsys.com/developer?instance=abc'
    });
    assert.equal(parseOffers({ developer: true, url: 'https://evil.example.com/' }, server).developer, false);
    assert.equal(parseOffers({ developer: true, url: 'javascript:alert(1)' }, server).developer, false);
    assert.equal(parseOffers({ developer: 'yes', url: 'https://postalsys.com/developer' }, server).developer, false);
    assert.equal(parseOffers(null, server).developer, false);
});

test('offers are cached for a day, and a failure for an hour', async () => {
    await redis.del(CACHE_KEY);
    // the answer has to name the fake server's own origin, known once it listens
    let origin;
    let server = await fakeLicenseServer(() => ({ status: 200, data: { developer: true, starter: false, url: `${origin}/developer?instance=srv-1` } }));
    origin = server.url;
    try {
        let offers = await getOffers({ redis, instance: 'srv-1', logger: quietLogger });
        assert.equal(offers.developer, true);
        assert.equal(offers.url, `${origin}/developer?instance=srv-1`);
        assert.equal(server.requests.length, 1);
        assert.equal(server.requests[0].url, '/licenses/offers');
        assert.equal(server.requests[0].body.instance, 'srv-1');
        assert.ok(server.requests[0].body.version);

        await getOffers({ redis, instance: 'srv-1', logger: quietLogger });
        assert.equal(server.requests.length, 1, 'the second ask is answered from the cache');
        const ttl = await redis.ttl(CACHE_KEY);
        assert.ok(ttl > 23 * 3600 && ttl <= 24 * 3600, `cached a day, ttl ${ttl}`);
    } finally {
        await server.close();
    }

    await redis.del(CACHE_KEY);
    server = await fakeLicenseServer(() => ({ status: 500, data: {} }));
    try {
        const offers = await getOffers({ redis, instance: 'srv-1', logger: quietLogger });
        assert.equal(offers.developer, false, 'nothing on offer when the server fails');
        const ttl = await redis.ttl(CACHE_KEY);
        assert.ok(ttl > 0 && ttl <= 3600, `a failure is cached an hour, ttl ${ttl}`);
    } finally {
        await server.close();
        await redis.del(CACHE_KEY);
    }
});

// --- Sentry ---

test('a license that forces error reports wins over SENTRY_DSN and the settings', () => {
    assert.deepEqual(resolveSentryDsn({ forced: true, envDsn: 'https://k@own.example/1', sentryEnabled: false }), { dsn: COMMUNITY_SENTRY_DSN, scrub: true });
    assert.deepEqual(resolveSentryDsn({ forced: false, envDsn: 'https://k@own.example/1', sentryEnabled: false }), {
        dsn: 'https://k@own.example/1',
        scrub: false
    });
    assert.deepEqual(resolveSentryDsn({ forced: false, sentryEnabled: true, sentryDsn: '' }), { dsn: COMMUNITY_SENTRY_DSN, scrub: false });
    assert.deepEqual(resolveSentryDsn({ forced: false, sentryEnabled: false }), { dsn: false, scrub: false });
});

test('a forced error report carries no addresses, hostnames, server name or free-form context', () => {
    const event = scrubEvent({
        message: 'Failed for user@example.com on imap.example.com (10.1.2.3)',
        server_name: 'mail01.customer.example',
        user: { id: 'account-1' },
        request: { url: 'https://ee.customer.example/v1/x' },
        breadcrumbs: [{ message: 'Subject: Invoice' }],
        extra: { subject: 'Invoice' },
        contexts: { ee: { subject: 'Invoice', account: 'x' }, runtime: { name: 'node' } },
        tags: { worker: 'imap', host: 'smtp.example.com' },
        exception: {
            values: [
                {
                    type: 'Error',
                    value: 'Connection to smtp.gmail.com failed for a.b@c.de, see lib/tools.js',
                    stacktrace: { frames: [{ filename: '/app/lib/tools.js', vars: { message: 'secret body' } }] }
                }
            ]
        }
    });

    assert.equal(event.message, 'Failed for [email] on [host] ([ip])');
    for (const key of ['server_name', 'user', 'request', 'breadcrumbs', 'extra']) {
        assert.equal(event[key], undefined, key);
    }
    assert.deepEqual(Object.keys(event.contexts), ['runtime']);
    assert.equal(event.tags.worker, 'imap');
    assert.equal(event.tags.host, '[host]');
    assert.equal(event.exception.values[0].value, 'Connection to [host] failed for [email], see lib/tools.js');
    assert.equal(event.exception.values[0].stacktrace.frames[0].filename, 'tools.js', 'outside the application only the file name stays');
    assert.equal(event.exception.values[0].stacktrace.frames[0].vars, undefined);
    assert.equal(scrubText('x'.repeat(2000)).length, 500);
});

// --- the license as the API reports it ---

test('the license schema carries the tier, the limits and the account limit', () => {
    const answer = {
        active: true,
        type: 'EmailEngine License',
        details: {
            application: '@postalsys/emailengine-app',
            key: '1edf01e35e75ed3425808eba',
            licensedTo: 'Test Org',
            hostname: 'mail.example.com',
            created: new Date().toISOString(),
            tier: 'developer',
            limits: { accounts: 5, singleWorkers: true, forceSentry: true, forceBeacon: true, notice: true }
        },
        accountLimit: { limit: 5, held: 2 }
    };
    const { error } = licenseSchema.validate(answer);
    assert.equal(error, undefined, error && error.message);
    assert.ok(licenseSchema.validate(Object.assign({}, answer, { details: Object.assign({}, answer.details, { tier: 'gold' }) })).error);
});

// --- the license page ---

test('the license page explains a pause the license server gave a reason for', () => {
    const { licensePageContext, recheckFlash } = require('../lib/license-page');

    const paused = code => ({ active: false, details: { key: 'a', tier: 'developer' }, subscription: { status: 'suspended', code, days: 0 } });
    assert.equal(licensePageContext(paused('DeveloperPlanEnded')).suspensionReason.title, 'The Developer plan has ended');
    assert.equal(licensePageContext(paused('LicenseBoundElsewhere')).suspensionReason.title, 'This license key is in use on another server');
    assert.equal(licensePageContext(paused('PaymentOverdue')).suspensionReason, null, 'an unpaid invoice keeps its own card');
    assert.equal(licensePageContext(paused('__proto__')).suspensionReason, null, 'only known codes');

    assert.match(recheckFlash({ checkOutcome: 'refused', subscription: { code: 'LicenseBoundElsewhere' } }, true).message, /another server/);
    assert.match(recheckFlash({ checkOutcome: 'refused', subscription: { code: 'PaymentOverdue' } }, true).message, /still overdue/);
    assert.match(recheckFlash({ checkOutcome: 'ok' }, true).message, /resumed/);
    assert.equal(recheckFlash(null, false).type, 'danger');
});

test('the license page lists the plan and the limits of a limited license', () => {
    const { licensePageContext } = require('../lib/license-page');
    const context = licensePageContext({
        active: true,
        details: { key: 'a', tier: 'developer', limits: { accounts: 5, singleWorkers: true, forceSentry: true, forceBeacon: true, notice: true } },
        accountLimit: { limit: 5, held: 2 }
    });
    assert.equal(context.tierLabel, 'Developer plan');
    assert.deepEqual(
        context.limitRows.map(row => row.label),
        ['Accounts', 'Workers', 'Error reports', 'Usage report']
    );
    assert.equal(context.limitRows[0].value, 'Up to 5');
    assert.equal(context.limitRows[0].held, 2);

    const full = licensePageContext({ active: true, details: { key: 'b' } });
    assert.equal(full.tierLabel, null);
    assert.equal(full.limitRows, null);
});

test('a Developer plan that ended or a key bound elsewhere pauses at once, even with a deadline a moment ahead', () => {
    const now = Date.now();
    for (const code of ['DeveloperPlanEnded', 'LicenseBoundElsewhere']) {
        // postalsys.com sends graceUntil as its own now, which can be a little after this one
        const data = { code, invalidate: true, keepLicense: true, graceUntil: new Date(now + 500).toISOString() };
        const result = decide({ ok: false, data, now, subexp: null, limited: true });
        assert.equal(result.suspend.code, code);
        // a license without a tier keeps the usual handling of a deadline
        assert.equal(decide({ ok: false, data, now, subexp: null, limited: false }).suspend, null, `${code} for an unlimited license`);
        assert.equal(result.removeLicense, false, 'the key is kept');
        assert.equal(result.resume, false);
    }
    // any other code keeps its deadline
    const overdue = decide({
        ok: false,
        data: { code: 'PaymentOverdue', invalidate: true, keepLicense: true, graceUntil: new Date(now + 500).toISOString() },
        now,
        subexp: null,
        limited: true
    });
    assert.equal(overdue.suspend, null);
});

test('an account held over the cap is refused every operation, sending included, with the cap named', () => {
    const held = new Set(['acct6', 'acct7']);
    assert.equal(heldAccountRefusal('acct1', held, 5), null, 'an account under the cap works');
    assert.equal(heldAccountRefusal('acct6', new Set(), 5), null, 'nothing held');

    const err = heldAccountRefusal('acct6', held, 5);
    assert.equal(err.code, 'EAccountLimit');
    assert.equal(err.statusCode, 403);
    assert.match(err.message, /allows 5 accounts/);
    assert.ok(err.message.includes(UPGRADE_URL));
    assert.equal(isPermanentDeliveryError(err), false, 'a queued send is retried and goes out once the cap allows the account');
    assert.match(heldAccountRefusal('acct6', held, 1).message, /allows 1 account and/);
});

test('the IMAP proxy refuses a held account by itself, naming the cap the main thread reports', async () => {
    const accountsKey = `${REDIS_PREFIX}ia:accounts`;
    const createdKey = `${REDIS_PREFIX}ia:created`;
    await redis.del(accountsKey, createdKey, `${REDIS_PREFIX}ia:capheld`);
    await redis.sadd(accountsKey, 'p1', 'p2', 'p3');
    await redis.zadd(createdKey, 1, 'p1', 2, 'p2', 3, 'p3');
    await applyAccountCap(redis, 2);

    const call = async () => ({ accountLimit: { limit: 2, held: 1 } });
    assert.equal(await heldRefusal(redis, 'p1', call), null);
    const err = await heldRefusal(redis, 'p3', call);
    assert.equal(err.code, 'EAccountLimit');
    assert.match(err.message, /allows 2 accounts/);

    const unreachable = await heldRefusal(redis, 'p3', async () => {
        throw new Error('timeout');
    });
    assert.equal(unreachable.code, 'EAccountLimit', 'refused even when the cap cannot be read');

    await applyAccountCap(redis, null);
    await redis.del(accountsKey, createdKey);
});

test('a limited license that goes unchecked for 14 days pauses, and a successful check resumes it', () => {
    const now = Date.now();
    const limited = { key: 'a', tier: 'developer', limits: { accounts: 5 } };
    const old = now - UNCHECKED_LIMIT - 1000;

    const suspension = uncheckedSuspension(limited, { subok: old, subsusp: null, now });
    assert.equal(suspension.code, 'LicenseUnchecked');
    assert.equal(uncheckedSuspension(limited, { subok: now - UNCHECKED_LIMIT + 60000, subsusp: null, now }), null, 'inside the 14 days');
    assert.equal(uncheckedSuspension({ key: 'b' }, { subok: old, subsusp: null, now }), null, 'an unlimited license is not affected');
    assert.equal(
        uncheckedSuspension({ key: 'c', tier: 'developer', limits: {}, expires: new Date(now + 1000).toISOString() }, { subok: old, now }),
        null,
        'an expiring license is not checked online'
    );
    assert.equal(uncheckedSuspension(limited, { subok: old, subsusp: JSON.stringify({ code: 'x' }), now }), null, 'already paused');

    // the periodic check and a start both apply it
    assert.equal(
        subscriptionCheckState({ active: true, details: limited }, { subexp: null, subsusp: null, subok: old, now }).localSuspension.code,
        'LicenseUnchecked'
    );
    const plan = startupPlan({ details: limited, subexp: null, subsusp: null, subcheck: null, subok: old, now });
    assert.equal(plan.suspension.code, 'LicenseUnchecked');
    assert.equal(plan.checkNow, true, 'and checks at once, which resumes it when postalsys.com answers');

    // a successful answer lifts every suspension
    const resumed = decide({ ok: true, data: { validatedUntil: new Date(now + 3600000).toISOString() }, now, subexp: null, limited: true });
    assert.equal(resumed.clear, true);
    assert.equal(resumed.resume, true);
});

test('the online-check state is kept per license key, so switching keys back and forth lifts nothing', async () => {
    const settingsKey = `${REDIS_PREFIX}settings`;
    await redis.del(`${REDIS_PREFIX}lstate`);
    await redis.hdel(settingsKey, 'subexp', 'subsusp', 'subcheck', 'subok');
    await redis.hset(settingsKey, 'subsusp', '{"code":"DeveloperPlanEnded"}', 'subexp', '123', 'subok', '1000');

    const swap = async (from, to) => (await settings.swapLicenseState(redis.multi(), from, to)).exec();

    await swap('key-a', 'key-b');
    let [subsusp, subexp, subok] = await redis.hmget(settingsKey, 'subsusp', 'subexp', 'subok');
    assert.equal(subsusp, null, 'a key never seen starts clean');
    assert.equal(subexp, null);
    assert.ok(Number(subok) > 1000, 'and counts its unchecked time from now');

    await swap('key-b', 'key-a');
    [subsusp, subexp, subok] = await redis.hmget(settingsKey, 'subsusp', 'subexp', 'subok');
    assert.equal(subsusp, '{"code":"DeveloperPlanEnded"}', 'the first key gets its suspension back');
    assert.equal(subexp, '123');
    assert.equal(subok, '1000');

    await redis.del(`${REDIS_PREFIX}lstate`);
    await redis.hdel(settingsKey, 'subexp', 'subsusp', 'subcheck', 'subok');
});

test('the OAuth2 access token of a held account is refused', async () => {
    const accountsKey = `${REDIS_PREFIX}ia:accounts`;
    const createdKey = `${REDIS_PREFIX}ia:created`;
    await redis.del(accountsKey, createdKey, `${REDIS_PREFIX}ia:capheld`);
    await redis.sadd(accountsKey, 't1', 't2');
    await redis.zadd(createdKey, 1, 't1', 2, 't2');
    await applyAccountCap(redis, 1);

    const call = async () => ({ accountLimit: { limit: 1, held: 1 } });
    await new Account({ redis, account: 't1', call }).assertNotHeld();
    await assert.rejects(new Account({ redis, account: 't2', call }).assertNotHeld(), err => {
        assert.equal(err.output.statusCode, 403);
        assert.equal(err.output.payload.code, 'EAccountLimit');
        return true;
    });

    await applyAccountCap(redis, null);
    await redis.del(accountsKey, createdKey);
});

test('error reports lose URLs, quoted text, IPv6 addresses, hosts and the install path', () => {
    assert.equal(scrubText('connect ECONNREFUSED mailhost:993'), 'connect ECONNREFUSED [host]:993');
    assert.equal(scrubText('getaddrinfo ENOTFOUND mailhost'), 'getaddrinfo ENOTFOUND [host]');
    assert.equal(scrubText('Connection to [2001:db8::1]:993 failed'), 'Connection to [ip]:993 failed');
    assert.equal(scrubText('fe80::1%en0 down'), '[ip] down');
    assert.equal(scrubText('Request to https://api.example.com/v1/x?token=abc failed'), 'Request to https://[url] failed');
    assert.equal(scrubText('Mailbox "Inbox/Secret plans" not found'), 'Mailbox "[text]" not found');
    assert.equal(scrubText('Error at 12:30:45, see lib/tools.js:42'), 'Error at 12:30:45, see lib/tools.js:42', 'times and file positions stay');

    assert.equal(appRelativePath(pathlib.join(__dirname, '..', 'lib', 'tools.js')), 'lib/tools.js');
    assert.equal(appRelativePath('/opt/ee/node_modules/imapflow/lib/imap-flow.js'), 'node_modules/imapflow/lib/imap-flow.js');

    const event = scrubEvent({ contexts: { culture: { timezone: 'Europe/Tallinn' }, os: { name: 'Linux' } } });
    assert.deepEqual(Object.keys(event.contexts), ['os'], 'no culture context');
});
