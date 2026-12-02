'use strict';

// What a credential may write to a webhook route (lib/webhook-route-policy.js): a pure module

const test = require('node:test');
const assert = require('node:assert').strict;

const policy = require('../lib/webhook-route-policy');

const { parseHostEntry, targetHostAllowed, isSelfTarget } = policy;

const UNRESTRICTED = { unrestricted: true, account: null };
const RESTRICTED = { unrestricted: false, account: null };
const BOUND = { unrestricted: false, account: 'acc1' };
const RESTRICTED_TOKEN = { unrestricted: false, account: null, tokenId: 'b'.repeat(64) };
const UNRESTRICTED_TOKEN = { unrestricted: true, account: null, tokenId: 'a'.repeat(64) };

const throwsCode = (fn, code) =>
    assert.throws(fn, err => {
        assert.ok(err instanceof policy.PolicyError);
        assert.equal(err.statusCode, 403);
        assert.equal(err.code, code);
        return true;
    });

test('allowlist entries', async t => {
    await t.test('hosts are parsed the way a URL parser spells them', () => {
        assert.deepEqual(parseHostEntry('Hooks.Example.COM.'), { host: 'hooks.example.com', port: '', wildcard: false });
        assert.deepEqual(parseHostEntry('hooks.example.com:8443'), { host: 'hooks.example.com', port: '8443', wildcard: false });
        // the https default reads as no port
        assert.deepEqual(parseHostEntry('hooks.example.com:443'), { host: 'hooks.example.com', port: '', wildcard: false });
        assert.deepEqual(parseHostEntry('*.example.com'), { host: 'example.com', port: '', wildcard: true });
        assert.deepEqual(parseHostEntry('192.0.2.10'), { host: '192.0.2.10', port: '', wildcard: false });
        assert.deepEqual(parseHostEntry('2001:db8::1'), { host: '2001:db8::1', port: '', wildcard: false });
        assert.deepEqual(parseHostEntry('[2001:db8::1]:8443'), { host: '2001:db8::1', port: '8443', wildcard: false });
    });

    await t.test('anything that is not a host is refused', () => {
        for (const bad of [
            '',
            ' ',
            'https://hooks.example.com',
            'hooks.example.com/path',
            'user@hooks.example.com',
            '*',
            '*.',
            'a*.example.com',
            '*.*.example.com',
            'host name',
            '*.192.0.2.1',
            'example.com:99999',
            null,
            42
        ]) {
            assert.equal(parseHostEntry(bad), null, String(bad));
        }
    });
});

test('target host allowlist', async t => {
    const list = ['hooks.example.com', 'crm.example.org:8443', '*.example.net', '192.0.2.10', '2001:db8::1'];

    await t.test('an exact host matches, in any case and with a trailing dot', () => {
        assert.equal(targetHostAllowed('https://hooks.example.com/x', list), true);
        assert.equal(targetHostAllowed('https://HOOKS.example.com/x', list), true);
        assert.equal(targetHostAllowed('https://hooks.example.com./x', list), true);
        assert.equal(targetHostAllowed('https://other.example.com/x', list), false);
        // a subdomain of an exact entry is not the entry
        assert.equal(targetHostAllowed('https://a.hooks.example.com/x', list), false);
    });

    await t.test('https only', () => {
        assert.equal(targetHostAllowed('http://hooks.example.com/x', list), false);
        assert.equal(targetHostAllowed('ftp://hooks.example.com/x', list), false);
        assert.equal(targetHostAllowed('not a url', list), false);
    });

    await t.test('ports: none listed allows 443 only, a listed port only that port', () => {
        assert.equal(targetHostAllowed('https://hooks.example.com:443/x', list), true);
        assert.equal(targetHostAllowed('https://hooks.example.com:8443/x', list), false);
        assert.equal(targetHostAllowed('https://crm.example.org:8443/x', list), true);
        assert.equal(targetHostAllowed('https://crm.example.org/x', list), false);
        assert.equal(targetHostAllowed('https://crm.example.org:9443/x', list), false);
    });

    await t.test('a wildcard matches subdomains, not the domain itself or a lookalike', () => {
        assert.equal(targetHostAllowed('https://a.example.net/x', list), true);
        assert.equal(targetHostAllowed('https://a.b.example.net/x', list), true);
        assert.equal(targetHostAllowed('https://example.net/x', list), false);
        assert.equal(targetHostAllowed('https://evilexample.net/x', list), false);
        assert.equal(targetHostAllowed('https://example.net.evil.com/x', list), false);
    });

    await t.test('IP literals match exactly, whatever spelling the URL uses', () => {
        assert.equal(targetHostAllowed('https://192.0.2.10/x', list), true);
        // shorthand and hex forms are the same address to the URL parser
        assert.equal(targetHostAllowed('https://0xc000020a/x', list), true);
        assert.equal(targetHostAllowed('https://192.0.2.11/x', list), false);
        assert.equal(targetHostAllowed('https://[2001:db8::1]/x', list), true);
        assert.equal(targetHostAllowed('https://[2001:db8:0::1]/x', list), true);
        assert.equal(targetHostAllowed('https://[2001:db8::2]/x', list), false);
    });

    await t.test('userinfo can not pass for the host', () => {
        assert.equal(targetHostAllowed('https://hooks.example.com@evil.example.org/x', list), false);
        assert.equal(targetHostAllowed('https://user:pass@hooks.example.com/x', list), true);
    });

    await t.test('an empty or broken list allows nothing', () => {
        assert.equal(targetHostAllowed('https://hooks.example.com/x', []), false);
        assert.equal(targetHostAllowed('https://hooks.example.com/x', null), false);
        assert.equal(targetHostAllowed('https://hooks.example.com/x', ['not a host']), false);
    });
});

test('self targets', async t => {
    const instance = { serviceUrl: 'https://ee.example.com', apiHost: '0.0.0.0', apiPort: 3000 };

    await t.test('the service URL host on any port', () => {
        assert.equal(isSelfTarget('https://ee.example.com/v1/x', instance), true);
        assert.equal(isSelfTarget('https://EE.example.com.:8443/v1/x', instance), true);
        assert.equal(isSelfTarget('https://other.example.com/', instance), false);
    });

    await t.test('loopback on the API port', () => {
        assert.equal(isSelfTarget('https://127.0.0.1:3000/', instance), true);
        assert.equal(isSelfTarget('https://localhost:3000/', instance), true);
        assert.equal(isSelfTarget('https://[::1]:3000/', instance), true);
        assert.equal(isSelfTarget('https://127.1.2.3:3000/', instance), true);
        assert.equal(isSelfTarget('https://0.0.0.0:3000/', instance), true);
        assert.equal(isSelfTarget('https://[::]:3000/', instance), true);
        // an IPv4-mapped loopback address is loopback too
        assert.equal(isSelfTarget('https://[::ffff:127.0.0.1]:3000/', instance), true);
        assert.equal(isSelfTarget('https://api.localhost:3000/', instance), true);
        assert.equal(isSelfTarget('https://10.0.0.1:3000/', instance), false);
        assert.equal(isSelfTarget('https://127.0.0.1:4000/', instance), false);
    });

    await t.test('the API listener host and port', () => {
        const bound = { apiHost: '10.0.0.5', apiPort: 443 };
        assert.equal(isSelfTarget('https://10.0.0.5/', bound), true);
        assert.equal(isSelfTarget('https://10.0.0.5:8443/', bound), false);
        assert.equal(isSelfTarget('https://10.0.0.6/', bound), false);
    });

    await t.test('nothing configured, nothing refused', () => {
        assert.equal(isSelfTarget('https://hooks.example.com/', {}), false);
        assert.equal(isSelfTarget('https://hooks.example.com/', { serviceUrl: 'not a url' }), false);
    });
});

test('write rules', async t => {
    await t.test('scripts: only an unrestricted writer sets them or touches a scripted route', () => {
        policy.assertScriptRules(UNRESTRICTED, { setsScripts: true, existingHasScripts: true });
        policy.assertScriptRules(RESTRICTED, { setsScripts: false, existingHasScripts: false });
        throwsCode(() => policy.assertScriptRules(RESTRICTED, { setsScripts: true, existingHasScripts: false }), 'ScriptsNotAllowed');
        throwsCode(() => policy.assertScriptRules(BOUND, { setsScripts: true, existingHasScripts: false }), 'ScriptsNotAllowed');
        // re-enabling, renaming or retargeting a scripted route is a change to it
        throwsCode(() => policy.assertScriptRules(RESTRICTED, { setsScripts: false, existingHasScripts: true }), 'ScriptedRouteLocked');
    });

    await t.test('targets: allowlist and self-target apply to restricted writers only', () => {
        const context = { allowedHosts: ['hooks.example.com', 'ee.example.com'], serviceUrl: 'https://ee.example.com', apiPort: 3000 };
        policy.assertTargetAllowed(UNRESTRICTED, 'http://anything.internal/', context);
        policy.assertTargetAllowed(RESTRICTED, 'https://hooks.example.com/x', context);
        throwsCode(() => policy.assertTargetAllowed(RESTRICTED, 'https://other.example.com/x', context), 'TargetHostNotAllowed');
        throwsCode(() => policy.assertTargetAllowed(BOUND, 'http://hooks.example.com/x', context), 'TargetHostNotAllowed');
        // listed, but it is this instance
        throwsCode(() => policy.assertTargetAllowed(RESTRICTED, 'https://ee.example.com/x', context), 'SelfTarget');
        throwsCode(() => policy.assertTargetAllowed(RESTRICTED, 'https://hooks.example.com/x', { allowedHosts: [] }), 'TargetHostNotAllowed');
    });

    await t.test('caps: 50 per bound token, 500 for restricted writers together, none for unrestricted', () => {
        policy.assertRouteCaps(UNRESTRICTED, { byToken: 10000, restricted: 10000 });
        policy.assertRouteCaps(BOUND, { byToken: 49, restricted: 499 });
        throwsCode(() => policy.assertRouteCaps(BOUND, { byToken: 50, restricted: 0 }), 'RouteLimitReached');
        // an unbound restricted token is not capped per token, only by the instance total
        policy.assertRouteCaps(RESTRICTED, { byToken: 400, restricted: 499 });
        throwsCode(() => policy.assertRouteCaps(RESTRICTED, { byToken: 0, restricted: 500 }), 'RouteLimitReached');
        assert.equal(policy.MAX_ROUTES_PER_BOUND_TOKEN, 50);
        assert.equal(policy.MAX_RESTRICTED_ROUTES, 500);
    });

    await t.test('account: a bound writer always binds to its own account', () => {
        assert.equal(policy.resolveRouteAccount(BOUND, undefined, null), 'acc1');
        assert.equal(policy.resolveRouteAccount(BOUND, 'acc1', null), 'acc1');
        // clearing the binding is not possible either
        assert.equal(policy.resolveRouteAccount(BOUND, null, 'acc1'), 'acc1');
        throwsCode(() => policy.resolveRouteAccount(BOUND, 'acc2', null), 'AccountMismatch');
        assert.equal(policy.resolveRouteAccount(RESTRICTED, undefined, 'acc5'), 'acc5');
        assert.equal(policy.resolveRouteAccount(RESTRICTED, null, 'acc5'), null);
        assert.equal(policy.resolveRouteAccount(UNRESTRICTED, 'acc7', null), 'acc7');
    });

    await t.test("a bound route's filter may not name other accounts", () => {
        policy.assertFilterMatchesAccount({ events: ['*'], accounts: ['acc1'] }, 'acc1');
        policy.assertFilterMatchesAccount({ events: ['*'] }, 'acc1');
        policy.assertFilterMatchesAccount({ events: ['*'], accounts: ['x', 'y'] }, null);
        policy.assertFilterMatchesAccount(null, 'acc1');
        assert.throws(
            () => policy.assertFilterMatchesAccount({ events: ['*'], accounts: ['acc1', 'acc2'] }, 'acc1'),
            err => err.statusCode === 400 && err.code === 'FilterAccountMismatch'
        );
    });

    await t.test('writerMeta: provenance and markers for every kind of writer', () => {
        assert.deepEqual(policy.writerMeta(RESTRICTED_TOKEN, { created: true }), {
            updatedBy: 'b'.repeat(64),
            createdBy: 'b'.repeat(64),
            createdByToken: 'b'.repeat(64),
            createdRestricted: true,
            restrictedTarget: true
        });
        assert.deepEqual(policy.writerMeta(UNRESTRICTED_TOKEN, { created: true }), {
            updatedBy: 'a'.repeat(64),
            createdBy: 'a'.repeat(64),
            createdByToken: 'a'.repeat(64),
            createdRestricted: undefined,
            restrictedTarget: undefined
        });
        assert.deepEqual(policy.writerMeta(policy.ADMIN_WRITER, { created: true }), {
            updatedBy: 'admin',
            createdBy: 'admin',
            createdByToken: undefined,
            createdRestricted: undefined,
            restrictedTarget: undefined
        });
        // an update without a new target leaves the marker alone, a retarget rewrites it
        assert.deepEqual(policy.writerMeta(RESTRICTED_TOKEN), { updatedBy: 'b'.repeat(64) });
        assert.deepEqual(policy.writerMeta(RESTRICTED_TOKEN, { retargeted: true }), { updatedBy: 'b'.repeat(64), restrictedTarget: true });
        const cleared = policy.writerMeta(policy.ADMIN_WRITER, { retargeted: true });
        assert.ok('restrictedTarget' in cleared);
        assert.equal(cleared.restrictedTarget, undefined);
        // a caller without a token id (tokens disabled) reads as the API
        assert.equal(policy.writerMeta({ unrestricted: true, tokenId: null }).updatedBy, 'api');
    });
});
