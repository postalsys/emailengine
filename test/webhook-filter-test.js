'use strict';

// The code-free webhook route filter (lib/webhook-filter.js): a pure module, no Redis

const test = require('node:test');
const assert = require('node:assert').strict;

const { filterSchema, normalizeFilter, compileFilter, hasScripts, FIELD_PATH } = require('../lib/webhook-filter');

const messageNew = (overrides = {}) =>
    Object.assign(
        {
            serviceUrl: 'https://ee.example.com',
            account: 'acc1',
            date: '2026-12-02T10:00:00.000Z',
            path: 'INBOX',
            specialUse: '\\Inbox',
            event: 'messageNew',
            data: {
                id: 'AAAA',
                path: 'INBOX',
                subject: 'Quarterly report',
                from: { name: 'Ana', address: 'ana@example.com' },
                text: { id: 'T1', plain: 'Hello', html: '<p>Hello</p>' },
                labels: ['\\Inbox'],
                messageSpecialUse: '\\Inbox'
            },
            _route: { id: 'r1' }
        },
        overrides
    );

test('webhook route filter', async t => {
    await t.test('events: listed names match, others do not, "*" matches all', () => {
        const { matches } = compileFilter({ events: ['messageNew', 'messageBounce'] });
        assert.equal(matches(messageNew()), true);
        assert.equal(matches(messageNew({ event: 'messageBounce' })), true);
        assert.equal(matches(messageNew({ event: 'messageDeleted' })), false);
        assert.equal(compileFilter({ events: ['*'] }).matches(messageNew({ event: 'anything' })), true);
    });

    await t.test('an empty or missing event list matches nothing', () => {
        assert.equal(compileFilter({ events: [] }).matches(messageNew()), false);
        assert.equal(compileFilter(null).matches(messageNew()), false);
        assert.equal(compileFilter({ events: ['*'] }).matches(null), false);
    });

    await t.test('accounts narrow the events', () => {
        const { matches } = compileFilter({ events: ['*'], accounts: ['acc1', 'acc2'] });
        assert.equal(matches(messageNew()), true);
        assert.equal(matches(messageNew({ account: 'acc3' })), false);
        assert.equal(matches(messageNew({ account: undefined })), false);
    });

    await t.test('paths match the INBOX in any case, and other folders exactly', () => {
        const { matches } = compileFilter({ events: ['*'], paths: ['inbox', 'Archive/2026'] });
        assert.equal(matches(messageNew()), true);
        assert.equal(matches(messageNew({ path: 'Archive/2026', data: { path: 'Archive/2026' } })), true);
        assert.equal(matches(messageNew({ path: 'archive/2026', data: { path: 'archive/2026' } })), false);
        assert.equal(matches(messageNew({ path: 'Sent', specialUse: '\\Sent', data: { path: 'Sent' } })), false);
    });

    await t.test('a special-use entry matches the folder flag, the message flag or a Gmail label', () => {
        const { matches } = compileFilter({ events: ['*'], paths: ['\\Inbox'] });
        assert.equal(matches(messageNew()), true);
        // Gmail lists from All Mail, the label says Inbox
        assert.equal(matches(messageNew({ path: '[Gmail]/All Mail', specialUse: '\\All', data: { labels: ['\\Inbox'] } })), true);
        assert.equal(matches(messageNew({ path: '[Gmail]/All Mail', specialUse: '\\All', data: { labels: ['\\Sent'] } })), false);
        assert.equal(matches(messageNew({ path: 'X', specialUse: null, data: { messageSpecialUse: '\\Inbox' } })), true);
    });

    await t.test('an event with no folder never matches a route that lists paths', () => {
        const { matches } = compileFilter({ events: ['*'], paths: ['INBOX'] });
        assert.equal(matches({ account: 'acc1', event: 'accountAdded', data: {} }), false);
    });

    await t.test('no fields: no projection, the whole payload goes', () => {
        assert.equal(compileFilter({ events: ['*'] }).project, null);
    });

    await t.test('fields: only the listed paths, event always, missing ones left out', () => {
        const { project } = compileFilter({
            events: ['*'],
            fields: ['account', 'data.subject', 'data.from.address', 'data.text.plain', 'data.nope', 'missing']
        });
        assert.deepEqual(project(messageNew()), {
            event: 'messageNew',
            account: 'acc1',
            data: { subject: 'Quarterly report', from: { address: 'ana@example.com' }, text: { plain: 'Hello' } }
        });
    });

    await t.test('a projection copies values, so the source payload is not shared', () => {
        const payload = messageNew();
        const result = compileFilter({ events: ['*'], fields: ['data.from'] }).project(payload);
        result.data.from.address = 'changed';
        assert.equal(payload.data.from.address, 'ana@example.com');
    });

    await t.test('a projection never reads inherited properties', () => {
        const { project } = compileFilter({ events: ['*'], fields: ['constructor', 'data.constructor', 'toString'] });
        assert.deepEqual(project(messageNew()), { event: 'messageNew' });
        // a stored field path that is not one is skipped at run time too
        assert.deepEqual(compileFilter({ events: ['*'], fields: ['__proto__.polluted', 'data..x'] }).project(messageNew()), { event: 'messageNew' });
        assert.equal({}.polluted, undefined);
    });

    await t.test('field paths: top-level names and data paths up to three keys', () => {
        // `data` on its own is a top-level name: the whole data object
        for (const ok of ['account', 'event', 'data', 'data.id', 'data.text.plain', 'data.a.b.c']) {
            assert.ok(FIELD_PATH.test(ok), ok);
        }
        for (const bad of ['', 'data.', 'data.a.b.c.d', 'other.x', '__proto__', '1abc', 'a-b', 'data.__proto__', 'data.$x']) {
            assert.ok(!FIELD_PATH.test(bad), bad);
        }
    });

    await t.test('schema: events required, limits on every list, unknown keys refused', () => {
        assert.ok(filterSchema.validate({}).error);
        assert.ok(filterSchema.validate({ events: [] }).error);
        assert.ok(!filterSchema.validate({ events: ['messageNew'] }).error);
        assert.ok(filterSchema.validate({ events: ['messageNew'], regex: '.*' }).error);
        assert.ok(filterSchema.validate({ events: new Array(65).fill(0).map((x, i) => `e${i}`) }).error);
        assert.ok(filterSchema.validate({ events: ['a'], accounts: new Array(101).fill(0).map((x, i) => `a${i}`) }).error);
        assert.ok(filterSchema.validate({ events: ['a'], fields: ['data.a.b.c.d'] }).error);
        assert.ok(filterSchema.validate({ events: ['a', 'a'] }).error, 'duplicates are refused');
    });

    await t.test('normalize: "*" swallows the other events, empty lists are dropped', () => {
        assert.deepEqual(normalizeFilter({ events: ['messageNew', '*'], accounts: [], paths: ['INBOX'] }), { events: ['*'], paths: ['INBOX'] });
    });

    await t.test('hasScripts: a non-blank fn or map', () => {
        assert.equal(hasScripts({ fn: 'return true;' }), true);
        assert.equal(hasScripts({ map: 'return payload;' }), true);
        assert.equal(hasScripts({ fn: '  ', map: null }), false);
        assert.equal(hasScripts({ filter: { events: ['*'] } }), false);
        assert.equal(hasScripts(null), false);
    });
});
