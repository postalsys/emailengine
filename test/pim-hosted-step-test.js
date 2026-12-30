'use strict';

// The calendar and contacts step of the hosted setup form (lib/pim/hosted-step.js) and the DAV login
// check behind it (lib/pim/dav-check.js): asked only when new accounts sync calendars or contacts,
// an app password when the calendar server refuses the mail password, and a way to skip.

const test = require('node:test');
const assert = require('node:assert').strict;

const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const exitWhenStandalone = require('./helpers/exit-standalone');
const hostedStep = require('../lib/pim/hosted-step');
const { checkDavLogin } = require('../lib/pim/dav-check');
const { compileView } = require('./helpers/admin-templates');

registerRedisTeardown(redis);
exitWhenStandalone();

const hostedDavStep = opts => hostedStep.hostedDavStep({ countProbe: async () => {}, ...opts });
const settings = values => ({ getMulti: async () => values });
const account = () => ({ email: 'ann@example.com', imap: { host: 'imap.example.com', auth: { user: 'ann', pass: 'mail-pass' } } });

test('hostedDavStep()', async t => {
    await t.test('counts a login check against the setup link before it connects, and nothing else', async () => {
        const spent = async () => {
            throw Object.assign(new Error('Too many attempts'), { statusCode: 429 });
        };
        const check = async () => assert.fail('no check');
        const step = (payload, defaults) => hostedDavStep({ payload, accountData: account(), settings: settings(defaults), check, countProbe: spent });
        await assert.rejects(step({}, { calendarSyncDefault: true }), { statusCode: 429 });
        assert.equal(await step({ dav_skip: true }, { calendarSyncDefault: true }), null);
        assert.equal(await step({}, {}), null);
    });

    await t.test('does nothing while new accounts sync neither calendars nor contacts', async () => {
        const check = async () => assert.fail('no check');
        assert.equal(await hostedDavStep({ payload: {}, accountData: account(), settings: settings({}), check }), null);
    });

    await t.test('goes on when the calendar server takes the mail password, or does not answer', async () => {
        for (const result of ['ok', 'none']) {
            const data = account();
            const seen = [];
            const check = async opts => {
                seen.push(opts.pass);
                return result;
            };
            assert.equal(await hostedDavStep({ payload: {}, accountData: data, settings: settings({ calendarSyncDefault: true }), check }), null);
            assert.deepEqual(seen, ['mail-pass']);
            assert.ok(!data.dav);
            assert.deepEqual([data.calendarSync, data.contactSync, data.taskSync], [true, false, false], 'the defaults are settled on the account');
        }
    });

    await t.test('asks for an app password on a refusal, and stores the one that works', async () => {
        const services = [];
        const refused = async opts => {
            services.push(opts.service);
            return 'refused';
        };
        assert.deepEqual(await hostedDavStep({ payload: {}, accountData: account(), settings: settings({ contactSyncDefault: true }), check: refused }), {
            wrongAppPassword: false
        });
        assert.deepEqual(
            await hostedDavStep({ payload: { dav_pass: 'bad' }, accountData: account(), settings: settings({ contactSyncDefault: true }), check: refused }),
            { wrongAppPassword: true }
        );
        assert.deepEqual(services, ['carddav', 'carddav'], 'only contacts sync, so the CardDAV server is asked');

        const data = account();
        const accepted = async opts => (opts.pass === 'app-pass' ? 'ok' : 'refused');
        assert.equal(
            await hostedDavStep({ payload: { dav_pass: 'app-pass' }, accountData: data, settings: settings({ contactSyncDefault: true }), check: accepted }),
            null
        );
        assert.deepEqual(data.dav, { auth: { user: 'ann', pass: 'app-pass' } });
    });

    await t.test('skipping creates the account without calendar and contacts sync', async () => {
        const data = account();
        const check = async () => assert.fail('no check');
        assert.equal(await hostedDavStep({ payload: { dav_skip: true }, accountData: data, settings: settings({ calendarSyncDefault: true }), check }), null);
        assert.equal(data.calendarSync, false);
        assert.equal(data.contactSync, false);
        assert.equal(data.taskSync, false);
    });

    await t.test('tasks alone ask the CalDAV server, where tasks live', async () => {
        const services = [];
        const check = async opts => {
            services.push(opts.service);
            return 'ok';
        };
        const data = account();
        assert.equal(await hostedDavStep({ payload: {}, accountData: data, settings: settings({ taskSyncDefault: true }), check }), null);
        assert.deepEqual(services, ['caldav']);
        assert.deepEqual([data.calendarSync, data.contactSync, data.taskSync], [false, false, true]);
    });
});

test('checkDavLogin()', async t => {
    const answer = status => () => async () =>
        new Response(status === 207 ? '<d:multistatus xmlns:d="DAV:"/>' : '', {
            status,
            headers: status === 401 ? { 'www-authenticate': 'Basic realm="dav"' } : {}
        });
    const candidates = async ({ service }) => (service === 'caldav' ? ['https://dav.example.com/', 'https://other.example.com/'] : []);

    await t.test('ok when a server takes the login', async () => {
        assert.equal(await checkDavLogin({ email: 'ann@example.com', user: 'ann', pass: 'x', fetchFor: answer(207), candidates }), 'ok');
    });
    await t.test('refused when a server answers 401', async () => {
        assert.equal(await checkDavLogin({ email: 'ann@example.com', user: 'ann', pass: 'x', fetchFor: answer(401), candidates }), 'refused');
    });
    await t.test('none when nothing answers, or there is no server for the service', async () => {
        const failing = () => async () => {
            throw new Error('ECONNREFUSED');
        };
        assert.equal(await checkDavLogin({ email: 'ann@example.com', user: 'ann', pass: 'x', fetchFor: failing, candidates }), 'none');
        assert.equal(await checkDavLogin({ email: 'ann@example.com', service: 'carddav', user: 'ann', pass: 'x', fetchFor: answer(207), candidates }), 'none');
    });
    await t.test('never asks the IMAP host the visitor typed', async () => {
        const seen = [];
        await checkDavLogin({
            email: 'ann@example.com',
            imapHost: 'internal.example',
            user: 'ann',
            pass: 'x',
            fetchFor: answer(207),
            candidates: async opts => {
                seen.push(opts);
                return [];
            }
        });
        assert.deepEqual(seen, [{ email: 'ann@example.com', service: 'caldav' }]);
    });
});

test('the app password page carries the submission and offers a skip', () => {
    const page = compileView('accounts/register/dav-password.hbs');
    const html = page({
        values: { data: 'blob', sig: 'sig', email: 'ann@example.com', imap_host: 'imap.example.com' },
        connectionFieldNames: ['imap_host'],
        wrongAppPassword: true,
        crumb: 'c'
    });
    assert.match(html, /name="imap_host" value="imap\.example\.com"/);
    assert.match(html, /name="dav_skip" value="true"/);
    assert.match(html, /That app password didn't work/);
});
