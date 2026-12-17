'use strict';

// The "Which emails to send" card of the AI page (lib/ui-routes/ai-config-routes.js,
// lib/ui-routes/ai-filter-form.js, views/config/ai.hbs): the form parsed into the stored
// openAiPreProcessingFilter and back, the filter test endpoint, and which of the code-free filter
// and the deprecated script the page offers.

const test = require('node:test');
const assert = require('node:assert').strict;

const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const exitWhenStandalone = require('./helpers/exit-standalone');
const { captureRouteConfigs } = require('./helpers/capture-ui-routes');
const { compileView } = require('./helpers/admin-templates');
const { aiFilterFromForm, aiFilterFormValues, aiFilterViewContext } = require('../lib/ui-routes/ai-filter-form');

registerRedisTeardown(redis);
exitWhenStandalone();

const route = (method, path) => captureRouteConfigs().find(cfg => cfg.method === method && cfg.path === path);

test('the form becomes the stored filter', async t => {
    await t.test('nothing filled in stores no filter, which sends every email', () => {
        assert.equal(aiFilterFromForm({ filterAccounts: '', filterPaths: '', conditionField: [''], conditionOp: ['equals'], conditionValues: [''] }), null);
    });

    await t.test('lists and condition rows are trimmed, deduplicated and kept in order', () => {
        const filter = aiFilterFromForm({
            filterAccounts: 'sales\n\nsales\nsupport ',
            filterPaths: '\\Inbox',
            conditionField: ['data.subject', '', 'data.attachments.filename'],
            conditionOp: ['contains', 'equals', 'exists'],
            conditionValues: ['Invoice\nReceipt\nInvoice', '', 'ignored'],
            conditionCase: ['match', 'ignore', 'ignore']
        });
        assert.deepEqual(filter, {
            accounts: ['sales', 'support'],
            paths: ['\\Inbox'],
            conditions: [
                { field: 'data.subject', op: 'contains', values: ['Invoice', 'Receipt'], caseSensitive: true },
                { field: 'data.attachments.filename', op: 'exists' }
            ]
        });
    });

    await t.test('every problem is reported at once, on the field that carries it', () => {
        assert.throws(
            () => aiFilterFromForm({ filterAccounts: 'x'.repeat(300), conditionField: [''], conditionOp: ['equals'], conditionValues: ['orphan value'] }),
            err => {
                assert.match(err.details.filterConditions, /Condition 1 has values but no field/);
                assert.match(err.details.filterAccounts, /256/);
                return true;
            }
        );
        assert.throws(
            () => aiFilterFromForm({ conditionField: ['__proto__.x'], conditionOp: ['equals'], conditionValues: ['1'] }),
            err => /^Condition 1: /.test(err.details.filterConditions)
        );
    });

    await t.test('a stored filter reads back into the same form', () => {
        const stored = {
            accounts: ['sales'],
            paths: ['INBOX'],
            conditions: [{ field: 'data.subject', op: 'contains', values: ['a', 'b'], caseSensitive: true }]
        };
        const values = aiFilterFormValues(stored);
        assert.deepEqual(values, {
            filterAccounts: 'sales',
            filterPaths: 'INBOX',
            conditionField: ['data.subject'],
            conditionOp: ['contains'],
            conditionValues: ['a\nb'],
            conditionCase: ['match']
        });
        assert.deepEqual(aiFilterFromForm(values), stored);
        assert.deepEqual(aiFilterFormValues(null).conditionField, []);
    });
});

test('POST /admin/config/ai/test-filter', async t => {
    const cfg = route('POST', '/admin/config/ai/test-filter');
    const call = payload => cfg.handler({ payload });
    const email = { account: 'sales', path: 'INBOX', messageSpecialUse: '\\Inbox', subject: 'Invoice 7', from: { address: 'ann@vendor.example' } };
    const form = { filterPaths: '\\Inbox', conditionField: ['data.from.address'], conditionOp: ['endsWith'], conditionValues: ['@vendor.example'] };

    await t.test('takes the same fields as the page, and only those', () => {
        const { error, value } = cfg.options.validate.payload.validate(
            Object.assign({ samplePayload: '{}', crumb: 'x', openAiAPIKey: 'never-here' }, form),
            cfg.options.validate.options
        );
        assert.ifError(error);
        assert.ok(!('openAiAPIKey' in value) && !('crumb' in value));
    });

    await t.test('says an email goes to the provider', async () => {
        assert.deepEqual(await call(Object.assign({ samplePayload: JSON.stringify(email) }, form)), {
            matches: true,
            verdict: 'Sent. This email goes to the AI provider.'
        });
    });

    await t.test('says which part of the filter stopped an email', async () => {
        const result = await call(Object.assign({ samplePayload: JSON.stringify(Object.assign({}, email, { from: { address: 'x@else.test' } })) }, form));
        assert.equal(result.matches, false);
        assert.equal(result.reason, 'condition 1 does not hold: data.from.address ends with "@vendor.example"');
    });

    await t.test('reports a broken filter or sample instead of guessing', async () => {
        assert.match((await call({ samplePayload: '{', conditionField: [''], conditionOp: ['equals'], conditionValues: [''] })).error, /not valid JSON/);
        assert.match((await call({ samplePayload: '[1]' })).error, /must be a JSON object/);
        assert.match(
            (await call({ samplePayload: '{}', conditionField: [''], conditionOp: ['equals'], conditionValues: ['v'] })).error,
            /^Fix the filter first: /
        );
    });
});

test('the page offers the deprecated script only while one is stored', async t => {
    const template = compileView('config/ai.hbs');
    const filterContext = aiFilterViewContext({});
    const render = extra =>
        template(
            Object.assign(
                {
                    values: Object.assign({ contentFnJson: '""', openAiPrompt: '' }, aiFilterFormValues(null)),
                    errors: {},
                    openAiModels: [],
                    reasoningEffortOptions: [],
                    examplePayloadOptions: [{ key: 'email-01', name: 'Example' }],
                    examplePayloadsJson: '[]',
                    scriptRemovalLabel: 'July 1, 2027',
                    filterModeFilter: true
                },
                filterContext,
                extra
            )
        );

    await t.test('without a script there is no script editor and no mode choice', () => {
        const html = render({});
        assert.doesNotMatch(html, /id="route-mode-script"/);
        assert.doesNotMatch(html, /Script \(deprecated\)/);
        assert.match(html, /<input type="hidden" name="filterMode" value="filter">/);
        assert.match(html, /data-filter-test-url="\/admin\/config\/ai\/test-filter"/);
        // no filter, no condition rows: the list is hidden and the page says every email passes
        assert.match(html, /<div id="condition-rows" class="space-y-3 hidden">/);
        assert.match(html, /<p id="condition-empty" class="text-sm text-base-content\/60">No conditions: every email/);
        assert.doesNotMatch(html, /id="conditionField_0"/);
        // each condition row is a group, so its Field, Test and Values belong to a named condition
        assert.match(html, /<div role="group" aria-label="Condition" class="condition-row /);
        // the prompt editor needs ACE, which the script editor's partial loads when it is shown
        assert.match(html, /\/static\/js\/ace\/ace\.js/);
    });

    await t.test('accounts are a multiple picker, and the folder list only shows while one is stored', () => {
        const html = render({});
        assert.match(html, /data-picker="account" data-multiple="true" data-input="filterAccounts"/);
        assert.match(html, /<input type="hidden" id="filterAccounts" name="filterAccounts" value="">/);
        // only Inbox emails are ever sent, so an empty folder list is not offered at all
        assert.doesNotMatch(html, /id="filterPaths"/);

        const values = Object.assign({ contentFnJson: '""', openAiPrompt: '' }, aiFilterFormValues({ paths: ['\\Inbox'] }));
        const stored = render(Object.assign(aiFilterViewContext(values), { values }));
        assert.match(stored, /data-picker="folder" data-multiple="true" data-input="filterPaths"/);
        assert.match(stored, /<input type="hidden" id="filterPaths" name="filterPaths" value="\\Inbox">/);
        assert.match(stored, /a folder other than the Inbox means none are/);
    });

    await t.test('with a script the page offers both and says what saving conditions does', () => {
        const html = render({ hasFilterScript: true, filterModeFilter: false, filterModeScript: true });
        assert.match(html, /id="route-mode-script"/);
        assert.match(html, /Script \(deprecated\)/);
        assert.match(html, /stops running after July 1, 2027/);
        assert.match(html, /Saving with <strong>Conditions<\/strong> selected replaces it, and with no\s+conditions every new Inbox email is sent/);
        assert.match(html, /id="route-mode-filter" class="route-mode-section space-y-5 hidden"/);
    });
});

test('the page opens on Conditions even while a script is stored', async t => {
    // A stub, not a stored script: the unit tier runs files in parallel on one database, and
    // test/settings-ai-filter-test.js reads the same key
    const settings = require('../lib/settings');
    const getMulti = settings.getMulti.bind(settings);
    t.mock.method(settings, 'getMulti', async (...keys) => {
        const stored = await getMulti(...keys);
        if (keys.includes('openAiPreProcessingFn')) {
            stored.openAiPreProcessingFn = 'return true;';
        }
        return stored;
    });

    const page = route('GET', '/admin/config/ai');
    let context;
    await page.handler({ app: { gt: { gettext: text => text } } }, { view: (view, ctx) => (context = ctx) });
    assert.equal(context.values.filterMode, 'filter');
    assert.equal(context.hasFilterScript, true);
    assert.equal(context.filterModeFilter, true);
    assert.equal(context.filterModeScript, false);
});
