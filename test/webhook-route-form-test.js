'use strict';

// The webhook route form's code-free filter section (lib/ui-routes/webhook-route-filter-form.js): the
// posted condition rows, the "what to send" choice and the template, parsed through the form's own
// joi schema the way the route validates them, then back into form values for the edit page.

const test = require('node:test');
const assert = require('node:assert').strict;
const Joi = require('joi');

const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const { filterFormSchema, filterFromForm, filterFormValues, conditionRows, outputModeFlags } = require('../lib/ui-routes/webhook-route-filter-form');
const { filterSummary } = require('../lib/ui-routes/webhook-route-form');
const { CONDITION_OPS } = require('../lib/webhook-filter');

registerRedisTeardown(redis);

const schema = Joi.object(filterFormSchema);

// What the browser posts, through the route's own schema
function posted(form) {
    const { error, value } = schema.validate(form, { stripUnknown: true, abortEarly: false, convert: true });
    assert.ifError(error);
    return value;
}

function errorsOf(form) {
    try {
        filterFromForm(posted(form), null);
    } catch (err) {
        return err.details;
    }
    assert.fail('the form was accepted');
}

test('webhook route form: conditions and output', async t => {
    await t.test('rows pair up by position; blank rows are skipped; a single row posts as strings', () => {
        const filter = filterFromForm(
            posted({
                filterEvents: 'messageNew',
                conditionField: ['data.subject', '', 'data.cc'],
                conditionOp: ['contains', 'equals', 'notExists'],
                conditionValues: ['urgent\r\ncritical\n\n', '', 'ignored for a valueless test'],
                conditionCase: ['match', 'ignore', 'ignore'],
                outputMode: 'payload'
            }),
            null
        );
        assert.deepEqual(filter, {
            events: ['messageNew'],
            conditions: [
                { field: 'data.subject', op: 'contains', values: ['urgent', 'critical'], caseSensitive: true },
                { field: 'data.cc', op: 'notExists' }
            ]
        });

        const single = filterFromForm(
            posted({ filterEvents: 'messageNew', conditionField: 'account', conditionOp: 'startsWith', conditionValues: 'tenant-', conditionCase: 'ignore' }),
            null
        );
        assert.deepEqual(single.conditions, [{ field: 'account', op: 'startsWith', values: ['tenant-'] }]);
    });

    await t.test('every operator the engine knows can be posted', () => {
        for (const op of CONDITION_OPS) {
            const filter = filterFromForm(
                posted({ filterEvents: 'messageNew', conditionField: ['data.subject'], conditionOp: [op], conditionValues: ['x'], conditionCase: ['ignore'] }),
                null
            );
            assert.equal(filter.conditions[0].op, op);
        }
        assert.ok(schema.validate({ conditionOp: ['matches'] }).error, 'an unknown operator is refused by the schema');
    });

    await t.test('output: fields, a template, or the whole payload', () => {
        assert.deepEqual(
            filterFromForm(
                posted({ filterEvents: 'messageNew', outputMode: 'fields', filterFields: 'account\ndata.subject', filterTemplate: '{"x":1}' }),
                null
            ),
            {
                events: ['messageNew'],
                fields: ['account', 'data.subject']
            }
        );
        assert.deepEqual(
            filterFromForm(
                posted({ filterEvents: 'messageNew', outputMode: 'template', filterFields: 'account', filterTemplate: '{"s":"{{data.subject}}"}' }),
                null
            ),
            {
                events: ['messageNew'],
                template: { s: '{{data.subject}}' }
            }
        );
        assert.deepEqual(filterFromForm(posted({ filterEvents: 'messageNew', outputMode: 'payload', filterFields: 'account' }), null), {
            events: ['messageNew']
        });
        // a form posted without the choice (an older page) keeps sending its fields
        assert.deepEqual(filterFromForm(posted({ filterEvents: 'messageNew', filterFields: 'account' }), null).fields, ['account']);
    });

    await t.test('every section reports its own problem in one pass', () => {
        assert.deepEqual(
            Object.keys(
                errorsOf({
                    conditionField: ['data subject'],
                    conditionOp: ['equals'],
                    conditionValues: ['x'],
                    conditionCase: ['ignore'],
                    outputMode: 'template',
                    filterTemplate: '{"a":'
                })
            ).sort(),
            ['filterConditions', 'filterEvents', 'filterTemplate']
        );
        assert.match(
            errorsOf({ filterEvents: 'messageNew', conditionField: ['data subject'], conditionOp: ['equals'], conditionValues: ['x'] }).filterConditions,
            /^Condition 1: "data subject" is not a field path/
        );
        assert.match(
            errorsOf({ filterEvents: 'messageNew', conditionField: [''], conditionOp: ['equals'], conditionValues: ['x'] }).filterConditions,
            /has values but no field/
        );
        assert.match(
            errorsOf({ filterEvents: 'messageNew', conditionField: ['data.subject'], conditionOp: ['contains'], conditionValues: [''] }).filterConditions,
            /needs at least one value/
        );
        assert.match(errorsOf({ filterEvents: 'messageNew', outputMode: 'fields', filterFields: '' }).filterFields, /at least one field/);
        assert.match(errorsOf({ filterEvents: 'messageNew', outputMode: 'template', filterTemplate: '' }).filterTemplate, /Enter the JSON body/);
        assert.match(errorsOf({ filterEvents: 'messageNew', outputMode: 'template', filterTemplate: '[1]' }).filterTemplate, /must be a JSON object/);
        assert.match(
            errorsOf({ filterEvents: 'messageNew', outputMode: 'template', filterTemplate: '{"a":"{{nope nope}}"}' }).filterTemplate,
            /not a field path/
        );
        assert.doesNotMatch(
            errorsOf({ filterEvents: 'messageNew', outputMode: 'template', filterTemplate: '{"a":"{{nope nope}}"}' }).filterTemplate,
            /WebhookRoute/,
            'no joi label in the message'
        );
    });

    await t.test('a stored filter reads back into the same form, and the form saves it unchanged', () => {
        const stored = {
            filter: {
                events: ['messageNew'],
                paths: ['\\Inbox'],
                conditions: [
                    { field: 'data.subject', op: 'contains', values: ['urgent', 'critical'], caseSensitive: true },
                    { field: 'data.cc', op: 'notExists' }
                ],
                template: { text: 'From {{data.from}}' }
            }
        };
        const values = filterFormValues(stored);
        assert.equal(values.outputMode, 'template');
        assert.deepEqual(values.conditionCase, ['match', 'ignore']);
        assert.deepEqual(filterFromForm(posted(values), null), stored.filter);

        const rows = conditionRows(values);
        assert.equal(rows.length, 2);
        assert.equal(rows[1].valueless, true);
        assert.equal(rows[0].ops.find(op => op.selected).value, 'contains');
        assert.deepEqual(outputModeFlags(values), { outputPayload: false, outputFields: false, outputTemplate: true });
    });

    await t.test('an empty form shows no condition rows and sends the whole payload', () => {
        // a blank row read as a condition to fill in; with none the form says every event passes
        assert.deepEqual(conditionRows(filterFormValues(null)), []);
        assert.deepEqual(outputModeFlags(filterFormValues(null)), { outputPayload: true, outputFields: false, outputTemplate: false });
    });

    await t.test('the detail page summary names conditions in words', () => {
        const summary = filterSummary(
            {
                events: ['messageNew'],
                conditions: [
                    { field: 'data.cc', op: 'notExists' },
                    { field: 'account', op: 'startsWith', values: ['a-', 'b-'] }
                ],
                template: { a: 1 }
            },
            [{ name: 'messageNew', description: 'New email' }]
        );
        assert.deepEqual(summary.conditions, [
            { field: 'data.cc', op: 'is not set', values: [], caseSensitive: false },
            { field: 'account', op: 'starts with', values: ['a-', 'b-'], caseSensitive: false }
        ]);
        assert.equal(summary.template, '{\n  "a": 1\n}');
    });
});
