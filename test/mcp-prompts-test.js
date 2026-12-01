'use strict';

// MCP prompts: which credential is offered which workflow, and how arguments reach the text.

const test = require('node:test');
const assert = require('node:assert').strict;

const { listPromptsFor, getPrompt, PROMPTS, MAX_ARGUMENT_LENGTH } = require('../lib/mcp/prompts');
const goldenTools = require('./fixtures/mcp-tools-golden.json');

const catalogOf = names => names.map(name => ({ name }));
const ALL = catalogOf(goldenTools.map(tool => tool.name));

test('MCP prompts', async t => {
    await t.test('every prompt names only tools the catalog really has', () => {
        const names = new Set(goldenTools.map(tool => tool.name));
        for (const prompt of PROMPTS) {
            for (const tool of prompt.requires) {
                assert.ok(names.has(tool), `${prompt.name} requires unknown tool ${tool}`);
            }
        }
    });

    await t.test('a prompt is offered only when every tool it needs is', () => {
        assert.deepEqual(
            listPromptsFor(ALL).map(prompt => prompt.name),
            PROMPTS.map(prompt => prompt.name)
        );

        // A read-only mail credential cannot save drafts, so it is not offered the draft workflow
        const readOnly = catalogOf(['list_mailboxes', 'list_messages', 'get_message', 'search_messages']);
        assert.deepEqual(
            listPromptsFor(readOnly).map(prompt => prompt.name),
            ['triage-inbox']
        );
        assert.deepEqual(listPromptsFor([]), []);
        assert.throws(
            () => getPrompt(readOnly, 'draft-reply', { message: 'x' }),
            err => err.rpcCode === -32602
        );
    });

    await t.test('a bound credential is not asked for an account', () => {
        for (const prompt of listPromptsFor(ALL, { boundAccount: 'acct-1' })) {
            assert.ok(!prompt.arguments.some(arg => arg.name === 'account'), prompt.name);
        }
        const text = getPrompt(ALL, 'triage-inbox', {}, { boundAccount: 'acct-1' }).messages[0].content.text;
        assert.match(text, /bound to/);
        // and an account argument is refused rather than quietly ignored
        assert.throws(() => getPrompt(ALL, 'triage-inbox', { account: 'other' }, { boundAccount: 'acct-1' }), /Unknown prompt argument: account/);
    });

    await t.test('arguments are quoted, trimmed and capped', () => {
        const long = 'x'.repeat(MAX_ARGUMENT_LENGTH + 50);
        const text = getPrompt(ALL, 'draft-reply', { account: 'acct "1"', message: long }).messages[0].content.text;
        assert.ok(text.includes(JSON.stringify('acct "1"')));
        assert.ok(text.includes(JSON.stringify('x'.repeat(MAX_ARGUMENT_LENGTH))));
        assert.ok(!text.includes('x'.repeat(MAX_ARGUMENT_LENGTH + 1)));
    });

    await t.test('required, typed and unknown inputs are checked', () => {
        assert.throws(() => getPrompt(ALL, 'draft-reply', {}), /Missing required prompt argument: message/);
        assert.throws(() => getPrompt(ALL, 'draft-reply', { message: '  ' }), /Missing required/);
        assert.throws(() => getPrompt(ALL, 'triage-inbox', { folder: 5 }), /must be a string/);
        assert.throws(() => getPrompt(ALL, 'no-such-prompt', {}), /Unknown prompt/);
        assert.throws(() => getPrompt(ALL, 'triage-inbox', { foldr: 'INBOX' }), /Unknown prompt argument: foldr/);
        assert.ok(getPrompt(ALL, 'triage-inbox', null).messages.length);
    });

    await t.test('the mail workflows tell the agent not to send', () => {
        assert.match(getPrompt(ALL, 'triage-inbox', {}).messages[0].content.text, /Do not send/);
        assert.match(getPrompt(ALL, 'draft-reply', { message: 'm' }).messages[0].content.text, /Do not call send_message or send_draft/);
    });
});
