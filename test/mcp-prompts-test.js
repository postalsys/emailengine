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

    await t.test('arguments are quoted, and an over-long one is refused rather than cut', () => {
        const text = getPrompt(ALL, 'draft-reply', { account: 'acct "1"', message: '  m  ' }).messages[0].content.text;
        assert.ok(text.includes(JSON.stringify('acct "1"')));
        assert.ok(text.includes(JSON.stringify('m')));

        assert.throws(() => getPrompt(ALL, 'draft-reply', { message: 'x'.repeat(MAX_ARGUMENT_LENGTH + 1) }), /longer than/);
        // a URL has room for its own length, and arrives whole
        const url = `https://agent.example.com/${'p'.repeat(500)}`;
        const wake = getPrompt(ALL, 'wake-on-new-mail', { url }).messages[0].content.text;
        assert.ok(wake.includes(JSON.stringify(url)));
        assert.match(wake, /name set to/);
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

    await t.test('wake-on-new-mail builds the code-free route for the bound account', () => {
        // Offered only with create_webhook_route, which only the Administer management level has
        assert.deepEqual(
            listPromptsFor(catalogOf(['list_webhook_routes', 'get_webhook_route'])).map(prompt => prompt.name),
            []
        );
        assert.deepEqual(
            listPromptsFor(catalogOf(['create_webhook_route']), { boundAccount: 'acct-1' }).map(prompt => prompt.name),
            ['wake-on-new-mail']
        );
        const [definition] = listPromptsFor(catalogOf(['create_webhook_route']), { boundAccount: 'acct-1' });
        assert.deepEqual(
            definition.arguments.map(arg => arg.name),
            ['url', 'folder']
        );

        assert.throws(() => getPrompt(ALL, 'wake-on-new-mail', {}, { boundAccount: 'acct-1' }), /Missing required prompt argument: url/);

        const bound = getPrompt(ALL, 'wake-on-new-mail', { url: 'https://agents.example.com/hook' }, { boundAccount: 'acct-1' }).messages[0].content.text;
        assert.match(bound, /bound to/);
        assert.ok(bound.includes(JSON.stringify('https://agents.example.com/hook')));
        assert.ok(bound.includes('"events": ["messageNew"]'));
        assert.ok(bound.includes('"paths": ["\\\\Inbox"]'), 'the inbox special-use flag, JSON encoded');
        assert.ok(!/account set to/.test(bound), 'a bound credential is not asked to name the account');
        assert.match(bound, /TargetHostNotAllowed/);
        assert.match(bound, /never scripts/);

        const unbound = getPrompt(ALL, 'wake-on-new-mail', { account: 'acct-2', url: 'https://agents.example.com/hook', folder: 'Support "VIP"' }).messages[0]
            .content.text;
        assert.ok(unbound.includes(JSON.stringify('acct-2')));
        assert.match(unbound, /account set to that account id/);
        assert.ok(unbound.includes(`"paths": [${JSON.stringify('Support "VIP"')}]`), 'the folder is quoted data');
    });
});
