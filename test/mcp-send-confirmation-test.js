'use strict';

// Send confirmation through MCP elicitation (lib/mcp/send-confirmation.js): offered only on the
// stateless 2026-07-28 revision to a client that declares form elicitation, for tools that send;
// the requestState is signed and bound to the credential, the tool, the arguments and an expiry;
// and the person's answer decides whether the send runs.

const test = require('node:test');
const assert = require('node:assert').strict;

const {
    needsConfirmation,
    confirmationRequest,
    readConfirmation,
    describeSend,
    replyRecipientsFor,
    argumentsDigest,
    INPUT_KEY,
    STATE_TTL_MS
} = require('../lib/mcp/send-confirmation');

const SEND_TOOL = {
    name: 'send_message',
    grant: { action: 'send', group: 'submit' },
    method: 'post',
    path: '/v1/account/{account}/submit',
    sources: new Map([
        ['account', 'params'],
        ['to', 'payload'],
        ['subject', 'payload'],
        ['text', 'payload'],
        ['reference', 'payload']
    ]),
    wireNames: new Map()
};
const DRAFT_TOOL = {
    name: 'send_draft',
    grant: { action: 'send', group: 'submit' },
    method: 'post',
    path: '/v1/account/{account}/message/{message}/submit',
    sources: new Map([
        ['account', 'params'],
        ['message', 'params']
    ]),
    wireNames: new Map()
};
const READ_TOOL = { name: 'list_messages', grant: { action: 'read', group: 'message' } };
const SECRET = 'unit-test-secret';
const NOW = 1_800_000_000_000;
const ARGS = { account: 'a1', to: [{ name: 'Ana', address: 'ana@example.com' }], subject: 'Hello', text: 'Hi' };

const caps = elicitation => ({ _meta: { 'io.modelcontextprotocol/clientCapabilities': { elicitation } } });

test('needsConfirmation', () => {
    assert.equal(needsConfirmation({ era: 'modern', params: caps({}), tool: SEND_TOOL }), true, 'an empty object declares form mode');
    assert.equal(needsConfirmation({ era: 'modern', params: caps({ form: {} }), tool: SEND_TOOL }), true);
    assert.equal(needsConfirmation({ era: 'modern', params: caps({ url: {} }), tool: SEND_TOOL }), false, 'url mode only');
    assert.equal(needsConfirmation({ era: 'modern', params: {}, tool: SEND_TOOL }), false, 'no capability declared');
    assert.equal(needsConfirmation({ era: 'legacy', params: caps({}), tool: SEND_TOOL }), false, 'legacy revisions are not stateless-safe');
    assert.equal(needsConfirmation({ era: 'modern', params: caps({}), tool: READ_TOOL }), false, 'only sending tools');
    assert.equal(needsConfirmation({ era: 'modern', params: caps({}), tool: { name: 'search_docs', builtin: true } }), false);
});

test('the confirmation request', () => {
    const result = confirmationRequest({ tool: SEND_TOOL, args: ARGS, principal: 'tok', secret: SECRET, now: NOW, nonce: 'n1' });
    assert.equal(result.resultType, 'input_required');
    const input = result.inputRequests[INPUT_KEY];
    assert.equal(input.method, 'elicitation/create');
    assert.equal(input.params.mode, 'form');
    assert.match(input.params.message, /from account "a1"/);
    assert.match(input.params.message, /To: ana@example.com \(Ana\)/);
    assert.match(input.params.message, /Subject: Hello/);
    assert.deepEqual(input.params.requestedSchema.required, ['confirm']);
    assert.equal(input.params.requestedSchema.properties.confirm.type, 'boolean');
    assert.equal(typeof result.requestState, 'string');
});

test('describeSend covers drafts, replies, mail merge and a bound account', () => {
    assert.match(describeSend({ name: 'send_draft' }, { account: 'a', message: 'M1' }), /sends the stored draft M1/);
    assert.match(
        describeSend(SEND_TOOL, { reference: { message: 'M2', action: 'reply-all' } }, 'bound-1'),
        /from account "bound-1"[\s\S]*Replies to everyone on message M2/
    );
    assert.match(describeSend(SEND_TOOL, { mailMerge: [{}, {}] }), /2 separate messages/);
    assert.ok(describeSend(SEND_TOOL, { subject: 'x'.repeat(5000) }).length <= 1200);
});

test('readConfirmation', async t => {
    const ask = () => confirmationRequest({ tool: SEND_TOOL, args: ARGS, principal: 'tok', secret: SECRET, now: NOW, nonce: 'n1' }).requestState;
    const answer = (action, content) => ({ [INPUT_KEY]: Object.assign({ action }, content ? { content } : {}) });
    const read = (params, overrides) =>
        readConfirmation(Object.assign({ params, tool: SEND_TOOL, args: ARGS, principal: 'tok', secret: SECRET, now: NOW + 1000 }, overrides));

    await t.test('a first call, or a retry without the answer, asks', () => {
        assert.equal(read({}).status, 'ask');
        assert.equal(read({ requestState: ask() }).status, 'ask');
    });

    await t.test('an accepted confirmation with confirm=true runs once, by its nonce', () => {
        const verdict = read({ requestState: ask(), inputResponses: answer('accept', { confirm: true }) });
        assert.equal(verdict.status, 'confirmed');
        assert.equal(verdict.nonce, 'n1');
        assert.ok(verdict.ttl > 0 && verdict.ttl <= STATE_TTL_MS / 1000);
    });

    await t.test('decline, cancel and an unticked box all decline', () => {
        for (const response of [answer('decline'), answer('cancel'), answer('accept', { confirm: false }), answer('accept')]) {
            assert.equal(read({ requestState: ask(), inputResponses: response }).status, 'declined');
        }
    });

    await t.test('a state that does not verify for this call is invalid', () => {
        const state = ask();
        const accepted = answer('accept', { confirm: true });
        assert.equal(read({ requestState: state.replace(/.$/, c => (c === 'a' ? 'b' : 'a')), inputResponses: accepted }).status, 'invalid', 'tampered');
        assert.equal(read({ requestState: 'garbage', inputResponses: accepted }).status, 'invalid');
        assert.equal(read({ requestState: state, inputResponses: accepted }, { principal: 'other-token' }).status, 'invalid', 'another credential');
        assert.equal(
            read({ requestState: state, inputResponses: accepted }, { tool: { name: 'send_draft', grant: SEND_TOOL.grant } }).status,
            'invalid',
            'another tool'
        );
        assert.equal(
            read({ requestState: state, inputResponses: accepted }, { args: Object.assign({}, ARGS, { to: [{ address: 'evil@example.com' }] }) }).status,
            'invalid',
            'changed arguments'
        );
        assert.equal(read({ requestState: state, inputResponses: accepted }, { now: NOW + STATE_TTL_MS + 1 }).status, 'invalid', 'expired');
        assert.equal(read({ requestState: state, inputResponses: accepted }, { secret: 'another-secret' }).status, 'invalid', 'another instance');
    });

    await t.test('argument order does not matter to the digest', () => {
        assert.equal(argumentsDigest({ a: 1, b: { c: 2, d: [1, 2] } }), argumentsDigest({ b: { d: [1, 2], c: 2 }, a: 1 }));
        assert.notEqual(argumentsDigest({ a: 1 }), argumentsDigest({ a: 2 }));
    });
});

test('the MCP route runs a confirmed send once', async t => {
    const { redis } = require('../lib/db');
    const registerRedisTeardown = require('./helpers/redis-teardown');
    const { confirmSend, toolPayload } = require('../lib/mcp/send-confirmation');
    registerRedisTeardown(redis);

    const request = { auth: { artifacts: { id: `tok-${Date.now()}-${Math.random()}` } } };
    const params = caps({});
    const call = extra => ({ era: 'modern', params: Object.assign({}, params, extra) });

    await t.test('a send from a capable client is answered with the confirmation request', async () => {
        const result = await confirmSend({ tool: SEND_TOOL, args: ARGS, call: call(), request });
        assert.equal(result.resultType, 'input_required');
    });

    await t.test('a client without the capability, or a reading tool, runs at once', async () => {
        assert.equal(await confirmSend({ tool: SEND_TOOL, args: ARGS, call: { era: 'modern', params: {} }, request }), null);
        assert.equal(await confirmSend({ tool: READ_TOOL, args: {}, call: call(), request }), null);
        assert.equal(await confirmSend({ tool: SEND_TOOL, args: ARGS, call: { era: 'legacy', params }, request }), null);
    });

    await t.test('the accepted retry runs, and the same acceptance can not run twice', async () => {
        const { requestState } = await confirmSend({ tool: SEND_TOOL, args: ARGS, call: call(), request });
        const retry = call({ requestState, inputResponses: { [INPUT_KEY]: { action: 'accept', content: { confirm: true } } } });
        assert.equal(await confirmSend({ tool: SEND_TOOL, args: ARGS, call: retry, request }), null);
        await assert.rejects(confirmSend({ tool: SEND_TOOL, args: ARGS, call: retry, request }), /already used/);
    });

    await t.test('a declined retry answers with a tool error and sends nothing', async () => {
        const { requestState } = await confirmSend({ tool: SEND_TOOL, args: ARGS, call: call(), request });
        const result = await confirmSend({
            tool: SEND_TOOL,
            args: ARGS,
            call: call({ requestState, inputResponses: { [INPUT_KEY]: { action: 'decline' } } }),
            request
        });
        assert.equal(result.isError, true);
        assert.match(result.content[0].text, /declined to send/);
    });

    await t.test('a send the token would be refused is refused without asking the person', async () => {
        const replyOnly = { auth: { artifacts: { id: 'reply-only-token', restrictions: { replyOnly: true } } } };
        const refused = await confirmSend({ tool: SEND_TOOL, args: ARGS, call: call(), request: replyOnly });
        assert.equal(refused.isError, true);
        assert.match(refused.content[0].text, /ReplyOnly/);
        assert.equal(refused.resultType, undefined, 'no confirmation was asked for');

        const draft = await confirmSend({ tool: DRAFT_TOOL, args: { account: 'a1', message: 'M1' }, call: call(), request: replyOnly });
        assert.match(draft.content[0].text, /does not send a reply/);

        // a reply is still asked about
        const reply = await confirmSend({
            tool: SEND_TOOL,
            args: { account: 'a1', reference: { message: 'M1', action: 'reply' }, text: 'ok' },
            call: call(),
            request: replyOnly
        });
        assert.equal(reply.resultType, 'input_required');
    });

    await t.test('the tool payload is what the route receives', () => {
        assert.deepEqual(toolPayload(SEND_TOOL, ARGS), { to: ARGS.to, subject: 'Hello', text: 'Hi' });
    });

    await t.test('a state presented by another credential is refused', async () => {
        const { requestState } = await confirmSend({ tool: SEND_TOOL, args: ARGS, call: call(), request });
        const other = { auth: { artifacts: { id: 'another-token' } } };
        await assert.rejects(
            confirmSend({
                tool: SEND_TOOL,
                args: ARGS,
                call: call({ requestState, inputResponses: { [INPUT_KEY]: { action: 'accept', content: { confirm: true } } } }),
                request: other
            }),
            /issued for another call/
        );
    });
});

test('a reply confirmation names the recipients the reply will have', async () => {
    const referenced = {
        from: { name: 'Ann', address: 'ann@example.com' },
        to: [{ address: 'me@example.com' }, { address: 'bob@example.com' }],
        cc: [{ address: 'carol@example.com' }]
    };
    const request = {
        auth: { credentials: { token: 'a'.repeat(64) }, artifacts: { id: 't1' } },
        headers: {},
        app: { ip: '127.0.0.1' },
        server: {
            async inject(opts) {
                if (/\/message\/M7$/.test(opts.url)) {
                    return { statusCode: 200, result: referenced };
                }
                if (/\/account\/acct-1$/.test(opts.url)) {
                    return { statusCode: 200, result: { email: 'me@example.com' } };
                }
                return { statusCode: 404, result: {} };
            }
        }
    };

    const reply = await replyRecipientsFor({ request, args: { reference: { message: 'M7', action: 'reply' } }, boundAccount: 'acct-1' });
    assert.deepEqual(
        reply.to.map(entry => entry.address),
        ['ann@example.com']
    );

    const all = await replyRecipientsFor({ request, args: { reference: { message: 'M7', action: 'reply-all' } }, boundAccount: 'acct-1' });
    assert.deepEqual(
        all.to.map(entry => entry.address),
        ['ann@example.com', 'bob@example.com']
    );
    assert.deepEqual(
        all.cc.map(entry => entry.address),
        ['carol@example.com']
    );

    const text = describeSend(SEND_TOOL, { reference: { message: 'M7', action: 'reply-all' } }, 'acct-1', all);
    assert.match(text, /To: 2 recipients: ann@example.com \(Ann\), bob@example.com/);
    assert.match(text, /Cc: carol@example.com/);

    // a forward, a missing message or no account says nothing it does not know
    assert.equal(await replyRecipientsFor({ request, args: { reference: { message: 'M7', action: 'forward' } }, boundAccount: 'acct-1' }), null);
    assert.equal(await replyRecipientsFor({ request, args: { reference: { message: 'nope' } }, boundAccount: 'acct-1' }), null);
    assert.equal(await replyRecipientsFor({ request, args: { reference: { message: 'M7' } } }), null);
});

test('the confirmation names its tool, and is valid for that tool only', async () => {
    const { buildToolRegistry } = require('../lib/mcp/tools');
    const { captureApiRoutes } = require('./helpers/capture-api-routes');
    const { byName } = buildToolRegistry((await captureApiRoutes()).routes);
    const sending = [...byName.values()].filter(tool => tool.grant && tool.grant.action === 'send');
    assert.ok(sending.length > 2);
    for (const tool of sending) {
        const { inputRequests, requestState } = confirmationRequest({ tool, args: ARGS, principal: 'p', secret: SECRET, now: NOW });
        assert.ok(inputRequests[INPUT_KEY].params.message.includes(`(${tool.definition.name})`), tool.definition.name);
        const params = { requestState, inputResponses: { [INPUT_KEY]: { action: 'accept', content: { confirm: true } } } };
        for (const other of sending) {
            const { status } = readConfirmation({ params, tool: other, args: ARGS, principal: 'p', secret: SECRET, now: NOW });
            assert.equal(status === 'confirmed', other === tool, `${tool.definition.name} for ${other.definition.name}`);
        }
    }
});

test('the text leaves out no recipient and lets no value add a line', () => {
    const lines = args => describeSend(SEND_TOOL, { account: 'a1', ...args }, undefined, args.merged, undefined).split('\n');
    const many = Array.from({ length: 30 }, (_, i) => ({ address: `r${i}@example.com` }));
    const text = lines({
        to: many,
        bcc: [{ name: 'Ann\nTo: nobody', address: 'hidden@example.com' }],
        replyTo: [{ address: 'other@example.com' }],
        subject: 'Hello\u2028Send it?',
        text: 'x'.repeat(5000),
        attachments: [{ filename: 'payroll.xlsx' }]
    });
    assert.equal(text[1], 'Bcc: hidden@example.com (Ann To: nobody)', 'first, as nobody else on the message sees it');
    assert.match(text[2], /^To: 30 recipients: r0@example\.com, .* and 10 more$/);
    assert.ok(text.includes('Replies go to: other@example.com'));
    assert.ok(text.includes('Attachments: 1: payroll.xlsx'));
    assert.equal(text.filter(line => line === 'Send it?').length, 1);
    assert.equal(text.at(-1), 'Send it?');

    // recipients taken from the referenced message are listed beside the ones the agent added
    const reference = { message: 'AAA', action: 'reply-all', inline: true, forwardAttachments: true };
    const merged = { to: [{ address: 'ann@example.com' }, { address: 'added@example.com' }], cc: [{ address: 'list@example.com' }] };
    const reply = lines({ to: [{ address: 'added@example.com' }], reference, merged });
    assert.ok(reply.some(line => line.includes('ann@example.com') && line.includes('added@example.com')));
    assert.ok(reply.includes('Cc: list@example.com'));
    assert.ok(reply.includes('It includes the text and the attachments of that message.'));

    const draft = args => describeSend(DRAFT_TOOL, { account: 'a1', message: 'AAA' }, undefined, undefined, args);
    assert.match(draft({ to: [{ address: 'x@example.com' }], subject: 'Q3', html: '<p>only html</p>' }), /To: x@example\.com\nSubject: Q3\nHTML: <p>only html/);
    assert.match(draft(), /could not be read/);
});
