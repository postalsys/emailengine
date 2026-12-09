'use strict';

// The mail levels of the OAuth2 app form's Access card are stored as scope lists (extraScopes,
// skipScopes), so a level has to survive the round trip: chosen, stored, read back as the same level,
// with the operator's own scopes left where they were.

const test = require('node:test');
const assert = require('node:assert').strict;
const { splitMailAccess, applyMailAccess, mailLevelChoices, mailLevelLabel, MAIL_LEVEL_IDS } = require('../lib/oauth/access-levels');
const { requestedScopes } = require('../lib/oauth/requested-scopes');
const exitWhenStandalone = require('./helpers/exit-standalone');

const G = 'https://www.googleapis.com/auth';

test('every level reads back as itself, for both providers', () => {
    for (const provider of ['gmail', 'gmailService', 'outlook']) {
        for (const mailAccess of MAIL_LEVEL_IDS) {
            const stored = applyMailAccess({ provider, baseScopes: 'api', mailAccess, extraScopes: ['custom.scope'], skipScopes: ['openid'] });
            assert.deepEqual(
                splitMailAccess({ provider, baseScopes: 'api', ...stored }),
                { mailAccess, extraScopes: ['custom.scope'], skipScopes: ['openid'] },
                `${provider} ${mailAccess}`
            );
        }
    }
});

test('a level is the scopes the sign-in requests', () => {
    const scopes = mailAccess =>
        requestedScopes({ provider: 'outlook', baseScopes: 'api', ...applyMailAccess({ provider: 'outlook', baseScopes: 'api', mailAccess }) });
    const mail = list => list.filter(scope => /Mail\./.test(scope)).map(scope => scope.replace('https://graph.microsoft.com/', ''));
    assert.deepEqual(mail(scopes('full')).sort(), ['Mail.ReadWrite', 'Mail.Send']);
    assert.deepEqual(mail(scopes('read')), ['Mail.Read']);
    assert.deepEqual(mail(scopes('readsend')).sort(), ['Mail.Read', 'Mail.Send']);
    assert.deepEqual(mail(scopes('send')), ['Mail.Send']);

    const gmail = requestedScopes({ provider: 'gmail', baseScopes: 'api', ...applyMailAccess({ provider: 'gmail', baseScopes: 'api', mailAccess: 'send' }) });
    assert.deepEqual(gmail, [`${G}/gmail.send`]);
});

test('switching levels drops the previous level scopes and keeps the rest', () => {
    const stored = { provider: 'gmail', baseScopes: 'api', extraScopes: [`${G}/gmail.send`, `${G}/drive.readonly`], skipScopes: [`${G}/gmail.modify`] };
    assert.deepEqual(applyMailAccess({ ...stored, mailAccess: 'full' }), { extraScopes: [`${G}/drive.readonly`], skipScopes: [] });
});

test('scopes are matched by meaning, not spelling', () => {
    // a Graph URL and the bare permission name, a Gmail short name and its URL
    assert.equal(
        splitMailAccess({
            provider: 'outlook',
            baseScopes: 'api',
            extraScopes: ['https://graph.microsoft.com/Mail.Read'],
            skipScopes: ['Mail.ReadWrite', 'Mail.Send']
        }).mailAccess,
        'read'
    );
    assert.equal(splitMailAccess({ provider: 'gmail', baseScopes: 'api', extraScopes: ['gmail.send'], skipScopes: ['gmail.modify'] }).mailAccess, 'send');
});

test('lists matching no level are Custom and kept whole', () => {
    const app = { provider: 'outlook', baseScopes: 'api', extraScopes: ['Files.Read'], skipScopes: ['Mail.Send'] };
    assert.deepEqual(splitMailAccess(app), { mailAccess: 'custom', extraScopes: ['Files.Read'], skipScopes: ['Mail.Send'] });
    assert.deepEqual(applyMailAccess({ ...app, mailAccess: 'custom' }), { extraScopes: ['Files.Read'], skipScopes: ['Mail.Send'] });
    assert.equal(mailLevelLabel(app), 'Custom');
    assert.deepEqual(
        mailLevelChoices(app, 'custom').map(choice => [choice.value, choice.checked]),
        [
            ['full', false],
            ['read', false],
            ['readsend', false],
            ['send', false],
            ['custom', true]
        ]
    );
    assert.equal(mailLevelChoices(app, 'full').length, 4, 'Custom is offered only while it is the state');
});

test('only an API app of Gmail or Outlook has levels', () => {
    for (const app of [
        { provider: 'outlook', baseScopes: 'imap' },
        { provider: 'gmail' },
        { provider: 'outlookService', baseScopes: 'api' },
        { provider: 'mailRu', baseScopes: 'api' }
    ]) {
        assert.equal(mailLevelChoices(app, 'full'), null, JSON.stringify(app));
        const lists = { extraScopes: [`${G}/gmail.send`], skipScopes: ['Mail.ReadWrite'] };
        assert.deepEqual(applyMailAccess({ ...app, ...lists, mailAccess: 'read' }), lists, 'the lists are left alone');
        assert.equal(splitMailAccess({ ...app, ...lists }).mailAccess, null);
    }
});

test('Gmail send-only says what it trades', () => {
    const send = mailLevelChoices({ provider: 'gmail', baseScopes: 'api' }, 'full').find(choice => choice.value === 'send');
    assert.match(send.description, /restricted-scope verification/);
    assert.match(send.description, /not tracked/);
});

exitWhenStandalone();
