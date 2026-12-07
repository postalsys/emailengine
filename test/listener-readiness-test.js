'use strict';

// lib/listener-readiness.js: when /health/ready waits for the built-in SMTP server and IMAP proxy. Readiness used to
// answer 200 while their ports still refused connections (found by the conformance suite), and a per-worker record
// left gaps at boot and while a listener was respawned.

const test = require('node:test');
const assert = require('node:assert').strict;

const { createListenerReadiness } = require('../lib/listener-readiness');

const listening = type => ({ type: `${type}ServerState`, key: 'listening' });
const failed = type => ({ type: `${type}ServerState`, key: 'failed' });

test('an enabled listener holds readiness from boot until its port is bound', () => {
    const readiness = createListenerReadiness();
    readiness.starting('smtp');
    readiness.starting('imapProxy');
    assert.deepEqual(readiness.startingTypes(), ['smtp', 'imapProxy']);
    readiness.report('smtp', listening('smtp'));
    assert.deepEqual(readiness.startingTypes(), ['imapProxy']);
    readiness.report('imapProxy', listening('imapProxy'));
    assert.deepEqual(readiness.startingTypes(), []);
});

test('a listener that was up is starting again while it is respawned', () => {
    const readiness = createListenerReadiness();
    readiness.starting('smtp');
    readiness.report('smtp', listening('smtp'));
    readiness.exited('smtp');
    assert.deepEqual(readiness.startingTypes(), ['smtp'], 'between the exit and the new listen');
    readiness.starting('smtp');
    readiness.report('smtp', listening('smtp'));
    assert.deepEqual(readiness.startingTypes(), []);
});

test('a listener that failed, or died before it reported, does not hold readiness, and a crash loop does not flap', () => {
    const readiness = createListenerReadiness();
    readiness.starting('smtp');
    readiness.report('smtp', failed('smtp'));
    assert.deepEqual(readiness.startingTypes(), []);

    readiness.starting('imapProxy');
    readiness.exited('imapProxy');
    assert.deepEqual(readiness.startingTypes(), [], 'died before it reported');
    for (let i = 0; i < 3; i++) {
        readiness.starting('imapProxy');
        readiness.exited('imapProxy');
        assert.deepEqual(readiness.startingTypes(), []);
    }

    // once it comes up, it is tracked normally again
    readiness.report('imapProxy', listening('imapProxy'));
    readiness.exited('imapProxy');
    assert.deepEqual(readiness.startingTypes(), ['imapProxy']);
});

test('a disabled or suspended listener is not waited for', () => {
    const readiness = createListenerReadiness();
    readiness.starting('smtp');
    readiness.off('smtp');
    assert.deepEqual(readiness.startingTypes(), []);
    readiness.starting('smtp');
    assert.deepEqual(readiness.startingTypes(), ['smtp'], 'enabled again');
});

test('only a listener state message of the listener itself counts', () => {
    const readiness = createListenerReadiness();
    readiness.starting('smtp');
    readiness.report('smtp', { type: 'tlsCertificateState', key: 'listening' });
    readiness.report('smtp', { type: 'smtpServerState', key: 'spawning' });
    readiness.report('imapProxy', listening('smtp'));
    readiness.report('api', listening('api'));
    readiness.starting('api');
    assert.deepEqual(readiness.startingTypes(), ['smtp']);
});
