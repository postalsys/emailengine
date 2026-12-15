'use strict';

// The per-target delivery penalty of the webhook worker (lib/webhook-penalty.js): which failures
// earn one, for how long, and which key it lives under.

const test = require('node:test');
const assert = require('node:assert').strict;

const { penaltyKey, penaltyFor, MAX_PENALTY_MS } = require('../lib/webhook-penalty');
const { REDIS_PREFIX } = require('../lib/consts');

test('penaltyKey() identifies a target by its origin', () => {
    const key = penaltyKey('https://hooks.example.com/path/one?x=1');
    assert.ok(key.startsWith(`${REDIS_PREFIX}webhook:penalty:`));
    // the same receiver, whatever path, credentials or query the URL carries
    assert.equal(penaltyKey('https://user:pass@hooks.example.com/other'), key);
    assert.equal(penaltyKey('https://hooks.example.com:443/'), key);
    // another port, scheme or host is another target
    assert.notEqual(penaltyKey('http://hooks.example.com/path/one'), key);
    assert.notEqual(penaltyKey('https://hooks.example.com:8443/path/one'), key);
    assert.notEqual(penaltyKey('https://other.example.com/path/one'), key);
    // the key never carries the credentials or the host in the clear
    assert.doesNotMatch(key, /example\.com|pass/);
    // a URL that does not parse gets no key, and so no penalty
    assert.equal(penaltyKey('not a url'), null);
    assert.equal(penaltyKey(''), null);
});

test('penaltyFor() penalises the failures that hold the queue', () => {
    const timeout = 30 * 1000;
    // a timed-out attempt, whichever deadline reported it: twice the attempt cap
    assert.equal(penaltyFor(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' }), timeout), 60 * 1000);
    assert.equal(penaltyFor(Object.assign(new Error('fetch failed'), { cause: { code: 'UND_ERR_CONNECT_TIMEOUT' } }), timeout), 60 * 1000);
    assert.equal(penaltyFor(Object.assign(new Error('fetch failed'), { cause: { code: 'UND_ERR_HEADERS_TIMEOUT' } }), timeout), 60 * 1000);
    // capped, whatever the attempt cap is set to
    assert.equal(penaltyFor(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' }), 60 * 60 * 1000), MAX_PENALTY_MS);
    // and never zero for a penalised failure
    assert.ok(penaltyFor(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' }), 0) >= 1000);

    // a connection refused or reset and a name that does not resolve fail in milliseconds, so
    // they hold nothing: a receiver that is restarting when one attempt arrives must not have
    // every delivery deferred for a minute
    assert.equal(penaltyFor(Object.assign(new Error('refused'), { code: 'ECONNREFUSED' }), timeout), 0);
    assert.equal(penaltyFor(Object.assign(new Error('reset'), { code: 'ECONNRESET' }), timeout), 0);
    assert.equal(penaltyFor(Object.assign(new Error('fetch failed'), { cause: { code: 'ENOTFOUND' } }), timeout), 0);

    // a receiver that answered, with any status, is not holding the queue; the retry schedule
    // spaces those out already. Nor is a refusal that fails the job for good
    assert.equal(penaltyFor(Object.assign(new Error('HTTP 503'), { statusCode: 503 }), timeout), 0);
    assert.equal(penaltyFor(Object.assign(new Error('blocked'), { code: 'EEGRESSBLOCKED' }), timeout), 0);
    assert.equal(penaltyFor(Object.assign(new Error('redirect'), { code: 'EREDIRECTNOTFOLLOWED' }), timeout), 0);
    assert.equal(penaltyFor(new Error('plain'), timeout), 0);
    assert.equal(penaltyFor(null, timeout), 0);
});

// The receiver chooses its answer, so a penalty keyed on the answer let a target hold every
// attempt just short of the timeout and answer 500 (or 200) without ever being penalised
test('penaltyFor() penalises an attempt that held the worker for half the timeout, whatever it answered', () => {
    const timeout = 30 * 1000;
    assert.equal(penaltyFor(Object.assign(new Error('HTTP 500'), { statusCode: 500 }), timeout, 27 * 1000), 60 * 1000);
    assert.equal(penaltyFor(null, timeout, 15 * 1000), 60 * 1000, 'a slow success too');
    assert.equal(penaltyFor(Object.assign(new Error('HTTP 500'), { statusCode: 500 }), timeout, 14 * 1000), 0);
    assert.equal(penaltyFor(null, timeout, 200), 0, 'a quick success is not penalised');
    assert.equal(penaltyFor(null, 0, 60 * 1000), 0, 'without a timeout there is nothing to measure against');
});

// A 429 or 503 with Retry-After: lib/webhook-request.js puts the wait on the error
test('penaltyFor() gives a receiver the wait it asked for with Retry-After, up to the cap', () => {
    const timeout = 30 * 1000;
    const asked = ms => Object.assign(new Error('HTTP 429'), { statusCode: 429, retryAfter: ms });
    assert.equal(penaltyFor(asked(20 * 1000), timeout, 50), 20 * 1000);
    assert.equal(penaltyFor(asked(1), timeout, 50), 1);
    // an hour is not the receiver's to ask for: other deliveries share the origin
    assert.equal(penaltyFor(asked(3600 * 1000), timeout, 50), MAX_PENALTY_MS);
    // nonsense asks for nothing
    for (const value of [0, -5, NaN, 'soon', null, undefined]) {
        assert.equal(penaltyFor(asked(value), timeout, 50), 0, String(value));
    }
    // the longer of the two when the attempt was slow as well
    assert.equal(penaltyFor(asked(10 * 1000), timeout, 20 * 1000), 60 * 1000);
    assert.equal(penaltyFor(asked(120 * 1000), timeout, 20 * 1000), 120 * 1000);
});
