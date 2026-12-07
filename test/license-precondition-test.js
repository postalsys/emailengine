'use strict';

const test = require('node:test');
const assert = require('node:assert').strict;

const exitWhenStandalone = require('./helpers/exit-standalone');
const { licensePreconditionApplies, licenseRefusal, LICENSE_REQUIRED_MESSAGE } = require('../lib/license-precondition');

test('the license precondition applies to API routes and spares the license routes', () => {
    assert.equal(licensePreconditionApplies({ tags: ['api', 'Account'] }), true);
    assert.equal(licensePreconditionApplies({ tags: ['api'], plugins: { licensePrecheck: false } }), false);
    assert.equal(licensePreconditionApplies({ tags: ['api'], plugins: { licensePrecheck: true } }), true);
    // not an API route: the admin UI, the health check, a route without tags
    assert.equal(licensePreconditionApplies({ tags: ['admin'] }), false);
    assert.equal(licensePreconditionApplies({}), false);
    assert.equal(licensePreconditionApplies(undefined), false);
});

test('a missing or invalid license is a 403 LicenseRequired that does not pass on the check text', () => {
    const err = new Error('Failed to verify signature');
    err.code = 'EContentValidation';
    const refusal = licenseRefusal(err);
    assert.equal(refusal.output.statusCode, 403);
    assert.equal(refusal.output.payload.code, 'LicenseRequired');
    assert.equal(refusal.output.payload.message, LICENSE_REQUIRED_MESSAGE);
    assert.doesNotMatch(JSON.stringify(refusal.output.payload), /signature/);
});

test('a suspended subscription keeps its own message and code', () => {
    const err = new Error('EmailEngine is paused: the subscription behind its license key is not in good standing');
    err.code = 'ESubscriptionSuspended';
    err.statusCode = 403;
    const refusal = licenseRefusal(err);
    assert.equal(refusal.output.statusCode, 403);
    assert.equal(refusal.output.payload.code, 'ESubscriptionSuspended');
    assert.equal(refusal.output.payload.message, err.message);
});

test('every refusal is a new object, so headers one response adds do not reach the next', () => {
    const err = new Error('x');
    const first = licenseRefusal(err);
    first.output.headers['X-RateLimit-Remaining'] = '0';
    assert.notEqual(licenseRefusal(err), first);
    assert.equal(licenseRefusal(err).output.headers['X-RateLimit-Remaining'], undefined);
});

test('the API worker refuses before the handler, not only in the response', () => {
    // workers/api.js boots a server when required, so its wiring is read as text
    const source = require('fs').readFileSync(require('path').join(__dirname, '..', 'workers', 'api.js'), 'utf8');
    const preHandler = source.indexOf("server.ext('onPreHandler'");
    assert.ok(preHandler > 0, 'an onPreHandler extension is registered');
    const body = source.slice(preHandler, source.indexOf('});', preHandler));
    assert.match(body, /assertPreconditionResult && licensePreconditionApplies\(/, 'it applies the license precondition');
    assert.match(body, /licenseRefusal\(assertPreconditionResult\)/, 'and answers with the refusal');
    // the response stage no longer swaps the answer, so a 401 or 400 comes through
    const preResponse = source.slice(source.indexOf('const preResponse = async'), source.indexOf('const preResponse = async') + 600);
    assert.doesNotMatch(preResponse, /assertPreconditionResult/);
});

exitWhenStandalone();
