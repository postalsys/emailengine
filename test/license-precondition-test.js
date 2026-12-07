'use strict';

const test = require('node:test');
const assert = require('node:assert').strict;

const exitWhenStandalone = require('./helpers/exit-standalone');
const { licensePreconditionApplies } = require('../lib/license-precondition');

test('the license precondition applies to API routes and spares the license routes', () => {
    assert.equal(licensePreconditionApplies({ tags: ['api', 'Account'] }), true);
    assert.equal(licensePreconditionApplies({ tags: ['api'], plugins: { licensePrecheck: false } }), false);
    assert.equal(licensePreconditionApplies({ tags: ['api'], plugins: { licensePrecheck: true } }), true);
    // not an API route: the admin UI, the health check, a route without tags
    assert.equal(licensePreconditionApplies({ tags: ['admin'] }), false);
    assert.equal(licensePreconditionApplies({}), false);
    assert.equal(licensePreconditionApplies(undefined), false);
});

test('the API worker refuses before the handler, not only in the response', () => {
    // workers/api.js boots a server when required, so its wiring is read as text
    const source = require('fs').readFileSync(require('path').join(__dirname, '..', 'workers', 'api.js'), 'utf8');
    const preHandler = source.indexOf("server.ext('onPreHandler'");
    assert.ok(preHandler > 0, 'an onPreHandler extension is registered');
    const body = source.slice(preHandler, source.indexOf('});', preHandler));
    assert.match(body, /assertPreconditionResult && licensePreconditionApplies\(/, 'it applies the license precondition');
});

exitWhenStandalone();
