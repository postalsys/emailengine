'use strict';

// The MS Graph notification routes are unauthenticated, and every entry that failed validation was
// logged on its own with the request's fields, so a 1 MB body of empty entries wrote about 200 MB
// of log. The failures of one request are now one record.

const test = require('node:test');
const assert = require('node:assert').strict;

const { graphNotificationEntries, logRejectedGraphEntries, MAX_LOGGED_GRAPH_ENTRIES } = require('../lib/graph-notifications');

function makeRequest() {
    const records = [];
    return { records, request: { query: { account: 'acc1' }, logger: { warn: entry => records.push(entry) } } };
}

test('rejected entries of one request are logged as one record with a sample', () => {
    const { records, request } = makeRequest();
    const rejected = Array.from({ length: 2000 }, (_, i) => ({ receivedSubscriptionId: `s${i}`, subscriptionIdMatch: false, clientStateMatch: false }));
    logRejectedGraphEntries(request, rejected, { msg: 'Webhook validation failed - potential security issue', securityEvent: 'webhook_validation_failure' });
    assert.equal(records.length, 1);
    assert.equal(records[0].rejected, 2000);
    assert.equal(records[0].sample.length, MAX_LOGGED_GRAPH_ENTRIES);
    assert.equal(records[0].securityEvent, 'webhook_validation_failure');
    assert.equal(records[0].account, 'acc1');
});

test('nothing is logged when every entry validated', () => {
    const { records, request } = makeRequest();
    logRejectedGraphEntries(request, [], { msg: 'x' });
    assert.equal(records.length, 0);
});

test('graphNotificationEntries() keeps only object entries of an arbitrary body', () => {
    assert.deepEqual(graphNotificationEntries({ value: [{ a: 1 }, null, 'x', 5, { b: 2 }] }), [{ a: 1 }, { b: 2 }]);
    assert.deepEqual(graphNotificationEntries(null), []);
    assert.deepEqual(graphNotificationEntries({ value: 'nope' }), []);
});

test('partitionGraphEntries() keeps the entries of the stored subscription only', () => {
    const { partitionGraphEntries } = require('../lib/graph-notifications');
    const subscription = { id: 'sub1', clientState: 'state1' };
    const { valid, rejected } = partitionGraphEntries(
        [
            { subscriptionId: 'sub1', clientState: 'state1', changeType: 'created' },
            { subscriptionId: 'sub1', clientState: 'wrong', changeType: 'created' },
            { subscriptionId: 'other', clientState: 'state1', changeType: 'updated' }
        ],
        subscription,
        entry => ({ changeType: entry.changeType })
    );
    assert.equal(valid.length, 1);
    assert.deepEqual(rejected, [
        { subscriptionIdMatch: true, clientStateMatch: false, receivedSubscriptionId: 'sub1', changeType: 'created' },
        { subscriptionIdMatch: false, clientStateMatch: true, receivedSubscriptionId: 'other', changeType: 'updated' }
    ]);
});

test('partitionGraphEntries() with a lookup matches each entry against the subscription it names', () => {
    const { partitionGraphEntries } = require('../lib/graph-notifications');
    const stored = { a: { clientState: 'sa' }, b: { clientState: 'sb' } };
    const { valid, rejected } = partitionGraphEntries(
        [
            { subscriptionId: 'a', clientState: 'sa' },
            { subscriptionId: 'b', clientState: 'sb' },
            { subscriptionId: 'b', clientState: 'sa' },
            { subscriptionId: 'c', clientState: 'sa' },
            { clientState: 'sa' }
        ],
        id => stored[id] || null,
        () => ({})
    );
    assert.deepEqual(
        valid.map(entry => entry.subscriptionId),
        ['a', 'b']
    );
    assert.deepEqual(
        rejected.map(entry => [entry.receivedSubscriptionId, entry.subscriptionIdMatch, entry.clientStateMatch]),
        [
            ['b', true, false],
            ['c', false, false],
            [undefined, false, false]
        ]
    );
});

test('graphValidationResponse() answers the subscription handshake only', () => {
    const { graphValidationResponse } = require('../lib/graph-notifications');
    const logger = { debug() {} };
    const h = {
        response: body => ({
            header: (name, value) => ({ code: status => ({ body, name, value, status }) })
        })
    };
    assert.deepEqual(graphValidationResponse({ query: { validationToken: 'tok', account: 'a' }, logger }, h, 'notification'), {
        body: 'tok',
        name: 'Content-Type',
        value: 'text/plain',
        status: 200
    });
    assert.equal(graphValidationResponse({ query: { account: 'a' }, logger }, h, 'notification'), null);
});
