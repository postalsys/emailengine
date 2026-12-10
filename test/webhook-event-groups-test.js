'use strict';

const test = require('node:test');
const assert = require('node:assert').strict;

const consts = require('../lib/consts');
const { groupEvents } = require('../lib/webhook-event-groups');

test('groupEvents() puts every webhook event in exactly one category', () => {
    const names = consts.listWebhookEvents().map(type => type.name);
    const groups = groupEvents(names.map(name => ({ name })));
    const grouped = groups.flatMap(group => group.events.map(option => option.name));

    assert.deepEqual([...grouped].sort(), [...names].sort(), 'no event is dropped or repeated');
    assert.ok(!groups.some(group => group.label === 'Other'), 'every known event has a named category');
});

test('groupEvents() keeps the category order, drops empty ones and collects unknown events last', () => {
    const groups = groupEvents([{ name: 'exportFailed' }, { name: 'somethingNew' }, { name: 'messageDeleted' }, { name: 'messageNew' }]);

    assert.deepEqual(
        groups.map(group => group.label),
        ['Messages', 'Exports', 'Other']
    );
    assert.deepEqual(
        groups[0].events.map(option => option.name),
        ['messageNew', 'messageDeleted'],
        'a category lists its events in its own order'
    );
});
