'use strict';

// The API server validates with a joi catalog per language, and joi looks a code up under the
// request's language before it looks at a message given for the code alone. A schema's own message
// was therefore never shown. These run the schemas the way workers/api.js does.

const test = require('node:test');
const assert = require('node:assert').strict;
const Joi = require('joi');
const joiMessages = require('@postalsys/joi-messages');

const { filterSchema } = require('../lib/webhook-filter');
const { fixedMessages } = require('../lib/utils/joi-messages');
const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const fs = require('node:fs');
const pathlib = require('node:path');

registerRedisTeardown(redis);

test("a schema's own message wins over the language catalog", async () => {
    const messages = await joiMessages.messages();
    const messageOf = (schema, value, language) => schema.validate(value, { messages, errors: { language } }).error.message;

    for (const language of ['en', 'et', 'ja']) {
        assert.equal(messageOf(filterSchema, { events: ['*'], fields: ['account'], template: { a: 'b' } }, language), 'Use fields or template, not both');
        assert.match(messageOf(filterSchema, { events: ['*'], fields: ['a b'] }, language), /is not a field path/);
    }

    // other codes keep their translation
    const schema = Joi.object({
        a: Joi.number()
            .min(5)
            .messages(fixedMessages({ 'number.min': 'too small' }))
    });
    assert.equal(messageOf(schema, { a: 1 }, 'et'), 'too small');
    assert.notEqual(messageOf(schema, { a: 'x' }, 'et'), messageOf(schema, { a: 'x' }, 'en'));
});

test('every message given in lib goes through fixedMessages()', () => {
    // 'date.lookback' is a code of our own, which no catalog has
    const dir = pathlib.join(__dirname, '..', 'lib');
    const bare = fs
        .readdirSync(dir, { recursive: true })
        .filter(file => file.endsWith('.js'))
        .flatMap(file =>
            [...fs.readFileSync(pathlib.join(dir, file), 'utf8').matchAll(/\)\s*\.messages\((?!\s*fixedMessages\(|\)|\{ 'date\.lookback')/g)].map(() => file)
        );
    assert.deepEqual(bare, []);
});
