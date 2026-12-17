'use strict';

// The query and response schemas of the two message body routes for Markdown and newContentOnly,
// checked against the real route registrations. The rendering itself is covered by
// test/web-safe-html-test.js and test/body-trim-test.js.

const test = require('node:test');
const assert = require('node:assert').strict;

const { redis } = require('../lib/db');
const { captureApiRoutes } = require('./helpers/capture-api-routes');
const registerRedisTeardown = require('./helpers/redis-teardown');

registerRedisTeardown(redis);

const BODY_ROUTES = ['GET /v1/account/{account}/message/{message}', 'GET /v1/account/{account}/text/{text}'];

test('Markdown and newContentOnly on the message body routes', async t => {
    const { routes } = await captureApiRoutes();
    const route = key => {
        const found = routes.find(entry => entry.route === key);
        assert.ok(found, key);
        return found.settings;
    };
    const query = (key, values) => route(key).validate.query.validate(values, { convert: true, abortEarly: false });

    await t.test('textType accepts markdown', () => {
        for (const key of BODY_ROUTES) {
            const { value, error } = query(key, { textType: 'markdown' });
            assert.ifError(error);
            assert.equal(value.textType, 'markdown', key);
            assert.equal(value.newContentOnly, false, key);
        }
    });

    await t.test('newContentOnly is accepted with a rendered body', () => {
        for (const key of BODY_ROUTES) {
            assert.ifError(query(key, { textType: 'markdown', newContentOnly: 'true' }).error);
            assert.ifError(query(key, { webSafeHtml: 'true', newContentOnly: '1' }).error);
        }
    });

    await t.test('newContentOnly is refused for the raw text parts, naming both ways to fix it', () => {
        for (const key of BODY_ROUTES) {
            for (const values of [{ newContentOnly: 'true' }, { textType: 'html', newContentOnly: 'true' }, { textType: '*', newContentOnly: 'true' }]) {
                const { error } = query(key, values);
                assert.ok(error, `${key} ${JSON.stringify(values)}`);
                assert.match(error.message, /webSafeHtml=true or textType=markdown/);
            }
            // false is always fine
            assert.ifError(query(key, { newContentOnly: 'false' }).error);
        }
    });

    await t.test('the responses describe markdown and removed', () => {
        const message = route(BODY_ROUTES[0]).response.schema;
        assert.ifError(
            message.validate({ id: 'AAAAAQAACnA', text: { id: 'x', markdown: 'Hi', removed: { quotes: true, signature: false }, hasMore: false } }).error
        );
        const text = route(BODY_ROUTES[1]).response.schema;
        assert.ifError(text.validate({ markdown: 'Hi', removed: { quotes: false, signature: true }, hasMore: false }).error);
    });
});
