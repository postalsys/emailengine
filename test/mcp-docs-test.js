'use strict';

// The documentation bundle the MCP endpoint serves: what ships, how it is searched, and the
// search_docs tool every credential is offered.

const fs = require('fs');
const path = require('path');
const test = require('node:test');
const assert = require('node:assert').strict;

const { DOC_SLUGS, DOCS_URI_PREFIX, SEARCH_DOCS_TOOL, loadDocs, parseDocUri, searchDocs, searchDocsText, errorDocPointer } = require('../lib/mcp/docs');

const { PRIVILEGED_SETTINGS_KEYS } = require('../lib/privileged-settings');

const DOCS_DIR = path.join(__dirname, '..', 'lib', 'mcp', 'docs');

// Each document is read whole into an agent's context by resources/read, so each stays small
const MAX_DOC_BYTES = 12 * 1024;

test('MCP documentation bundle', async t => {
    await t.test('every file in the docs directory is listed, and every listed slug has a file', () => {
        const files = fs
            .readdirSync(DOCS_DIR)
            .filter(name => name.endsWith('.md'))
            .map(name => name.replace(/\.md$/, ''))
            .sort();
        assert.deepEqual(files, [...DOC_SLUGS].sort());
        assert.deepEqual(
            fs.readdirSync(DOCS_DIR).filter(name => !name.endsWith('.md')),
            [],
            'only Markdown documents belong in the docs directory'
        );
    });

    await t.test('the binary build bundles the documents', () => {
        const pkg = require('../package.json');
        assert.ok(pkg.pkg.assets.includes('lib/mcp/docs/*.md'), 'pkg.assets must include lib/mcp/docs/*.md, or a binary serves no docs');
    });

    await t.test('each document has a title, a summary, sections and stays within its size', () => {
        for (const doc of loadDocs().docs) {
            assert.ok(doc.title, doc.slug);
            assert.ok(doc.summary && !doc.summary.startsWith('#'), `${doc.slug} needs a summary line under its title`);
            assert.ok(doc.sections.length > 1, `${doc.slug} has no sections`);
            const bytes = Buffer.byteLength(doc.text);
            assert.ok(bytes <= MAX_DOC_BYTES, `${doc.slug} is ${bytes} bytes, over ${MAX_DOC_BYTES}`);
        }
    });

    await t.test('documents are printable ASCII with no em or en dashes', () => {
        for (const doc of loadDocs().docs) {
            const stray = [...doc.text].find(char => char !== '\n' && char !== '\t' && (char < ' ' || char > '~'));
            assert.equal(stray, undefined, `${doc.slug} carries a character outside printable ASCII`);
        }
    });

    await t.test('the admin tasks document names a place for every protected setting', () => {
        const doc = loadDocs().docs.find(entry => entry.slug === 'admin-tasks');
        const missing = PRIVILEGED_SETTINGS_KEYS.filter(key => !doc.text.includes(`\`${key}\``));
        assert.deepEqual(missing, [], 'name the new protected settings in lib/mcp/docs/admin-tasks.md');
    });

    await t.test('a doc URI resolves only to a listed slug', () => {
        assert.equal(parseDocUri(DOCS_URI_PREFIX + 'search'), 'search');
        for (const uri of ['emailengine://docs/../x', 'emailengine://docs/', 'emailengine://account/x', 'emailengine://docs/search/x', null, 42]) {
            assert.equal(parseDocUri(uri), null, String(uri));
        }
    });

    await t.test('search finds the section that answers the question', () => {
        const [best] = searchDocs('verify webhook signature');
        assert.equal(best.uri, DOCS_URI_PREFIX + 'webhooks');
        assert.match(best.text.toLowerCase(), /signature/);

        assert.equal(searchDocs('reply forward reference')[0].uri, DOCS_URI_PREFIX + 'sending');
        assert.deepEqual(searchDocs(''), []);
        assert.deepEqual(searchDocs('zzzqqqxxx'), []);
        assert.ok(searchDocs('message').length <= 5);
    });

    await t.test('search_docs answers with sections, and lists the documents when nothing matches', () => {
        assert.match(searchDocsText('gmail labels'), /emailengine:\/\/docs\//);

        const miss = searchDocsText('zzzqqqxxx');
        assert.match(miss, /^No section matched/);
        for (const slug of DOC_SLUGS) {
            assert.ok(miss.includes(DOCS_URI_PREFIX + slug));
        }
    });

    await t.test('the tool definition is a read-only, self-contained JSON Schema tool', () => {
        assert.equal(SEARCH_DOCS_TOOL.annotations.readOnlyHint, true);
        assert.equal(SEARCH_DOCS_TOOL.annotations.openWorldHint, false);
        assert.deepEqual(SEARCH_DOCS_TOOL.inputSchema.required, ['query']);
    });

    await t.test('a failed call points at a document that exists', () => {
        for (const tool of ['search_messages', 'send_message', 'get_account', 'anything_else']) {
            const match = /emailengine:\/\/docs\/([a-z-]+)/.exec(errorDocPointer(tool));
            assert.ok(match && DOC_SLUGS.includes(match[1]), tool);
        }
    });
});
