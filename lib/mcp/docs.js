'use strict';

// The documentation bundle an agent can read through the MCP endpoint.
//
// The Markdown files in ./docs are written for agents (how to search, send, verify webhooks,
// what each backend does differently, what an error means) and ship inside the package, so an
// air-gapped instance serves them as well as any other: nothing is fetched at runtime. They are
// offered two ways, because clients differ in what they surface: as resources
// (emailengine://docs/{slug}, listed beside the accounts) and through the search_docs tool.
//
// Nothing here depends on the caller. The docs describe EmailEngine, not this instance, so every
// credential is offered them, whatever its scopes or permissions.

const fs = require('fs');
const path = require('path');

const DOCS_URI_PREFIX = 'emailengine://docs/';

// The bundle, in the order resources/list shows it. A slug is the file name without .md;
// test/mcp-docs-test.js keeps this list and the directory in step, so a file cannot ship unlisted
// and a listed slug cannot be missing.
const DOC_SLUGS = ['getting-started', 'search', 'sending', 'webhooks', 'webhook-routes', 'agent-mailboxes', 'calendar', 'backends', 'admin-tasks', 'errors'];

const MAX_SEARCH_RESULTS = 5;
const MAX_QUERY_LENGTH = 200;

// A search result carries a section, not the whole document: a few sections answer most questions,
// and a whole document per hit would spend the agent's context on what it did not ask about
const MAX_EXCERPT_LENGTH = 2000;

let bundle = null;

// Splits a document into its sections: the text before the first `## ` heading belongs to the
// title, each `## ` heading opens a new section (deeper headings stay inside theirs)
function splitSections(slug, title, body) {
    const sections = [];
    let current = { heading: title, lines: [] };
    for (const line of body.split('\n')) {
        const match = /^## (.+)$/.exec(line);
        if (match) {
            sections.push(current);
            current = { heading: match[1].trim(), lines: [] };
            continue;
        }
        current.lines.push(line);
    }
    sections.push(current);

    const uri = DOCS_URI_PREFIX + slug;
    return sections
        .map(section => ({ uri, title, heading: section.heading, text: section.lines.join('\n').trim() }))
        .filter(section => section.text)
        .map(section =>
            // The lowercased forms are what search matches against, built once rather than per query
            Object.assign(section, { headingLower: `${title} ${section.heading}`.toLowerCase(), textLower: section.text.toLowerCase() })
        );
}

function parseDoc(slug, source) {
    // `# Title`, then one summary line, then the body: the shape every file in ./docs follows
    const lines = source.replace(/\r\n/g, '\n').split('\n');
    const titleLine = lines.findIndex(line => line.trim());
    const titleMatch = /^# (.+)$/.exec(lines[titleLine] || '');
    if (!titleMatch) {
        throw new Error(`MCP doc ${slug} does not start with a "# Title" line`);
    }
    const title = titleMatch[1].trim();
    const summaryLine = lines.findIndex((line, i) => i > titleLine && line.trim());
    const summary = (lines[summaryLine] || '').trim();
    const body = lines.slice(summaryLine + 1).join('\n');

    return { slug, uri: DOCS_URI_PREFIX + slug, title, summary, text: source, sections: splitSections(slug, title, body) };
}

/**
 * The parsed bundle, read from disk once per process.
 *
 * @returns {{docs: Array, bySlug: Map}}
 */
function loadDocs() {
    if (!bundle) {
        const docs = DOC_SLUGS.map(slug => parseDoc(slug, fs.readFileSync(path.join(__dirname, 'docs', `${slug}.md`), 'utf-8')));
        bundle = {
            docs,
            bySlug: new Map(docs.map(doc => [doc.slug, doc])),
            resources: docs.map(doc => ({ uri: doc.uri, name: `docs/${doc.slug}`, title: doc.title, description: doc.summary, mimeType: 'text/markdown' })),
            listing: docs.map(doc => `- ${doc.uri}: ${doc.summary}`).join('\n')
        };
    }
    return bundle;
}

/**
 * The slug an emailengine://docs/{slug} URI names, or null for anything else. Matched against the
 * fixed list, never used to build a path.
 */
function parseDocUri(uri) {
    if (typeof uri !== 'string' || !uri.startsWith(DOCS_URI_PREFIX)) {
        return null;
    }
    const slug = uri.slice(DOCS_URI_PREFIX.length);
    return loadDocs().bySlug.has(slug) ? slug : null;
}

function docResources() {
    return loadDocs().resources;
}

/**
 * The contents of one doc resource, or null when the URI names no doc.
 */
function readDocResource(uri) {
    const slug = parseDocUri(uri);
    if (!slug) {
        return null;
    }
    const doc = loadDocs().bySlug.get(slug);
    return [{ uri: doc.uri, mimeType: 'text/markdown', text: doc.text }];
}

function queryTerms(query) {
    return [
        ...new Set(
            String(query || '')
                .slice(0, MAX_QUERY_LENGTH)
                .toLowerCase()
                .split(/[^a-z0-9_.-]+/)
                .filter(term => term.length > 1)
        )
    ];
}

function countOccurrences(haystack, needle) {
    let count = 0;
    let pos = haystack.indexOf(needle);
    while (pos !== -1) {
        count++;
        pos = haystack.indexOf(needle, pos + needle.length);
    }
    return count;
}

/**
 * Keyword search over the sections of the bundle. A heading match weighs more than a body match,
 * and a section that matches more of the query's terms ranks above one that repeats a single term.
 *
 * @param {String} query
 * @returns {Array<{uri, title, heading, text}>} at most MAX_SEARCH_RESULTS sections, best first
 */
function searchDocs(query) {
    const terms = queryTerms(query);
    if (!terms.length) {
        return [];
    }

    const scored = [];
    for (const doc of loadDocs().docs) {
        for (const section of doc.sections) {
            let matched = 0;
            let score = 0;
            for (const term of terms) {
                const hits = countOccurrences(section.headingLower, term) * 3 + countOccurrences(section.textLower, term);
                if (hits) {
                    matched++;
                    score += Math.min(hits, 10);
                }
            }
            if (matched) {
                scored.push({ section, rank: matched * 100 + score });
            }
        }
    }

    return scored
        .sort((a, b) => b.rank - a.rank)
        .slice(0, MAX_SEARCH_RESULTS)
        .map(({ section }) => ({
            uri: section.uri,
            title: section.title,
            heading: section.heading,
            text: section.text.length > MAX_EXCERPT_LENGTH ? `${section.text.slice(0, MAX_EXCERPT_LENGTH)}\n[...]` : section.text
        }));
}

// A builtin tool (see BUILTIN_TOOLS in ./tools.js): the docs are part of the endpoint, not of the
// instance, so there is no route, grant or account for it to carry. Offered to every credential.
const SEARCH_DOCS_TOOL = {
    name: 'search_docs',
    title: 'Search EmailEngine documentation',
    description:
        'Search the EmailEngine documentation written for agents: searching and sending mail, replies and drafts, webhooks and their ' +
        'signatures, the differences between IMAP, Gmail API and Microsoft Graph accounts, and what an error means. ' +
        'Returns the best matching sections with the resource URI of each document; read a whole document with resources/read.',
    inputSchema: {
        type: 'object',
        properties: {
            query: { type: 'string', minLength: 1, maxLength: MAX_QUERY_LENGTH, description: 'Keywords, for example "verify webhook signature"' }
        },
        required: ['query'],
        additionalProperties: false
    },
    annotations: { title: 'Search EmailEngine documentation', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false }
};

/**
 * The text search_docs answers with: the best sections, or the list of documents when nothing
 * matched. The executor in ./tools.js has already checked the arguments and wraps the result.
 *
 * @param {String} query
 * @returns {String}
 */
function searchDocsText(query) {
    const results = searchDocs(query);
    if (!results.length) {
        return `No section matched "${String(query).slice(0, MAX_QUERY_LENGTH)}". The documents are:\n${loadDocs().listing}`;
    }
    return results.map(result => `## ${result.title} > ${result.heading}\n(${result.uri})\n\n${result.text}`).join('\n\n---\n\n');
}

// Which document explains a failed call, by the tool that failed. A fixed table, never derived
// from the error text, which can carry content an outside sender wrote.
const ERROR_DOC_BY_TOOL = {
    search_messages: 'search',
    update_messages: 'search',
    move_messages: 'search',
    delete_messages: 'search',
    send_message: 'sending',
    send_draft: 'sending',
    create_draft: 'sending',
    get_outbox: 'sending',
    get_queued_message: 'sending',
    cancel_queued_message: 'sending',
    get_settings: 'admin-tasks',
    update_settings: 'admin-tasks',
    list_queued_webhooks: 'webhooks',
    test_webhook_target: 'webhooks',
    set_webhook_target: 'webhooks',
    list_webhook_routes: 'webhooks',
    get_webhook_route: 'webhooks',
    create_webhook_route: 'webhook-routes',
    update_webhook_route: 'webhook-routes',
    delete_webhook_route: 'webhook-routes',
    test_webhook_route: 'webhook-routes',
    check_webhook_route: 'webhook-routes',
    list_calendars: 'calendar',
    list_events: 'calendar',
    create_event: 'calendar',
    get_event: 'calendar',
    update_event: 'calendar',
    delete_event: 'calendar',
    respond_to_event: 'calendar',
    get_free_busy: 'calendar',
    list_address_books: 'calendar',
    list_contacts: 'calendar',
    search_contacts: 'calendar',
    create_contact: 'calendar',
    get_contact: 'calendar',
    update_contact: 'calendar',
    delete_contact: 'calendar',
    list_task_lists: 'calendar',
    list_tasks: 'calendar',
    create_task: 'calendar',
    get_task: 'calendar',
    update_task: 'calendar',
    delete_task: 'calendar'
};

/**
 * The line a failed tool result ends with, pointing the agent at the document that explains it.
 */
function errorDocPointer(toolName) {
    const slug = ERROR_DOC_BY_TOOL[toolName] || 'errors';
    return `See ${DOCS_URI_PREFIX}${slug} (resources/read, or search_docs) for what this means and what to do next.`;
}

module.exports = {
    DOC_SLUGS,
    DOCS_URI_PREFIX,
    SEARCH_DOCS_TOOL,
    loadDocs,
    parseDocUri,
    docResources,
    readDocResource,
    searchDocs,
    searchDocsText,
    errorDocPointer
};
