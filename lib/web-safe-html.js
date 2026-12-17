'use strict';

const { analyze, canonicalisePlainText } = require('@postalsys/email-content');
const { orderedSegments, findQuotedTail, planTrim, trimHtml, trimText, nextElementStart, documentEndOffset } = require('./body-trim');
// Resolved at call time rather than destructured here: the package exposes mimeHtml through a
// lazy getter, and touching it loads jsdom (tens of MB of heap) into every process that merely
// requires this module, the main process included.
const textTools = require('@postalsys/email-text-tools');
const { attributeValueRegex } = require('./tools');
const { getOverridableSettings } = require('./env-setting-overrides');
const { COLLAPSE_CLASS, COLLAPSE_TOGGLE_CLASS } = require('./consts');
const logger = require('./logger');
const he = require('he');

/**
 * Web-safe HTML generation for message bodies.
 *
 * On top of the sanitization mimeHtml() performs, a reply that quotes the whole thread gets a
 * single collapse marker: everything from the point where the sender stopped writing to the end
 * of the body is wrapped in one <details> element.
 *
 * The marker carries structure and class names, and nothing else - no label text, no styling. A
 * renderer that knows about it puts its own label into the <summary> and styles the block; a
 * renderer that strips unknown elements is left with the body it would have got anyway.
 */

const COLLAPSE_OPEN_MARKUP = `<details class="${COLLAPSE_CLASS}"><summary class="${COLLAPSE_TOGGLE_CLASS}"></summary>`;
const COLLAPSE_CLOSE_MARKUP = '</details>';

// Segment labels that may be folded away are body-trim's TAIL_TYPES. Folding on the extractor's
// `visibility` alone was rejected: it marks signatures as collapsible, and a signature sits inside
// the content block for Gmail-style replies, which moves the cut point somewhere the marker can only
// fold a fraction of the thread. The label set decides what kind of content may be folded, and
// `visibility` is still consulted, so a segment the extractor was not confident enough to collapse
// is never folded here either.

// A shorter tail is not worth a control: hiding two lines behind a click adds noise instead of
// removing it.
const MIN_COLLAPSE_CHARS = 120;

/**
 * Largest body the extractor is run over.
 *
 * Extraction is synchronous and roughly linear in body size, and two of the callers run on the
 * IMAP worker for every newly seen message, so this is a bound on how long a single message may
 * block that event loop - around 25 ms at this size. Larger bodies are passed through unfolded
 * rather than analysed in part: a cut point derived from a truncated body says nothing about the
 * content past the truncation, which is exactly where new content would have to be looked for.
 */
const MAX_ANALYZE_CHARS = 256 * 1024;

// Opt-out for operators who need the previous output shape, or who do not want to pay for
// extraction on every notified message: the disableThreadCollapse setting, or
// EENGINE_DISABLE_THREAD_COLLAPSE, which wins when set (lib/env-setting-overrides.js). Read per
// message through that module's short cache, so a change applies without a restart.

// Base styles for messages that only have a plain text body: the quote colouring of the package's
// block, without its fixed font. Web-safe HTML is embedded in a host page, where a hard-coded
// 12px sans-serif made a plain text message the one thing on the page in another font and size;
// without the rule the message takes the host's. The conversion happens here rather than in
// mimeHtml(), which would apply the whole block. juice inlines the block and the sanitizer drops the
// tag. Derived from the package rather than kept as a copy, which had already drifted from it.
const FIXED_FONT_RULE = /body, td, th, p\s*\{[^}]*\}/;
const PLAINTEXT_STYLE_BLOCK = textTools.INLINE_STYLE_BLOCK.replace(FIXED_FONT_RULE, '');

// A text body as the HTML mimeHtml() is given, styled with the block above
function plainTextHtml(text) {
    let html = textTools.textToHtml(text);
    return html ? PLAINTEXT_STYLE_BLOCK + html : '';
}

// Table internals can not host a wrapper element. A <details> opened between table cells is
// foster-parented out of the table by the HTML parser, which would leave the content behind and
// move an empty control above the table, so such cut points are skipped.
const TABLE_INTERNAL_TAG = /^<(?:table|thead|tbody|tfoot|tr|td|th|col|colgroup|caption)[\s/>]/i;

// Longest tag name the check above can match, plus the angle bracket and the delimiter.
const TABLE_INTERNAL_TAG_MAX = 12;

/**
 * Formats an address object the way the extractor expects it, as signature evidence.
 *
 * @param {Object} [from] - Address object carrying `name` and/or `address`
 * @returns {string|null} "Name <address>" style string, or null when there is nothing to format
 */
function formatSender(from) {
    if (!from) {
        return null;
    }

    let name = (from.name || '').trim();
    let address = (from.address || '').trim();

    if (name && address) {
        return `${name} <${address}>`;
    }

    return address || name || null;
}

/**
 * Finds the offset where the quoted tail of a message starts.
 *
 * Both bodies are handed to the extractor even though only one of them can be spliced. The one it
 * does not pick is what tells it that the other is a stub or failed to parse, and that decision is
 * what the caller reads to know whether folding is safe at all.
 *
 * @param {Object} content - Message content passed to the extractor
 * @returns {Promise<{representation: string, offset: number}|null>} Cut point, or null when the
 *   message has no tail worth folding
 */
async function findCollapseCut(content) {
    let ordered = orderedSegments(await analyze(content));
    if (!ordered) {
        return null;
    }
    // A tail too short to be worth a control is not folded: hiding two lines behind a click adds
    // noise instead of removing it
    let tail = findQuotedTail(ordered.segments, MIN_COLLAPSE_CHARS);
    return tail ? { representation: ordered.representation, offset: tail.offset } : null;
}

/**
 * Splices the collapse marker into an HTML body.
 *
 * The marker is opened at the cut point and closed at the end of the body. Tags stay balanced
 * because exactly one element is opened and one closed, so an unclosed ancestor between the two
 * ends the marker early - the fold then covers less of the tail than it could, which is a worse
 * fold rather than broken markup.
 *
 * @returns {string|null} HTML carrying the marker, or null when there is no safe place for it
 */
function collapseHtml(html, offset) {
    if (offset <= 0 || offset >= html.length) {
        return null;
    }

    let start = nextElementStart(html, offset);
    if (start < 0 || TABLE_INTERNAL_TAG.test(html.slice(start, start + TABLE_INTERNAL_TAG_MAX))) {
        return null;
    }

    let closeOffset = documentEndOffset(html);
    if (closeOffset <= start) {
        return null;
    }

    return html.slice(0, start) + COLLAPSE_OPEN_MARKUP + html.slice(start, closeOffset) + COLLAPSE_CLOSE_MARKUP + html.slice(closeOffset);
}

/**
 * Builds HTML with a collapse marker from a plain text body.
 *
 * Messages without an HTML part are analysed as text - the HTML mimeHtml() would generate from
 * them carries no quote structure the extractor could read, only the structure it inferred from
 * the text in the first place. The two halves are therefore converted separately here.
 *
 * @returns {string|null} Generated HTML, or null when the cut point is out of range
 */
function collapseText(text, offset) {
    if (offset <= 0 || offset >= text.length) {
        return null;
    }

    // the block goes first even when the head converts to nothing, so the folded quotes keep their colours
    return (
        PLAINTEXT_STYLE_BLOCK +
        textTools.textToHtml(text.slice(0, offset)) +
        COLLAPSE_OPEN_MARKUP +
        textTools.textToHtml(text.slice(offset)) +
        COLLAPSE_CLOSE_MARKUP
    );
}

/**
 * The bodies of a message as the extractor is given them, or null when there is nothing to analyse
 * or the bodies are too large to analyse (see MAX_ANALYZE_CHARS).
 *
 * @param {Object} messageData - Message object, as described on collapseThreadHistory()
 * @returns {{html: string, text: string, content: Object}|null}
 */
function analysisInput(messageData) {
    let bodies = messageData.text || {};
    let html = (bodies.html || '').toString();
    let text = (bodies.plain || '').toString();

    if (html.length + text.length > MAX_ANALYZE_CHARS) {
        return null;
    }

    html = html.trim() ? html : '';
    text = text.trim() ? text : '';

    if (!html && !text) {
        return null;
    }

    return {
        html,
        text,
        content: {
            html: html || null,
            text: text || null,
            subject: messageData.subject || null,
            from: formatSender(messageData.from),
            inReplyTo: messageData.inReplyTo || null
        }
    };
}

const NOTHING_REMOVED = Object.freeze({ quotes: false, signature: false });
const UNTRIMMED = Object.freeze({ source: null, removed: NOTHING_REMOVED });

/**
 * Cuts a message down to the text its sender wrote: the quoted history goes, and so do
 * signatures and disclaimers the extractor is confident about (lib/body-trim.js).
 *
 * @param {Object} messageData - Message object, as described on collapseThreadHistory()
 * @returns {Promise<{source: Object|null, removed: Object}>} Replacement content for mimeHtml(), or
 *   null when nothing was removed, and what was removed
 */
async function trimToNewContent(messageData) {
    let input = analysisInput(messageData);
    if (!input) {
        return UNTRIMMED;
    }
    let plan = planTrim(await analyze(input.content));
    if (!plan) {
        return UNTRIMMED;
    }

    if (plan.representation === 'html') {
        let trimmed = trimHtml(input.html, plan);
        return { source: trimmed.html === input.html ? null : { html: trimmed.html }, removed: trimmed.removed };
    }
    if (input.html) {
        // the extractor read the text over an HTML part it could not read; the sender's HTML is
        // rendered whole rather than replaced by its text, the same choice the collapse makes
        return UNTRIMMED;
    }
    // text offsets index the extractor's canonical form, so the same normalization is applied first
    let trimmed = trimText(canonicalisePlainText(input.text), plan);
    if (!trimmed.removed.quotes && !trimmed.removed.signature) {
        return UNTRIMMED;
    }
    return { source: { html: plainTextHtml(trimmed.text), text: trimmed.text }, removed: trimmed.removed };
}

/**
 * Folds the quoted thread of a message into a single collapsible block.
 *
 * @param {Object} messageData - Message object
 * @param {Object} messageData.text - Decoded bodies, as `text.html` and `text.plain`
 * @param {string} [messageData.subject] - Subject line
 * @param {Object} [messageData.from] - Sender address
 * @param {string} [messageData.inReplyTo] - In-Reply-To header value
 * @returns {Promise<{html: string}|null>} Replacement content for mimeHtml(), or null when the
 *   message has no tail worth folding
 */
async function collapseThreadHistory(messageData) {
    let input = analysisInput(messageData);
    if (!input) {
        return null;
    }
    let { html, text } = input;

    let cut = await findCollapseCut(input.content);

    if (!cut) {
        return null;
    }

    let collapsed;
    if (cut.representation === 'html') {
        collapsed = collapseHtml(html, cut.offset);
    } else if (html) {
        // The extractor can pick the text representation over an HTML one it could not read - a
        // stub HTML part, or markup that failed to parse. Generating the body from the text there
        // would fold the thread at the cost of throwing the sender's real HTML away, which is a
        // far bigger change than the fold is worth, so those messages are rendered whole.
        return null;
    } else {
        // Text offsets index the extractor's canonical form, so the same normalization has to be
        // applied before slicing. It is done here rather than up front because the HTML path,
        // which is the common one, has no use for it.
        collapsed = collapseText(canonicalisePlainText(text), cut.offset);
    }

    return collapsed ? { html: collapsed } : null;
}

// Class names reserved for the collapse marker (COLLAPSE_CLASS and COLLAPSE_TOGGLE_CLASS share the
// prefix). A renderer folds whatever carries them, so they must only ever come from us.
const RESERVED_CLASS_NAME = /^ee-collapsed-thread/i;

// A class attribute with its value in any of the three HTML syntaxes
const CLASS_ATTRIBUTE = attributeValueRegex(['class']);

/**
 * Removes the collapse marker's class names from sender HTML.
 *
 * The sanitizer keeps <details>, <summary> and class attributes, so without this a sender could
 * write their own `<details class="ee-collapsed-thread">` and have a renderer fold whatever they
 * chose to hide. Values are entity-decoded before they are checked, since the parser decodes them
 * too.
 *
 * @param {string} html - Sender HTML
 * @returns {string} HTML without the reserved class names
 */
function stripReservedClasses(html) {
    if (!html || typeof html !== 'string') {
        return html;
    }

    return html.replace(CLASS_ATTRIBUTE, (match, prefix, value) => {
        let raw = /^["']/.test(value) ? value.slice(1, -1) : value;
        let tokens = he.decode(raw, { isAttributeValue: true }).split(/\s+/);
        let kept = tokens.filter(token => token && !RESERVED_CLASS_NAME.test(token));
        if (kept.length === tokens.filter(token => token).length) {
            return match;
        }
        return `${prefix}"${he.escape(kept.join(' '))}"`;
    });
}

// The largest message body (HTML and plain text together, in characters) parsed into web-safe HTML.
// The conversion parses the whole body into a DOM on a shared worker, and its cost grows with the
// input: about 2.4 s and 360 MB of heap for 2 MB. Any sender chooses the body, and it was bounded
// only by notifyTextSize for webhooks, which an operator can clear, and not at all for an API fetch;
// a body that killed the worker was converted again after every restart.
const WEB_SAFE_HTML_MAX_INPUT = 2 * 1024 * 1024;

/**
 * Whether a message body is small enough to parse into web-safe HTML.
 *
 * @param {Object} text - `{ html, plain }`
 * @returns {boolean}
 */
function fitsWebSafeHtml(text) {
    return ((text && text.html) || '').length + ((text && text.plain) || '').length <= WEB_SAFE_HTML_MAX_INPUT;
}

// What a body renders as when it is not converted: its plain text, escaped and cut at the limit,
// which costs nothing to produce and can not carry markup. A body with no plain part says why instead
function plainWebSafeHtml(text, reason) {
    const plain = typeof text.plain === 'string' ? text.plain.slice(0, WEB_SAFE_HTML_MAX_INPUT) : '';
    return `<div style="white-space: pre-wrap">${he.escape(plain || reason)}</div>`;
}

/**
 * Returns a function that hands out mimeHtml(), or null once loading it has failed.
 *
 * mimeHtml loads jsdom and juice from the bundles in @postalsys/email-text-tools, which need a
 * newer Node.js than EmailEngine can start on (the undici inside jsdom throws when it is loaded on a
 * release below 22.19, and the range jsdom declares starts at 22.22.2, see lib/node-version.js).
 * A failed require() is not cached, so trying again would parse the whole bundle for every
 * message: the first failure is logged and remembered, and web-safe HTML falls back to escaped
 * plain text for the life of the process.
 *
 * @param {Function} load - Returns mimeHtml, throws when it can not be loaded
 * @returns {Function} Returns mimeHtml or null
 */
function createMimeHtmlLoader(load) {
    let failed = false;
    let mimeHtml = null;
    return () => {
        if (mimeHtml || failed) {
            return mimeHtml;
        }
        try {
            mimeHtml = load();
            return mimeHtml;
        } catch (err) {
            failed = true;
            logger.error({
                msg: 'Failed to load the HTML sanitizer, web-safe HTML falls back to plain text',
                nodeVersion: process.versions.node,
                err
            });
            return null;
        }
    };
}

// Resolved at call time: touching textTools.mimeHtml is what loads jsdom
const getMimeHtml = createMimeHtmlLoader(() => textTools.mimeHtml);

/**
 * Renders the bodies of a message: sanitized, web-safe HTML, and Markdown made from it when asked.
 *
 * Every rendered body EmailEngine hands out comes from here - the message and text endpoints, the
 * MCP tools and the messageNew webhook - so the choices below hold for all of them.
 *
 * @param {Object} messageData - Message object, as described on collapseThreadHistory()
 * @param {Object} [options]
 * @param {boolean} [options.markdown] - Also convert the HTML to Markdown
 * @param {boolean} [options.newContentOnly] - Remove the quoted history, signatures and
 *   disclaimers instead of folding the history
 * @returns {Promise<{html: string, markdown?: string, removed?: Object}>} `removed` is set when
 *   `newContentOnly` was asked, and says what was taken out
 */
async function renderMessageBody(messageData, options = {}) {
    let { html, removed } = await renderWebSafeHtml(messageData, options);
    let out = { html };
    if (options.newContentOnly) {
        out.removed = removed;
    }
    if (options.markdown) {
        out.markdown = textTools.htmlToMarkdown(html);
    }
    return out;
}

// The web-safe HTML of a message, and what newContentOnly removed from it
async function renderWebSafeHtml(messageData, options) {
    if (!fitsWebSafeHtml(messageData.text)) {
        return { html: plainWebSafeHtml(messageData.text, 'This message is too large to display.'), removed: NOTHING_REMOVED };
    }

    const mimeHtml = getMimeHtml();
    if (!mimeHtml) {
        return { html: plainWebSafeHtml(messageData.text, 'This message can not be displayed: the HTML sanitizer failed to load.'), removed: NOTHING_REMOVED };
    }

    let html = stripReservedClasses(messageData.text.html);
    if (html !== messageData.text.html) {
        messageData = Object.assign({}, messageData, { text: Object.assign({}, messageData.text, { html }) });
    }

    // A text body is converted here, so it gets the style block without the fixed font. The text
    // stays beside it for mimeHtml()'s fallback on input it refuses to process.
    let text = messageData.text.plain;
    let source = { html: html || !text ? html : plainTextHtml(text), text };
    let removed = NOTHING_REMOVED;

    if (options.newContentOnly) {
        // Asked for explicitly, so it applies whatever disableThreadCollapse says: that setting is
        // about folding history for display, not about what a caller asked to have removed
        try {
            let trimmed = await trimToNewContent(messageData);
            if (trimmed.source) {
                source = Object.assign({ text }, trimmed.source);
            }
            removed = trimmed.removed;
        } catch (err) {
            // A message that can not be trimmed is still a message. Render all of it
            logger.warn({ msg: 'Failed to remove quoted thread content', err });
        }
    } else if (options.html !== false) {
        // The collapse marker is for a renderer of the HTML. Markdown shows the history open as
        // quote blocks either way, so a body rendered only for its Markdown skips the analysis
        const { disableThreadCollapse } = await getOverridableSettings('disableThreadCollapse');
        if (!disableThreadCollapse) {
            try {
                let collapsed = await collapseThreadHistory(messageData);
                if (collapsed) {
                    source = collapsed;
                }
            } catch (err) {
                // A message that can not be folded is still a message. Render all of it.
                logger.warn({ msg: 'Failed to mark quoted thread content', err });
            }
        }
    }

    // mimeHtml() does not throw: on hostile input (thousands of nested elements or quote levels)
    // it falls back to escaped text itself, which is what the catch that used to be here did
    return { html: mimeHtml(source), removed };
}

/**
 * Converts the bodies of a message object into sanitized, web-safe HTML.
 *
 * @param {Object} messageData - Message object, as described on collapseThreadHistory()
 * @returns {Promise<string>} Sanitized HTML
 */
async function messageWebSafeHtml(messageData) {
    return (await renderMessageBody(messageData)).html;
}

/**
 * Sets the rendered body on a message's text object, in the shape the API returns: `markdown` for
 * a Markdown request (the parts it was made from are dropped, it is the one rendering asked for),
 * otherwise the web-safe `html` flagged `webSafe`. `removed` goes along when it was asked for.
 *
 * @param {Object} text - the message's text object, changed in place
 * @param {Object} rendered - renderMessageBody() result
 */
function applyRenderedBody(text, rendered) {
    if (rendered.markdown !== undefined) {
        delete text.html;
        delete text.plain;
        text.markdown = rendered.markdown;
    } else {
        text.html = rendered.html;
        text.webSafe = true;
    }
    if (rendered.removed) {
        text.removed = rendered.removed;
    }
}

/**
 * Renders the bodies a messageNew webhook carries, as the notify settings ask for them: the
 * web-safe HTML (handed back, for the caller to embed the inline images in), the Markdown
 * (`text.markdown`), and with `notifyNewContentOnly` both cut down to the new content, with
 * `text.removed` saying what went. The raw parts are never changed.
 *
 * @param {Object} messageData - the new message, its text changed in place
 * @param {Object} notifySettings - `notifyWebSafeHtml`, `notifyMarkdown`, `notifyNewContentOnly`
 * @returns {Promise<string|null>} the web-safe HTML, or null when it is not wanted
 */
async function renderNotifyBodies(messageData, { notifyWebSafeHtml, notifyMarkdown, notifyNewContentOnly }) {
    let text = messageData.text;
    if (!text || (!text.html && !text.plain) || (!notifyWebSafeHtml && !notifyMarkdown)) {
        return false;
    }
    let rendered = await renderMessageBody(messageData, { markdown: !!notifyMarkdown, newContentOnly: !!notifyNewContentOnly, html: !!notifyWebSafeHtml });
    if (notifyMarkdown) {
        text.markdown = rendered.markdown;
    }
    if (rendered.removed) {
        text.removed = rendered.removed;
    }
    if (notifyWebSafeHtml) {
        text._generatedHtml = rendered.html;
    }
    return !!notifyWebSafeHtml;
}

// The renderMessageBody() options a request's options ask for. A Markdown request sends no HTML
function renderOptions(options) {
    let markdown = options.bodyFormat === 'markdown';
    return { markdown, newContentOnly: !!options.newContentOnly, html: !markdown };
}

/**
 * Renders the body a message request asked for (`webSafeHtml` or `textType=markdown`, expanded by
 * applyWebSafeHtmlOptions() into `preProcessHtml` and `bodyFormat`) onto the message's text. The
 * one call every backend makes, so the three render the same way.
 *
 * @param {Object} messageData - the fetched message, its text changed in place
 * @param {Object} options - the expanded request options
 */
async function renderRequestedBody(messageData, options) {
    let text = messageData.text;
    if (!options.preProcessHtml || !text || (!text.html && !text.plain)) {
        return;
    }
    applyRenderedBody(text, await renderMessageBody(messageData, renderOptions(options)));
}

/**
 * The web-safe form of a fetched text response.
 *
 * Both MIME parts go in and one rendering comes out: the HTML (or Markdown) is generated from
 * whichever parts exist, so the plaintext part beside it would be the same message a second time.
 * A caller that wants the parts as the server stored them simply does not ask for this.
 *
 * A response carrying neither body is handed back untouched - there is nothing to render, and an
 * empty `html` claiming to be web-safe says more than the message does.
 *
 * @param {Object} textData - `{ plain, html, hasMore }` as fetched
 * @param {Object} [options] - the request options (`bodyFormat`, `newContentOnly`)
 * @returns {Promise<Object>} `{ html, webSafe: true, hasMore }` or `{ markdown, hasMore }`, plus
 *   `removed` when asked for; the input when there is no body
 */
async function webSafeTextResponse(textData, options = {}) {
    if (!textData || (!textData.plain && !textData.html)) {
        return textData;
    }

    let response = { hasMore: !!textData.hasMore };
    applyRenderedBody(response, await renderMessageBody({ text: { html: textData.html, plain: textData.plain } }, renderOptions(options)));
    return response;
}

/**
 * Expands the `webSafeHtml` shorthand and `textType=markdown` into the options they stand for,
 * and settles `embedAttachedImages` either way.
 *
 * One spelling of the expansion, which the message-retrieval paths had three drifting copies of -
 * a shorthand that means different things per provider is not a shorthand. Called at the facade
 * (Account.getMessage) and again inside the Gmail and Graph clients, which are reachable on their
 * own; it is idempotent, so the second call on those paths is a no-op rather than a second policy.
 *
 * `textType=markdown` is the web-safe pipeline with a Markdown rendering at its end: the fetch asks
 * for both parts, the HTML is sanitized the same way, and `bodyFormat` carries the request for the
 * Markdown to the backend that renders it. Images are never inlined for it, whatever was asked: a
 * data URI is megabytes of noise in Markdown, which keeps the `cid:` reference instead.
 *
 * `embedAttachedImages` is the one part a caller may keep: inlining every referenced attachment as
 * a data URI is what makes a web-safe body renderable in a browser with no second request, and it
 * is also what multiplies its size, which is the wrong trade for anything that reads the body
 * rather than displays it (the MCP tools, an export, a classifier). An explicit `false` therefore
 * wins over the shorthand and the `cid:` references are left as they are; the sanitizing and the
 * single-rendering promise are unaffected.
 *
 * The tri-state that makes that possible - the query schema deliberately carries no default, so
 * absent stays distinguishable from an explicit false - is resolved to a boolean here rather than
 * left for four backends to each read as truthy or not. Absent means the shorthand decides.
 *
 * @param {Object} options - request options, modified in place
 * @returns {Object} the same options object
 */
function applyWebSafeHtmlOptions(options) {
    if (expandBodyFormat(options).bodyFormat === 'markdown') {
        options.embedAttachedImages = false;
    }

    if (options.webSafeHtml) {
        options.textType = '*';
        options.preProcessHtml = true;
    }

    options.embedAttachedImages = options.embedAttachedImages === undefined ? !!options.webSafeHtml : !!options.embedAttachedImages;

    return options;
}

/**
 * Turns `textType=markdown` into what it stands for: the web-safe rendering (`webSafeHtml`) with a
 * Markdown rendering made from it (`bodyFormat`). The part of the expansion the text endpoint shares
 * with the message endpoint; applyWebSafeHtmlOptions() adds what only a message fetch has.
 *
 * @param {Object} options - request options, modified in place
 * @returns {Object} the same options object
 */
function expandBodyFormat(options) {
    if (options.textType === 'markdown') {
        options.bodyFormat = 'markdown';
        options.webSafeHtml = true;
    }
    return options;
}

module.exports = {
    WEB_SAFE_HTML_MAX_INPUT,
    PLAINTEXT_STYLE_BLOCK,
    createMimeHtmlLoader,
    messageWebSafeHtml,
    renderMessageBody,
    applyRenderedBody,
    renderRequestedBody,
    renderNotifyBodies,
    expandBodyFormat,
    webSafeTextResponse,
    applyWebSafeHtmlOptions,
    collapseThreadHistory
};
