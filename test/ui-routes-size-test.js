'use strict';

// Size ratchets (tripwires) for the routes-ui.js god file and the lib/ui-routes modules.
//
// lib/routes-ui.js is being decomposed into focused modules under lib/ui-routes/. This
// test asserts the monolith never grows past BUDGET. The ratchet only moves DOWN: after
// each extraction batch lands, lower BUDGET to the file's new line count. That makes any
// future growth of the monolith a failing test, so the file cannot quietly regrow while
// the extraction is in progress (and stays capped afterwards).
//
// Pure filesystem read - no Redis, no server, exits cleanly on its own.

const test = require('node:test');
const assert = require('node:assert').strict;
const fs = require('fs');
const pathlib = require('path');
const acorn = require('acorn');
const walk = require('acorn-walk');

// Lower this after every extraction batch to the new `wc -l lib/routes-ui.js`.
//
// Raised from 92 to 95 for lib/ui-routes/reference-routes.js, from 95 to 99 for
// lib/ui-routes/suppression-list-routes.js, and from 99 to 103 for
// lib/ui-routes/mcp-consent-routes.js: routes-ui.js is the single registration point
// for the extracted modules, so a NEW module costs it a require, a comment and a call.
// That is the pattern this ratchet exists to encourage, not the handler-code growth it
// exists to block.
//
// Lowered to 74 when lib/ui-routes/tls-config-routes.js took the ACME challenge route with
// it - the last handler body the monolith still carried. Raised to 76 for
// lib/ui-routes/dbsc-routes.js (its require and its call, the comment shared with authRoutes).
// Raised to 78 for lib/ui-routes/pim-ui-routes.js, the calendar and contacts pages: its require
// and its call, next to the account pages it belongs with.
const BUDGET = 78;

test('routes-ui.js stays within the size budget', () => {
    const filePath = pathlib.join(__dirname, '..', 'lib', 'routes-ui.js');
    // Count newlines to match `wc -l` so BUDGET maps directly to that command's output.
    const lineCount = (fs.readFileSync(filePath, 'utf-8').match(/\n/g) || []).length;

    assert.ok(
        lineCount <= BUDGET,
        `lib/routes-ui.js has ${lineCount} lines, exceeding the budget of ${BUDGET}. ` +
            `Extract routes into lib/ui-routes/ instead of growing the monolith. ` +
            `If a deliberate, reviewed increase is required, raise BUDGET in this test.`
    );
});

// Per-module ratchet for lib/ui-routes/: each module is capped at its size when the cap was set,
// so a module does not become the next god file one handler at a time. Lower a cap when a module
// shrinks; raise one only as a reviewed decision. A new module needs an entry, which is the prompt
// to ask whether it should exist.
//
// Size is counted in statements, not lines. The line caps moved with every change that made the
// code easier to read: a comment, a JSDoc block, or splitting one long function into named steps
// (the per-route registration functions cost each module dozens of lines of signatures and closing
// braces). A statement count is blind to all of that and grows with what the cap is about, the
// handler code. Route option objects and joi schemas are expressions, so a schema is not counted.
const MODULE_BUDGETS = {
    // 503: the accounts list's filters live in account-listing.js, its paging in list-filters.js;
    // 504 for the import of the calendar and contacts card (pimAccountView() in lib/pim/ui-format.js);
    // 509 for the hosted form's calendar and contacts step (lib/pim/hosted-step.js) and its page
    'account-routes.js': 509,
    // the accounts list's bulk actions (one action on one account per request)
    'account-bulk.js': 54,
    // helpers of the account pages, moved out of account-routes.js
    // 66 for the calendar and contacts section of the edit form (pimEditUpdates())
    'account-edit-form.js': 66,
    // the accounts list's filter definitions and query
    'account-listing.js': 12,
    'account-page.js': 49,
    'account-setup.js': 32,
    // 291: the MCP tool catalog moved to mcp-tool-catalog.js; 292: the MCP page's send
    // safeguards view (its require of token-form.js); 295: the webhook route target hosts on the
    // Webhooks page (the parsing lives in webhook-route-form.js); 225: the AI page moved to
    // ai-config-routes.js; 226: the require of webhook-event-groups.js, which took the Webhooks
    // page's event picker model out of this module
    'admin-config-routes.js': 226,
    // the AI page (settings form, filter test, prompt test, model refresh), moved out of
    // admin-config-routes.js when the code-free filter of which emails go to the provider came in;
    // 116 for the require of filter-account-selections.js (the filter's account picker)
    'ai-config-routes.js': 116,
    // the AI page's code-free filter section: account and folder lists and condition rows, parsed
    // into the stored openAiPreProcessingFilter and read back into form values, on the helpers of
    // webhook-route-filter-form.js
    'ai-filter-form.js': 14,
    // the accounts a code-free filter names, resolved for the multiple account picker of the
    // webhook route form and the AI page
    'filter-account-selections.js': 8,
    // 505: the list pages' paging and filters live in list-filters.js and entity-list-filters.js;
    // 437: the access token pages moved to token-routes.js; 313: the webhook route pages moved to
    // webhook-route-pages.js
    'admin-entities-routes.js': 313,
    // 23: the AI page's schema takes the code-free filter's form fields (its require)
    'ai-options.js': 23,
    // 522: logout ends the device-bound session binding (require + call)
    'auth-routes.js': 522,
    'connection-security-form.js': 11,
    // 38: the Node.js runtime notice on the dashboard and the upgrade page (its require)
    'dashboard-routes.js': 38,
    'dbsc-routes.js': 6,
    // the filter pills of the gateways, webhook routes, templates, tokens and OAuth2 apps lists,
    // and the scope labels the tokens list shares with its filter
    'entity-list-filters.js': 23,
    'export-routes.js': 49,
    // the read-only calendar and contacts browser
    // 76 with the tasks page and the pagination helper the contacts page now shares
    'pim-ui-routes.js': 76,
    // the calendars, contacts and tasks list pages' account load, provider read and the page that
    // says why the provider could not be read
    'pim-list-page.js': 18,
    // 9: the one-entry-per-line splitter the webhook route form shares
    'form-lists.js': 9,
    'gmail-service-auth.js': 12,
    'imap-idle-field.js': 11,
    // the license page, moved out of admin-config-routes.js with the subscription check
    'license-routes.js': 107,
    // the filter pills view model shared by the admin lists
    'list-filters.js': 62,
    'internals-routes.js': 146,
    // 93: the send safeguards (reply-only, send limit) and the verified return address
    'mcp-consent-routes.js': 93,
    // the MCP configuration page's tool catalog, grouped by access section
    'mcp-tool-catalog.js': 25,
    'network-config-routes.js': 121,
    // 285: the OAuth2 apps list's paging and filter live in list-filters.js
    'oauth-config-routes.js': 285,
    // 48: the app form's Access card - the scope table (scopesPreviewContext), the level menus and
    // custom scope chips (accessFormContext), the submitted mail level turned into scope lists
    // (submittedScopeLists) - and the setup guide link it shares with the app page
    'oauth-form-context.js': 48,
    // the app form's Access card, re-rendered as the form changes
    'oauth-scopes-preview.js': 15,
    // a Microsoft app's client secret expiry on its page and in the apps list: the view context, the list
    // badge, Check now, the manual date
    'oauth-secret-expiry-routes.js': 66,
    'outlook-subscription-view.js': 15,
    // the Change notifications card of a Gmail API app: the Pub/Sub apps by project and health, who
    // uses each, the one-step Pub/Sub setup for a service account, and the list's refresh route
    'pubsub-choices.js': 61,
    'overridable-fields.js': 18,
    // the hosted form's OAuth2 sign-in page on the IMAP path and the discovery it runs on
    'provider-signin.js': 50,
    'queue-routes.js': 95,
    'reference-routes.js': 49,
    'route-helpers.js': 162,
    'settings-page.js': 39,
    'sign-in-helpers.js': 16,
    'smtp-test-routes.js': 77,
    'special-use-paths.js': 5,
    // 87: the entries page's reason, source and account filters
    'suppression-list-routes.js': 87,
    'tls-config-routes.js': 187,
    // bulk delete on the access tokens list
    'token-bulk.js': 14,
    // the expiry presets and send restrictions the three token-minting pages parse alike
    'token-form.js': 46,
    // the access token pages (list, create form, detail page with the audit log, delete), moved
    // out of admin-entities-routes.js when the detail page came in
    // 136: the detail page lists the webhook routes the token created
    'token-routes.js': 136,
    'unsubscribe-routes.js': 64,
    // the webhook route pages (list, create and edit forms, detail page, delete), moved out of
    // admin-entities-routes.js; 147: the event filter as the form's default, provenance on the
    // detail page, the target column on the list; 167: the filter test endpoint and the
    // deprecation markers of script routes on the list and the detail page; 165: the require of
    // webhook-event-groups.js for the categorized event picker; 166: the require of
    // filter-account-selections.js for the filter's account picker
    'webhook-route-pages.js': 166,
    // the detail page's description of a route, the scripts or filter choice, and the target host
    // list of the Webhooks configuration page; 35: the filter section moved to
    // webhook-route-filter-form.js
    'webhook-route-form.js': 35,
    // the webhook route form's code-free filter section: events, lists, condition rows and the
    // "what to send" choice, parsed into a stored filter and read back into form values
    // 125: the lists, condition rows and validation shared with the AI page's filter (ai-filter-form.js)
    'webhook-route-filter-form.js': 125
};

// Statements that carry no code of their own: a block is only braces, and a function or class
// declaration is the boundary of code whose statements are counted inside it
const UNCOUNTED = new Set(['BlockStatement', 'EmptyStatement', 'FunctionDeclaration', 'ClassDeclaration']);

function countStatements(source) {
    const ast = acorn.parse(source, { ecmaVersion: 'latest', sourceType: 'script', allowHashBang: true });
    let count = 0;
    walk.full(ast, node => {
        if ((node.type.endsWith('Statement') || node.type.endsWith('Declaration')) && !UNCOUNTED.has(node.type)) {
            count++;
        }
    });
    return count;
}

test('statement counting ignores comments and function boundaries', () => {
    const inline = 'function a(x) { if (x) { return 1; } let y = x + 1; return y; }';
    const split =
        '// a comment\n/** JSDoc */\nfunction b(x) { return x + 1; }\nfunction a(x) {\n    if (x) {\n        return 1;\n    }\n    let y = b(x);\n    return y;\n}\n';
    assert.strictEqual(countStatements(inline), 4);
    // the extracted helper costs its one return statement, nothing for its lines
    assert.strictEqual(countStatements(split), 5);
});

test('every lib/ui-routes module stays within its size budget', () => {
    const dir = pathlib.join(__dirname, '..', 'lib', 'ui-routes');
    for (const file of fs.readdirSync(dir).filter(name => name.endsWith('.js'))) {
        assert.ok(file in MODULE_BUDGETS, `lib/ui-routes/${file} has no entry in MODULE_BUDGETS`);
        const statements = countStatements(fs.readFileSync(pathlib.join(dir, file), 'utf-8'));
        assert.ok(
            statements <= MODULE_BUDGETS[file],
            `lib/ui-routes/${file} has ${statements} statements, exceeding its budget of ${MODULE_BUDGETS[file]}. ` +
                `Move code into a focused module or a shared helper instead of growing this one.`
        );
    }
});
