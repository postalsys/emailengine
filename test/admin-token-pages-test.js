'use strict';

// The access token pages and the settings around them, rendered from the real templates and the
// real route schema: the scope-less mint the form used to allow, how the listing names scopes and
// MCP-minted tokens, and the shared option primitives the MCP access levels are built from.

const test = require('node:test');
const assert = require('node:assert').strict;

const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const exitWhenStandalone = require('./helpers/exit-standalone');
const { captureRouteConfigs } = require('./helpers/capture-ui-routes');
const { compileView, compileTemplate } = require('./helpers/admin-templates');
const tokenPermissionView = require('../lib/token-permission-view');
const { TOKEN_SCOPE_OPTIONS, ADMIN_TOKEN_SCOPES } = require('../lib/ui-routes/entity-list-filters');

registerRedisTeardown(redis);
exitWhenStandalone();

const mintRoute = () => captureRouteConfigs().find(cfg => cfg.method === 'POST' && cfg.path === '/admin/tokens/new');

test('POST /admin/tokens/new refuses a token without a scope', () => {
    // Unticking every scope posted an empty list, and the token minted from it authenticated and
    // was then refused on every surface
    const schema = mintRoute().options.validate.payload;

    const empty = schema.validate({ description: 'nothing', scopes: [] });
    assert.ok(empty.error, 'an empty scope list must not validate');
    assert.match(empty.error.message, /Select at least one scope/);

    const one = schema.validate({ description: 'api only', scopes: ['api'] });
    assert.ifError(one.error);
});

test('every scope the form can mint has a label for the listing', () => {
    // The Scopes column reads its names from TOKEN_SCOPE_OPTIONS; a scope missing there would show
    // its slug on the listing while the form and the filter show a label
    assert.deepEqual(
        TOKEN_SCOPE_OPTIONS.map(option => option.value),
        ADMIN_TOKEN_SCOPES
    );
    assert.ok(TOKEN_SCOPE_OPTIONS.every(option => option.label && option.label !== option.value));
});

test('the token listing', async t => {
    const template = compileView('tokens/index.hbs');

    const row = (overrides = {}) =>
        Object.assign(
            {
                id: 'a'.repeat(64),
                idShort: 'aaaaaaaa',
                description: 'Row',
                access: {},
                scopes: false,
                permissionSummary: null
            },
            overrides
        );

    const render = rows => template({ data: { tokens: rows, total: rows.length }, canProvision: true, filterBar: { active: false } });

    await t.test('wraps prose cells so a long description cannot push the row actions out of reach', () => {
        const html = render([row({ description: 'A description long enough to have widened the whole table' })]);
        assert.match(html, /<table class="table ee-table-wrap ee-table-stack">/);
    });

    await t.test('shows scope labels with the stored slug as a tooltip', () => {
        const html = render([row({ scopes: [{ name: 'MCP management', slug: 'mcp-manage', first: true }] })]);
        assert.match(html, /<span title="mcp-manage">MCP management<\/span>/);
    });

    await t.test('says so when a token holds no scope at all', () => {
        assert.match(render([row()]), /No scopes/);
    });

    await t.test('names an MCP-minted token by its access levels', () => {
        const permissionSummary = tokenPermissionView.summarize(tokenPermissionView.mcpGrantsFor({ manage: 'observe', mail: 'read' }).permissions);
        const html = render([row({ scopes: [{ name: 'MCP management', slug: 'mcp-manage', first: true }], permissionSummary })]);
        assert.match(html, /Instance management: Observe; Email access: Read-only/);
        // the old spelling listed every section the level reaches
        assert.doesNotMatch(html, /Failed webhook deliveries/);
    });
});

test('option hints sit under their label, not under the control', () => {
    // A hint belongs to the option above it; flush with the control it read as a caption for the
    // whole group
    const checkbox = compileView('partials/ui/checkbox.hbs')({ id: 'c', label: 'Option', hint: 'What it does' });
    assert.match(checkbox, /<span class="helper-text ps-7">What it does<\/span>/);
});

test('the token form names each MCP section as its own group, so a level is never ambiguous', () => {
    // The email and calendar sections both offer "Read-only" and "Full access"; in one shared group
    // a screen reader announced each twice with nothing to tell them apart, as the MCP config page
    // and the consent prompt never did
    const html = compileView('tokens/new.hbs')({
        canProvision: true,
        mcpSections: tokenPermissionView.MCP_SECTIONS,
        formStartLevel: 'read',
        groups: true
    });
    const blocks = [...html.matchAll(/<fieldset class="[^"]*mcp-section-block[^"]*"[^>]*>([\s\S]*?)<\/fieldset>/g)].map(match => match[1]);
    const sections = Object.entries(tokenPermissionView.MCP_SECTIONS);
    assert.equal(blocks.length, sections.length, 'one fieldset per section');
    sections.forEach(([key, section], i) => {
        const legend = /<legend[^>]*>([\s\S]*?)<\/legend>/.exec(blocks[i]);
        assert.ok(legend, `${key} has a legend`);
        // the scope code beside the label is visual only, so the group is named by the label alone
        assert.match(legend[1], /<span [^>]*aria-hidden="true"[^>]*>\["/, `${key} keeps its scope code out of the group name`);
        assert.match(legend[1], new RegExp(`^\\s*${section.label.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`), `${key} is named by its label`);
        const names = new Set([...blocks[i].matchAll(/<input type="radio"[^>]*name="([^"]+)"/g)].map(match => match[1]));
        assert.deepEqual([...names], [`mcpLevel_${key}`], `${key} holds its own radios and no other section's`);
    });
});

test('the security page says a weakening state in words, and shows environment-only settings as status', () => {
    const template = compileView('config/security.hbs');
    const render = values =>
        template(Object.assign({ values: Object.assign({ enableTokens: true, tokenAuditLog: false }, values), errors: {} }, values.ctx || {}));
    // the row of one switch: its label up to the end of the checkbox's block
    const rowOf = (html, id) => (html.match(new RegExp(`for="${id}"[\\s\\S]*?</label>([\\s\\S]*?)</div>`)) || [])[1] || '';

    // the checkbox shows on and off; a badge appears only for the weaker state, in words
    assert.match(rowOf(render({ enableOAuthTokensApi: true }), 'enableOAuthTokensApi'), /Exposes provider tokens/);
    assert.doesNotMatch(rowOf(render({ enableOAuthTokensApi: false }), 'enableOAuthTokensApi'), /badge/);
    assert.match(rowOf(render({ enableTokens: false }), 'enableTokens'), /Not recommended/);
    assert.match(rowOf(render({ ignoreMailCertErrors: true }), 'ignoreMailCertErrors'), /Not recommended/);
    assert.doesNotMatch(render({}), />\s*(enabled|disabled)\s*</, 'no badge repeats what a checkbox shows');

    // what only the environment changes is a status line, not a checkbox that looks editable
    const html = template({ values: { enableTokens: true }, errors: {}, encryption: false, adminAccessLimit: true });
    assert.doesNotMatch(html, /<input[^>]*id="(encryption|adminAccessLimit)"/);
    assert.match(html, /id="encryption"[^>]*>\s*Off/);
    assert.match(html, /id="adminAccessLimit"[^>]*>\s*On/);
});

test('a choice tab writes its name and value next to each other', () => {
    // The MCP consent integration test (and any client reading the form as text) matches
    // name="<section>" value="<level>"; a line break between the two broke it twice
    const tab = compileView('partials/ui/choice-tab.hbs')({ id: 'manage_none', name: 'manage', value: 'none', label: 'None', selected: 'none' });
    assert.match(tab, /name="manage" value="none" checked/);
});

test('a tooltip lays out its trigger as a flex box, so a sized marker inside it keeps its size', () => {
    // As a plain inline span the trigger left its children inline, and a sized element that is not an
    // icon rendered with no size at all: the worker health dots were invisible
    const html = compileTemplate('{{#> ui/tooltip text="Healthy"}}<span class="size-2.5 rounded-full"></span>{{/ui/tooltip}}')({});
    assert.match(html, /class="tooltip-toggle inline-flex items-center[^"]*"><span class="size-2\.5/);
});
