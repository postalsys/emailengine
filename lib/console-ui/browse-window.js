'use strict';

const { Grid, inputBox, List, messageBox, Table } = require('textdesk');
const { ToolWindow } = require('./tool-window');
const { flattenValue } = require('./format');
const texts = require('./texts');

const { browse: words } = texts;

const KEYS_PER_PAGE = 200;
const ENTRIES_PER_PAGE = 200;
// Pages read in a row while a filter matches nothing, before the user is asked to go on
const MAX_EMPTY_PAGES = 50;

/** Looks at the database. There is no way to change anything from here */
class BrowseWindow extends ToolWindow {
    constructor() {
        super({
            title: words.title,
            keys: [
                [words.find, 'findKey'],
                [words.unlock, 'unlock']
            ]
        });
        this.filter = '';
        this.cursor = null;
        this.groups = new List({ title: words.groups, pane: 'cyan', onSelect: () => this.app && this.app.attempt(() => this.openGroup()) });
        this.keys = new List({ title: words.keys, command: 'openKey', onSelect: item => this.app && this.app.attempt(() => this.openKey(item && item.value)) });
        this.entry = new Table({
            title: words.value,
            columns: [
                { title: words.columns.field, key: 'field', priority: 1, sortable: false },
                { title: words.columns.value, key: 'value', sortable: false }
            ],
            command: 'openValue'
        });
        this.setContent(
            new Grid({
                panels: { groups: this.groups, keys: this.keys, entry: this.entry },
                layouts: [
                    { minWidth: 100, columns: [28, '2fr', '3fr'], rows: ['groups keys entry'] },
                    { minWidth: 62, columns: ['2fr', '3fr'], rows: ['groups entry', 'keys entry'] },
                    { heights: [8, 8, '1fr'], rows: ['groups', 'keys', 'entry'] }
                ]
            })
        );
        this.actions = {
            findKey: () => this.find(),
            unlock: async () => {
                await this.app.toggleSecrets();
                await this.openKey(this.openedKey);
            },
            openKey: key => this.openKey(key),
            openValue: row => messageBox(this.app, row.full, { title: row.field.trim() })
        };
    }

    async load() {
        const { app } = this;
        const counts = await app.progress(words.progress, ({ onProgress, signal }) => app.tools.countKeyGroups({ ...app.context, onProgress, signal }));
        this.groups.items = (counts ? counts.groups : []).map(({ id, label, count }) => ({ text: label, value: id, note: count.toLocaleString('en-US') }));
        await this.openGroup();
        this.groups.focus();
    }

    async openGroup() {
        this.cursor = undefined;
        this.keys.items = [];
        this.entry.rows = [];
        await this.moreKeys();
    }

    /** Reads the next keys of the group. A page can be empty and still have a next one */
    async moreKeys() {
        const { app } = this;
        const group = this.groups.value;
        if (!group) {
            return;
        }
        const request = (this.request = {});
        const found = [];
        let pages = 0;
        do {
            const page = await app.tools.listKeys({ ...app.context, group, filter: this.filter || undefined, cursor: this.cursor, limit: KEYS_PER_PAGE });
            if (this.request !== request) {
                // The user has moved on to another group meanwhile
                return;
            }
            found.push(...page.keys.map(({ key }) => ({ text: key, value: key })));
            this.cursor = page.cursor;
        } while (this.cursor && !found.length && ++pages < MAX_EMPTY_PAGES);
        const before = this.keys.items.filter(item => item.value !== null);
        const more = this.cursor ? [{ text: words.more, value: null, tone: 'info' }] : [];
        this.keys.items = [...before, ...found, ...more];
        this.keys.title = this.filter ? `${words.keys}: ${this.filter}` : words.keys;
        if (!before.length && found.length) {
            await this.openKey(found[0].value);
        }
    }

    async openKey(key) {
        const { app } = this;
        if (key === null && this.cursor) {
            await this.moreKeys();
            return;
        }
        if (!key) {
            return;
        }
        this.openedKey = key;
        const entry = await app.tools.readKey({ ...app.context, key, limit: ENTRIES_PER_PAGE });
        if (this.openedKey !== key) {
            return;
        }
        this.entry.title = key;
        this.entry.rows = entry ? this.rowsOf(entry) : [{ field: words.gone, value: '', full: words.gone }];
    }

    rowsOf(entry) {
        const unlocked = this.app.unlocked;
        const rows = entry.entries.flatMap(item => {
            if (item.fields) {
                return [{ field: item.id, value: '' }, ...item.fields.flatMap(({ field, value }) => flattenValue(`  ${field}`, value, unlocked))];
            }
            const name = item.field !== undefined ? item.field : item.index !== undefined ? `${item.index}` : words.value;
            const value = flattenValue(name, item.value, unlocked);
            return item.score === undefined ? value : [{ field: name, value: `${item.score}` }, ...flattenValue(`  ${words.value}`, item.value, unlocked)];
        });
        const info = { field: words.info(entry), value: '' };
        const more = entry.cursor ? [{ field: words.more, value: '' }] : [];
        return [info, ...rows, ...more].map(row => ({ ...row, full: `${row.field.trim()}\n\n${row.value}` }));
    }

    async find() {
        const text = await inputBox(this.app, words.filterLabel, { title: words.find.replace(/~[^~]*~ /, ''), value: this.filter });
        if (text !== null) {
            this.filter = text.trim();
            await this.openGroup();
            this.keys.focus();
        }
    }
}

module.exports = { BrowseWindow };
