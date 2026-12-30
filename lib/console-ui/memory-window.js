'use strict';

const { confirmBox, Grid, messageBox, Table, TextView } = require('textdesk');
const { ToolWindow } = require('./tool-window');
const { dateTime } = require('./format');
const { bytes } = require('./units');
const texts = require('./texts');

const { memory: words } = texts;

const BAR_WIDTH = 16;

const heading = text => ({ text, heading: true });
const line = (text, tone = 'strong') => ({ text, indent: 2, tone });

const percent = share => (share > 0 && share < 0.01 ? '<1%' : `${Math.round(share * 100)}%`);
/** A bar as wide as the share is large, compared with the largest one */
const bar = (share, largest) => (share > 0 ? `${'\u2588'.repeat(Math.max(1, Math.round((share / largest) * BAR_WIDTH)))} ${percent(share)}` : '');

/** What fills Redis, and the way to clear what is safe to lose */
class MemoryWindow extends ToolWindow {
    constructor() {
        super({ title: words.title });
        const { columns } = words;
        this.byAccount = false;
        this.table = new Table({
            title: '',
            id: 'id',
            columns: [
                { title: columns.what, key: 'label', priority: 5, sortable: false },
                { title: columns.keys, key: 'keysText', align: 'right', priority: 1, sortable: false },
                { title: columns.size, key: 'size', align: 'right', priority: 4, sortable: false },
                { title: columns.share, key: 'bar', width: BAR_WIDTH + 5, priority: 2, sortable: false },
                { title: columns.clear, key: 'clear', width: 14, priority: 3, sortable: false, tone: () => 'good' }
            ],
            rows: [],
            onSelect: () => this.app && this.app.attempt(() => this.showDetails())
        });
        this.details = new TextView({ title: '' });
        this.setContent(new Grid({ panels: { table: this.table, details: this.details }, layouts: [{ heights: ['3fr', '2fr'], rows: ['table', 'details'] }] }));
        this.actions = {
            clear: () => this.clear(),
            again: () => this.load(),
            view: () => {
                this.byAccount = !this.byAccount;
                this.showRows();
            }
        };
    }

    async load() {
        const { app } = this;
        this.failures = new Map();
        this.result = await app.progress(words.progress, ({ onProgress, signal }) => app.tools.measureMemory({ redis: app.context.redis, onProgress, signal }));
        if (!this.result) {
            this.close();
            return;
        }
        this.table.focus();
        this.showRows();
    }

    showRows() {
        const { result, byAccount } = this;
        const { used, max, measurable, groups, accounts, total } = result;
        this.table.title = used === null ? words.unknown : max ? words.usedOf(bytes(used), bytes(max)) : words.used(bytes(used));
        const rows = byAccount
            ? accounts.map(({ account, bytes: size }) => ({ id: account, label: account, bytes: size, share: total ? size / total : 0 }))
            : groups.filter(({ keys }) => keys);
        const largest = Math.max(...rows.map(({ share }) => share || 0), 0.0001);
        this.table.rows = rows.map(row => ({
            ...row,
            keysText: row.keys === undefined ? '' : row.keys.toLocaleString('en-US'),
            size: measurable ? bytes(row.bytes) : '?',
            bar: measurable ? bar(row.share, largest) : '',
            clear: row.clearable ? words.yes : ''
        }));
        this.app.attempt(() => this.showDetails());
    }

    async showDetails() {
        const row = this.table.selected;
        this.setKeys([
            ...(row && row.clearable ? [[words.keys.clear, 'clear']] : []),
            [this.byAccount ? words.keys.groups : words.keys.accounts, 'view'],
            [words.keys.again, 'again']
        ]);
        this.details.title = row ? row.label : '';
        if (!row || this.byAccount) {
            this.details.content = row ? [line(words.account)] : [];
            return;
        }
        const failures = row.id.startsWith('failed-') ? await this.readFailures(row.id) : null;
        if (this.table.selected !== row) {
            return;
        }
        this.details.content = [
            line(words.about[row.id] || ''),
            ...(failures ? this.failureLines(failures) : []),
            ...(row.clearable ? ['', heading(words.clearing), line(words.effects[row.id])] : []),
            ...(this.result.measurable ? [] : ['', line(words.notMeasurable, 'warning')])
        ];
    }

    async readFailures(id) {
        if (!this.failures.has(id)) {
            const { failures } = await this.app.tools.describeGroup({ ...this.app.context, id });
            this.failures.set(id, failures);
        }
        return this.failures.get(id);
    }

    /** Where failed webhooks went, or why the entries failed */
    failureLines({ sampled, targets = [], reasons = [] }) {
        if (!sampled) {
            return [];
        }
        const lines = targets.length
            ? targets.slice(0, 3).map(({ url, answer, time, count }) => words.target(count, sampled, url || words.unknownTarget, answer, dateTime(time)))
            : reasons.slice(0, 3).map(({ reason, count }) => words.reason(count, sampled, reason));
        return ['', heading(words.why), ...lines.map(text => line(text, 'warning'))];
    }

    async clear() {
        const { app } = this;
        const row = this.table.selected;
        if (this.byAccount || !row || !row.clearable || !(await confirmBox(app, words.confirm(row.label, words.effects[row.id])))) {
            return;
        }
        const result = await app.progress(words.clearing, ({ onProgress, signal }) =>
            app.tools.clearMemory({ ...app.context, id: row.id, onProgress, signal })
        );
        if (result) {
            const { removed, freed } = result;
            await messageBox(app, words.cleared(removed.toLocaleString('en-US'), freed === null ? null : bytes(freed)), { title: texts.done });
        }
        await this.load();
    }
}

module.exports = { MemoryWindow };
