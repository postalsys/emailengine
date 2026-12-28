'use strict';

const path = require('path');
const { confirmBox, Grid, messageBox, Table, TextView, typedConfirm } = require('textdesk');
const { ToolWindow } = require('./tool-window');
const { valueText } = require('./format');
const texts = require('./texts');

const { import: words } = texts;

const keyOf = ({ kind, id }) => `${kind}:${id}`;

/** Compares an export file with this server, and imports what the user has chosen */
class ImportWindow extends ToolWindow {
    /**
     * @param {string} file
     * @param {Object} plan - What planImport() returned
     */
    constructor(file, plan) {
        super({
            title: words.title(path.basename(file)),
            keys: [
                [words.keys.apply, 'apply'],
                [words.keys.toggle, 'toggle'],
                [words.keys.all, 'all'],
                [words.keys.unlock, 'unlock']
            ]
        });
        this.plan = plan;
        this.replace = new Set();
        const { kindColumns, differentColumns, compareColumns } = words;
        const count = (title, key, priority, tone) => ({ title, key, align: 'right', priority, tone: value => (value ? tone : 'neutral') });
        this.kinds = new Table({
            title: words.kinds,
            columns: [
                { title: kindColumns.label, key: 'label', priority: 3 },
                count(kindColumns.new, 'new', 2, 'good'),
                count(kindColumns.same, 'same', 0, 'neutral'),
                count(kindColumns.different, 'different', 1, 'warning'),
                count(kindColumns.invalid, 'invalid', -1, 'problem')
            ],
            rows: Object.values(plan.kinds)
        });
        this.different = new Table({
            title: words.different(plan.different.length),
            columns: [
                { title: differentColumns.kind, key: 'kind' },
                { title: differentColumns.name, key: 'name', priority: 3 },
                { title: differentColumns.fields, key: 'fields', priority: 1, format: value => value.join(', ') },
                {
                    title: differentColumns.action,
                    key: 'action',
                    width: 8,
                    priority: 2,
                    format: (value, row) => (this.replace.has(keyOf(row)) ? words.replace : words.skip),
                    tone: (value, row) => (this.replace.has(keyOf(row)) ? 'good' : 'neutral')
                }
            ],
            rows: plan.different,
            id: 'id',
            command: 'toggle',
            emptyText: words.nothingDifferent,
            onSelect: () => this.showDifference()
        });
        this.compare = new Table({
            title: words.compare,
            columns: [
                { title: compareColumns.field, key: 'field', priority: 1 },
                { title: compareColumns.current, key: 'current' },
                { title: compareColumns.incoming, key: 'incoming', tone: 'warning' }
            ]
        });
        this.summary = new TextView({ title: words.summary });
        this.setContent(
            new Grid({
                panels: { different: this.different, kinds: this.kinds, compare: this.compare, summary: this.summary },
                layouts: [
                    { minWidth: 76, columns: ['2fr', '3fr'], heights: ['3fr', '2fr'], rows: ['kinds different', 'summary compare'] },
                    { heights: [12, 10, 10, 8], rows: ['kinds', 'different', 'compare', 'summary'] }
                ]
            })
        );
        this.actions = {
            toggle: () => this.toggle(),
            all: () => this.toggleAll(),
            apply: () => this.apply(),
            unlock: async () => {
                await this.app.toggleSecrets();
                this.showDifference();
            }
        };
    }

    async load() {
        this.different.focus();
        this.refresh();
    }

    onKey(event) {
        if (event.key === 'Space' && this.different.focused) {
            this.toggle();
            return true;
        }
        return super.onKey(event);
    }

    toggle() {
        const row = this.different.selected;
        if (row && !this.replace.delete(keyOf(row))) {
            this.replace.add(keyOf(row));
        }
        this.refresh();
    }

    // The address of this server is a choice of its own, never part of "all" (see lib/console/import.js)
    toggleAll() {
        const all = this.plan.different.map(keyOf).filter(key => key !== 'settings:serviceUrl');
        const every = all.every(key => this.replace.has(key));
        all.forEach(key => (every ? this.replace.delete(key) : this.replace.add(key)));
        this.refresh();
    }

    refresh() {
        const { plan, replace } = this;
        const invalid = plan.invalid.length ? [words.invalid(plan.invalid.length)] : [];
        const hasAccounts = plan.kinds.accounts && plan.kinds.accounts.total > 0;
        this.summary.text = [
            words.adds(plan.new.length, replace.size),
            words.skips(plan.different.length - replace.size),
            ...invalid,
            ...(hasAccounts ? ['', words.pausedNote] : []),
            words.restartNote,
            ...(plan.notices.length ? [`\n${words.notices}`, ...plan.notices.map(({ message }) => message)] : []),
            ...plan.warnings.map(({ message }) => `\n${message}`),
            ...plan.invalid.slice(0, 20).map(({ kind, id, reason }) => `\n${kind} ${id}: ${reason}`)
        ].join('\n');
        this.showDifference();
        this.invalidate();
    }

    showDifference() {
        const row = this.different.selected;
        const { unlocked } = this.app || {};
        this.compare.title = row ? `${words.compare}: ${row.name}` : words.compare;
        this.compare.rows = (row ? row.differences : []).map(({ field, current, incoming, secret }) => ({
            field,
            current: valueText(current, secret, unlocked),
            incoming: valueText(incoming, secret, unlocked)
        }));
    }

    async apply() {
        const { app, plan, replace } = this;
        if (!plan.new.length && !replace.size) {
            await messageBox(app, words.nothing);
            return;
        }
        const allowUnencrypted = Boolean(plan.blocked) && (await confirmBox(app, words.unencrypted));
        if (plan.blocked && !allowUnencrypted) {
            return;
        }
        if (!(await typedConfirm(app, words.confirm(plan.new.length, replace.size), { word: words.word, button: words.button }))) {
            return;
        }
        const result = await app.progress(words.progress, ({ onProgress, signal }) =>
            app.tools.applyImport(plan, { replace: [...replace], allowUnencrypted }, { onProgress, signal })
        );
        this.close();
        if (result) {
            await messageBox(app, this.describe(result), { title: texts.done });
        }
    }

    describe(result) {
        const { failures, pausedAccounts, serverRunning } = result;
        const failed = failures.length
            ? [words.failed(failures.length), ...failures.slice(0, 10).map(({ kind, id, reason }) => `${kind} ${id}: ${reason}`)]
            : [];
        const count = Array.isArray(pausedAccounts) ? pausedAccounts.length : pausedAccounts;
        return [words.done(result), failed.join('\n'), count ? words.paused(count) : '', serverRunning === false ? '' : words.restart]
            .filter(Boolean)
            .join('\n\n');
    }
}

module.exports = { ImportWindow };
