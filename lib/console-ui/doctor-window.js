'use strict';

const fs = require('fs/promises');
const { fileDialog, Grid, messageBox, Table, TextView, typedConfirm, Window } = require('textdesk');
const { ToolWindow } = require('./tool-window');
const texts = require('./texts');

const { doctor: words } = texts;

const TONES = { ok: 'good', fix: 'warning', warn: 'warning', error: 'problem' };
const ORDER = ['error', 'fix', 'warn', 'ok'];
// Changes listed before a repair. The repair makes exactly those
const MAX_LISTED = 5000;

/** Checks the database and offers the repairs */
class DoctorWindow extends ToolWindow {
    constructor() {
        super({
            title: words.title,
            keys: [
                [words.repair, 'repair'],
                [words.again, 'again'],
                [words.save, 'save']
            ]
        });
        const { columns } = words;
        this.results = new Table({
            title: words.results,
            columns: [
                {
                    title: columns.status,
                    key: 'status',
                    width: 6,
                    priority: 3,
                    format: value => words.status[value] || value,
                    tone: value => TONES[value],
                    sortable: false
                },
                { title: columns.title, key: 'title', priority: 2, sortable: false },
                { title: columns.found, key: 'found', align: 'right', priority: 1, format: value => (value ? String(value) : ''), sortable: false },
                {
                    title: columns.repair,
                    key: 'repairable',
                    width: 7,
                    format: (value, row) => (value ? 'F9' : row.found && row.status !== 'ok' ? words.byHand : ''),
                    sortable: false
                }
            ],
            id: 'id',
            command: 'repair',
            onSelect: () => this.showDetails()
        });
        this.details = new TextView({ title: words.details });
        this.setContent(
            new Grid({ panels: { results: this.results, details: this.details }, layouts: [{ heights: ['3fr', '2fr'], rows: ['results', 'details'] }] })
        );
        this.actions = { repair: () => this.repair(), again: () => this.load(), save: () => this.save() };
    }

    async load() {
        const { app } = this;
        this.report = await app.progress(words.progress, ({ onProgress, signal }) => app.tools.runDoctor({ ...app.context, onProgress, signal }));
        if (this.report) {
            app.setChecked(this.report);
        }
        const results = this.report ? this.report.results : [];
        this.results.rows = [...results].sort((a, b) => ORDER.indexOf(a.status) - ORDER.indexOf(b.status));
        this.showDetails();
    }

    showDetails() {
        const row = this.results.selected;
        if (!row) {
            this.details.text = '';
            return;
        }
        const found = row.details.map(({ text }) => text);
        this.details.title = row.title;
        this.details.text = [...found, ...(found.length ? [''] : []), row.advice || (row.status === 'ok' ? words.fine : '')].join('\n').trim();
    }

    async repair() {
        const { app } = this;
        const row = this.results.selected;
        if (!row) {
            return;
        }
        if (!row.repairable) {
            await messageBox(app, `${words.noRepair}${row.advice ? `\n\n${row.advice}` : ''}`, { title: row.title });
            return;
        }
        const preview = await app.progress(words.progress, ({ onProgress, signal }) =>
            app.tools.previewRepair({ ...app.context, id: row.id, limit: MAX_LISTED, onProgress, signal })
        );
        if (!preview) {
            return;
        }
        if (!preview.total) {
            await messageBox(app, words.nothing, { title: row.title });
            await this.load();
            return;
        }
        if (!(await this.confirm(preview))) {
            return;
        }
        const result = await app.progress(words.repairing, ({ onProgress, signal }) => app.tools.applyRepair({ ...app.context, preview, onProgress, signal }));
        if (result) {
            const failures = result.failures.length
                ? `\n\n${words.failed(result.failures.length)}\n${result.failures
                      .slice(0, 10)
                      .map(({ text, reason }) => `${text}: ${reason}`)
                      .join('\n')}`
                : '';
            await messageBox(app, words.done(result) + failures, { title: texts.done });
        }
        await this.load();
    }

    /** Lists every change in a window, and asks for the word in front of it */
    async confirm(preview) {
        const { app } = this;
        const list = new Window({ title: words.preview, width: 200, height: 100, x: 0, y: 0 });
        const more = preview.truncated ? `${words.more(preview.items.length, preview.total)}\n\n` : '';
        list.setContent(new TextView({ text: more + preview.items.map(({ text }) => text).join('\n'), wrap: false }));
        app.desktop.open(list);
        try {
            return await typedConfirm(app, words.confirm(preview.repair, preview.items.length), { word: words.word, button: words.button });
        } finally {
            list.close();
        }
    }

    async save() {
        const { app } = this;
        const day = new Date().toISOString().slice(0, 10);
        const file = this.report && (await fileDialog(app, { mode: 'save', name: `emailengine-doctor-${day}.json` }));
        if (file) {
            await fs.writeFile(file, `${JSON.stringify(this.report, null, 2)}\n`, { mode: 0o600 });
        }
    }
}

module.exports = { DoctorWindow };
