'use strict';

const fs = require('fs/promises');
const os = require('os');
const path = require('path');
const { cm, confirmBox, Form, Grid, List, messageBox, Table, TextView } = require('textdesk');
const exportForm = require('./export.form.json');
const { ToolWindow } = require('./tool-window');
const { confirmWith, requireSame } = require('./dialogs');
const { dateTime } = require('./format');
const texts = require('./texts');

const { export: words } = texts;
const { picker } = words;

const MARK = { chosen: '[X]', needed: '[!]', none: '[ ]' };
const MARK_TONES = { [MARK.chosen]: 'strong', [MARK.needed]: 'warning', [MARK.none]: 'neutral' };
// The order on the left: what is moved most often first
const ORDER = ['accounts', 'oauth2', 'tokens', 'templates', 'webhooks', 'gateways', 'settings', 'admin', 'license'];
const MAX_GAPS = 5;
// Ids of access tokens are hashes, and as long
const MAX_ID = 24;

// Lists use F7 for their filter. Here it adds what is needed, as the status line says
const withoutF7 = Base =>
    class extends Base {
        onKey(event) {
            return event.key === 'F7' ? false : super.onKey(event);
        }
    };
const KindList = withoutF7(List);

class RecordTable extends withoutF7(Table) {
    get filter() {
        return super.filter;
    }

    // The table of textdesk 1.1.0 keeps the column widths of the rows it showed before, and does not
    // tell that another row is the current one
    set filter(text) {
        super.filter = text;
        this.layout();
        this.rowChanged();
    }
}

const expandHome = file => path.resolve(file.startsWith('~/') ? path.join(os.homedir(), file.slice(2)) : file);

const shortId = id => (id.length > MAX_ID ? `${id.slice(0, MAX_ID / 2)}...` : id);

/** An account by its ID, which is what has to match on the other server. Others by their name too */
const targetName = ({ kind, id, name }) => picker.target[kind](kind === 'accounts' || name === id ? id : `${name} (${id})`);

/** The one or two records that need something, or how many there are */
function whoNeeds({ why, neededBy }) {
    const names = neededBy.map(({ kind, id, name }) => (kind === 'accounts' ? id : name));
    return names.length > 2 ? picker.many[why](names.length) : names.join(picker.and);
}

const gapText = (gap, target) => picker.why[gap.why](whoNeeds(gap), target, gap.neededBy.length > 1);

/**
 * Asks for the file and writes the export
 * @param {Object} app
 * @param {Object} opts
 * @param {string} opts.summary - What will be in the file
 * @param {string} [opts.missing] - What it needs from the other server
 * @param {string[]} [opts.only] - The chosen records. Everything when left out
 * @returns {Promise<boolean>} Whether the file has been written
 */
async function saveExport(app, { summary, missing = '', only }) {
    const { tools, context } = app;
    const form = requireSame(new Form(structuredClone(exportForm)), 'passphrase', 'repeat', words.differ);
    const [format, passphrase, repeat] = ['format', 'passphrase', 'repeat'].map(name => form.field(name));
    form.field('summary').text = summary;
    form.field('missing').text = missing;
    format.onChange = () => {
        passphrase.disabled = repeat.disabled = format.value === 'plain';
    };
    passphrase.validate = () => (format.value === 'encrypted' && !passphrase.value ? words.needed : null);
    form.values = { file: `~/emailengine-${dateTime(Date.now()).slice(0, 10)}.eedata` };
    if ((await app.desktop.exec(form)) !== cm.ok) {
        return false;
    }
    const plain = form.values.format === 'plain';
    const file = expandHome(form.values.file.trim());
    if (plain && !(await confirmWith(app, words.plain, words))) {
        return false;
    }
    const exists = await fs.stat(file).catch(() => null);
    if (exists && !(await confirmBox(app, words.exists(file)))) {
        return false;
    }
    const result = await app.progress(words.progress, ({ onProgress, signal }) =>
        tools.writeExportFile({
            ...context,
            file,
            plain,
            only,
            passphrase: plain ? undefined : form.values.passphrase,
            force: Boolean(exists),
            onProgress,
            signal
        })
    );
    if (!result) {
        return false;
    }
    const labels = Object.fromEntries(tools.listExportKinds().map(({ id, label }) => [id, label]));
    const counts = Object.entries(result.counts).map(([kind, count]) => `${labels[kind] || kind}: ${count.toLocaleString('en-US')}`);
    const failed = result.failures.length ? `\n\n${words.failed(result.failures.length)}` : '';
    await messageBox(app, words.done(file, counts.join('\n')) + failed, { title: texts.done });
    return true;
}

/** Chooses single records for an export, and warns about what they need that is not chosen */
class ExportWindow extends ToolWindow {
    /** @param {Array<Object>} list - What listExportable() returned */
    constructor(list) {
        super({
            title: picker.title,
            keys: [
                [picker.keys.save, 'save'],
                [picker.keys.toggle, 'toggle'],
                [picker.keys.all, 'all'],
                [picker.keys.add, 'addNeeded'],
                [picker.keys.find, 'findRecord']
            ]
        });
        this.list = [...list].sort((a, b) => ORDER.indexOf(a.id) - ORDER.indexOf(b.id));
        this.known = new Map(list.flatMap(({ records }) => records.map(record => [record.key, record])));
        this.chosen = new Set();
        this.gaps = [];
        this.kinds = new KindList({ title: picker.kinds, pane: 'cyan', command: 'openKind', onSelect: () => this.openKind() });
        this.records = new RecordTable({
            title: '',
            id: 'key',
            command: 'toggleRecord',
            columns: [
                { title: '', key: 'mark', width: 3, priority: 9, tone: value => MARK_TONES[value] },
                { title: picker.columns.name, key: 'name', priority: 5 },
                { title: picker.columns.id, key: 'shortId', priority: 4 },
                { title: picker.columns.type, key: 'type', priority: 1 },
                { title: picker.columns.note, key: 'note', priority: 3, tone: 'info' }
            ],
            rows: [],
            onSelect: () => this.showInfo()
        });
        this.info = new TextView({ title: picker.info });
        this.setContent(
            new Grid({
                panels: { kinds: this.kinds, records: this.records, info: this.info },
                layouts: [
                    { minWidth: 96, columns: [30, '1fr'], heights: ['1fr', 9], rows: ['kinds records', 'kinds info'] },
                    { minWidth: 60, columns: [26, '1fr'], heights: ['1fr', 7], rows: ['kinds records', 'info info'] },
                    { heights: [12, 12, 8], rows: ['kinds', 'records', 'info'] }
                ]
            })
        );
        this.actions = {
            openKind: () => this.records.focus(),
            toggleRecord: () => this.toggle(),
            toggle: () => this.toggle(),
            all: () => this.toggleAll(),
            addNeeded: () => this.addNeeded(),
            findRecord: () => {
                this.records.focus();
                this.records.onCommand(cm.filter);
            },
            save: () => this.save()
        };
    }

    async load() {
        this.refresh();
        this.openKind();
        this.records.focus();
    }

    onKey(event) {
        if (event.key === 'Space') {
            this.toggle();
            return true;
        }
        return super.onKey(event);
    }

    get kind() {
        return this.list.find(({ id }) => id === this.kinds.value) || this.list[0];
    }

    /** A kind on the left is chosen as a whole, records on the right one by one */
    toggle() {
        if (this.kinds.focused) {
            this.choose(this.kind.records);
        } else if (this.records.selected) {
            this.choose([this.records.selected]);
        }
    }

    /** All that is listed, or on the left everything but what gives access to this server */
    toggleAll() {
        this.choose(this.kinds.focused ? this.list.filter(({ byDefault }) => byDefault).flatMap(({ records }) => records) : this.listed(), this.kinds.focused);
    }

    /** Chooses records, or takes them out when all of them are chosen */
    choose(records, clear) {
        const every = records.every(({ key }) => this.chosen.has(key));
        if (every && clear) {
            this.chosen.clear();
        } else {
            records.forEach(({ key }) => (every ? this.chosen.delete(key) : this.chosen.add(key)));
        }
        this.refresh();
    }

    /** What is added can need something itself */
    async addNeeded() {
        if (!this.gaps.length) {
            await messageBox(this.app, picker.complete);
            return;
        }
        while (this.gaps.length) {
            this.gaps.forEach(({ key }) => this.chosen.add(key));
            this.findGaps();
        }
        this.refresh();
    }

    /** The rows the filter of the table leaves */
    listed() {
        const wanted = this.records.filter.toLowerCase();
        return this.records.rows.filter(row => this.records.columns.some(({ key }) => row[key].toLowerCase().includes(wanted)));
    }

    openKind() {
        this.records.filter = '';
        this.showRecords();
    }

    findGaps() {
        const { findGaps } = this.owner.tools;
        this.gaps = findGaps(
            [...this.chosen].map(key => this.known.get(key)),
            this.known
        );
    }

    refresh() {
        this.findGaps();
        this.kinds.items = this.list.map(({ id, label, records }) => {
            const count = records.filter(({ key }) => this.chosen.has(key)).length;
            const gap = this.gaps.some(({ kind }) => kind === id);
            return { text: label, value: id, note: `${picker.count(count, records.length)}${gap ? ' !' : ''}` };
        });
        this.showRecords();
        this.invalidate();
    }

    showRecords() {
        const { label, records } = this.kind;
        const gaps = new Map(this.gaps.map(gap => [gap.key, gap]));
        this.records.title = picker.records(label, records.filter(({ key }) => this.chosen.has(key)).length, records.length);
        this.records.rows = records.map(record => {
            const gap = gaps.get(record.key);
            return {
                key: record.key,
                mark: this.chosen.has(record.key) ? MARK.chosen : gap ? MARK.needed : MARK.none,
                name: record.name,
                shortId: record.id === record.name ? '' : shortId(record.id),
                type: this.typeOf(record),
                note: gap ? gapText(gap, picker.it) : record.unreadable ? picker.unreadable : ''
            };
        });
        this.showInfo();
    }

    /** What an account signs in with. The other kinds have a detail of their own */
    typeOf({ needs, detail }) {
        if (needs.some(({ why }) => why === 'login')) {
            return picker.shared;
        }
        const app = needs.find(({ why }) => why === 'app');
        return app ? (this.known.get(`oauth2:${app.id}`) || app).name || app.id : detail;
    }

    showInfo() {
        const row = this.records.selected;
        const gap = row && this.gaps.find(({ key }) => key === row.key);
        this.info.content = gap ? this.describeGap(gap) : this.describeChoice();
    }

    describeGap(gap) {
        const paragraph = (text, tone = 'strong') => ({ text, tone, indent: 2 });
        return [
            { text: `${gapText(gap, targetName(gap))}${picker.notInFile}`, tone: 'warning' },
            paragraph(picker.sameId(gap.id)),
            paragraph(picker.otherwise[gap.why], 'warning'),
            '',
            paragraph(picker.add)
        ];
    }

    describeChoice() {
        const paragraph = (text, tone = 'strong') => ({ text, tone, indent: 2 });
        if (!this.chosen.size) {
            return [{ text: picker.nothingYet, heading: true }, paragraph(picker.howTo), paragraph(picker.private)];
        }
        const more = this.gaps.length - MAX_GAPS;
        const lines = this.gaps.length
            ? [
                  { text: picker.missing, tone: 'warning' },
                  ...this.gaps.slice(0, MAX_GAPS).map(gap => paragraph(gapText(gap, targetName(gap)), 'warning')),
                  ...(more > 0 ? [paragraph(picker.more(more), 'warning')] : []),
                  paragraph(picker.fine)
              ]
            : [{ text: picker.complete, heading: true }];
        const left = this.belongings();
        return left ? [...lines, '', { text: picker.belongs(left), tone: 'neutral' }] : lines;
    }

    /** Tokens, templates and webhook routes of the chosen accounts that are not chosen */
    belongings() {
        return this.list
            .map(({ label, records }) => {
                const own = ({ kind, id, why }) => why === 'owner' && this.chosen.has(`${kind}:${id}`);
                const count = records.filter(({ key, needs }) => !this.chosen.has(key) && needs.some(own)).length;
                return count ? `${label} ${count.toLocaleString('en-US')}` : '';
            })
            .filter(Boolean)
            .join(', ');
    }

    async save() {
        const { app, list, chosen, gaps } = this;
        if (!chosen.size) {
            await messageBox(app, picker.nothing);
            return;
        }
        const counts = list
            .map(({ label, records }) => [label, records.filter(({ key }) => chosen.has(key)).length])
            .filter(([, count]) => count)
            .map(([label, count]) => `${label} ${count.toLocaleString('en-US')}`);
        const names = [...new Set(gaps.map(targetName))];
        const written = await saveExport(app, {
            only: [...chosen],
            summary: words.summary(counts.join(', ')),
            missing: names.length ? picker.saveMissing(names.slice(0, 2).join(', '), Math.max(0, names.length - 2)) : ''
        });
        if (written) {
            this.close();
        }
    }
}

module.exports = { ExportWindow, saveExport };
