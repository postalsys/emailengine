'use strict';

const { cm, confirmBox, Grid, messageBox, TextView } = require('textdesk');
const { ToolWindow } = require('./tool-window');
const { MARK, MARK_TONES, RecordTable } = require('./record-table');
const { dateTime } = require('./format');
const texts = require('./texts');

const { accounts: words } = texts;

const STATE_TONES = { connected: 'good', authenticationError: 'problem', connectError: 'problem', paused: 'warning' };

const paragraph = (text, tone = 'strong') => ({ text, indent: 2, tone });
const heading = text => ({ text, heading: true });

/** All accounts, and the way to pause them and to start them again */
class AccountsWindow extends ToolWindow {
    constructor() {
        super({ title: words.title });
        const { columns } = words;
        this.chosen = new Set();
        this.accounts = [];
        this.onlyPaused = false;
        this.table = new RecordTable({
            title: '',
            id: 'account',
            command: 'toggle',
            columns: [
                { title: '', key: 'mark', width: 3, priority: 9, tone: value => MARK_TONES[value] },
                { title: columns.account, key: 'account', priority: 5 },
                { title: columns.email, key: 'email', priority: 2 },
                { title: columns.state, key: 'stateText', priority: 4, tone: (value, row) => row && STATE_TONES[row.paused ? 'paused' : row.state] },
                { title: columns.since, key: 'since', priority: 1 }
            ],
            rows: [],
            onSelect: () => this.showInfo()
        });
        this.info = new TextView({ title: '' });
        this.setContent(new Grid({ panels: { table: this.table, info: this.info }, layouts: [{ heights: ['1fr', 11], rows: ['table', 'info'] }] }));
        this.actions = {
            toggle: () => this.toggle(),
            all: () => this.choose(this.table.listed),
            startAccounts: () => this.startAccounts(),
            pauseAccounts: () => this.pauseAccounts(),
            onlyPaused: () => this.showOnlyPaused(!this.onlyPaused),
            findAccount: () => {
                this.table.focus();
                this.table.onCommand(cm.filter);
            }
        };
    }

    onKey(event) {
        if (event.key === 'Space') {
            this.toggle();
            return true;
        }
        return super.onKey(event);
    }

    async load() {
        const { app } = this;
        const accounts = await app.progress(words.progress, ({ onProgress, signal }) =>
            app.tools.listAccounts({ redis: app.context.redis, onProgress, signal })
        );
        if (!accounts) {
            this.close();
            return;
        }
        this.accounts = accounts;
        this.chosen.clear();
        this.table.focus();
        this.showOnlyPaused(this.accounts.some(({ paused }) => paused));
    }

    /** With paused accounts the window opens on them: starting those is what it is most often for */
    showOnlyPaused(onlyPaused) {
        this.onlyPaused = onlyPaused;
        this.table.filter = '';
        this.refresh();
    }

    toggle() {
        const row = this.table.selected;
        if (row) {
            this.choose([row]);
        }
    }

    /** Chooses accounts, or takes them out when all of them are chosen */
    choose(rows) {
        const every = rows.every(({ account }) => this.chosen.has(account));
        rows.forEach(({ account }) => (every ? this.chosen.delete(account) : this.chosen.add(account)));
        this.refresh();
    }

    refresh() {
        const { accounts, chosen, onlyPaused, table } = this;
        const paused = accounts.filter(entry => entry.paused);
        const current = table.selected && table.selected.account;
        table.title = onlyPaused ? words.listPaused(paused.length) : words.list(accounts.length, paused.length);
        table.emptyText = onlyPaused ? words.nonePaused : words.none;
        table.rows = (onlyPaused ? paused : accounts).map(entry => ({
            ...entry,
            mark: chosen.has(entry.account) ? MARK.chosen : MARK.none,
            stateText: entry.paused ? words.paused : words.states[entry.state] || entry.state || '',
            since: entry.paused ? [dateTime(entry.paused.since), words.reasons[entry.paused.reason] || entry.paused.reason].filter(Boolean).join(', ') : ''
        }));
        if (current) {
            table.value = current;
        }
        this.showInfo();
    }

    /** What the keys work on: the chosen accounts, or the highlighted one when none is chosen */
    get targets() {
        const { accounts, chosen, table } = this;
        const targets = chosen.size ? accounts.filter(({ account }) => chosen.has(account)) : table.selected ? [table.selected] : [];
        return { paused: targets.filter(({ paused }) => paused), active: targets.filter(({ paused }) => !paused) };
    }

    showInfo() {
        const { paused, active } = this.targets;
        const { keys } = words;
        this.setKeys([
            ...(paused.length ? [[keys.start(paused.length), 'startAccounts']] : []),
            ...(active.length ? [[keys.pause(active.length), 'pauseAccounts']] : []),
            [keys.toggle, 'toggle'],
            [this.onlyPaused ? keys.everything : keys.onlyPaused, 'onlyPaused'],
            [keys.find, 'findAccount'],
            [keys.all, 'all']
        ]);
        const imported = paused.some(entry => entry.paused.reason === 'import');
        const stopped = this.app && this.app.instance && this.app.instance.running === false;
        const content = [
            ...(imported ? [{ text: words.oldServer, tone: 'warning' }, paragraph(words.oldServerWhy), ''] : []),
            heading(words.chosen(0)),
            paragraph(`${words.effect} ${words.when}`),
            paragraph(words.web),
            ...(stopped ? ['', paragraph(words.stateNote)] : [])
        ];
        this.info.title = this.chosen.size ? words.chosen(this.chosen.size) : words.title;
        // Assigning scrolls to the top
        if (JSON.stringify(content) !== this.shownInfo) {
            this.shownInfo = JSON.stringify(content);
            this.info.content = content;
        }
    }

    async startAccounts() {
        const { app } = this;
        const { paused } = this.targets;
        const imported = paused.some(entry => entry.paused.reason === 'import');
        if (paused.length && (await confirmBox(app, words.confirmStart(paused.length, imported)))) {
            const ids = paused.map(({ account }) => account);
            const { released, applied } = await app.progress(
                words.title,
                ({ onProgress }) => app.tools.releaseAccounts(app.context.redis, ids, { onProgress }),
                {
                    cancel: false
                }
            );
            await this.report(words.started(released.length, applied));
        }
    }

    async pauseAccounts() {
        const { app } = this;
        const { active } = this.targets;
        if (active.length && (await confirmBox(app, words.confirmPause(active.length)))) {
            const { held, applied } = await app.tools.holdAccounts(
                app.context.redis,
                active.map(({ account }) => account),
                { reason: 'operator' }
            );
            await this.report(words.stopped(held.length, applied));
        }
    }

    async report(text) {
        await messageBox(this.app, text, { title: texts.done });
        await this.load();
    }
}

module.exports = { AccountsWindow };
