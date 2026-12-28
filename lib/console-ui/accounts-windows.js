'use strict';

const { confirmBox, messageBox, Table, TextView, Window } = require('textdesk');
const { ToolWindow } = require('./tool-window');
const { dateTime, duration } = require('./format');
const texts = require('./texts');

const { accounts: words, paused: pausedWords } = texts;

// More than anybody reads, and a bound for an instance where every account fails
const MAX_LISTED = 2000;

const stateText = state => texts.states[state] || state;

/** The columns both account tables share */
const problemRow = entry => ({
    account: entry.account,
    email: entry.email || '',
    type: entry.type || '',
    state: stateText(entry.state),
    since: entry.since ? Date.now() - new Date(entry.since).getTime() : 0,
    error: entry.error || '',
    for: duration(entry.since),
    entry
});

/** Accounts that are not connected, with the reason */
class ProblemsWindow extends ToolWindow {
    constructor() {
        super({
            title: words.title,
            keys: [
                [words.details, 'details'],
                [words.pause, 'pause']
            ]
        });
        this.table = this.setContent(
            new Table({
                columns: [
                    { title: words.columns.account, key: 'account', priority: 4 },
                    { title: words.columns.email, key: 'email', priority: 1 },
                    { title: words.columns.type, key: 'type' },
                    { title: words.columns.state, key: 'state', priority: 3, tone: 'problem' },
                    { title: words.columns.since, key: 'since', priority: 2, format: (value, row) => row.for },
                    { title: words.columns.error, key: 'error', priority: -1 }
                ],
                sort: '-since',
                id: 'account',
                command: 'details',
                emptyText: words.none
            })
        );
        this.actions = { details: () => this.details(), pause: () => this.pause() };
    }

    async load() {
        const { tools, context } = this.app;
        const { longestFailing } = await tools.getAccountOverview({ redis: context.redis, limit: MAX_LISTED });
        this.table.rows = longestFailing.map(problemRow);
    }

    details() {
        const row = this.table.selected;
        if (row) {
            this.app.desktop.open(detailsWindow(row.entry));
        }
    }

    async pause() {
        const { app } = this;
        const row = this.table.selected;
        if (row && (await confirmBox(app, words.confirmPause(row.account)))) {
            await app.tools.holdAccounts(app.context.redis, [row.account], { reason: 'console' });
            await this.load();
            await messageBox(app, words.paused(row.account), { title: texts.done });
        }
    }
}

/** What is known about one account without a connection */
function detailsWindow(entry) {
    const { columns } = words;
    const lines = [
        [columns.email, entry.email],
        [columns.type, entry.type],
        [columns.state, stateText(entry.state)],
        [columns.since, entry.since ? `${duration(entry.since)}, ${dateTime(entry.since)}` : ''],
        [columns.error, entry.error]
    ].filter(([, value]) => value);
    const width = Math.max(...lines.map(([label]) => label.length)) + 2;
    const window = new Window({ title: entry.account, width: 64, height: 14, pane: 'gray' });
    window.setContent(new TextView({ text: lines.map(([label, value]) => `${label.padEnd(width)}${value}`).join('\n') }));
    window.onKey = event => (event.key === 'Esc' ? (window.close(), true) : Window.prototype.onKey.call(window, event));
    return window;
}

/** Accounts on hold, and the way to start them */
class PausedWindow extends ToolWindow {
    constructor() {
        super({
            title: pausedWords.title,
            keys: [
                [pausedWords.start, 'start'],
                [pausedWords.startAll, 'startAll']
            ]
        });
        const { columns } = pausedWords;
        this.table = this.setContent(
            new Table({
                columns: [
                    { title: columns.account, key: 'account', priority: 2 },
                    { title: columns.since, key: 'since', priority: 1, format: dateTime },
                    { title: columns.reason, key: 'reason' }
                ],
                sort: 'account',
                id: 'account',
                emptyText: pausedWords.none
            })
        );
        this.actions = { start: () => this.start(), startAll: () => this.startAll() };
    }

    async load() {
        const { tools, context } = this.app;
        const held = await tools.listHeldAccounts(context.redis);
        this.table.rows = held.map(({ account, since, reason }) => ({ account, since, reason: pausedWords.reasons[reason] || reason || '' }));
    }

    async start() {
        const row = this.table.selected;
        if (row) {
            const { app } = this;
            await this.report(await app.tools.releaseAccounts(app.context.redis, [row.account]));
        }
    }

    async startAll() {
        const { app } = this;
        const count = this.table.rows.length;
        if (!count || !(await confirmBox(app, pausedWords.confirmAll(count)))) {
            return;
        }
        const result = await app.progress(pausedWords.title, ({ onProgress }) => app.tools.releaseAllAccounts(app.context.redis, { onProgress }), {
            cancel: false
        });
        await this.report(result);
    }

    async report({ released, applied }) {
        await this.load();
        await messageBox(this.app, (applied ? pausedWords.applied : pausedWords.later)(released.length), { title: texts.done });
    }
}

module.exports = { ProblemsWindow, PausedWindow, problemRow, stateText };
