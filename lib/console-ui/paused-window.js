'use strict';

const { confirmBox, messageBox, Table } = require('textdesk');
const { ToolWindow } = require('./tool-window');
const { dateTime } = require('./format');
const texts = require('./texts');

const { paused: words } = texts;

/** Accounts on hold, and the way to start them */
class PausedWindow extends ToolWindow {
    constructor() {
        super({
            title: words.title,
            keys: [
                [words.start, 'start'],
                [words.startAll, 'startAll']
            ]
        });
        const { columns } = words;
        this.table = this.setContent(
            new Table({
                columns: [
                    { title: columns.account, key: 'account', priority: 2 },
                    { title: columns.since, key: 'since', priority: 1, format: dateTime },
                    { title: columns.reason, key: 'reason' }
                ],
                sort: 'account',
                id: 'account',
                command: 'start',
                emptyText: words.none
            })
        );
        this.actions = { start: () => this.start(), startAll: () => this.startAll() };
    }

    async load() {
        const { tools, context } = this.app;
        const held = await tools.listHeldAccounts(context.redis);
        this.table.rows = held.map(({ account, since, reason }) => ({ account, since, reason: words.reasons[reason] || reason || '' }));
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
        if (!count || !(await confirmBox(app, words.confirmAll(count)))) {
            return;
        }
        const result = await app.progress(words.title, ({ onProgress }) => app.tools.releaseAllAccounts(app.context.redis, { onProgress }), {
            cancel: false
        });
        await this.report(result);
    }

    async report({ released, applied }) {
        await this.load();
        await messageBox(this.app, (applied ? words.applied : words.later)(released.length), { title: texts.done });
    }
}

module.exports = { PausedWindow };
