'use strict';

const { cm, confirmBox, Form, Table } = require('textdesk');
const { ToolWindow } = require('./tool-window');
const { dateTime } = require('./format');
const tokenForm = require('./token.form.json');
const texts = require('./texts');

const { tokens: words } = texts;

const PAGE_SIZE = 1000;
const DAY = 24 * 3600 * 1000;

/** Access tokens: a list, a form for new ones, and revoking */
class TokensWindow extends ToolWindow {
    constructor() {
        super({
            title: words.title,
            keys: [
                [words.create, 'create'],
                [words.revoke, 'revoke']
            ]
        });
        const { columns } = words;
        this.table = this.setContent(
            new Table({
                columns: [
                    { title: columns.description, key: 'description', priority: 3 },
                    { title: columns.account, key: 'account', priority: 2, format: value => value || words.all },
                    { title: columns.scopes, key: 'scopes', priority: 1, format: value => (value || []).join(', ') },
                    { title: columns.created, key: 'created', format: dateTime },
                    { title: columns.used, key: 'used', format: value => dateTime(value) || words.never }
                ],
                sort: '-created',
                id: 'id'
            })
        );
        this.actions = { create: () => this.create(), revoke: () => this.revoke() };
    }

    async load() {
        const { tools } = this.app;
        const rows = [];
        let pages = 1;
        for (let page = 0; page < pages; page++) {
            const result = await tools.listTokens({ page, pageSize: PAGE_SIZE });
            pages = result.pages;
            rows.push(...result.tokens.map(token => ({ ...token, used: token.access && token.access.time })));
        }
        this.table.rows = rows;
    }

    async create() {
        const { app } = this;
        const { redis } = app.context;
        const form = new Form(tokenForm);
        if ((await app.desktop.exec(form)) !== cm.ok) {
            return;
        }
        const { description, account, scopes, days } = form.values;
        const id = account.trim();
        if (id && !(await app.accountExists(id)) && !(await confirmBox(app, words.unknownAccount(id)))) {
            return;
        }
        const { token } = await app.tools.issueToken({
            redis,
            description: description.trim(),
            // "All" includes the others
            scopes: scopes.includes('*') ? ['*'] : scopes,
            account: id || undefined,
            expires: days ? new Date(Date.now() + Number(days) * DAY) : undefined
        });
        await this.load();
        await app.showSecret(words.result(token), token);
    }

    async revoke() {
        const row = this.table.selected;
        if (row && (await confirmBox(this.app, words.confirm(row.description || row.id)))) {
            await this.app.tools.revokeToken({ id: row.id });
            await this.load();
        }
    }
}

module.exports = { TokensWindow };
