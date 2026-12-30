'use strict';

const { cm, confirmBox, Form, Grid, List, messageBox, TextView } = require('textdesk');
const { ToolWindow } = require('./tool-window');
const { RecordTable } = require('./record-table');
const { dateTime } = require('./format');
const tokenForm = require('./token.form.json');
const texts = require('./texts');

const { access: words, tokens: tokenWords } = texts;

const DAY = 24 * 3600 * 1000;

const line = (text, tone = 'strong') => ({ text, indent: 2, tone });

/** Everything that lets somebody in or sends data out. Tokens and passkeys can be revoked, the rest is changed elsewhere */
class AccessWindow extends ToolWindow {
    constructor() {
        super({ title: words.title });
        const { columns } = words;
        this.kinds = new List({ title: words.kinds, pane: 'cyan', command: 'openKind', onSelect: () => this.openKind() });
        this.table = new RecordTable({
            title: '',
            id: 'id',
            columns: [
                { title: columns.name, key: 'name', priority: 5, tone: (value, row) => (row && row.warning ? 'warning' : 'strong') },
                { title: columns.detail, key: 'detail', priority: 3 },
                { title: columns.created, key: 'createdText', priority: 4 },
                { title: columns.used, key: 'usedText', priority: 2 }
            ],
            rows: [],
            emptyText: words.none,
            onSelect: () => this.showDetails()
        });
        this.details = new TextView({ title: '' });
        this.setContent(
            new Grid({
                panels: { kinds: this.kinds, table: this.table, details: this.details },
                layouts: [
                    { minWidth: 96, columns: [26, '1fr'], heights: ['1fr', 10], rows: ['kinds table', 'kinds details'] },
                    { minWidth: 60, columns: [24, '1fr'], heights: ['1fr', 8], rows: ['kinds table', 'details details'] },
                    { heights: [9, '1fr', 7], rows: ['kinds', 'table', 'details'] }
                ]
            })
        );
        this.actions = {
            openKind: () => this.table.focus(),
            revoke: () => this.revoke(),
            create: () => this.create(),
            findItem: () => {
                this.table.focus();
                this.table.onCommand(cm.filter);
            }
        };
    }

    async load(kind) {
        const { app } = this;
        const list = await app.progress(words.progress, ({ onProgress, signal }) => app.tools.listAccess({ ...app.context, onProgress, signal }));
        if (!list) {
            this.close();
            return;
        }
        this.list = list;
        this.kinds.items = this.list.map(({ id, label, items }) => {
            const marked = items.some(({ warning }) => warning);
            return { text: label, value: id, note: items.length.toLocaleString('en-US'), ...(marked ? { noteTone: 'warning' } : {}) };
        });
        const first = this.list.find(({ items }) => items.some(({ warning }) => warning)) || this.list[0];
        if (first) {
            this.kinds.value = kind || first.id;
            this.openKind();
        }
        this.table.focus();
    }

    openKind() {
        const kind = (this.list || []).find(({ id }) => id === this.kinds.value);
        if (!kind) {
            return;
        }
        this.table.filter = '';
        this.table.title = `${kind.label}: ${kind.items.length.toLocaleString('en-US')}`;
        this.table.rows = kind.items.map(item => ({
            ...item,
            createdText: dateTime(item.created),
            usedText: dateTime(item.lastUsed) || (['tokens', 'admin'].includes(kind.id) && item.revocable ? words.never : '')
        }));
        this.showDetails();
    }

    showDetails() {
        const row = this.table.selected;
        // The address of a token has its ID in it, which is nothing to show
        const kind = this.kinds.value;
        this.setKeys([...(row && row.revocable ? [[words.keys.revoke, 'revoke']] : []), [words.keys.create, 'create'], [words.keys.find, 'findItem']]);
        this.details.title = row ? row.name : '';
        this.details.content = row
            ? [
                  ...(row.warning ? [{ text: row.warning, tone: 'warning' }] : []),
                  line(row.detail),
                  ...(row.ip ? [line(words.usedFrom(row.ip, row.usedText))] : []),
                  ...(row.warning && row.revocable ? [line(words.advice)] : []),
                  ...(row.where ? ['', line(words.where(kind === 'tokens' ? '/admin/tokens' : row.where), null)] : [])
              ]
            : [];
    }

    async revoke() {
        const row = this.table.selected;
        const kind = this.kinds.value;
        if (row && row.revocable && (await confirmBox(this.app, words.confirm[kind](row.name)))) {
            await this.app.tools.revokeAccess({ redis: this.app.context.redis, kind, id: row.id });
            await this.load(kind);
        }
    }

    async create() {
        const { app } = this;
        const form = new Form(tokenForm);
        if ((await app.desktop.exec(form)) !== cm.ok) {
            return;
        }
        const { description, account, scopes, days } = form.values;
        const id = account.trim();
        if (id && !(await app.accountExists(id))) {
            await messageBox(app, tokenWords.unknownAccount(id), { title: texts.error, tone: 'problem' });
            return;
        }
        const { token } = await app.tools.issueToken({
            redis: app.context.redis,
            description: description.trim(),
            // "All" includes the others
            scopes: scopes.includes('*') ? ['*'] : scopes,
            account: id || undefined,
            expires: days ? new Date(Date.now() + Number(days) * DAY) : undefined
        });
        // Shown first: it can not be read again, whatever happens to the list
        await app.showSecret(tokenWords.result(token), token);
        await this.load('tokens');
    }
}

module.exports = { AccessWindow };
