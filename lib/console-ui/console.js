'use strict';

const { Application, Board, cm, key, MenuBar, messageBox, progressBox, StatusLine, typedConfirm } = require('textdesk');
const board = require('./console.board.json');
const { fileSize } = require('./format');
const { problemRow, stateText } = require('./accounts-windows');
const tasks = require('./tasks');
const texts = require('./texts');

const STATE_TONES = {
    connected: 'good',
    syncing: 'info',
    connecting: 'info',
    init: 'neutral',
    unset: 'neutral',
    paused: 'neutral',
    disconnected: 'warning',
    authenticationError: 'problem',
    connectError: 'problem'
};
const ALERT_TONES = { error: 'problem', warn: 'warning', info: 'neutral' };
const REFRESH_INTERVAL = 2000;
// A large instance takes a while to read. The overview then rests ten times as long as it worked
const REST_FACTOR = 10;
const PROGRAM_ERRORS = [TypeError, ReferenceError, RangeError, SyntaxError];

/** The control panel. `tools` is lib/console, and `context` what its getContext() returned */
class Console extends Application {
    constructor({ tools, context, ...options }) {
        super({ title: texts.title, ...options });
        this.tools = tools;
        this.context = context;
        this.unlocked = false;
        this.restUntil = 0;
        this.overview = null;
        this.board = new Board(board);
        this.main = this.board;
        this.helpTopics = { index: texts.help };
        this.menu = this.makeMenu();
        const { status } = texts;
        this.status = new StatusLine()
            .item(status.help, cm.help)
            .item(status.zoom, cm.zoom)
            .item(status.next, cm.next)
            .item(status.menu, cm.menu)
            .item(status.exit, cm.quit);
        this.commands = {
            ...Object.fromEntries(Object.keys(texts.tasks).map(name => [name, () => this.attempt(() => tasks[name](this))])),
            task: name => this.execute(name),
            account: () => this.execute('accounts'),
            unlock: () => this.attempt(() => this.unlockSecrets())
        };
        this.prepareBoard();
    }

    makeMenu() {
        const { menu: words, tasks: labels, unlock } = texts;
        const add = (menu, ...names) => names.reduce((list, name) => list.item(labels[name][0], name, '', { help: labels[name][1] }), menu);
        return new MenuBar()
            .sub(words.file, menu => menu.item(words.exit, cm.quit, key.AltX))
            .sub(words.view, menu =>
                add(
                    menu.item(words.refresh, 'refreshNow', key.CtrlR).item(words.zoom, cm.zoom, key.F5).item(words.next, cm.next, key.F6).line(),
                    'accounts',
                    'paused'
                )
                    .line()
                    .item(words.theme, cm.theme)
            )
            .sub(words.security, menu =>
                add(menu, 'password', 'twoFactor')
                    .line()
                    .item(labels.secret[0], 'secret', '', { help: labels.secret[1] })
                    .item(labels.tokens[0], 'tokens', '', { help: labels.tokens[1] })
                    .item(labels.license[0], 'license', '', { help: labels.license[1] })
                    .line()
                    .item(unlock[0], 'unlock', '', { help: unlock[1] })
            )
            .sub(words.data, menu => add(add(menu, 'export', 'import').line(), 'doctor', 'browse', 'bounce'))
            .sub(words.help, menu => menu.item(words.keys, cm.help, key.F1));
    }

    prepareBoard() {
        const taskNames = Object.keys(texts.tasks);
        const list = this.board.view('tasks');
        list.items = taskNames.map(name => ({ text: texts.tasks[name][0].replace(/~|\.\.\./g, ''), value: name }));
        const messages = this.board.view('messages');
        messages.summary = data => texts.messagesTotal(data.reduce((sum, value) => sum + value, 0));
        messages.label = index => this.hourLabels[index] || '';
        this.hourLabels = [];
        this.board.view('queues').columns.find(({ key: name }) => name === 'failed').tone = value => (value ? 'problem' : null);
        this.board.view('alerts').emptyText = texts.allFine;
        this.board.view('problems').emptyText = texts.accounts.none;
    }

    onStart() {
        this.commands.refreshNow = () => {
            this.restUntil = 0;
            this.execute(cm.refresh);
        };
        this.board.view('tasks').focus();
        this.every(REFRESH_INTERVAL, () => this.refresh());
    }

    /**
     * Runs a task and shows its error in a box. Errors of the program itself still end the console
     * @param {Function} action
     * @returns {Promise<*>}
     */
    async attempt(action) {
        try {
            return await action();
        } catch (err) {
            if (PROGRAM_ERRORS.some(type => err instanceof type)) {
                this.onError(err);
                return undefined;
            }
            await messageBox(this, err.message, { title: texts.error, tone: 'problem' });
            return undefined;
        }
    }

    /**
     * Shows progress while a tool of lib/console works
     * @param {string} title
     * @param {Function} work - Gets `{onProgress, signal}`
     * @param {Object} [options]
     * @returns {Promise<*>} The result, or null when the user has stopped it
     */
    async progress(title, work, options = {}) {
        try {
            return await progressBox(
                this,
                (report, signal) =>
                    work({
                        signal,
                        onProgress: ({ done, total }) =>
                            report({
                                value: total ? Math.min(1, done / total) : null,
                                text: total ? `${done.toLocaleString('en-US')} / ${total.toLocaleString('en-US')}` : done.toLocaleString('en-US')
                            })
                    }),
                { title, text: texts.working, ...options }
            );
        } catch (err) {
            if (err.code === 'Aborted') {
                await messageBox(this, texts.stopped, { title });
                return null;
            }
            throw err;
        }
    }

    /** Shows a new password or token once, with a button that copies it */
    async showSecret(text, secret, title = texts.done) {
        const answer = await messageBox(this, text, {
            title,
            buttons: [
                [texts.copy, 'copy'],
                [texts.close, cm.close]
            ]
        });
        if (answer === 'copy') {
            this.copy(secret);
        }
    }

    async unlockSecrets() {
        const { showSecrets: words } = texts;
        if (this.unlocked) {
            await messageBox(this, words.already);
            return;
        }
        this.unlocked = await typedConfirm(this, words.confirm, { word: words.word, button: words.button, tone: 'problem' });
    }

    async accountExists(account) {
        const { keys } = await this.tools.listKeys({ ...this.context, group: 'accounts', filter: account, limit: 1000 });
        return keys.some(({ key: name }) => name.endsWith(`iad:${account}`));
    }

    async refresh() {
        if (Date.now() < this.restUntil) {
            return;
        }
        const start = Date.now();
        try {
            this.overview = await this.tools.getOverview(this.context);
            this.showOverview(this.overview);
        } catch (err) {
            if (PROGRAM_ERRORS.some(type => err instanceof type)) {
                throw err;
            }
            // Redis may be restarting. The panels keep the last values, and the next round tries again
            this.board.update({ alerts: [{ text: texts.noRedis(err.message), tone: 'problem' }] });
        }
        this.restUntil = Date.now() + (Date.now() - start) * REST_FACTOR - REFRESH_INTERVAL;
    }

    showOverview(overview) {
        const { accounts, messages, queues, redis, alerts } = overview;
        const states = Object.entries(accounts.byState).filter(([, count]) => count > 0);
        const order = Object.keys(STATE_TONES);
        this.hourLabels = messages.hours.map(({ time }) => String(new Date(time).getHours()).padStart(2, '0'));
        this.board.view('accounts').title = texts.accountsTitle(accounts.total.toLocaleString('en-US'));
        this.board.update({
            accounts: states
                .sort((a, b) => order.indexOf(a[0]) - order.indexOf(b[0]))
                .map(([state, value]) => ({ label: stateText(state), value, tone: STATE_TONES[state] || 'neutral' })),
            messages: messages.hours.map(({ count }) => count),
            queues: Object.entries(queues).map(([queue, counts]) => ({ queue, ...counts })),
            redis: this.redisRows(redis),
            alerts: alerts.map(({ level, text }) => ({ text, tone: ALERT_TONES[level] })),
            instance: this.facts(overview),
            problems: accounts.longestFailing.map(problemRow)
        });
    }

    redisRows(redis) {
        const { redis: words } = texts;
        const memory = redis.maxMemory
            ? [
                  { label: words.memory, value: redis.usedMemory, max: redis.maxMemory },
                  { label: words.used, text: `${fileSize(redis.usedMemory)} / ${fileSize(redis.maxMemory)}` }
              ]
            : [{ label: words.memory, text: `${fileSize(redis.usedMemory)}, ${texts.unlimited}` }];
        return [
            ...memory,
            { label: words.ping, text: `${Number(redis.ping).toFixed(2)} ms` },
            { label: words.policy, text: redis.policy || texts.info.unknown, tone: redis.policy === 'noeviction' ? 'good' : 'warning' },
            { label: words.keys, text: Number(redis.keys).toLocaleString('en-US') },
            { label: words.version, text: redis.version }
        ];
    }

    /** Plain facts about the instance */
    facts({ version, server, secretSet, admin, license }) {
        const { info } = texts;
        const running = server.running === null ? info.unknown : server.running ? info.running : info.down;
        return [
            ['EmailEngine', version],
            [info.server, running],
            [info.secret, secretSet ? info.set : info.unset],
            [info.twoFactor, admin.twoFactor ? info.on : info.off],
            [info.license, texts.license.status[license.status] || license.status]
        ].map(([label, text]) => ({ label, text }));
    }
}

module.exports = { Console };
