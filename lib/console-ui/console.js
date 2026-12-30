'use strict';

const { Application, cm, Grid, inputBox, key, List, MenuBar, messageBox, progressBox, StatusLine, TextView, typedConfirm } = require('textdesk');
const { GROUPS, actionRows, actionContent, isAvailable, isFirst, labelOf } = require('./actions');
const { installation } = require('./command-line');
const { timeOfDay } = require('./format');
const { findProblems, overviewContent } = require('./overview');
const tasks = require('./tasks');
const texts = require('./texts');

const REFRESH_INTERVAL = 2000;
// ioredis waits for a lost server as long as it takes, so a read that is not answered is the sign
const ANSWER_TIMEOUT = 5000;
const PROGRAM_ERRORS = [TypeError, ReferenceError, RangeError, SyntaxError];
const LIST_WIDTH = 38;
const OVERVIEW = 'overview';

const isProgramError = err => PROGRAM_ERRORS.some(type => err instanceof type);

/**
 * The control panel. `tools` is lib/console, `context` what its getContext() returned, and
 * `connection` what describeConnection() says about its Redis. `start` is an action to begin with
 */
class Console extends Application {
    constructor({ tools, context, connection, start = null, installed = installation(), ...options }) {
        super({ title: texts.title, ...options });
        Object.assign(this, { tools, context, connection, installed });
        this.startWith = start;
        this.unlocked = false;
        this.instance = null;
        this.checked = null;
        this.lostSince = 0;
        this.lastAnswer = Date.now();
        this.reading = null;
        this.helpTopics = { index: texts.help() };
        this.status = new StatusLine();
        this.main = this.makeHome();
        this.menu = this.makeMenu();
        this.commands = {
            ...Object.fromEntries(Object.keys(texts.tasks).map(name => [name, () => this.start(name)])),
            action: name => this.start(name)
        };
        this.showInstance();
    }

    makeHome() {
        this.actions = new List({
            title: texts.actionsTitle,
            pane: 'cyan',
            command: 'action',
            items: actionRows(null),
            onSelect: () => this.showAction()
        });
        this.actions.value = OVERVIEW;
        this.page = new TextView();
        const { actions, page } = this;
        return new Grid({
            panels: { actions, page },
            layouts: [
                { minWidth: 70, columns: [LIST_WIDTH, '1fr'], rows: ['actions page'] },
                { heights: ['1fr', '1fr'], rows: ['actions', 'page'] }
            ]
        });
    }

    makeMenu() {
        const { menu: words, tasks: labels } = texts;
        const add = (menu, names) =>
            names.reduce(
                (list, name) => list.item(labels[name][0], name, '', { help: labels[name][1], enabled: () => isAvailable(name, this.instance) }),
                menu
            );
        return new MenuBar()
            .sub(words.console, menu => menu.item(words.exit, cm.quit, key.AltX))
            .sub(words.actions, menu => {
                add(menu, ['setup']);
                GROUPS.forEach(([, names]) => {
                    menu.line();
                    add(menu, names);
                });
            })
            .sub(words.view, menu => menu.item(words.zoom, cm.zoom, key.F5).item(words.next, cm.next, key.F6).line().item(words.theme, cm.theme))
            .sub(words.help, menu => menu.item(words.keys, cm.help, key.F1));
    }

    onStart() {
        this.actions.focus();
        const begin = () => this.attempt(() => this.begin());
        const { redis } = this.context;
        if (redis.status && redis.status !== 'ready') {
            // The console opens faster than the connection, and nothing is read before that
            redis.once('ready', begin);
        } else {
            begin();
        }
        // Not returned: the timer would wait for a read that is never answered, which is what to notice
        this.every(REFRESH_INTERVAL, () => {
            this.refresh().catch(err => this.onError(err));
        });
    }

    /** On a database without an EmailEngine the setup comes first, elsewhere what needs attention */
    async begin() {
        await this.refresh();
        const { instance, startWith } = this;
        if (!instance) {
            return;
        }
        if (!instance.found) {
            this.actions.value = 'setup';
        }
        this.startWith = null;
        if (startWith && isAvailable(startWith, instance)) {
            this.start(startWith);
        }
    }

    /** Runs an action, unless Redis is away or it could do nothing */
    start(name) {
        if (name === OVERVIEW) {
            this.goToProblem();
            return;
        }
        if (!isAvailable(name, this.instance)) {
            return;
        }
        // Also when a menu has started it, so that the page behind a dialog is about the same thing
        this.actions.value = name;
        this.showAction();
        this.attempt(async () => {
            await tasks[name](this);
            // An action may have changed what the home screen says
            await this.refresh();
        });
    }

    /** Moves to the action that helps with the first problem */
    goToProblem() {
        const [problem] = this.problems;
        if (problem) {
            this.actions.value = problem.action;
            this.showAction();
        }
    }

    /** What needs attention now */
    get problems() {
        return this.instance && this.instance.found ? findProblems(this.state) : [];
    }

    /** The state of the instance, with what the console itself has found out */
    get state() {
        return this.instance && { ...this.instance, checked: this.checked };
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
            if (isProgramError(err)) {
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

    /** Shows a new password or token once, with a button that copies it. Several have a button each */
    async showSecret(text, secret, title = texts.done) {
        const secrets = Array.isArray(secret) ? secret : [[texts.copy, secret]];
        for (;;) {
            const answer = await messageBox(this, text, {
                title,
                buttons: [...secrets.map(([label], i) => [label, `copy${i}`]), [texts.close, cm.close]]
            });
            const copied = secrets.find((entry, i) => answer === `copy${i}`);
            if (copied) {
                this.copy(copied[1]);
            }
            if (!copied || secrets.length === 1) {
                return;
            }
        }
    }

    /** Hides the stored secrets again. A window that has shown them does it when it is closed */
    hideSecrets() {
        this.unlocked = false;
        this.showBadges();
    }

    /** Shows the stored secrets in the window that is open after a word is typed, and hides them again without one */
    async toggleSecrets() {
        const { showSecrets: words } = texts;
        if (!this.unlocked && !(await this.needSecret())) {
            return;
        }
        this.unlocked = !this.unlocked && (await typedConfirm(this, words.confirm, { word: words.word, button: words.button, tone: 'problem' }));
        this.showBadges();
    }

    async accountExists(account) {
        const { keys } = await this.tools.listKeys({ ...this.context, group: 'accounts', filter: account, limit: 1000 });
        return keys.some(({ key: name }) => name.endsWith(`iad:${account}`));
    }

    /** Remembers what the last check has found, for the home screen */
    setChecked(report) {
        const { results } = report;
        this.checked = {
            found: results.filter(({ status }) => status === 'fix' || status === 'error').length,
            status: results.some(({ status }) => status === 'error') ? 'error' : 'ok'
        };
        this.showInstance();
    }

    // ---- the state of the instance

    async readInstance() {
        const { tools, context } = this;
        const [status, setup] = await Promise.all([tools.getStatus(context), this.readSetup()]);
        // Trying the secret derives a key, which is slow on purpose. Once is enough until one of the two changes
        const tried = JSON.stringify([context.secret || null, status.run]);
        if (this.triedSecret !== tried) {
            this.secretState = await tools.checkSecret(context);
            this.triedSecret = tried;
        }
        return { ...status, secret: this.secretState, serviceUrl: setup && setup.values.serviceUrl };
    }

    /** The address to sign in at, as long as the server has not been started */
    async readSetup() {
        const { instance } = this;
        return instance && !isFirst(instance) ? null : await this.tools.getSetup(this.context);
    }

    /**
     * Asks for the secret of the server when an action can not do without it and the console does not
     * have it. It is kept until the console is closed
     * @param {Object} [opts]
     * @param {boolean} [opts.write] - The action stores credentials, which the server has to be able to read
     * @returns {Promise<boolean>} false when the action can not go on
     */
    async needSecret({ write } = {}) {
        const { needSecret: words } = texts;
        const { context, tools } = this;
        // Tried again, whatever the home screen knows: it may have been changed from elsewhere
        this.triedSecret = null;
        await this.refresh();
        if (write && this.instance && this.instance.secret === 'extra') {
            await messageBox(this, words.extra, { title: texts.error, tone: 'problem' });
            return false;
        }
        while (this.instance && ['missing', 'wrong'].includes(this.instance.secret)) {
            const secret = await inputBox(this, words.label, { password: true, required: true, label: words.label, title: words.title });
            if (secret === null) {
                return false;
            }
            if ((await tools.checkSecret({ redis: context.redis, secret })) === 'opens') {
                context.secret = secret;
                await this.refresh();
                return true;
            }
            await messageBox(this, words.wrong, { title: texts.error, tone: 'problem' });
        }
        return true;
    }

    /** Reads the state, one read at a time. One that is not answered in time means that Redis is away */
    refresh() {
        if (this.reading) {
            this.noticeSilence();
            return this.reading;
        }
        const { redis } = this.context;
        if (redis.status && redis.status !== 'ready') {
            // A command would only wait in the queue of the client
            this.noticeSilence(0);
            return Promise.resolve();
        }
        this.reading = this.readInstance()
            .then(instance => {
                this.instance = instance;
                this.lastAnswer = Date.now();
                this.lostSince = 0;
                this.showInstance();
            })
            .catch(err => {
                if (isProgramError(err)) {
                    throw err;
                }
                this.noticeSilence(0);
            })
            .finally(() => {
                this.reading = null;
            });
        return this.reading;
    }

    noticeSilence(patience = ANSWER_TIMEOUT) {
        if (Date.now() - this.lastAnswer >= patience) {
            this.lostSince = this.lostSince || this.lastAnswer;
            this.instance = null;
            this.showInstance();
        }
    }

    showInstance() {
        const { value } = this.actions;
        this.actions.items = actionRows(this.state, this.problems.length);
        if (value) {
            this.actions.value = value;
        }
        if (this.actions.value !== value) {
            // The setup leaves the list when the server has started
            this.actions.value = OVERVIEW;
        }
        this.showBadges();
        this.showAction();
    }

    /** The page about the highlighted row */
    pageContent(value) {
        const { instance, state } = this;
        if (!instance) {
            return [];
        }
        if (value === OVERVIEW || value === 'setup') {
            return overviewContent(state, this.connection, {
                hasSecret: !!this.context.secret,
                installation: this.installed,
                serviceUrl: instance.serviceUrl
            });
        }
        return actionContent(value, state, { checks: this.tools.listChecks().length, installation: this.installed });
    }

    showAction() {
        const { value } = this.actions;
        if (!value) {
            return;
        }
        const { instance, lostSince: lost } = this;
        const content = lost ? texts.lost.content(timeOfDay(lost)) : this.pageContent(value);
        // Assigning scrolls to the top, so only what has changed is
        if (JSON.stringify(content) !== this.shownContent) {
            this.shownContent = JSON.stringify(content);
            this.page.content = content.length ? content : [texts.reading];
        }
        this.page.title = lost ? texts.lost.title : value === OVERVIEW ? texts.overview.label : labelOf(value, instance);
        this.showKeys(this.enterDoes(value));
    }

    /** What Enter does with the highlighted row, null when it does nothing */
    enterDoes(value) {
        if (value === OVERVIEW) {
            return this.problems.length ? texts.overview.go : null;
        }
        return isAvailable(value, this.instance) ? texts.actions[value].go : null;
    }

    /** The keys of the home screen, with what Enter does with the highlighted action */
    showKeys(go) {
        const { status: words } = texts;
        const keys = new StatusLine().item(words.help, cm.help);
        if (go) {
            keys.item(`~Enter~ ${go}`, 'action', undefined, this.actions.value);
        }
        keys.item(words.menu, cm.menu).item(words.exit, cm.quit);
        this.status.items.splice(0, Infinity, ...keys.items);
        this.invalidate();
    }

    showBadges() {
        const { overview: words, setup, lost, secretsShown } = texts;
        const { instance, connection } = this;
        const state = this.lostSince
            ? { text: lost.badge(Math.round((Date.now() - this.lostSince) / 1000)), tone: 'problem' }
            : instance && !instance.found
              ? { text: setup.badge, tone: 'warning' }
              : instance && instance.neverStarted
                ? { text: `\u25a0 ${setup.badgeReady}`, tone: 'warning' }
                : instance && instance.running !== null
                  ? instance.running
                      ? { text: `\u25cf ${words.running}`, tone: 'good' }
                      : { text: `\u25a0 ${words.stopped}`, tone: 'warning' }
                  : null;
        this.menu.badges = [
            ...(this.unlocked ? [{ text: secretsShown, tone: 'problem' }] : []),
            { text: connection.address, ...(connection.remote ? { tone: 'accent' } : {}) },
            ...(state ? [state] : [])
        ];
    }
}

module.exports = { Console };
