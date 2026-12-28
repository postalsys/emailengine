'use strict';

// The tasks of the console, one function each. They ask, show what will happen, call lib/console and
// report. All of them get the application.

const crypto = require('crypto');
const fs = require('fs/promises');
const os = require('os');
const path = require('path');
const { cm, confirmBox, fileDialog, Form, inputBox, Memo, Dialog, Button, Label, messageBox, TextView, typedConfirm, Window } = require('textdesk');
const passwordForm = require('./password.form.json');
const secretForm = require('./secret.form.json');
const exportForm = require('./export.form.json');
const { BrowseWindow } = require('./browse-window');
const { DoctorWindow } = require('./doctor-window');
const { ImportWindow } = require('./import-window');
const { PausedWindow } = require('./paused-window');
const { TokensWindow } = require('./tokens-window');
const { dateTime } = require('./format');
const texts = require('./texts');

const MAX_FAILURES = 10;

const confirmWith = (app, text, words) => typedConfirm(app, text, { word: words.word, button: words.button, tone: 'problem' });

/** Makes a form refuse to close while two fields differ */
function requireSame(form, first, second, message) {
    form.field(second).validate = () => (form.values[first] === form.values[second] ? null : message);
    return form;
}

async function password(app) {
    const { password: words } = texts;
    const form = requireSame(new Form(passwordForm), 'password', 'repeat', words.differ);
    if ((await app.desktop.exec(form)) !== cm.ok || !(await confirmWith(app, words.confirm, words))) {
        return;
    }
    const chosen = form.values.password;
    const result = await app.tools.resetAdminPassword(chosen ? { password: chosen } : {});
    if (chosen) {
        await messageBox(app, words.changed, { title: texts.done });
    } else {
        await app.showSecret(words.result(result.password), result.password);
    }
}

async function twoFactor(app) {
    const { twoFactor: words } = texts;
    const { twoFactor: enabled } = await app.tools.getAdminStatus();
    if (!enabled) {
        await messageBox(app, words.off);
        return;
    }
    if (await confirmWith(app, words.confirm, words)) {
        await app.tools.disableTwoFactor();
        await messageBox(app, words.done, { title: texts.done });
    }
}

async function sessions(app) {
    const { sessions: words } = texts;
    if (await confirmBox(app, words.confirm)) {
        const { ended } = await app.tools.endAdminSessions();
        await messageBox(app, ended ? words.done : words.none, { title: texts.done });
    }
}

/** The form for a new encryption secret, with buttons that make one and show both */
function secretDialog(app, counts, running) {
    const { secret: words } = texts;
    const form = requireSame(new Form(secretForm), 'secret', 'repeat', words.differ);
    const [current, next, repeat] = ['current', 'secret', 'repeat'].map(name => form.field(name));
    form.values = { current: app.context.secret || '' };
    next.validate = () => (next.value.length < 8 ? Object.getPrototypeOf(next).validate.call(next) : next.value === current.value ? words.same : null);
    form.field('kinds').items = Object.values(counts.kinds).map(({ label, records }) => ({ text: label, note: records.toLocaleString('en-US') }));
    // The home screen has told the steps. Next to a warning they would take its weight away
    form.field('notes').text = running ? words.running : words.steps;
    form.field('notes').tone = running ? 'problem' : null;
    form.field('visible').onChange = visible => {
        [current, next, repeat].forEach(field => {
            field.password = !visible;
        });
        form.invalidate();
    };
    form.onDialogCommand = command => {
        if (command === 'generate') {
            const made = crypto.randomBytes(24).toString('base64url');
            next.value = made;
            repeat.value = made;
            form.generated = made;
            return true;
        }
        return false;
    };
    return form;
}

const failureList = failures =>
    failures
        .slice(0, MAX_FAILURES)
        .map(({ kind, id, field, reason }) => `${kind} ${id}${field ? ` ${field}` : ''}: ${reason}`)
        .join('\n');

/** Has a generated secret saved before it is used: from the first record on, nothing else opens the database */
async function savedByOperator(app, generated) {
    const { secret: words } = texts;
    for (;;) {
        const answer = await messageBox(app, words.save(generated), {
            title: words.saveTitle,
            tone: 'problem',
            buttons: [
                [texts.copy, 'copy'],
                [words.saved, cm.ok],
                [texts.cancel, cm.cancel]
            ]
        });
        if (answer !== 'copy') {
            return answer === cm.ok;
        }
        app.copy(generated);
    }
}

/** Tries a secret on everything that is stored, and says what it does not open. With `next`, values under that one are fine too */
async function opensEverything(app, current, next) {
    const { secret: words } = texts;
    const check = await app.progress(words.checking, ({ onProgress, signal }) =>
        app.tools.verifySecret({ redis: app.context.redis, secret: current || undefined, next, onProgress, signal })
    );
    if (check && !check.ok) {
        await messageBox(app, `${words.wrong(check.failureCount)}\n\n${failureList(check.failures)}`, { title: texts.error, tone: 'problem' });
    }
    return !!check && check.ok;
}

/** Stores the credentials readable, so that EmailEngine can run without a secret */
async function removeSecret(app) {
    const { removeSecret: words } = texts;
    const { tools, context } = app;
    const { redis } = context;
    if (!(await app.needSecret())) {
        return;
    }
    const [counts, running] = await Promise.all([tools.countSecrets({ redis }), tools.isServerRunning({ redis })]);
    const encrypted = counts.values - counts.formats.cleartext;
    if (!encrypted) {
        await messageBox(app, words.nothing);
        return;
    }
    const current = context.secret;
    if (!(await opensEverything(app, current)) || !(await confirmWith(app, `${words.confirm(encrypted)}${running ? ` ${words.running}` : ''}`, words))) {
        return;
    }
    let result;
    try {
        result = await app.progress(words.progress, ({ onProgress }) => tools.reencryptAll({ redis, decryptSecrets: [current], onProgress }), {
            cancel: false
        });
    } catch (err) {
        await messageBox(app, words.stopped(err.message), { title: texts.error, tone: 'problem' });
        return;
    }
    context.secret = undefined;
    const failed = result.failureCount ? `\n\n${texts.secret.failed(result.failureCount)}\n${failureList(result.failures)}` : '';
    await messageBox(app, `${words.done(result.updated)}${failed}`, { title: texts.done });
}

async function secret(app) {
    const { secret: words } = texts;
    const { tools, context } = app;
    const { redis } = context;
    const [counts, running] = await Promise.all([tools.countSecrets({ redis }), tools.isServerRunning({ redis })]);
    const form = secretDialog(app, counts, running);
    if ((await app.desktop.exec(form)) !== cm.ok) {
        return;
    }
    const { current, secret: next } = form.values;
    if (!(await opensEverything(app, current, next))) {
        return;
    }
    if (next === form.generated && !(await savedByOperator(app, next))) {
        return;
    }
    if (!(await confirmWith(app, `${words.confirm(counts.records)}${running ? ` ${words.running}` : ''}`, words))) {
        return;
    }
    // Stopping halfway would leave two secrets in use, so there is no way to cancel from here on
    let result;
    try {
        result = await app.progress(
            words.progress,
            ({ onProgress }) => tools.reencryptAll({ redis, decryptSecrets: current ? [current] : [], encryptSecret: next, onProgress }),
            { cancel: false }
        );
    } catch (err) {
        await app.showSecret(`${words.stopped(err.message)}\n\n${next}`, next, texts.error);
        return;
    }
    context.secret = next;
    const failed = result.failureCount ? `\n\n${words.failed(result.failureCount)}\n${failureList(result.failures)}` : '';
    await app.showSecret(`${words.done(result.updated)}\n\n${next}${failed}`, next);
}

const tokens = app => new TokensWindow().show(app);

function licenseText({ status, details, subscription, error }) {
    const { license: words } = texts;
    if (status === 'none') {
        return words.none;
    }
    const facts = Object.entries({ ...details, ...(subscription || {}) }).filter(
        ([, value]) => value !== null && value !== undefined && typeof value !== 'object'
    );
    return [words.status[status] || status, error || '', '', ...facts.map(([name, value]) => `${name}: ${value}`)].join('\n').trim();
}

/** Asks for the license key, which has several lines */
async function askLicense(app) {
    const { license: words } = texts;
    const dialog = new Dialog({ title: words.title, width: 72, height: 19 });
    const memo = new Memo({ required: true, label: words.title });
    dialog.add(new Label(words.paste, memo), 3, 2);
    dialog.add(memo, 3, 3, 66, 11);
    dialog.addButtons(15, [new Button('O~K~', cm.ok), new Button('Cancel', cm.cancel)]);
    dialog.startAt(memo);
    return (await app.desktop.exec(dialog)) === cm.ok ? memo.value.trim() : null;
}

async function license(app) {
    const { license: words } = texts;
    const { tools, context } = app;
    const info = await tools.getLicense({ redis: context.redis });
    const buttons = [[texts.close, cm.close], [words.add, 'add'], ...(info.status === 'none' ? [] : [[words.remove, 'remove']])];
    const answer = await messageBox(app, licenseText(info), { title: words.title, buttons });
    if (answer === 'add') {
        const text = await askLicense(app);
        if (text) {
            await tools.importLicense({ license: text });
            await messageBox(app, words.imported, { title: texts.done });
        }
    } else if (answer === 'remove' && (await confirmBox(app, words.confirmRemove))) {
        await tools.removeLicense();
    }
}

const paused = app => new PausedWindow().show(app);
const doctor = async app => (await app.needSecret()) && (await new DoctorWindow().show(app));
const browse = app => new BrowseWindow().show(app);

const expandHome = file => path.resolve(file.startsWith('~/') ? path.join(os.homedir(), file.slice(2)) : file);

/** The export form, with the fields that depend on others switched on and off */
function exportDialog(tools) {
    const { export: words } = texts;
    const kinds = tools.listExportKinds();
    const included = kinds.filter(({ byDefault }) => byDefault).map(({ id }) => id);
    const design = structuredClone(exportForm);
    const include = design.controls.find(({ name }) => name === 'include');
    include.options = kinds.map(({ id, label }) => ({ label, value: id }));
    include.value = included;
    const form = requireSame(new Form(design), 'passphrase', 'repeat', words.differ);
    const [which, list, format, passphrase, repeat] = ['which', 'accounts', 'format', 'passphrase', 'repeat'].map(name => form.field(name));
    const adjust = () => {
        list.disabled = which.value !== 'some';
        passphrase.disabled = repeat.disabled = format.value === 'plain';
    };
    which.onChange = format.onChange = adjust;
    adjust();
    list.validate = () => (which.value === 'some' && !list.value.trim() ? words.noAccounts : null);
    passphrase.validate = () => (format.value === 'encrypted' && !passphrase.value ? words.needed : null);
    form.values = { file: `~/emailengine-${dateTime(Date.now()).slice(0, 10)}.eedata` };
    return form;
}

async function exportData(app) {
    if (!(await app.needSecret())) {
        return;
    }
    const { export: words } = texts;
    const { tools, context } = app;
    const form = exportDialog(tools);
    if ((await app.desktop.exec(form)) !== cm.ok) {
        return;
    }
    const { include, which, accounts: ids, format, passphrase, file: name } = form.values;
    const plain = format === 'plain';
    const file = expandHome(name.trim());
    if (plain && !(await confirmWith(app, words.plain, words))) {
        return;
    }
    const exists = await fs.stat(file).catch(() => null);
    if (exists && !(await confirmBox(app, words.exists(file)))) {
        return;
    }
    const chosen =
        which === 'some'
            ? ids
                  .split(',')
                  .map(id => id.trim())
                  .filter(Boolean)
            : undefined;
    const result = await app.progress(words.progress, ({ onProgress, signal }) =>
        tools.writeExportFile({
            ...context,
            file,
            plain,
            include,
            accounts: chosen,
            passphrase: plain ? undefined : passphrase,
            force: Boolean(exists),
            onProgress,
            signal
        })
    );
    if (result) {
        const labels = Object.fromEntries(tools.listExportKinds().map(({ id, label }) => [id, label]));
        const counts = Object.entries(result.counts).map(([kind, count]) => `${labels[kind] || kind}: ${count.toLocaleString('en-US')}`);
        const failed = result.failures.length ? `\n\n${words.failed(result.failures.length)}` : '';
        await messageBox(app, words.done(file, counts.join('\n')) + failed, { title: texts.done });
    }
}

/** Reads an export file, and asks for its passphrase as long as the user wants to try */
async function readPlan(app, file) {
    const { import: words } = texts;
    let passphrase;
    for (;;) {
        try {
            const attempt = passphrase;
            return await app.progress(words.reading, ({ onProgress, signal }) =>
                app.tools.planImport({ ...app.context, file, passphrase: attempt, onProgress, signal })
            );
        } catch (err) {
            if (err.code !== 'PassphraseRequired' && err.code !== 'PassphraseWrong') {
                throw err;
            }
            if (err.code === 'PassphraseWrong') {
                await messageBox(app, words.wrong, { title: texts.error });
            }
        }
        passphrase = await inputBox(app, words.passphrase, { password: true, required: true, label: words.passphrase, title: path.basename(file) });
        if (passphrase === null) {
            return null;
        }
    }
}

async function importData(app) {
    if (!(await app.needSecret({ write: true }))) {
        return;
    }
    const { import: words } = texts;
    const file = await fileDialog(app, { title: words.open, folder: os.homedir(), pattern: '*.eedata;*.json' });
    const plan = file && (await readPlan(app, file));
    if (plan) {
        await new ImportWindow(file, plan).show(app);
    }
}

async function bounce(app) {
    const { bounce: words } = texts;
    const file = await fileDialog(app, { title: words.open, folder: os.homedir(), pattern: '*.eml' });
    if (!file) {
        return;
    }
    const result = await app.progress(words.title, () => app.tools.checkBounce({ file }), { cancel: false });
    const window = new Window({ title: `${words.title}: ${path.basename(file)}`, width: 90, height: 26 });
    window.setContent(new TextView({ text: result && Object.keys(result).length ? JSON.stringify(result, null, 2) : words.none }));
    window.onKey = event => (event.key === 'Esc' ? (window.close(), true) : Window.prototype.onKey.call(window, event));
    app.desktop.open(window);
}

module.exports = {
    password,
    twoFactor,
    sessions,
    secret,
    removeSecret,
    tokens,
    license,
    paused,
    doctor,
    browse,
    bounce,
    export: exportData,
    import: importData
};
