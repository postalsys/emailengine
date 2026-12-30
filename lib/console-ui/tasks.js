'use strict';

// The tasks of the console, one function each. They ask, show what will happen, call lib/console and
// report. All of them get the application.

const crypto = require('crypto');
const os = require('os');
const path = require('path');
const { cm, confirmBox, fileDialog, Form, inputBox, Memo, Dialog, Button, Label, messageBox } = require('textdesk');
const passwordForm = require('./password.form.json');
const secretForm = require('./secret.form.json');
const { BrowseWindow } = require('./browse-window');
const { DoctorWindow } = require('./doctor-window');
const { ExportWindow, saveExport } = require('./export-window');
const { ImportWindow } = require('./import-window');
const { AccessWindow } = require('./access-window');
const { AccountsWindow } = require('./accounts-window');
const { MemoryWindow } = require('./memory-window');
const { runSetup } = require('./setup-wizard');
const { confirmWith, requireSame, requireWord } = require('./dialogs');
const { dateTime } = require('./format');
const texts = require('./texts');

const MAX_FAILURES = 10;

async function password(app) {
    const { password: words } = texts;
    const form = requireWord(requireSame(new Form(passwordForm), 'password', 'repeat', words.differ), 'word', words.word);
    form.field('also').text = app.instance && app.instance.admin.passwordSet ? words.also : '';
    if ((await app.desktop.exec(form)) !== cm.ok) {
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
        await app.tools.endAdminSessions();
        await messageBox(app, words.done, { title: texts.done });
    }
}

/** The form for a new encryption secret, with buttons that make one and show both */
function secretDialog(app, counts, running) {
    const { secret: words } = texts;
    const form = requireWord(requireSame(new Form(secretForm), 'secret', 'repeat', words.differ), 'word', words.word);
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

const day = value => dateTime(value).slice(0, 10);

/** Whose license it is and what it allows, in words */
function licenseText({ status, details, subscription, error }) {
    const { license: words } = texts;
    if (status === 'none') {
        return words.none;
    }
    const { labels } = words;
    const { licensedTo, tier, trial, limits, created, expires } = details || {};
    const cap = limits && limits.accounts;
    const facts = [
        [labels.licensedTo, licensedTo],
        [labels.tier, trial ? words.trial : tier],
        [labels.accounts, details && (cap ? cap.toLocaleString('en-US') : words.noLimit)],
        [labels.created, day(created)],
        [labels.expires, details && (day(expires) || words.never)],
        [labels.due, subscription && day(subscription.until)]
    ].filter(([, value]) => value);
    return [words.status[status] || status, ...(error ? [error] : []), '', ...facts.map(([label, value]) => `${label}: ${value}`)].join('\n').trim();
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

const accounts = app => new AccountsWindow().show(app);
const access = async app => (await app.needSecret()) && (await new AccessWindow().show(app));
const memory = async app => (await app.needSecret()) && (await new MemoryWindow().show(app));
const setup = app => runSetup(app);
const doctor = async app => (await app.needSecret()) && (await new DoctorWindow().show(app));
const browse = app => new BrowseWindow().show(app);

/** Everything at once, or records chosen one by one */
async function exportData(app) {
    if (!(await app.needSecret())) {
        return;
    }
    const { export: words } = texts;
    const { tools, context } = app;
    const { everything, choose, cancel } = words.buttons;
    const answer = await messageBox(app, words.ask, {
        title: words.title,
        buttons: [
            [everything, 'everything'],
            [choose, 'choose'],
            [cancel, cm.cancel]
        ]
    });
    if (answer === 'everything') {
        await saveExport(app, { summary: words.all });
    } else if (answer === 'choose') {
        const list = await app.progress(words.reading, ({ onProgress, signal }) => tools.listExportable({ ...context, onProgress, signal }));
        if (list) {
            await new ExportWindow(list).show(app);
        }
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

module.exports = {
    setup,
    password,
    twoFactor,
    sessions,
    access,
    accounts,
    export: exportData,
    import: importData,
    license,
    secret,
    removeSecret,
    doctor,
    memory,
    browse
};
