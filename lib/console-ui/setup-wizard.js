'use strict';

// The setup of a new server: one dialog for each step, which remember what was entered in `answers`.
// Nothing is written before the last one, so that Cancel leaves the database as it was.

const { Button, CheckBox, cm, ComboBox, confirmBox, Dialog, Input, Label, List, Memo, messageBox, RadioGroup, StaticText } = require('textdesk');
const texts = require('./texts');

const { setup: words } = texts;

const WIDE = { width: 92, height: 24, left: 34, inner: 54, top: 2 };
const NARROW = { width: 76, height: 22, left: 3, inner: 69, top: 3 };
// A name in front of a field
const LABEL_WIDTH = 12;
const ALL_EVENTS = ['*'];
const NEW_MESSAGES = ['messageNew'];
const SETTING_KEYS = ['serviceUrl', 'locale', 'timezone', 'webhooks', 'webhookEvents'];
const LAST = words.steps.length - 1;
const LIST_HEIGHT = words.steps.length + 2;

/** Puts text and fields on the page of a step, from top to bottom */
class Page {
    constructor(dialog, { left, inner, top }) {
        Object.assign(this, { dialog, left, inner, top, y: top });
    }

    /** A paragraph, and an empty line after it */
    text(text, { tone, rows = Math.ceil(text.length / (this.inner - 6)) } = {}) {
        this.dialog.add(new StaticText(text, tone ? { tone } : {}), this.left, this.y, this.inner, rows);
        this.y += rows + 1;
        return this;
    }

    /** A field with its name in front */
    field(label, control, { width = this.inner - LABEL_WIDTH, height = 1, gap = 1 } = {}) {
        this.dialog.add(new Label(label, control), this.left, this.y);
        this.dialog.add(control, this.left + LABEL_WIDTH, this.y, width, height);
        this.y += height + gap;
        return control;
    }

    /** A field over the whole width */
    wide(control, { width = this.inner, height = 1, gap = 1 } = {}) {
        this.dialog.add(control, this.left, this.y, width, height);
        this.y += height + gap;
        return control;
    }

    /** A line that belongs to the field above it */
    hint(text) {
        this.y -= 1;
        this.dialog.add(new StaticText(text), this.left + LABEL_WIDTH, this.y, this.inner - LABEL_WIDTH, 1);
        this.y += 2;
        return this;
    }
}

const isFixed = (setup, ...keys) => keys.some(key => setup.fixed.includes(key));

// Every step puts its fields on the page and returns { focus, check, read }: where the focus starts,
// what is wrong (a text or null, also asynchronous), and what to remember. `skip` is a question to
// answer before it is left out

function passwordStep(page, { answers, setup }) {
    const own = words.password;
    page.text(own.text);
    if (isFixed(setup, 'password')) {
        page.text(words.fixedPassword);
        return { focus: null, check: () => null, read: () => ({}), noSkip: true };
    }
    if (setup.passwordSet) {
        page.text(own.isSet);
    }
    const typed = typeof answers.password === 'string' ? answers.password : '';
    const password = page.field(own.field, new Input({ password: true, value: typed }));
    const repeat = page.field(own.repeat, new Input({ password: true, value: typed }));
    let random = answers.password === true;
    const button = new Button(own.generate, 'generate');
    const note = new StaticText(random ? own.generated : '');
    button.onPress = () => {
        random = true;
        password.value = repeat.value = '';
        note.text = own.generated;
        // Enter goes on from here, instead of making another one
        page.next.focus();
        page.dialog.invalidate();
    };
    page.wide(button, { width: button.width, height: button.height, gap: 0 });
    page.wide(note);
    page.text(own.more);
    const problem = () => {
        if (password.value !== repeat.value) {
            return texts.password.differ;
        }
        if (!password.value) {
            return random || setup.passwordSet ? null : own.empty;
        }
        return password.value.length < 8 ? own.short : null;
    };
    return { focus: password, check: problem, read: () => ({ password: password.value || random || undefined }), skip: setup.passwordSet ? null : own.skip };
}

function addressStep(page, { answers, setup, app }) {
    const own = words.address;
    const { locales } = require('../translations');
    const { listTimezones, IANA_NAMES } = require('../timezones');
    const zones = listTimezones().map(({ value }) => value);
    const local = Intl.DateTimeFormat().resolvedOptions().timeZone;
    page.text(own.text);
    const address = page.field(own.field, new Input({ value: answers.serviceUrl || '', placeholder: 'https://', disabled: isFixed(setup, 'serviceUrl') }));
    page.hint(isFixed(setup, 'serviceUrl') ? words.fixed : own.hint);
    const language = page.field(
        own.language,
        new ComboBox({
            options: locales.map(({ name, locale }) => ({ label: name, value: locale })),
            value: answers.locale || 'en',
            disabled: isFixed(setup, 'locale')
        }),
        { width: 28 }
    );
    const wanted = answers.timezone || IANA_NAMES.get(local) || local;
    const zone = page.field(
        own.zone,
        new ComboBox({
            options: [...new Set([wanted, ...zones])].filter(Boolean).sort(),
            value: wanted,
            disabled: isFixed(setup, 'timezone')
        }),
        { width: 34 }
    );
    page.text(own.more);
    const read = () => ({ serviceUrl: address.value.trim(), locale: language.value, timezone: zone.value });
    return { focus: [address, language, zone].find(({ disabled }) => !disabled), check: () => settingProblem(app, read()), read };
}

function licenseStep(page, { answers, setup, app }) {
    const own = words.license;
    if (isFixed(setup, 'license')) {
        page.text(own.text);
        page.text(words.fixedLicense);
        return { focus: null, check: () => null, read: () => ({}), noSkip: true };
    }
    const registered = setup.license.status === 'active' && setup.license.details;
    page.text(own.text);
    if (registered) {
        page.text(own.isSet(registered.licensedTo || registered.key || ''));
    }
    const { key, trial, later } = own.options;
    const choice = page.wide(
        new RadioGroup({
            options: [
                { label: key, value: 'key' },
                { label: trial, value: 'trial' },
                { label: later, value: 'later' }
            ],
            value: answers.licenseFrom || (registered ? 'later' : 'key')
        }),
        { width: 42, height: 3 }
    );
    const memo = page.wide(new Memo({ value: answers.license || '' }), { height: page.top === WIDE.top ? 5 : 3 });
    page.text(own.trial);
    let details = answers.licenseDetails;
    choice.onChange = value => {
        memo.disabled = value !== 'key';
    };
    memo.disabled = choice.value !== 'key';
    const check = async () => {
        if (choice.value !== 'key') {
            return null;
        }
        if (!memo.value.trim()) {
            return own.empty;
        }
        try {
            details = await app.tools.readLicense(memo.value.trim());
            return null;
        } catch (err) {
            return err.message;
        }
    };
    const read = () => ({ licenseFrom: choice.value, license: memo.value.trim(), licenseDetails: choice.value === 'key' ? details : null });
    // "Later" is the way to leave this out
    return { focus: choice, check, read, noSkip: true };
}

function webhookStep(page, { answers, setup, app }) {
    const own = words.webhooks;
    const fixed = isFixed(setup, 'webhooks');
    page.text(own.text);
    const address = page.field(own.field, new Input({ value: answers.webhooks || '', placeholder: 'https://', disabled: fixed }));
    if (fixed) {
        page.hint(words.fixed);
    }
    const events = page.field(
        own.send,
        new RadioGroup({
            options: [
                { label: own.all, value: 'all' },
                { label: own.messages, value: 'new' }
            ],
            value: answers.webhookEvents && !answers.webhookEvents.includes('*') ? 'new' : 'all',
            disabled: isFixed(setup, 'webhookEvents')
        }),
        { width: 26, height: 2 }
    );
    page.text(own.more);
    const read = () => {
        const webhooks = address.value.trim();
        return { webhooks, webhookEvents: webhooks ? (events.value === 'all' ? ALL_EVENTS : NEW_MESSAGES) : undefined };
    };
    return { focus: fixed ? null : address, check: () => settingProblem(app, read()), read };
}

function tokenStep(page, { answers }) {
    const own = words.token;
    page.text(own.text);
    const create = page.wide(new CheckBox({ label: own.field, value: !!answers.token }), { width: 40 });
    page.text(own.more);
    return { focus: create, check: () => null, read: () => ({ token: create.value }) };
}

function reviewPassword({ password }, setup) {
    const own = words.review.password;
    if (isFixed(setup, 'password')) {
        return words.review.fixed;
    }
    return password === true ? own.random : password ? own.given : setup.passwordSet ? own.kept : own.none;
}

function reviewLicense({ licenseFrom, licenseDetails }, setup) {
    const own = words.review.license;
    if (isFixed(setup, 'license')) {
        return words.review.fixed;
    }
    if (licenseFrom === 'trial') {
        return own.trial;
    }
    return licenseDetails ? licenseDetails.licensedTo || licenseDetails.key : setup.license.status === 'active' ? own.kept : own.none;
}

/** What the last page says about each answer */
function reviewRows({ answers, setup }) {
    const own = words.review;
    const { locales } = require('../translations');
    const language = locales.find(({ locale }) => locale === answers.locale);
    const password = reviewPassword(answers, setup);
    const license = reviewLicense(answers, setup);
    const events = answers.webhookEvents && answers.webhookEvents.includes('*') ? own.allEvents : own.newMessages;
    return {
        password,
        serviceUrl: originOf(answers.serviceUrl) || own.none,
        locale: [language && language.name, answers.timezone].filter(Boolean).join(', ') || own.none,
        license,
        webhooks: answers.webhooks ? `${hostOf(answers.webhooks)}, ${events}` : own.none,
        token: answers.token ? own.token.yes : own.token.no
    };
}

const urlPart = part => address => {
    try {
        return new URL(address)[part];
    } catch (err) {
        return address;
    }
};
const hostOf = urlPart('host');
const originOf = urlPart('origin');

function reviewStep(page, state) {
    const own = words.review;
    const { app, answers, setup } = state;
    const { memory } = app.instance || {};
    page.text(own.text(app.connection.address));
    const row = (label, value, tone) => {
        page.dialog.add(new StaticText(label), page.left, page.y, 16, 1);
        page.dialog.add(new StaticText(value, tone ? { tone } : {}), page.left + 18, page.y, page.inner - 18, 1);
        page.y++;
    };
    const open = !answers.password && !setup.passwordSet && !isFixed(setup, 'password');
    Object.entries(reviewRows(state)).forEach(([key, value]) => row(own.labels[key], value, key === 'password' && open ? 'problem' : undefined));
    page.y++;
    row(own.labels.redis, own.redis[!memory ? 'unknown' : memory.evicts ? 'evicts' : 'ok'], memory && memory.evicts ? 'problem' : undefined);
    page.y++;
    if (!app.context.secret) {
        page.text(own.noSecret, { tone: 'problem' });
    }
    return { focus: null, check: () => null, read: () => ({}) };
}

const STEPS = [passwordStep, addressStep, licenseStep, webhookStep, tokenStep, reviewStep];

/** What is wrong with a value by the rules of the settings API, or null */
function settingProblem(app, values) {
    try {
        app.tools.checkSettings(values);
        return null;
    } catch (err) {
        if (err.code !== 'InvalidSetting') {
            throw err;
        }
        return err.message;
    }
}

/** The steps at the left with what became of them, or a single line where there is no room */
function addProgress(dialog, wide, step, notes) {
    if (!wide) {
        dialog.add(new StaticText(words.stepOf(step + 1, STEPS.length, words.steps[step])), NARROW.left, 1, NARROW.inner, 1);
        return;
    }
    const list = new List({ items: words.steps.map((name, i) => ({ text: `${i + 1} ${name}`, value: i, ...(notes[i] ? { note: notes[i] } : {}) })) });
    list.value = step;
    // To look at. Back and Next move, so that every step is checked when it is left
    list.disabled = true;
    dialog.add(list, 2, 2, 30, LIST_HEIGHT);
    dialog.add(new StaticText(words.untilLast), 3, LIST_HEIGHT + 4, 28, 2);
}

/**
 * Shows one step
 * @returns {Promise<string>} 'back', 'next', 'skip' or 'cancel'
 */
async function showStep(state, step) {
    const { app, notes } = state;
    const wide = app.cols >= WIDE.width + 2 && app.rows >= WIDE.height + 2;
    const size = wide ? WIDE : NARROW;
    const dialog = new Dialog({ title: words.title, width: size.width, height: size.height });
    addProgress(dialog, wide, step, notes);
    const page = new Page(dialog, size);
    const { focus, check, read, skip, noSkip } = STEPS[step](page, state);

    const { buttons } = words;
    const last = step === LAST;
    const leave = answer => () => app.attempt(() => answer());
    const button = (label, onPress, options) => Object.assign(new Button(label, 'step', options), { onPress });
    const next = button(
        last ? buttons.write : buttons.next,
        leave(async () => {
            const problem = await check();
            if (problem) {
                await messageBox(app, problem, { title: texts.error, tone: 'problem' });
                return;
            }
            Object.assign(state.answers, read());
            dialog.close('next');
        }),
        { default: true }
    );
    dialog.addButtons(size.height - 4, [
        ...(step
            ? [
                  button(
                      buttons.back,
                      leave(() => dialog.close('back'))
                  )
              ]
            : []),
        next,
        ...(last || noSkip
            ? []
            : [
                  button(
                      skip ? buttons.skipAsk : buttons.skip,
                      leave(async () => (!skip || (await confirmBox(app, skip))) && dialog.close('skip'))
                  )
              ]),
        new Button(texts.cancel, cm.cancel)
    ]);
    page.next = next;
    dialog.startAt(focus || next);
    return await app.desktop.exec(dialog);
}

const ANSWERS = [['password'], ['serviceUrl', 'locale', 'timezone'], ['license', 'licenseFrom', 'licenseDetails'], ['webhooks', 'webhookEvents'], ['token']];

/** Goes through the steps. Resolves with false when the user leaves before the last one */
async function askAll(state) {
    let step = 0;
    while (step <= LAST) {
        const answer = await showStep(state, step);
        if (answer === 'back') {
            step--;
        } else if (answer === 'next' || answer === 'skip') {
            state.notes[step] = answer === 'next' ? words.done : words.skipped;
            if (answer === 'skip') {
                ANSWERS[step].forEach(key => delete state.answers[key]);
            }
            step++;
        } else if (await confirmBox(state.app, words.leave, { default: 'yes' })) {
            return false;
        }
    }
    return true;
}

/** What is new and can not be read again, each with a button that copies it */
async function showWritten(app, { password, token, error }) {
    const secrets = [
        ...(password ? [[words.copyPassword, password, words.writtenPassword(password)]] : []),
        ...(token ? [[words.copyToken, token, words.writtenToken(token)]] : [])
    ];
    if (!secrets.length) {
        await messageBox(app, words.written, { title: texts.done });
        return;
    }
    await app.showSecret(
        [error ? words.failed(error) : words.written, ...secrets.map(([, , text]) => text), words.writtenOnce].join('\n\n'),
        secrets.map(([label, value]) => [label, value])
    );
}

/** Writes the answers. A random password that was stored before an error is not lost: nobody could sign in */
async function writeAnswers(tools, { redis }, settings, { password, license, licenseFrom, token }) {
    const chosen = { license: licenseFrom === 'key' ? license : undefined, trial: licenseFrom === 'trial' };
    try {
        return await tools.applySetup({ redis, settings, password, token, ...chosen });
    } catch (err) {
        if (err.password) {
            return { password: err.password, error: err.message };
        }
        throw err;
    }
}

/**
 * Asks everything and writes it
 * @param {Object} app
 * @returns {Promise<void>}
 */
async function runSetup(app) {
    const { tools, context } = app;
    const setup = await tools.getSetup(context);
    const { serviceUrl, locale, timezone, webhooks, webhookEvents } = setup.values;
    const state = { app, setup, notes: [], answers: { serviceUrl, locale, timezone, webhooks, webhookEvents } };
    if (!(await askAll(state))) {
        return;
    }
    const { password, license, licenseFrom, token, ...answers } = state.answers;
    // null removes what an earlier pass has stored
    const settings = Object.fromEntries(SETTING_KEYS.filter(key => !isFixed(setup, key)).map(key => [key, answers[key] || null]));
    const result = await app.progress(words.progress, () => writeAnswers(tools, context, settings, { password, license, licenseFrom, token }), {
        cancel: false
    });
    app.actions.value = 'overview';
    await app.refresh();
    await showWritten(app, result);
}

module.exports = { runSetup };
