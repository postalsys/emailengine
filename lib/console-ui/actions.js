'use strict';

// What the home screen says about each action before it is started: whether EmailEngine may keep
// running, what it does, and the same as a command. The texts are in texts.js, and here is which of them
// apply to the state of the instance.

const { optionNote } = require('./command-line');
const texts = require('./texts');

const { actions: words } = texts;

const heading = text => ({ text, heading: true });
const paragraph = (text, tone = 'strong') => ({ text, indent: 2, tone });
const list = items => items.map(text => paragraph(`- ${text}`));
const section = (title, ...lines) => [{ text: '' }, heading(title), ...lines.flat()];

/**
 * Whether EmailEngine has to be stopped. The first thing to know about an action, so it is the first line
 * @param {Object} status
 * @param {[string, string]} running - Text and tone while it runs
 * @param {[string, string]} stopped
 */
const server = (status, running, stopped) => {
    const [text, tone] = status.running === null ? [words.serverUnknown] : status.running ? running : stopped;
    return [{ text, tone: tone || 'strong' }, { text: '' }];
};
const anytime = status => server(status, [words.keepRunning, 'good'], [words.noDifference]);
/** In a container "stop it first" would end the console as well */
const container = (status, { installation }) =>
    status.running && installation === 'container'
        ? section(words.container, paragraph(words.containerHow), { text: words.containerCommand, indent: 2, tone: 'warning' })
        : [];
const command = (...lines) => section(words.command, ...lines.map(text => ({ text, indent: 2, tone: 'warning' })));
/** A command that takes the secret, and what keeps the option from working here */
const secretCommand = text => {
    const note = optionNote('--service.secret');
    return [...command(text), ...(note ? [paragraph(note)] : [])];
};

const isFirst = ({ found, neverStarted }) => !found || neverStarted;
const noSecret = ({ secret }) => ['none', 'extra', 'unused'].includes(secret);
// With 'extra' the server runs without the secret given here, which may still open older credentials
const nothingEncrypted = ({ secret }) => ['none', 'unused'].includes(secret);

// `note` is shown next to the name where it says something. `available` is left out where an action
// always works on a server that is set up, and `onNew` marks what works on an empty database as well
const ACTIONS = {
    setup: {
        available: isFirst,
        onNew: true,
        label: ({ found }) => (found ? words.setup.again : words.setup.label)
    },
    password: {
        onNew: true,
        label: ({ admin }) => (admin.passwordSet ? words.password.label : words.password.labelFirst),
        note: ({ found, admin }) => (found && !admin.passwordSet ? { note: words.notSet, noteTone: 'warning' } : {}),
        content: status => [
            ...server(status, [words.password.running, 'good'], [words.password.stopped]),
            ...(status.admin.passwordSet
                ? [paragraph(words.password.effect(status.admin.user || 'admin')), ...section(words.also, list(words.password.also(status.admin.passkeys)))]
                : [paragraph(words.password.first)]),
            ...command('emailengine password')
        ]
    },
    twoFactor: {
        available: ({ admin }) => admin.twoFactor,
        note: ({ admin }) => (admin.twoFactor ? { note: words.on } : {}),
        content: status =>
            status.admin.twoFactor
                ? [
                      ...server(status, [words.twoFactor.running, 'good'], [words.twoFactor.stopped]),
                      paragraph(words.twoFactor.effect),
                      ...command('emailengine password --disable-2fa')
                  ]
                : [paragraph(words.twoFactor.off)]
    },
    sessions: {
        available: status => !isFirst(status),
        content: status => [
            ...server(status, [words.sessions.running, 'good'], [words.sessions.stopped]),
            paragraph(words.sessions.effect),
            ...section(words.sessions.stays, paragraph(status.admin.passwordSet ? words.sessions.keeps : words.sessions.noPassword)),
            ...command('emailengine password --end-sessions')
        ]
    },
    access: {
        note: ({ tokens }) => (tokens ? { note: words.access.note(tokens) } : {}),
        content: status => [
            ...anytime(status),
            paragraph(words.access.effect),
            ...section(words.when, paragraph(words.access.when)),
            ...command('emailengine tokens issue --scope api --description "My app"')
        ]
    },
    accounts: {
        note: ({ paused }) => (paused ? { note: paused.toLocaleString('en-US'), noteTone: 'warning' } : {}),
        content: status => [
            ...server(status, [words.accounts.running, 'good'], [words.accounts.stopped]),
            paragraph(words.accounts.effect),
            ...section(words.when, paragraph(words.accounts.when), ...(status.paused ? [paragraph(words.accounts.some(status.paused), 'warning')] : [])),
            ...section(words.web, paragraph(words.accounts.web)),
            ...command('emailengine accounts pause --account ID', 'emailengine accounts start --all')
        ]
    },
    export: {
        content: status => [
            ...anytime(status),
            paragraph(words.export.effect),
            ...section(words.protect, paragraph(words.export.protect)),
            ...command('emailengine export --all --file server.eedata', 'emailengine export --only accounts:ID --file part.eedata')
        ]
    },
    import: {
        onNew: true,
        content: status => [
            ...server(status, [words.import.running], [words.import.stopped, 'good']),
            paragraph(words.import.effect),
            ...section(words.afterwards, paragraph(words.import.afterwards)),
            ...command('emailengine import --file server.eedata')
        ]
    },
    license: {
        onNew: true,
        note: ({ license }) => {
            const { status } = license || {};
            return status === 'active' || !status ? {} : { note: words.license.notes[status], noteTone: status === 'none' ? 'warning' : 'problem' };
        },
        content: status => [
            ...server(status, [words.license.running], [words.license.stopped, 'good']),
            paragraph(words.license.effect),
            ...(status.license && status.license.status === 'none' ? [{ text: '' }, paragraph(words.license.none, 'warning')] : []),
            ...command('emailengine license import --license "..."')
        ]
    },
    secret: {
        note: ({ found, secret }) => (found && ['none', 'extra'].includes(secret) ? { note: words.notSet, noteTone: 'warning' } : {}),
        content: (status, facts) => [
            ...server(status, [words.secret.running, 'problem'], [words.secret.stopped, 'good']),
            paragraph(noSecret(status) ? words.secret.first : words.secret.effect),
            ...container(status, facts),
            ...section(words.afterwards, paragraph(words.secret.afterwards)),
            ...section(words.wayBack, paragraph(words.secret.wayBack)),
            ...secretCommand('emailengine encrypt --service.secret="new" --decrypt="current"')
        ]
    },
    removeSecret: {
        available: status => !nothingEncrypted(status),
        content: (status, facts) =>
            nothingEncrypted(status)
                ? [paragraph(words.removeSecret.none)]
                : [
                      ...server(status, [words.removeSecret.running, 'problem'], [words.secret.stopped, 'good']),
                      paragraph(words.removeSecret.effect),
                      ...section(words.protect, paragraph(words.removeSecret.protect, 'problem')),
                      ...container(status, facts),
                      ...section(words.afterwards, paragraph(words.removeSecret.afterwards)),
                      ...section(words.wayBack, paragraph(words.removeSecret.wayBack)),
                      ...secretCommand('emailengine encrypt --service.secret="" --decrypt="current"')
                  ]
    },
    doctor: {
        note: ({ checked }) => {
            if (!checked) {
                return {};
            }
            return checked.found ? { note: String(checked.found), noteTone: checked.status === 'error' ? 'problem' : 'warning' } : { note: words.fine };
        },
        content: (status, { checks }) => [
            ...anytime(status),
            paragraph(words.doctor.effect(checks)),
            ...list(words.doctor.examples),
            ...section(words.repairs, paragraph(words.doctor.repairs)),
            ...command('emailengine doctor')
        ]
    },
    memory: {
        note: ({ memory }) =>
            memory && memory.max ? { note: `${Math.round((memory.used / memory.max) * 100)}%`, ...(memory.nearlyFull ? { noteTone: 'problem' } : {}) } : {},
        content: status => [
            ...anytime(status),
            paragraph(words.memory.effect),
            ...section(words.when, paragraph(words.memory.when)),
            ...section(words.memory.clearsTitle, paragraph(words.memory.clears)),
            ...command('emailengine memory')
        ]
    },
    browse: {
        content: status => [...anytime(status), paragraph(words.browse.effect), ...section(words.protect, paragraph(words.browse.protect))]
    }
};

const GROUPS = [
    [words.groups.signIn, ['password', 'twoFactor', 'sessions', 'access']],
    [words.groups.accounts, ['accounts', 'export', 'import']],
    [words.groups.server, ['license', 'secret', 'removeSecret']],
    [words.groups.database, ['doctor', 'memory', 'browse']]
];

/**
 * Whether an action can do something now
 * @param {string} name
 * @param {Object|null} status - null while Redis can not be read, when nothing can be started
 * @returns {boolean}
 */
const isAvailable = (name, status) => {
    const { available, onNew } = ACTIONS[name];
    return !!status && (status.found || !!onNew) && (!available || !!available(status));
};

const labelOf = (name, status) => (status && ACTIONS[name].label ? ACTIONS[name].label(status) : words[name].label);

/**
 * The rows of the list: the overview, the setup while it applies, and the actions
 * @param {Object|null} status
 * @param {number} problems - How many there are, for the note of the overview
 * @returns {Array<Object>}
 */
const actionRows = (status, problems = 0) => [
    { text: texts.overview.label, value: 'overview', ...(problems ? { note: String(problems), noteTone: 'warning' } : {}) },
    ...(status && isFirst(status) ? [{ text: labelOf('setup', status), value: 'setup' }] : []),
    { text: '', heading: true },
    ...GROUPS.flatMap(([title, names]) => [
        { text: title, heading: true },
        ...names.map(name => {
            const { note } = ACTIONS[name];
            const usable = isAvailable(name, status);
            return { text: `  ${labelOf(name, status)}`, value: name, disabled: !usable, ...(usable && note ? note(status) : {}) };
        })
    ])
];

/**
 * What to read about an action
 * @param {string} name
 * @param {Object|null} status
 * @param {Object} facts - { checks, installation }: the number of checks of the doctor, and how EmailEngine is run here
 * @returns {Array<Object>} Lines for a TextView
 */
const actionContent = (name, status, facts) => {
    if (!status) {
        return [];
    }
    return status.found || ACTIONS[name].onNew ? ACTIONS[name].content(status, facts) : [paragraph(words.noData)];
};

module.exports = { GROUPS, actionRows, actionContent, isAvailable, isFirst, labelOf };
