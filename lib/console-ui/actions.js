'use strict';

// What the home screen says about each action before it is started: what it does, whether EmailEngine
// may keep running, and the same as a command. The texts are in texts.js, and here is which of them
// apply to the state of the instance.

const { optionNote } = require('./command-line');
const texts = require('./texts');

const { actions: words } = texts;

const heading = text => ({ text, heading: true });
const paragraph = (text, tone = 'strong') => ({ text, indent: 2, tone });
const list = items => items.map(text => paragraph(`- ${text}`));
const section = (title, ...lines) => [{ text: '' }, heading(title), ...lines.flat()];

/** The advice for the state EmailEngine is in: [text, tone], and none when it is not known */
const server = (status, running, stopped) => {
    if (status.running === null) {
        return section(words.server, paragraph(words.serverUnknown));
    }
    const [text, tone] = status.running ? running : stopped;
    return section(words.server, paragraph(text, tone));
};
const anytime = status => server(status, [words.keepRunning, 'good'], [words.noDifference]);
const command = (...lines) => section(words.command, ...lines.map(text => ({ text, indent: 2, tone: 'warning' })));
/** A command that takes the secret, and what keeps the option from working here */
const secretCommand = text => {
    const note = optionNote('--service.secret');
    return [...command(text), ...(note ? [paragraph(note)] : [])];
};

const ACTIONS = {
    password: {
        note: ({ admin }) => (admin.passwordSet ? { note: words.set } : { note: words.notSet, noteTone: 'warning' }),
        content: status => {
            const { admin } = status;
            return [
                heading(words.effect),
                paragraph(words.password.effect(admin.user || 'admin')),
                ...section(words.also, list(words.password.also(admin.passkeys))),
                ...server(status, [words.password.running, 'good'], [words.password.stopped]),
                ...command('emailengine password')
            ];
        }
    },
    twoFactor: {
        note: ({ admin }) => ({ note: admin.twoFactor ? words.on : words.off }),
        content: status => [
            heading(words.effect),
            paragraph(status.admin.twoFactor ? words.twoFactor.effect : words.twoFactor.off),
            ...server(status, [words.twoFactor.running, 'good'], [words.twoFactor.stopped]),
            ...command('emailengine password --disable-2fa')
        ]
    },
    sessions: {
        content: status =>
            status.admin.passwordSet
                ? [
                      heading(words.effect),
                      paragraph(words.sessions.effect),
                      ...section(words.sessions.stays, paragraph(words.sessions.keeps)),
                      ...server(status, [words.sessions.running, 'good'], [words.sessions.stopped]),
                      ...command('emailengine password --end-sessions')
                  ]
                : [heading(words.effect), paragraph(words.sessions.none)]
    },
    secret: {
        note: ({ secret }) =>
            ({
                opens: { note: words.inUse },
                unused: { note: words.inUse },
                none: { note: words.notSet, noteTone: 'warning' },
                extra: { note: words.notSet, noteTone: 'warning' },
                missing: { note: words.missing },
                wrong: { note: words.wrong }
            })[secret] || {},
        content: status => [
            heading(words.effect),
            paragraph(['none', 'extra'].includes(status.secret) ? words.secret.first : words.secret.effect),
            ...server(status, [words.secret.running, 'problem'], [words.secret.stopped, 'good']),
            ...section(words.afterwards, paragraph(words.secret.afterwards)),
            ...section(words.wayBack, paragraph(words.secret.wayBack)),
            ...secretCommand('emailengine encrypt --service.secret="new" --decrypt="current"')
        ]
    },
    removeSecret: {
        content: status =>
            ['none', 'unused'].includes(status.secret)
                ? [heading(words.effect), paragraph(words.removeSecret.none)]
                : [
                      heading(words.effect),
                      paragraph(words.removeSecret.effect),
                      ...section(words.protect, paragraph(words.removeSecret.protect, 'problem')),
                      ...server(status, [words.removeSecret.running, 'problem'], [words.secret.stopped, 'good']),
                      ...section(words.afterwards, paragraph(words.removeSecret.afterwards)),
                      ...section(words.wayBack, paragraph(words.removeSecret.wayBack)),
                      ...secretCommand('emailengine encrypt --service.secret="" --decrypt="current"')
                  ]
    },
    export: {
        content: status => [
            heading(words.effect),
            paragraph(words.export.effect),
            ...section(words.protect, paragraph(words.export.protect)),
            ...anytime(status),
            ...command('emailengine export --all --file server.eedata', 'emailengine export --only accounts:ID --file part.eedata')
        ]
    },
    import: {
        content: status => [
            heading(words.effect),
            paragraph(words.import.effect),
            ...section(words.afterwards, paragraph(words.import.afterwards)),
            ...server(status, [words.import.running], [words.import.stopped, 'good']),
            ...command('emailengine import --file server.eedata')
        ]
    },
    paused: {
        note: ({ paused }) => (paused ? { note: paused.toLocaleString('en-US'), noteTone: 'warning' } : { note: '0' }),
        content: status =>
            status.paused
                ? [
                      heading(words.effect),
                      paragraph(words.paused.effect(status.paused)),
                      ...section(words.before, paragraph(words.paused.before, 'problem')),
                      ...server(status, [words.paused.running, 'good'], [words.paused.stopped]),
                      ...command('emailengine accounts start --all')
                  ]
                : [heading(words.effect), paragraph(words.paused.none)]
    },
    doctor: {
        note: ({ checked }) => {
            if (!checked) {
                return { note: words.notRun };
            }
            return checked.found ? { note: String(checked.found), noteTone: checked.status === 'error' ? 'problem' : 'warning' } : { note: words.fine };
        },
        content: (status, { checks }) => [
            heading(words.effect),
            paragraph(words.doctor.effect(checks)),
            ...list(words.doctor.examples),
            ...section(words.repairs, paragraph(words.doctor.repairs)),
            ...anytime(status),
            ...command('emailengine doctor')
        ]
    },
    browse: {
        content: status => [
            heading(words.effect),
            paragraph(words.browse.effect),
            ...section(words.protect, paragraph(words.browse.protect)),
            ...anytime(status)
        ]
    }
};

const GROUPS = [
    [words.groups.signIn, ['password', 'twoFactor', 'sessions']],
    [words.groups.encryption, ['secret', 'removeSecret']],
    [words.groups.move, ['export', 'import', 'paused']],
    [words.groups.database, ['doctor', 'browse']]
];

/**
 * The rows of the list of actions
 * @param {Object|null} status - null while Redis can not be read, when nothing can be started
 * @returns {Array<Object>}
 */
const actionRows = status =>
    GROUPS.flatMap(([title, names], i) => [
        ...(i ? [{ text: '', heading: true }] : []),
        { text: title, heading: true },
        ...names.map(name => {
            const { note } = ACTIONS[name];
            return { text: `  ${words[name].label}`, value: name, disabled: !status, ...(status && note ? note(status) : {}) };
        })
    ]);

/**
 * What to read about an action
 * @param {string} name
 * @param {Object|null} status
 * @param {Object} facts - { checks }: the number of checks of the doctor
 * @returns {Array<Object>} Lines for a TextView
 */
const actionContent = (name, status, facts) => (status ? ACTIONS[name].content(status, facts) : []);

module.exports = { GROUPS, actionRows, actionContent };
