'use strict';

// The first page of the console: what needs attention, and the state of the server. On a database no
// server has used it is about the setup instead.

const { dateTime } = require('./format');
const texts = require('./texts');

const { overview: words, setup } = texts;
const { problems, labels } = words;

const LABEL_WIDTH = 13;

const heading = (text, tone) => ({ text, ...(tone ? { tone } : { heading: true }) });
const line = (text, tone = 'strong') => ({ text, indent: 2, tone });
const command = text => line(text, 'warning');
const fact = (label, value, tone) => line(`${label.padEnd(LABEL_WIDTH)}${value}`, tone);
const GAP = { text: '' };

const licenseProblem = ({ license }) => license && license.status !== 'active' && [problems.license[license.status], 'problem', 'license'];

// In the order they are shown, the worst first
const PROBLEMS = [
    ({ admin }) => !admin.passwordSet && [problems.open, 'problem', 'password'],
    ({ memory }) => memory && memory.evicts && [problems.evicts, 'problem', 'doctor'],
    ({ memory }) => memory && memory.nearlyFull && [problems.full(Math.round((memory.used / memory.max) * 100)), 'problem', 'memory'],
    licenseProblem,
    ({ secret }) => secret === 'extra' && [problems.extra, 'warning', 'secret'],
    ({ secret }) => secret === 'wrong' && [problems.wrong, 'warning', 'secret'],
    ({ secret }) => secret === 'none' && [problems.readable, 'warning', 'secret'],
    ({ paused }) => paused > 0 && [problems.paused(paused), 'warning', 'accounts'],
    ({ checked }) => checked && checked.found > 0 && [problems.checks(checked.found), checked.status === 'error' ? 'problem' : 'warning', 'doctor']
];

/**
 * What needs attention
 * @param {Object} instance - The state, with `checked` of the last check
 * @returns {Array<{text: string, tone: string, action: string}>}
 */
const findProblems = instance =>
    instance.neverStarted
        ? []
        : PROBLEMS.map(find => find(instance))
              .filter(Boolean)
              .map(([text, tone, action]) => ({ text, tone, action }));

function signIn({ passwordSet, twoFactor, passkeys }) {
    return [passwordSet ? words.password : words.noPassword, twoFactor && words.twoFactor, passkeys && words.passkeys(passkeys)].filter(Boolean).join(', ');
}

function licenseText({ status, details }) {
    const state = texts.license.status[status] || status;
    return details && details.licensedTo ? `${state.toLowerCase()}, ${details.licensedTo}` : state.toLowerCase();
}

function serverFacts(instance, connection) {
    const { running, version, started, admin, secret, accounts, paused, license, memory } = instance;
    const [state, tone] = running === null ? [words.unknown, 'strong'] : running ? [words.running, 'good'] : [words.stopped, 'warning'];
    return [
        fact(labels.emailengine, version ? `${version}, ${state}` : state, tone),
        ...(started ? [fact(labels.started, dateTime(started))] : []),
        fact(labels.redis, connection.address),
        ...(connection.remote ? [line(words.remote, 'accent')] : []),
        ...(memory ? [fact(labels.memory, words.memory(memory))] : []),
        fact(labels.accounts, words.count(accounts, paused)),
        fact(labels.admin, signIn(admin)),
        fact(labels.encryption, words.secret[secret]),
        fact(labels.license, licenseText(license))
    ];
}

/** The state of a server that has been started before */
function serverPage(instance, connection) {
    const found = findProblems(instance);
    return [
        ...(found.length ? [heading(words.attention), ...found.map(({ text, tone }) => line(`! ${text}`, tone)), GAP] : []),
        heading(words.server),
        ...serverFacts(instance, connection),
        GAP,
        line(words.hint, null)
    ];
}

const secretMissing = ({ secret }, { hasSecret }) => !hasSecret && ['unused', 'none'].includes(secret);

/** What to know before the setup of a new server: also that this may be the wrong database */
const newServerPage = (instance, connection, context) => [
    heading(setup.notUsed, 'warning'),
    line(setup.place(connection)),
    GAP,
    heading(setup.beforeStart),
    line(setup.what),
    GAP,
    ...(secretMissing(instance, context) ? [heading(setup.noSecret, 'problem'), line(setup.noSecretHow), command(setup.noSecretLine), GAP] : []),
    heading(setup.moving),
    line(setup.movingHow),
    GAP,
    heading(setup.expected),
    line(setup.expectedHow),
    ...setup
        .anotherRedis()
        .split('\n\n')
        .map((text, i) => (i ? line(text) : command(text)))
];

/** Prepared, but no server has used it yet */
const readyPage = (instance, connection, context) => [
    heading(setup.ready, 'good'),
    GAP,
    heading(setup.start),
    command(setup.startWith[context.installation]),
    GAP,
    line(setup.waiting),
    line(setup.waitingMore),
    GAP,
    heading(setup.then),
    line(context.serviceUrl ? setup.signIn(context.serviceUrl) : setup.signInAnywhere),
    line(setup.addAccount),
    GAP,
    heading(words.server),
    fact(labels.admin, signIn(instance.admin), instance.admin.passwordSet ? 'strong' : 'problem'),
    fact(labels.license, licenseText(instance.license), instance.license.status === 'active' ? 'strong' : 'warning'),
    ...(secretMissing(instance, context) ? [fact(labels.encryption, words.secret.none, 'warning')] : []),
    ...(instance.accounts ? [fact(labels.accounts, words.count(instance.accounts, instance.paused))] : []),
    GAP,
    line(setup.change, null)
];

/**
 * The page about the server
 * @param {Object} instance
 * @param {Object} connection - What describeConnection() says
 * @param {Object} context - { hasSecret, installation, serviceUrl }
 * @returns {Array<Object>} Lines for a TextView
 */
function overviewContent(instance, connection, context) {
    if (!instance.found) {
        return newServerPage(instance, connection, context);
    }
    return instance.neverStarted ? readyPage(instance, connection, context) : serverPage(instance, connection);
}

module.exports = { findProblems, overviewContent };
