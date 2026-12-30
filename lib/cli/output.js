'use strict';

// What the commands built on lib/console share: reading their options, printing, asking for a
// passphrase, and ending the process. The data goes to stdout and everything about the run to
// stderr, so the output of a command can be piped.

const pathlib = require('path');
const readline = require('readline');
const minimist = require('minimist');
const { readEnvValue } = require('../read-env-value');

/**
 * Parses the command line again with the types these commands need: a passphrase or an account id
 * made of digits stays a string, and a switch does not take the word after it as its value
 * @param {string[]} args
 * @returns {Object}
 */
const parseArgs = args =>
    minimist(args, {
        string: [
            'account',
            'a',
            'file',
            'f',
            'include',
            'passphrase',
            'replace',
            'repair',
            'check',
            'only',
            'clear',
            'service-url',
            'locale',
            'timezone',
            'webhooks',
            'license'
        ],
        boolean: ['all', 'plain', 'force', 'yes', 'json', 'allow-unencrypted', 'random-password', 'trial', 'token']
    });

/**
 * The values of a repeatable option, which may also be separated by commas
 * @param {string|string[]} value
 * @param {boolean} [split] - Whether a comma separates values
 * @returns {string[]}
 */
const listOf = (value, split) =>
    []
        .concat(value === undefined ? [] : value)
        .flatMap(entry => (split ? entry.split(',') : [entry]))
        .map(entry => entry.trim())
        .filter(Boolean);

/**
 * Text from a file or the database on one line, without control characters: an id or a name is
 * whatever somebody chose, and must not be able to move the cursor or write a line of its own
 * @param {*} text
 * @returns {string}
 */
const oneLine = text => String(text).replace(/\p{Cc}/gu, '?');

/**
 * JSON for the terminal: JSON.stringify() leaves U+007F to U+009F as they are, which some terminals act on
 * @param {*} value
 * @returns {string}
 */
const toJson = value => JSON.stringify(value, null, 2).replace(/[\x7f-\x9f]/g, char => `\\u00${char.charCodeAt(0).toString(16)}`);

/**
 * Writes to stdout and waits until it is out: the process ends right after, and a pipe would be cut
 * @param {string} text
 * @returns {Promise<void>}
 */
const print = text => new Promise((resolve, reject) => process.stdout.write(`${text}\n`, err => (err && err.code !== 'EPIPE' ? reject(err) : resolve())));

const note = text => process.stderr.write(`${text}\n`);

/**
 * Formats rows in columns
 * @param {Array<Array<string|number>>} rows
 * @returns {string}
 */
function table(rows) {
    const widths = [];
    rows.forEach(row =>
        row.forEach((cell, i) => {
            widths[i] = Math.max(widths[i] || 0, String(cell).length);
        })
    );
    return rows
        .map(row =>
            row
                .map((cell, i) => (typeof cell === 'number' ? String(cell).padStart(widths[i]) : String(cell).padEnd(widths[i])))
                .join('  ')
                .trimEnd()
        )
        .join('\n');
}

const plural = (count, noun, many) => `${count} ${count === 1 ? noun : many || `${noun}s`}`;

/**
 * A progress line on stderr, only when somebody is watching
 * @returns {{onProgress: Function, end: Function}}
 */
function progressLine() {
    if (!process.stderr.isTTY) {
        return { onProgress: undefined, end() {} };
    }
    let last = 0;
    return {
        onProgress({ done, total, step }) {
            if (Date.now() - last > 200) {
                last = Date.now();
                process.stderr.write(`\r\x1b[K${step}: ${done}${total ? `/${Math.max(total, done)}` : ''}`);
            }
        },
        end: () => last && process.stderr.write('\r\x1b[K')
    };
}

/**
 * Runs `fn` with a progress line
 * @param {Function} fn - async onProgress => result
 * @returns {Promise<*>}
 */
async function withProgress(fn) {
    const line = progressLine();
    try {
        return await fn(line.onProgress);
    } finally {
        line.end();
    }
}

const CTRL_C = '\x03';
const ENTER = /[\r\n]/;
const ERASE = /[\b\x7f]/;

/**
 * What is typed after some more keys, or what ends the typing
 * @param {string} typed
 * @param {string} keys
 * @returns {{typed: string, done: boolean, cancelled: boolean}}
 */
function typeKeys(typed, keys) {
    for (const key of keys) {
        if (key === CTRL_C || ENTER.test(key)) {
            return { typed, done: true, cancelled: key === CTRL_C };
        }
        typed = ERASE.test(key) ? [...typed].slice(0, -1).join('') : typed + key;
    }
    return { typed, done: false, cancelled: false };
}

/**
 * Asks on the terminal without showing what is typed
 * @param {string} question
 * @returns {Promise<string>}
 */
function askHidden(question) {
    const { stdin, stderr } = process;
    // the echo is off before the question is out
    stdin.setRawMode(true);
    stderr.write(question);
    return new Promise((resolve, reject) => {
        let typed = '';
        const onData = data => {
            const state = typeKeys(typed, data);
            typed = state.typed;
            if (!state.done) {
                return;
            }
            stdin.off('data', onData);
            stdin.setRawMode(false);
            stdin.pause();
            stderr.write('\n');
            if (state.cancelled) {
                reject(Object.assign(new Error('Cancelled'), { code: 'Cancelled' }));
            } else {
                resolve(typed);
            }
        };
        stdin.setEncoding('utf8');
        stdin.on('data', onData);
        stdin.resume();
    });
}

async function readStdinLine() {
    const input = readline.createInterface({ input: process.stdin });
    for await (const line of input) {
        input.close();
        return line;
    }
    return '';
}

/**
 * The passphrase of an export file: `--passphrase`, with "-" from standard input, otherwise
 * EENGINE_EXPORT_PASSPHRASE (or EENGINE_EXPORT_PASSPHRASE_FILE), otherwise asked for on a terminal
 * @param {Object} args
 * @param {Object} [opts]
 * @param {boolean} [opts.confirm] - Ask twice
 * @returns {Promise<string|null>}
 */
async function readPassphrase(args, { confirm } = {}) {
    if (args.passphrase === '-') {
        return (await readStdinLine()) || null;
    }
    const given = args.passphrase || readEnvValue('EENGINE_EXPORT_PASSPHRASE');
    if (given || !process.stdin.isTTY) {
        return given || null;
    }
    const passphrase = await askHidden('Passphrase of the export file: ');
    if (confirm && passphrase && (await askHidden('The same passphrase again: ')) !== passphrase) {
        throw Object.assign(new Error('The passphrases are not the same'), { code: 'PassphraseMismatch' });
    }
    return passphrase || null;
}

/**
 * What is printed about an error. A coded error is one the operator can act on, anything else is a
 * fault, shown in full. Either may quote a file or the database
 * @param {Error} err
 * @returns {string}
 */
const describeError = err => (err.code ? oneLine(err.message) : String(err.stack).split('\n').map(oneLine).join('\n'));

const STOP_SIGNALS = ['SIGINT', 'SIGTERM', 'SIGHUP'];

/**
 * Runs `fn` with an AbortSignal that the signals to stop raise, so it can clean up after itself. A
 * second one ends the process at once
 * @param {Function} fn - async signal => result
 * @returns {Promise<*>}
 */
async function stoppable(fn) {
    const controller = new AbortController();
    const stop = () => (controller.signal.aborted ? process.exit(1) : controller.abort());
    STOP_SIGNALS.forEach(name => process.on(name, stop));
    try {
        return await fn(controller.signal);
    } finally {
        STOP_SIGNALS.forEach(name => process.off(name, stop));
    }
}

/**
 * Runs a command and ends the process with the exit code it resolves to
 * @param {Function} command - async ({ args, redis, secret, resolvePath }) => exit code
 * @param {Object} opts
 * @param {string[]} opts.argv
 * @param {string} opts.startDirectory - Where the command was started, which relative paths are from
 */
async function runCommand(command, { argv, startDirectory }) {
    // stdout belongs to the command, and the logger writes to it
    require('../logger').level = 'silent';
    let exitCode = 1;
    try {
        const { redis, secret } = await require('../console').getContext();
        exitCode = await command({ args: parseArgs(argv), redis, secret, resolvePath: path => pathlib.resolve(startDirectory, path) });
    } catch (err) {
        note(describeError(err));
    }
    process.exit(exitCode);
}

module.exports = {
    parseArgs,
    listOf,
    oneLine,
    toJson,
    print,
    note,
    table,
    plural,
    withProgress,
    typeKeys,
    readPassphrase,
    describeError,
    stoppable,
    runCommand
};
