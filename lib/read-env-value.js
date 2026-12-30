'use strict';

// Split out of lib/tools.js so modules that resolve configuration during their own initialization
// can read it without pulling in the whole utility surface (and without the import cycle that
// would create). Still re-exported from lib/tools.js, which is where most callers reach it.

const Fs = require('fs');

// Loaded on first use: only the <KEY>_FILE branch logs, and a short-lived process that reads plain
// variables (the Docker health check) should not pay for pino and the .env load. lib/logger.js takes its
// constants from lib/logger-consts.js rather than lib/consts.js, so there is no cycle either way.
let logger;
const getLogger = () => (logger = logger || require('./logger'));

// lib/logger.js reads its configuration (EENGINE_LOG_LEVEL, EENGINE_LOG_REDACT_HEADERS) once, when
// it loads, and the first record this module writes is what loads it. So while resolveEnvFiles()
// runs, records are held here and written only after every file has been read: otherwise a file
// listed before EENGINE_LOG_LEVEL_FILE would build the logger at the default level.
let heldRecords = null;

function log(level, entry) {
    if (heldRecords) {
        heldRecords.push({ level, entry });
        return;
    }
    getLogger()[level](entry);
}

// The keys that lib/db.js and lib/get-secret.js used to resolve through private copies of this
// function. Those copies stripped a single trailing newline and nothing else, so for a file carrying
// any other surrounding whitespace the value they produced is not the value this helper produces.
// EENGINE_SECRET is the one that matters: a different secret means every stored credential fails to
// decrypt, and nothing can repair it automatically, because the old value is the one the data was
// encrypted with and only the operator knows whether the whitespace belongs to it. So the difference
// is reported rather than guessed at.
//
// The list is closed, not a registry to extend: no other key ever had the old behavior, so warning
// about one would claim a change that never happened, and no future key can acquire it, because
// test/read-env-value-guardrail-test.js fails on any module that re-implements the file fallback.
// It can be deleted outright once upgrading from a release before 2.82.1 is no longer supported.
const LEGACY_UNTRIMMED_KEYS = new Set(['EENGINE_SECRET', 'EENGINE_REDIS', 'REDIS_URL']);

/**
 * Reads an environment value, falling back to the contents of the `<KEY>_FILE` variable.
 *
 * The file form is how secrets are handed to containerized deployments; the resolved value is
 * written back into process.env so the file is read at most once. Surrounding whitespace is trimmed,
 * which is what makes `echo value > file` work, and line endings are normalized so a file written on
 * Windows resolves to the same value as one written anywhere else.
 *
 * @param {string} key - Environment variable name
 * @returns {string|undefined} The value, or undefined when neither form is set
 * @throws {Error} code `EnvFileUnreadable` when `<KEY>_FILE` names a file that can not be read, and
 *   `EnvFileEmpty` when the file holds nothing
 */
function readEnvValue(key) {
    if (key in process.env) {
        return process.env[key];
    }

    if (typeof process.env[`${key}_FILE`] === 'string' && process.env[`${key}_FILE`]) {
        const file = process.env[`${key}_FILE`];
        let contents;
        try {
            contents = Fs.readFileSync(file, 'utf-8');
        } catch (err) {
            // Fail closed. This used to resolve to an empty value, which every caller reads as
            // "not configured": a missing admin password hash booted with /admin open, a missing
            // address allow-list with no restriction. A file the operator named and the process
            // can not read is a broken deployment, so it stops the process instead.
            let error = new Error(`Can not read ${key}_FILE (${file}): ${err.message}`);
            error.code = 'EnvFileUnreadable';
            error.key = key;
            throw error;
        }

        const value = contents.replace(/\r?\n/g, '\n').trim();
        if (!value) {
            // Same outcome as a file that can not be read: every caller takes an empty value for "not
            // configured", and an operator who named a file has configured one
            let error = new Error(`${key}_FILE (${file}) is empty`);
            error.code = 'EnvFileEmpty';
            error.key = key;
            throw error;
        }
        process.env[key] = value;

        // What the private copies in lib/db.js and lib/get-secret.js resolved the same file to.
        // Neither the value nor the whitespace around it is logged: the key and the file are what
        // the operator needs to find it, and the value is what the warning exists to protect.
        const legacyValue = contents.replace(/\r?\n$/, '');
        if (LEGACY_UNTRIMMED_KEYS.has(key) && value !== legacyValue) {
            log('warn', {
                msg: 'Environment value read from file carries whitespace that is now trimmed, so it resolves differently than in earlier releases. Set the variable itself rather than the file to keep the old value, as one given in the environment is used verbatim.',
                key,
                file
            });
        }

        log('trace', { msg: 'Loaded environment value from file', key, file });
        return value;
    }
}

/**
 * Whether an environment value is set, in either its plain or its `<KEY>_FILE` form.
 *
 * @param {string} key - Environment variable name
 * @returns {boolean}
 */
function hasEnvValue(key) {
    return key in process.env || `${key}_FILE` in process.env;
}

/**
 * Resolves every `EENGINE_*_FILE` (and `REDIS_URL_FILE`) variable now. Called once at the start of
 * the main process, so a file that can not be read stops the boot with its name instead of the
 * first worker thread that reads the value crashing, and then crashing again on every respawn.
 *
 * @throws {Error} code `EnvFileUnreadable` for the first file that can not be read
 */
function resolveEnvFiles() {
    heldRecords = [];
    try {
        for (const name of Object.keys(process.env)) {
            const match = /^(EENGINE_[A-Z0-9_]+|REDIS_URL|OIDC_[A-Z0-9_]+|OKTA_OAUTH2_[A-Z0-9_]+)_FILE$/.exec(name);
            if (match) {
                readEnvValue(match[1]);
            }
        }
    } finally {
        // Also when a file can not be read: the records of the files that were read still matter
        const records = heldRecords;
        heldRecords = null;
        for (const { level, entry } of records) {
            log(level, entry);
        }
    }
}

module.exports = { readEnvValue, hasEnvValue, resolveEnvFiles };
