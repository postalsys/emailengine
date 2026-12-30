'use strict';

/**
 * The data tools behind the command line and the terminal console. Plain functions: they take what
 * they work on as arguments, return data, and never print or end the process.
 *
 * Common to all of them:
 *   - `redis` is the client of lib/db.js, `secret` the instance secret (undefined without one);
 *     getContext() returns both.
 *   - `onProgress({ done, total, step })` is optional and called as the work goes; `total` is null
 *     when it is not known, and an estimate otherwise, since the database can change meanwhile.
 *   - `signal` is an optional AbortSignal. Aborting rejects with an error whose `code` is 'Aborted',
 *     at the next batch; what was written until then stays.
 *   - An error a caller can act on has a `code`.
 *   - Loading this module opens the Redis connection of lib/db.js, which logs through lib/logger.js:
 *     set the log level to `silent` first when stdout is not for logs (lib/cli/output.js does).
 *
 * The functions are documented where they are defined; this file is the list of them.
 */

const { isServerRunning, getStatus, checkSecret } = require('./status');
const { describeConnection } = require('./connection');
const { listChecks, runDoctor, previewRepair, applyRepair, listLeftovers } = require('./doctor');
const { collectExport, writeExportFile } = require('./export');
const { listExportable, findGaps, checkSelection } = require('./export-selection');
const { RECORD_KINDS, KIND_NAMES, DEFAULT_KINDS } = require('./record-kinds');
const { readExportFile, planImport, applyImport } = require('./import');
const { countSecrets, verifySecret, reencryptAll } = require('./encryption');
const { countKeyGroups, listKeys, readKey } = require('./browse');
const { getAdminStatus, resetAdminPassword, disableTwoFactor, endAdminSessions } = require('./admin');
const { listTokens, issueToken, revokeToken } = require('./tokens');
const { listAccess, revokeAccess } = require('./access');
const { listAccounts } = require('./accounts');
const { listMemoryGroups, measureMemory, describeGroup, clearMemory } = require('./memory');
const { getSetup, checkSettings, readLicense, applySetup } = require('./setup');
const { createSupportReport } = require('./support-report');
const { getLicense, importLicense, exportLicense, removeLicense } = require('./license');
const { holdAccounts, releaseAccounts, releaseAllAccounts, listHeldAccounts, countHeldAccounts, isAccountHeld } = require('../account-hold');

/**
 * What the functions work on, as this process is configured
 * @returns {Promise<{redis: Object, secret: string|undefined, queues: {notify: Object, submit: Object, export: Object}}>}
 */
async function getContext() {
    const { redis, notifyQueue, submitQueue, exportQueue } = require('../db');
    return { redis, secret: (await require('../get-secret')()) || undefined, queues: { notify: notifyQueue, submit: submitQueue, export: exportQueue } };
}

/**
 * The kinds of record an export can hold
 * @returns {Array<{id: string, label: string, byDefault: boolean}>}
 */
const listExportKinds = () => KIND_NAMES.map(id => ({ id, label: RECORD_KINDS[id].label, byDefault: DEFAULT_KINDS.includes(id) }));

module.exports = {
    getContext,

    // the state of the instance
    getStatus,
    isServerRunning,
    checkSecret,

    describeConnection,

    // checks and repairs
    listChecks,
    runDoctor,
    previewRepair,
    applyRepair,
    listLeftovers,
    createSupportReport,

    // export and import
    listExportKinds,
    listExportable,
    findGaps,
    checkSelection,
    writeExportFile,
    collectExport,
    readExportFile,
    planImport,
    applyImport,

    // accounts, and pausing them
    listAccounts,
    holdAccounts,
    releaseAccounts,
    releaseAllAccounts,
    listHeldAccounts,
    countHeldAccounts,
    isAccountHeld,

    // encryption at rest
    countSecrets,
    verifySecret,
    reencryptAll,

    // the database
    countKeyGroups,
    listKeys,
    readKey,

    // signing in, access tokens, license
    getAdminStatus,
    resetAdminPassword,
    disableTwoFactor,
    endAdminSessions,
    listTokens,
    issueToken,
    revokeToken,
    getLicense,
    importLicense,
    exportLicense,
    removeLicense,

    // who has access
    listAccess,
    revokeAccess,

    // what fills Redis
    listMemoryGroups,
    measureMemory,
    describeGroup,
    clearMemory,

    // before the first start
    getSetup,
    checkSettings,
    readLicense,
    applySetup
};
