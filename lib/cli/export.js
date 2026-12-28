'use strict';

// `emailengine export --file`: an instance, or some of its accounts, to a file

const { writeExportFile } = require('../console');
const { RECORD_KINDS } = require('../console/record-kinds');
const { listOf, oneLine, print, note, table, plural, withProgress, stoppable, readPassphrase } = require('./output');

// The options that ask for an export to a file. Without any of them `emailengine export -a ID`
// prints one account as it always did
const FILE_OPTIONS = ['file', 'all', 'include', 'passphrase', 'plain', 'force'];

/**
 * @param {Object} argv - The parsed command line
 * @returns {boolean}
 */
const isFileExport = argv => FILE_OPTIONS.some(name => name in argv);

async function exportCommand({ args, redis, secret, resolvePath }) {
    if (!args.file) {
        note('A file to export to is required: --file PATH');
        return 1;
    }
    const accounts = args.all ? [] : listOf(args.account).concat(listOf(args.a));
    const passphrase = args.plain ? null : await readPassphrase(args, { confirm: true });
    if (!passphrase && !args.plain) {
        note('The file holds every credential in full, so it is encrypted: give a passphrase with --passphrase or EENGINE_EXPORT_PASSPHRASE.');
        note('Use --plain to write readable JSON instead.');
        return 1;
    }
    if (args.plain) {
        note('Warning: --plain writes every password, token and secret readable to the file. Keep it safe and delete it when it is no longer needed.');
    }

    const options = {
        redis,
        secret,
        file: resolvePath(args.file),
        passphrase,
        plain: args.plain,
        force: args.force,
        include: listOf(args.include, true),
        accounts
    };
    const result = await stoppable(signal => withProgress(onProgress => writeExportFile({ ...options, onProgress, signal })));

    await print(table(Object.entries(result.counts).map(([kind, count]) => [RECORD_KINDS[kind].label, count])));
    await print(`Exported to ${result.file}${result.encrypted ? ', encrypted with the passphrase' : ''}`);
    for (const { kind, id, fields, reason } of result.failures) {
        note(oneLine(`Left out: ${RECORD_KINDS[kind].label} "${id}" (${fields.join(', ')}): ${reason}`));
    }
    if (result.failures.length) {
        note(`${plural(result.failures.length, 'record')} left out. The export is not complete.`);
    }
    return result.failures.length ? 1 : 0;
}

module.exports = { isFileExport, exportCommand };
