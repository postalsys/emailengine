'use strict';

// `emailengine export --file`: an instance, or some of its accounts, to a file

const { writeExportFile, checkSelection } = require('../console');
const { RECORD_KINDS } = require('../console/record-kinds');
const { listOf, oneLine, print, note, table, plural, withProgress, stoppable, readPassphrase } = require('./output');

// The options that ask for an export to a file. Without any of them `emailengine export -a ID`
// prints one account as it always did
const FILE_OPTIONS = ['file', 'all', 'include', 'only', 'passphrase', 'plain', 'force'];

const MAX_NAMES = 3;

/** What the named records need that is not in the file. The other server may have it, so this is no error */
function noteGaps(gaps) {
    for (const { key, id, name, neededBy } of gaps) {
        const names = neededBy.slice(0, MAX_NAMES).map(record => record.key);
        const more = neededBy.length > MAX_NAMES ? ` and ${neededBy.length - MAX_NAMES} more` : '';
        note(
            oneLine(
                `Warning: ${names.join(', ')}${more} ${neededBy.length > 1 ? 'need' : 'needs'} ${key}${name === id ? '' : ` (${name})`}, which is not in the file`
            )
        );
    }
    if (gaps.length) {
        const keys = [...new Set(gaps.map(({ key }) => key))];
        note('The other server must have this under the same ID. To include it, add:');
        keys.forEach(key => note(oneLine(`  --only ${/^[\w.:@-]+$/.test(key) ? key : `'${key.replaceAll("'", "'\\''")}'`}`)));
    }
}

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
    const only = listOf(args.only);
    if ('only' in args && (!only.length || args.all || ['account', 'a', 'include'].some(name => name in args))) {
        note('--only names single records, as KIND:ID. It can not be combined with --all, --account or --include.');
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

    if (only.length) {
        noteGaps(await checkSelection({ redis, secret, only }));
    }
    const options = {
        redis,
        secret,
        file: resolvePath(args.file),
        passphrase,
        plain: args.plain,
        force: args.force,
        include: listOf(args.include, true),
        accounts,
        only: only.length ? only : undefined
    };
    const result = await stoppable(signal => withProgress(onProgress => writeExportFile({ ...options, onProgress, signal })));

    await print(table(Object.entries(result.counts).map(([kind, count]) => [RECORD_KINDS[kind].label, count])));
    await print(`Exported to ${result.file}${result.encrypted ? ', encrypted with the passphrase' : ''}`);
    for (const { kind, id, fields, reason } of result.failures) {
        note(oneLine(`Left out: ${RECORD_KINDS[kind].label} "${id}"${fields.length ? ` (${fields.join(', ')})` : ''}: ${reason}`));
    }
    if (result.failures.length) {
        note(`${plural(result.failures.length, 'record')} left out. The export is not complete.`);
    }
    return result.failures.length ? 1 : 0;
}

module.exports = { isFileExport, exportCommand };
