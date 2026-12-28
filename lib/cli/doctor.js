'use strict';

// `emailengine doctor`: checks the database, and repairs what has a safe repair

const { runDoctor, previewRepair, applyRepair } = require('../console');
const { listOf, oneLine, print, note, table, plural, withProgress } = require('./output');

const LABELS = { ok: 'ok', fix: 'FIX', warn: 'WARNING', error: 'ERROR' };
// Findings printed for each check
const MAX_LISTED = 10;

function* describeFindings({ id, found, repairable, details, advice }) {
    yield '';
    yield `${id}:`;
    yield* details.slice(0, MAX_LISTED).map(({ text }) => oneLine(`  ${text}`));
    if (found > MAX_LISTED) {
        yield `  ... and ${found - MAX_LISTED} more${repairable ? `, --repair ${id} lists them` : ''}`;
    }
    yield `  ${advice}`;
    if (repairable) {
        yield `  To see what a repair would change: emailengine doctor --repair ${id}`;
    }
}

function* describeResults(results) {
    yield table(results.map(({ id, status, title }) => [LABELS[status], id, title]));
    for (const result of results.filter(({ found }) => found)) {
        yield* describeFindings(result);
    }
}

async function repairCommand({ args, redis, secret }) {
    const preview = await withProgress(onProgress => previewRepair({ redis, secret, id: args.repair, onProgress }));
    if (!args.yes) {
        const text = [preview.repair, ...preview.items.map(item => oneLine(`  ${item.text}`))].join('\n');
        await print(args.json ? JSON.stringify(preview, null, 2) : preview.total ? text : 'There is nothing to repair.');
        if (preview.truncated) {
            note(`Only the first ${preview.items.length} of ${preview.total} are listed, and repaired in one run.`);
        }
        if (preview.total) {
            note(`\n${plural(preview.total, 'change')}. Nothing was changed yet, add --yes to apply.`);
        }
        return 0;
    }

    const result = await withProgress(onProgress => applyRepair({ redis, secret, preview, onProgress }));
    await print(
        args.json
            ? JSON.stringify(result, null, 2)
            : `${plural(result.applied, 'change')} made${result.skipped ? `, ${result.skipped} no longer needed` : ''}${result.failures.length ? `, ${result.failures.length} failed` : ''}.`
    );
    result.failures.forEach(({ text, reason }) => note(oneLine(`Failed: ${text}: ${reason}`)));
    if (preview.truncated) {
        note('There is more to repair, run the command again.');
    }
    return result.failures.length ? 1 : 0;
}

async function doctorCommand(context) {
    const { args, redis, secret } = context;
    if ('repair' in args) {
        return await repairCommand(context);
    }
    const { status, results } = await withProgress(onProgress => runDoctor({ redis, secret, checks: listOf(args.check, true), onProgress }));
    await print(args.json ? JSON.stringify({ status, results }, null, 2) : [...describeResults(results)].join('\n'));
    return status === 'error' ? 1 : 0;
}

module.exports = { doctorCommand };
