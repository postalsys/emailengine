'use strict';

// `emailengine import`: shows what an export file would change, and changes it with --yes

const { planImport, applyImport, checkSecret } = require('../console');
const { RECORD_KINDS } = require('../console/record-kinds');
const { optionNote } = require('../console-ui/command-line');
const { listOf, oneLine, print, note, table, plural, withProgress, readPassphrase, toJson } = require('./output');

// The import would store credentials that the server can not read, or readable ones next to encrypted ones
const SECRET_PROBLEMS = {
    missing: 'EmailEngine encrypts its credentials on this database. Give its secret with --service.secret.',
    wrong: 'This is not the secret that EmailEngine uses on this database. Give the right one with --service.secret.',
    extra: 'A secret is set, and EmailEngine runs without one on this database. Leave out --service.secret and unset EENGINE_SECRET, or start EmailEngine with the secret first.'
};

// Records and fields printed of a long list
const MAX_LISTED = 50;

function showValue(value, secret) {
    if (value === null || value === undefined) {
        return '(not set)';
    }
    if (secret) {
        return '(hidden)';
    }
    const text = oneLine(typeof value === 'string' ? value : JSON.stringify(value));
    return text.length > 80 ? `${text.slice(0, 77)}...` : text;
}

function* describeDifferent(different) {
    for (const { kind, id, name, differences } of different.slice(0, MAX_LISTED)) {
        yield oneLine(`  ${kind}:${id}${name === id ? '' : ` (${name})`}`);
        for (const { field, current, incoming, secret } of differences.slice(0, MAX_LISTED)) {
            yield oneLine(`      ${field}: ${showValue(current, secret)} -> ${showValue(incoming, secret)}`);
        }
        if (differences.length > MAX_LISTED) {
            yield `      ... and ${differences.length - MAX_LISTED} more fields, --json lists all`;
        }
    }
    if (different.length > MAX_LISTED) {
        yield `  ... and ${different.length - MAX_LISTED} more, --json lists all`;
    }
}

function* describePlan(plan) {
    yield oneLine(`Export of EmailEngine ${plan.emailengine}, made at ${plan.created}`);
    yield '';
    yield table([
        ['', 'In the file', 'New', 'Same', 'Different', 'Not usable'],
        ...Object.values(plan.kinds).map(kind => [kind.label, kind.total, kind.new, kind.same, kind.different, kind.invalid])
    ]);
    if (plan.different.length) {
        yield '';
        yield 'Already here, with other values (this server -> the file). Kept as they are unless replaced:';
        yield* describeDifferent(plan.different);
    }
    if (plan.invalid.length) {
        yield '';
        yield 'Not usable, and never imported:';
        yield* plan.invalid.slice(0, MAX_LISTED).map(({ kind, id, reason }) => oneLine(`  ${kind}:${id}: ${reason}`));
        if (plan.invalid.length > MAX_LISTED) {
            yield `  ... and ${plan.invalid.length - MAX_LISTED} more`;
        }
    }
    if (plan.notices.length) {
        yield '';
        yield 'Check these, they give access to this server or run on it:';
        yield* plan.notices.map(({ message }) => oneLine(`  ${message}`));
    }
    for (const { message } of plan.warnings) {
        yield '';
        yield oneLine(`Warning: ${message}`);
    }
    if (plan.blocked) {
        yield '';
        yield `${plan.blocked.message}, or allow it with --allow-unencrypted.`;
    }
}

// The plan without the credentials it compares
const publicPlan = plan => ({
    ...plan,
    different: plan.different.map(entry => ({
        ...entry,
        differences: entry.differences.map(difference => (difference.secret ? { field: difference.field, secret: true } : difference))
    }))
});

const HOW_TO_APPLY = [
    'Nothing was changed. Run the command again with --yes to import the new records.',
    'Add --replace all to take over every record that differs (the service URL excepted), or --replace KIND:ID for single ones.'
];

function* describeResult(result) {
    yield table([
        ['', 'Added', 'Replaced', 'Kept', 'Failed'],
        ...Object.entries(result.kinds).map(([kind, count]) => [RECORD_KINDS[kind].label, count.added, count.replaced, count.skipped, count.failed])
    ]);
    if (result.pausedAccounts) {
        yield '';
        yield `${plural(result.pausedAccounts, 'account')} imported as paused. Stop the server they come from first, then start them with:`;
        yield '  emailengine accounts start --all';
    }
    if (result.serverRunning) {
        yield '';
        yield 'A server is running on this database. Restart it to pick up the imported records.';
    }
}

async function importCommand({ args, redis, secret, resolvePath }) {
    const file = args.file || args.f;
    if (!file) {
        note('The file to import is required: --file PATH');
        return 1;
    }

    const fits = await checkSecret({ redis, secret });
    if (SECRET_PROBLEMS[fits]) {
        note([SECRET_PROBLEMS[fits], fits === 'wrong' && optionNote('--service.secret')].filter(Boolean).join(' '));
        return 1;
    }

    const options = { redis, secret, file: resolvePath(file) };
    let plan;
    try {
        plan = await withProgress(onProgress => planImport({ ...options, passphrase: args.passphrase === '-' ? null : args.passphrase, onProgress }));
    } catch (err) {
        if (err.code !== 'PassphraseRequired') {
            throw err;
        }
        // only an encrypted file asks for one
        const passphrase = await readPassphrase(args);
        plan = await withProgress(onProgress => planImport({ ...options, passphrase, onProgress }));
    }

    if (!args.yes) {
        await print(args.json ? toJson(publicPlan(plan)) : [...describePlan(plan)].join('\n'));
        HOW_TO_APPLY.forEach((line, i) => note(i ? line : `\n${line}`));
        return 0;
    }

    const choices = { replace: listOf(args.replace), allowUnencrypted: args['allow-unencrypted'] };
    const result = await withProgress(onProgress => applyImport(plan, choices, { onProgress }));
    await print(args.json ? toJson(result) : [...describeResult(result)].join('\n'));
    result.failures.forEach(({ kind, id, reason }) => note(oneLine(`Failed: ${kind}:${id}: ${reason}`)));
    plan.invalid.forEach(({ kind, id, reason }) => note(oneLine(`Not imported: ${kind}:${id}: ${reason}`)));
    return result.failures.length || plan.invalid.length ? 1 : 0;
}

module.exports = { importCommand };
