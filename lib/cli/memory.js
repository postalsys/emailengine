'use strict';

// `emailengine memory`: what fills Redis, and clearing the part of it that is safe to lose

const { listMemoryGroups, measureMemory, describeGroup, clearMemory } = require('../console/memory');
const { oneLine, print, note, table, plural, withProgress, stoppable, toJson } = require('./output');

const UNITS = ['B', 'kB', 'MB', 'GB', 'TB'];
const MAX_ACCOUNTS = 5;

function size(bytes) {
    const unit = bytes < 1 ? 0 : Math.min(UNITS.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
    const value = bytes / 1024 ** unit;
    return `${unit && value < 10 ? value.toFixed(1) : Math.round(value)} ${UNITS[unit]}`;
}

function describeServer({ used, max, policy }) {
    if (used === null) {
        return 'The server does not tell how much memory it uses.';
    }
    const limit = max ? `${size(used)} of ${size(max)} used` : `${size(used)} used, no limit is set`;
    return `Redis: ${limit}${policy ? `, ${oneLine(policy)}` : ''}`;
}

const groupRow =
    measurable =>
    ({ id, label, keys, bytes, share, clearable }) => [
        id,
        label,
        keys,
        ...(measurable ? [size(bytes).padStart(8), `${Math.round(share * 100)}%`.padStart(5)] : []),
        clearable ? 'can be cleared' : ''
    ];

function* describeMemory(report) {
    const { groups, accounts, total, keys, measurable } = report;
    yield describeServer(report);
    yield measurable ? `This EmailEngine: about ${size(total)} in ${plural(keys, 'key')}` : `This EmailEngine: ${plural(keys, 'key')}`;
    yield '';
    yield table(groups.filter(group => group.keys || group.bytes).map(groupRow(measurable)));
    if (accounts.length) {
        yield '';
        yield 'Largest accounts:';
        yield table(accounts.slice(0, MAX_ACCOUNTS).map(({ account, bytes }) => [`  ${oneLine(account)}`, size(bytes).padStart(8)]));
    }
    if (groups.some(({ clearable, keys: count }) => clearable && count)) {
        yield '';
        yield 'To see what clearing a group would remove: emailengine memory --clear ID';
    }
}

const targetName = ({ source, route, account, url }) =>
    oneLine(`${url || 'no address'} (${source === 'global' ? 'default webhook' : `${source} ${route || account}`})`);

function* describeFailures({ total, sampled, reasons, targets }) {
    if (!sampled) {
        return;
    }
    yield '';
    yield sampled < total ? `Of the newest ${sampled} of ${total}:` : 'Why they failed:';
    yield table(
        targets.length
            ? targets.map(target => [target.count, targetName(target), target.answer === null ? '' : `last answer ${oneLine(target.answer)}`])
            : reasons.map(({ count, reason }) => [count, oneLine(reason)])
    );
}

async function previewCommand({ args, redis, secret }, signal) {
    const id = args.clear;
    // First, as it refuses a group that does not exist
    const { label, clearable, failures } = await describeGroup({ redis, secret, id, signal });
    const { groups, measurable } = await withProgress(onProgress => measureMemory({ redis, onProgress, signal }));
    const group = groups.find(entry => entry.id === id);
    if (args.json) {
        await print(toJson({ ...group, failures }));
        return 0;
    }
    if (!clearable) {
        await print(`${label} can not be cleared, it is in use.`);
        return 1;
    }
    const lines = [`${label}: ${plural(group.keys, 'entry', 'entries')}${measurable ? `, about ${size(group.bytes)}` : ''}`];
    await print([...lines, ...(failures ? describeFailures(failures) : [])].join('\n'));
    if (group.keys) {
        note('\nNothing was cleared yet, add --yes to remove them. They can not be brought back.');
    }
    return 0;
}

async function clearCommand({ args, redis }, signal) {
    const result = await withProgress(onProgress => clearMemory({ redis, id: args.clear, onProgress, signal }));
    const { removed, freed } = result;
    await print(args.json ? toJson(result) : `${plural(removed, 'entry', 'entries')} removed${freed ? `, about ${size(freed)} freed` : ''}.`);
    return 0;
}

async function memoryCommand(context) {
    const { args, redis } = context;
    if ('clear' in args) {
        if (typeof args.clear !== 'string' || !args.clear) {
            const ids = listMemoryGroups().filter(({ clearable }) => clearable);
            throw Object.assign(new Error(`Say which group to clear: ${ids.map(({ id }) => id).join(', ')}`), { code: 'GroupRequired' });
        }
        return await stoppable(signal => (args.yes ? clearCommand : previewCommand)(context, signal));
    }
    const report = await stoppable(signal => withProgress(onProgress => measureMemory({ redis, onProgress, signal })));
    await print(args.json ? toJson(report) : [...describeMemory(report)].join('\n'));
    if (!report.measurable && !args.json) {
        note('\nThis Redis does not tell the size of keys, so only their numbers are shown.');
    }
    return 0;
}

module.exports = { memoryCommand };
