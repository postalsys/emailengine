'use strict';

// `emailengine accounts`: pausing accounts and starting them again (lib/account-hold.js)

const { listHeldAccounts, holdAccounts, releaseAccounts, releaseAllAccounts } = require('../console');
const { listOf, oneLine, print, note, plural, withProgress } = require('./output');

const requested = args => listOf(args.account).concat(listOf(args.a));

async function pausedCommand({ args, redis }) {
    const accounts = await listHeldAccounts(redis);
    if (args.json) {
        await print(JSON.stringify(accounts, null, 2));
    } else if (accounts.length) {
        await print(
            accounts
                .map(({ account, since, reason }) => [oneLine(account), since ? new Date(since).toISOString() : '-', reason || '-'])
                .map(row => row.join('\t'))
                .join('\n')
        );
    } else {
        note('No accounts are paused.');
    }
    return 0;
}

async function pauseCommand({ args, redis }) {
    const accounts = requested(args);
    if (!accounts.length) {
        note('The accounts to pause are required: --account ID, repeatable');
        return 1;
    }
    const { held, missing, applied } = await holdAccounts(redis, accounts, { reason: 'operator' });
    if (held.length) {
        await print(`${plural(held.length, 'account')} paused. ${applied ? 'The running server disconnects them.' : 'It applies when the server starts.'}`);
    }
    missing.forEach(account => note(`Account "${account}" was not found`));
    return missing.length ? 1 : 0;
}

async function startCommand({ args, redis }) {
    const accounts = requested(args);
    if (!accounts.length && !args.all) {
        note('The accounts to start are required: --account ID, repeatable, or --all');
        return 1;
    }
    const { released, notHeld, applied } = await withProgress(onProgress =>
        args.all ? releaseAllAccounts(redis, { onProgress }) : releaseAccounts(redis, accounts, { onProgress })
    );
    await print(
        released.length
            ? `${plural(released.length, 'account')} released. ${applied ? 'The running server connects them.' : 'The server connects them when it starts.'}`
            : 'No accounts were paused.'
    );
    notHeld.forEach(account => note(`Account "${account}" is not paused`));
    return notHeld.length ? 1 : 0;
}

module.exports = { pausedCommand, pauseCommand, startCommand };
