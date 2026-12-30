'use strict';

// `emailengine setup`: the setup of a new server. With options it writes them and ends, for scripts.
// Without any it opens the console, which asks.

const { applySetup } = require('../console');
const { note, print, toJson } = require('./output');

const SETTINGS = { 'service-url': 'serviceUrl', locale: 'locale', timezone: 'timezone', webhooks: 'webhooks' };
const VALUES = [...Object.keys(SETTINGS), 'license'];
const ANSWERS = [...VALUES, 'trial', 'random-password', 'token'];

/** Whether the command line answers anything, so that nobody has to be asked */
const hasAnswers = args => ANSWERS.some(name => name in args);

async function setupCommand({ args, redis }) {
    // Most likely a variable that is not set. Going on would look like it had worked
    const empty = VALUES.find(name => name in args && !args[name]);
    if (empty) {
        note(`--${empty} is given without a value`);
        return 1;
    }
    const settings = Object.fromEntries(Object.entries(SETTINGS).map(([option, key]) => [key, args[option]]));
    let result;
    try {
        result = await applySetup({
            redis,
            settings,
            license: args.license,
            trial: args.trial,
            password: args['random-password'],
            token: args.token
        });
    } catch (err) {
        if (err.password) {
            note('The admin password was changed before this error');
            await print(`Admin password: ${err.password}`);
        }
        if (!err.code) {
            throw err;
        }
        note(err.message);
        return 1;
    }
    if (args.json) {
        await print(toJson({ settings: result.settings, password: result.password, token: result.token, license: !!result.license }));
        return 0;
    }
    note('The setup was written. It applies when EmailEngine starts.');
    const secrets = [
        ['Admin password', result.password],
        ['Access token', result.token]
    ].filter(([, value]) => value);
    if (secrets.length) {
        await print(secrets.map(([name, value]) => `${name}: ${value}`).join('\n'));
    }
    return 0;
}

module.exports = { setupCommand, hasAnswers };
