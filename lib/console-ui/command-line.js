'use strict';

// How to give a command another Redis or another secret: with its options. A variable goes before the
// option when both are given, so where one is set the option alone would do nothing.

const VARIABLES = {
    '--dbs.redis': ['EENGINE_REDIS', 'REDIS_URL'],
    '--service.secret': ['EENGINE_SECRET']
};

/**
 * What to know before an option is used here
 * @param {string} option
 * @param {Object} [env]
 * @returns {string} Empty when the option works as it is
 */
function optionNote(option, env = process.env) {
    const name = VARIABLES[option].find(variable => env[variable]);
    return name ? `${name} is set here and is used instead of ${option}. Unset it first.` : '';
}

module.exports = { optionNote };
