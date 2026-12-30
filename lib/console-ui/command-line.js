'use strict';

// What the console has to know about the machine it runs on, to suggest commands that work there.
//
// How to give a command another Redis or another secret: with its options. A variable goes before the
// option when both are given, so where one is set the option alone would do nothing.

const fs = require('fs');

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

/**
 * How EmailEngine is run on this machine: 'container', 'service' (set up by install.sh) or 'plain'
 * @param {Object} [opts]
 * @param {Object} [opts.env]
 * @param {Function} [opts.exists]
 * @returns {string}
 */
function installation({ env = process.env, exists = fs.existsSync } = {}) {
    if (env.KUBERNETES_SERVICE_HOST || exists('/.dockerenv') || exists('/run/.containerenv')) {
        return 'container';
    }
    return exists('/etc/systemd/system/emailengine.service') ? 'service' : 'plain';
}

module.exports = { optionNote, installation };
