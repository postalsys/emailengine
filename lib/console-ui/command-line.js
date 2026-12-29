'use strict';

/**
 * A command with an environment variable in front of it, as the shell of the system takes it. On
 * Windows that is PowerShell, the default of its terminal
 * @param {string} name - Name of the variable
 * @param {string} value - Its value, quoted if it needs to be
 * @param {string} command
 * @param {string} [platform]
 * @returns {string}
 */
function commandWithVariable(name, value, command, platform = process.platform) {
    return platform === 'win32' ? `$env:${name}=${value || '""'}; ${command}` : `${name}=${value} ${command}`;
}

module.exports = { commandWithVariable };
