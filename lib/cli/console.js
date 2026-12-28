'use strict';

// `emailengine console`: the control panel in the terminal. Everything it does goes through
// lib/console, like the commands.

const texts = require('../console-ui/texts');

/**
 * Opens the console and resolves with the exit code once it is closed
 * @returns {Promise<number>}
 */
async function consoleCommand() {
    if (process.platform === 'win32') {
        // textdesk does not support the Windows terminal yet
        process.stderr.write(`${texts.windows}\n`);
        return 1;
    }
    if (!process.stdin.isTTY || !process.stdout.isTTY) {
        process.stderr.write(`${texts.noTerminal}\n`);
        return 1;
    }

    // Log lines would be written over the screen
    require('../logger').level = 'silent';

    const { NodeTerminal } = require('textdesk');
    const tools = require('../console');
    const { Console } = require('../console-ui/console');
    const context = await tools.getContext();
    const connection = tools.describeConnection(require('../db').REDIS_CONF);
    // No clipboard programs: EmailEngine never runs other programs. The terminal copies instead
    await new Console({ tools, context, connection, terminal: new NodeTerminal({ clipboardTools: false }) }).run();
    return 0;
}

module.exports = { consoleCommand };
