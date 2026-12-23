'use strict';

/**
 * How often an IMAP connection restarts IDLE (ImapFlow's `maxIdleTime`) and which command keeps it
 * alive on a server without IDLE (`missingIdleCommand`).
 *
 * A few providers get a built-in value, an interval learned from the account's own dropped idle
 * sessions (lib/email-client/imap/adaptive-idle.js) can shorten it, and an account can set its own
 * `imap.maxIdleTime` for a server, or something in front of it, that drops a connection left idle
 * for a few minutes without sending BYE. The account value wins over both.
 *
 * Kept free of connection and Redis code so the rules can be tested on their own.
 */

// How often a Coremail server without IDLE is polled
const COREMAIL_POLL_INTERVAL = 55 * 1000;

const PROVIDER_IDLE_SETTINGS = [
    // Rambler supports IDLE but needs it restarted frequently
    { host: /\.rambler\.ru$/i, maxIdleTime: 55 * 1000 },
    // 163.com (Coremail) does not support IDLE and ignores NOOP for idle timer reset.
    // Use STATUS as the keepalive command - it counts as real activity for the server.
    // NetEase's other Coremail hosts are recognized by applyServerIdleSettings(); this entry also
    // covers its business mail (imap.qiye.163.com), which has no IDLE either but a greeting of its own
    { host: /\.163\.com$/i, maxIdleTime: COREMAIL_POLL_INTERVAL, missingIdleCommand: 'STATUS' },
    // Break IDLE at least once every three minutes
    { host: /\.yahoo\.com$/i, maxIdleTime: 3 * 60 * 1000 },
    // TransIP drops a session 30 seconds after the client last wrote, without BYE. This is the
    // server the learned interval was written for, and what it learns there (60% of the 30 seconds)
    { host: /(^|\.)transip\.email$/i, maxIdleTime: 18 * 1000 }
];

// Hosts whose dropped sessions teach nothing, because no interval can prevent them
const NO_IDLE_LEARNING_HOSTS = [
    // Vimexx ends every session after about six minutes whatever the client writes (a session cap
    // on their proxy, which they declined to change). Learning would find an interval, see it make
    // no difference and drop it again, once a day and after every restart, for each account
    /(^|\.)zxcs\.nl$/i
];

/**
 * Whether an account on this host learns an IDLE restart interval from its dropped sessions
 * @param {string} host - IMAP server host
 * @returns {boolean}
 */
function learnsIdleInterval(host) {
    return !NO_IDLE_LEARNING_HOSTS.some(entry => entry.test(host || ''));
}

/**
 * Sets the IDLE options on a connection config that is about to be handed to ImapFlow
 * @param {Object} imapConfig - The ImapFlow config, modified in place
 * @param {Object} [accountImap] - The account's stored `imap` object. Read on its own because an
 *   OAuth2 account builds its connection config without it
 * @param {number} [learned] - The interval the account learned, see adaptive-idle.js
 */
function applyIdleSettings(imapConfig, accountImap, learned) {
    const provider = PROVIDER_IDLE_SETTINGS.find(entry => entry.host.test(imapConfig.host || ''));
    if (provider) {
        imapConfig.maxIdleTime = provider.maxIdleTime;
        if (provider.missingIdleCommand) {
            imapConfig.missingIdleCommand = provider.missingIdleCommand;
        }
    }

    // What the account's own drops taught (lib/email-client/imap/adaptive-idle.js), only ever shorter
    // than what would apply without it
    if (learned > 0) {
        imapConfig.maxIdleTime = imapConfig.maxIdleTime > 0 ? Math.min(imapConfig.maxIdleTime, learned) : learned;
    }

    // An interval the operator set for the account wins over anything learned
    if (accountImap?.maxIdleTime) {
        imapConfig.maxIdleTime = accountImap.maxIdleTime;
    }
}

/**
 * Whether a connected server is Coremail without IDLE. Coremail runs 163.com, 126.com and 188.com,
 * and companies and universities host it under names of their own, so it is recognized by what it
 * says about itself: the greeting ("Coremail System IMap Server Ready") or the name in its ID
 * response ("Coremail Imap"). An installation that advertises IDLE (yeah.net) needs no polling
 * @param {Object} imapClient - A connected ImapFlow client
 * @returns {boolean}
 */
function isPollingCoremail(imapClient) {
    const identified = /^Coremail\b/i.test(imapClient.greeting || '') || /^Coremail\b/i.test(imapClient.serverInfo?.name || '');
    return identified && !imapClient.capabilities?.has('IDLE');
}

/**
 * Sets the polling options that depend on the server software, which is known only once the
 * connection is up. ImapFlow reads both when it starts to poll, after a folder is selected.
 * An interval the connection already has (the account's own, a learned one, a provider's) is kept
 * @param {Object} imapClient - A connected ImapFlow client, modified in place
 */
function applyServerIdleSettings(imapClient) {
    if (!isPollingCoremail(imapClient)) {
        return;
    }
    imapClient.missingIdleCommand = 'STATUS';
    if (!imapClient.maxIdleTime) {
        imapClient.maxIdleTime = COREMAIL_POLL_INTERVAL;
    }
}

// How long the command connection may sit unused before it closes itself (ImapFlow's socket
// inactivity timeout, answered by a quiet close and a reconnect on the next command)
const COMMAND_SOCKET_TIMEOUT = 60 * 1000;

/**
 * Inactivity timeout for the command connection. That connection never IDLEs, so a server or a
 * proxy in front of it that drops a session left quiet for less than a minute (TransIP's cuts one at
 * 30 seconds, without BYE) used to tear it down from the other end, logged as a connection error.
 * When an IDLE restart interval is set for the account or its provider, that is the time the server
 * is known to tolerate, so the command connection closes itself by then instead
 * @param {number} [maxIdleTime] - The connection's ImapFlow `maxIdleTime`
 * @returns {number} Milliseconds
 */
function commandSocketTimeout(maxIdleTime) {
    return maxIdleTime > 0 ? Math.min(COMMAND_SOCKET_TIMEOUT, maxIdleTime) : COMMAND_SOCKET_TIMEOUT;
}

module.exports = { applyIdleSettings, applyServerIdleSettings, isPollingCoremail, learnsIdleInterval, commandSocketTimeout, COMMAND_SOCKET_TIMEOUT };
