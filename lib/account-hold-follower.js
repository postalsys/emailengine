'use strict';

// The main thread's side of the stored account holds (lib/account-hold.js): the set of accounts it
// keeps out of the assignment, brought in line with Redis at startup and on every announced change.
// Kept apart from server.js, with what it needs of the assignment passed in, so it can be tested
// without the main thread.

const { HOLD_KEY, PAUSED_STATE, holdChannel, diffHolds, storePausedState, accountPausedError } = require('./account-hold');
const { publishRevocation } = require('./revocation-events');

class AccountHoldFollower {
    /**
     * @param {Object} opts
     * @param {Object} opts.redis - The client of lib/db.js
     * @param {Object} opts.logger
     * @param {Function} opts.getRunIndex - The run index of this server
     * @param {Function} opts.disconnect - async account => whether no worker holds the account any more
     * @param {Function} opts.connect - async accounts => queues released accounts for assignment
     * @param {Function} opts.stateChanged - (account, state) => tells the listeners of the admin UI
     */
    constructor({ redis, logger, getRunIndex, disconnect, connect, stateChanged }) {
        Object.assign(this, { redis, logger, getRunIndex, disconnect, connect, stateChanged });
        this.held = new Set();
        this.chain = Promise.resolve();
        this.subscriber = null;
    }

    has(account) {
        return this.held.has(account);
    }

    /**
     * Drops a deleted account
     * @param {string} account
     */
    forget(account) {
        this.held.delete(account);
    }

    /**
     * The error for an operation on a held account, or null
     * @param {string} account
     * @returns {Error|null}
     */
    refusal(account) {
        return this.held.has(account) ? accountPausedError() : null;
    }

    /**
     * Brings the holds in line with Redis: accounts held since are disconnected, released ones are
     * queued for assignment. One run at a time, in order, so an older read never overrides a newer one
     * @returns {Promise<void>}
     */
    sync() {
        const run = this.chain.then(() => this.syncOnce());
        this.chain = run.catch(() => false);
        return run;
    }

    async syncOnce() {
        const { added, removed } = diffHolds(this.held, await this.redis.hkeys(HOLD_KEY));

        const paused = [];
        for (const account of added) {
            // Held before the disconnect, so an assignment pass running meanwhile passes it over
            this.held.add(account);
            if (await this.disconnect(account)) {
                paused.push(account);
            } else {
                // still with its worker; the next run tries again
                this.held.delete(account);
            }
        }
        if (paused.length) {
            await storePausedState(this.redis, paused, this.getRunIndex());
            paused.forEach(account => this.stateChanged(account, PAUSED_STATE));
            // ends the open sessions of the IMAP proxy
            await publishRevocation({ type: 'hold' });
            this.logger.info({ msg: 'Accounts paused', accounts: paused.length, held: this.held.size });
        }

        if (removed.length) {
            removed.forEach(account => this.held.delete(account));
            this.logger.info({ msg: 'Accounts released from pause', accounts: removed.length, held: this.held.size });
            await this.connect(removed);
        }
    }

    /**
     * Listens for announced changes. The listener doubles as the sign that a server is running
     * (isServerListening()), so it is opened whether or not an account is held
     * @returns {Promise<void>}
     */
    async start() {
        const syncNow = () => this.sync().catch(err => this.logger.error({ msg: 'Failed to follow the account holds', err }));

        this.subscriber = this.redis.duplicate();
        this.subscriber.on('error', err => this.logger.warn({ msg: 'Account hold subscriber error', err }));
        this.subscriber.on('message', syncNow);
        await this.subscriber.subscribe(holdChannel(this.redis));
        // A change announced while the connection was down is lost. ioredis subscribes again on its own
        this.subscriber.on('ready', syncNow);
    }
}

module.exports = { AccountHoldFollower };
