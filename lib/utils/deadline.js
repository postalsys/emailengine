'use strict';

// A time limit for synchronous work on content somebody else wrote: a template, a recurrence rule,
// the HTML of a message. Nothing on the thread can stop such a call once it runs, a timer included,
// but V8 can: code entered through vm.Script with a timeout is terminated wherever it is, the
// functions it calls included.
//
// What it does not do:
// - It limits time, not memory. Input and output still need size limits of their own.
// - No finally block and no catch of the terminated code runs, so nothing inside may hold state that
//   has to be cleaned up (a lock, a counter, a half-written shared object).
// - It covers synchronous work only. A promise returned by the function is not waited for.

const vm = require('vm');

const context = vm.createContext({ run: null });
const script = new vm.Script('run()');

class DeadlineError extends Error {
    constructor() {
        super('The operation took too long and was stopped');
        this.name = 'DeadlineError';
        this.code = 'DeadlineExceeded';
        this.statusCode = 422;
    }
}

/**
 * Runs a synchronous function and stops it when it takes too long
 * @param {number} ms
 * @param {Function} fn
 * @returns {*} what the function returned
 * @throws {DeadlineError} when it was stopped, or whatever the function threw
 */
function runWithDeadline(ms, fn) {
    context.run = fn;
    try {
        return script.runInContext(context, { timeout: Math.max(1, Math.ceil(ms)) });
    } catch (err) {
        throw err && err.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT' ? new DeadlineError() : err;
    } finally {
        context.run = null;
    }
}

/**
 * One time budget shared by the parts of a request, a listing or a sync round: a limit per part would
 * let a thousand parts take a thousand times as long
 * @param {number} total - milliseconds for all parts together
 * @param {Object} [opts]
 * @param {number} [opts.each] - the most one part may take
 * @param {number} [opts.floor] - what a part may still take once the budget is spent. 0, the default,
 *   refuses it; a few milliseconds let the ordinary parts of a listing through behind costly ones
 * @returns {{run: Function}} run(fn) calls the function under what is left
 */
function createBudget(total, { each = Infinity, floor = 0 } = {}) {
    let left = total;
    return {
        run(fn) {
            const limit = Math.max(Math.min(left, each), floor);
            // the timer can fire a moment early, so less than a millisecond is nothing
            if (limit < 1) {
                throw new DeadlineError();
            }
            const start = performance.now();
            try {
                return runWithDeadline(limit, fn);
            } finally {
                left -= performance.now() - start;
            }
        }
    };
}

module.exports = { runWithDeadline, createBudget, DeadlineError };
