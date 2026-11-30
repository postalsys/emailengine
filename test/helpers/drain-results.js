'use strict';

// Preloaded by test/run-tests.js (DRAIN_RESULTS_FLAGS) into the runner and every test file's main
// thread, so that every result reaches the runner: the "lost results" of .claude/rules/testing.md,
// which has the measurements. Under --test-force-exit Node calls process.exit() as soon as its
// reporter stream has unpiped from stdout, which only means everything was handed to stdout.write():
// with the reader slow, the pipe fills, the rest waits in the process's own write queue, and the exit
// discarded it. The exit therefore waits for that queue to empty first.

const fs = require('node:fs');
const { isMainThread } = require('node:worker_threads');

// How long an exit waits for stdout before ending the process anyway: a reader that is alive but has
// stopped reading must not keep a process, the stall watchdog's own exit included, from ending.
// EE_DRAIN_FLUSH_TIMEOUT (ms) only shortens it for the test that waits it out
const FLUSH_TIMEOUT = Number(process.env.EE_DRAIN_FLUSH_TIMEOUT) || 10 * 1000;

// Not in a worker thread, where process.exit() ends only the thread and stdout is not the process's
if (isMainThread) {
    const exit = process.exit;
    // The arguments are handed on exactly as they came. A forced exit calls process.exit() with
    // none, which keeps the failing process.exitCode the test runner has set; process.exit(undefined)
    // is a different call that resets the code to 0, and a run with failed tests then ends as a pass
    process.exit = function (...args) {
        if (!process.stdout.writableLength) {
            return exit.apply(process, args);
        }
        // a write's callback runs once everything queued before it is written, or the pipe failed;
        // whichever comes first ends the process, so the other never runs
        process.stdout.write('', () => exit.apply(process, args));
        setTimeout(() => {
            // report it, or the cut-off output would look complete
            try {
                fs.writeSync(
                    2,
                    `drain-results: stdout did not flush within ${FLUSH_TIMEOUT} ms, exiting with ${process.stdout.writableLength} bytes unwritten\n`
                );
            } catch {
                // nowhere to say it, the exit still has to happen
            }
            exit.apply(process, args);
        }, FLUSH_TIMEOUT);
    };
}
