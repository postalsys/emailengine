'use strict';

const fs = require('fs');
const os = require('os');
const pathlib = require('path');

/**
 * Makes sure that a packaged binary has a directory to unpack files into.
 *
 * pkg unpacks a compressed file to disk when it is opened or read asynchronously, the translation
 * catalogs at startup among them. Newer pkg releases do that in ~/.cache/pkg and have no fallback, so
 * the binary exited at startup for a service user without a writable home directory: install.sh used
 * to name the binary itself as the home (ENOTDIR), and a hardened systemd unit can make it read-only
 * (EROFS). Such a process gets a directory of its own under the temporary directory instead, which is
 * removed when it exits.
 *
 * Has to run before anything reads a file of the snapshot. Worker threads share the environment of
 * the main thread, so one call covers them all.
 *
 * @param {Object} [options] - Replacements for tests
 * @returns {string|null} The fallback directory, null when none was needed or none could be made
 */
function ensurePkgCacheDir({ packaged = !!process.pkg, env = process.env, homedir = os.homedir, tmpdir = os.tmpdir } = {}) {
    if (!packaged || env.PKG_NATIVE_CACHE_PATH) {
        return null;
    }

    try {
        // The same steps pkg takes. Asking for write permission is not enough, Windows does not
        // answer that from the access list of the directory
        const cacheDir = pathlib.join(homedir(), '.cache', 'pkg');
        fs.mkdirSync(cacheDir, { recursive: true });
        fs.rmdirSync(fs.mkdtempSync(pathlib.join(cacheDir, 'tmp-')));
        return null;
    } catch {
        // not usable, or the user has no home directory at all
    }

    let fallback;
    try {
        // A new directory with a random name that only this user can enter, and not a fixed path:
        // whoever creates a fixed path in a shared directory first controls what is read from it
        fallback = fs.mkdtempSync(pathlib.join(tmpdir(), 'emailengine-'));
    } catch {
        // pkg fails with an error that names its own directory
        return null;
    }

    env.PKG_NATIVE_CACHE_PATH = fallback;
    process.once('exit', () => {
        try {
            fs.rmSync(fallback, { recursive: true, force: true });
        } catch {
            // left for the system to clean up
        }
    });

    return fallback;
}

module.exports = { ensurePkgCacheDir };
