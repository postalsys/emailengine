'use strict';

/**
 * The packages an installed EmailEngine can load, as opposed to development tooling.
 *
 * @param {Object} lockfile - Parsed package-lock.json
 * @returns {Map<String, Boolean>} `name@version` to whether every install has it. An optional package
 *     (a prebuilt addon of another platform) may be missing from node_modules
 */
function runtimePackages(lockfile) {
    const result = new Map();
    for (const [path, entry] of Object.entries(lockfile.packages)) {
        // the root itself, and what only development packages need
        if (!path || entry.dev) {
            continue;
        }
        const id = `${entry.name || path.replace(/^.*node_modules\//, '')}@${entry.version}`;
        const required = !entry.optional && !entry.devOptional;
        result.set(id, required || result.get(id) || false);
    }
    return result;
}

module.exports = { runtimePackages };
