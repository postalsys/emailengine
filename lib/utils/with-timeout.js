'use strict';

/**
 * Rejects when a promise takes longer than ms. The promise itself is not cancelled, so use this
 * only for work that may finish unobserved; the timer is unref'd and does not keep a process alive
 * @param {Promise} promise
 * @param {number} ms
 * @param {string} label - names what timed out in the error message
 * @returns {Promise}
 */
const withTimeout = (promise, ms, label) =>
    Promise.race([
        promise,
        new Promise((resolve, reject) => setTimeout(() => reject(new Error(`${label} timed out after ${Math.round(ms / 1000)}s`)), ms).unref())
    ]);

module.exports = { withTimeout };
