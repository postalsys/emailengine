'use strict';

// What the Graph, Google and DAV backends share

/**
 * The HTTP status of a failed provider request, from the API error or the OAuth2 request layer
 * @param {Error} err
 * @returns {number|undefined}
 */
function statusOf(err) {
    return err ? err.statusCode || (err.oauthRequest && err.oauthRequest.status) : undefined;
}

/**
 * JSON.parse that answers undefined for anything but an object
 * @param {string} value
 * @returns {Object|undefined}
 */
function readJsonObject(value) {
    try {
        const parsed = JSON.parse(value);
        return parsed && typeof parsed === 'object' ? parsed : undefined;
    } catch {
        return undefined;
    }
}

/**
 * Waits for a removal, treating a 404 as done: what is already gone needs no removing
 * @param {Promise} promise
 * @returns {Promise<void>}
 */
async function ignoreNotFound(promise) {
    try {
        await promise;
    } catch (err) {
        if (statusOf(err) !== 404) {
            throw err;
        }
    }
}

module.exports = { statusOf, readJsonObject, ignoreNotFound };
