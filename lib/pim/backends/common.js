'use strict';

// What the Graph, Google and DAV backends share

const { statusError } = require('../../utils/status-error');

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

/**
 * A provider's "not found" (404, Google's 410 for something deleted, Graph's MessageNotFound) as
 * our own 404
 * @param {Error} err
 * @param {string} code - the error code to answer with, e.g. TaskNotFound
 * @param {string} what - what was not found, for the message
 * @returns {Error}
 */
function notFoundError(err, code, what) {
    const status = statusOf(err);
    if (status === 404 || status === 410 || (err && err.code === 'MessageNotFound')) {
        return statusError(`${what} was not found`, code, 404);
    }
    return err;
}

/**
 * Waits for a provider request, answering its "not found" as our own 404
 * @param {Promise} promise
 * @param {string} code - e.g. TaskNotFound
 * @param {string} what - e.g. Task
 * @returns {Promise<*>}
 */
async function orNotFound(promise, code, what) {
    try {
        return await promise;
    } catch (err) {
        throw notFoundError(err, code, what);
    }
}

module.exports = { statusOf, readJsonObject, ignoreNotFound, notFoundError, orNotFound };
