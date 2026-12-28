'use strict';

const fs = require('fs');

/**
 * Tells why a message was returned
 * @param {Object} opts
 * @param {string} opts.file - Path of the bounce message, an EML file
 * @returns {Promise<Object>} What bounceDetect() finds, with the category of the response added
 */
async function checkBounce({ file }) {
    // Loaded here, because the model of the classifier is large and nothing else needs it
    const { bounceDetect } = require('../bounce-detect');
    const bounceClassifier = require('@postalsys/bounce-classifier');

    await bounceClassifier.initialize();
    const bounce = await bounceDetect(fs.createReadStream(file));
    const { response } = bounce || {};
    if (response && response.message) {
        const { label, action, blocklist, retryAfter } = (await bounceClassifier.classify(response.message)) || {};
        Object.assign(
            response,
            label ? { category: label } : {},
            action ? { recommendedAction: action } : {},
            blocklist ? { blocklist } : {},
            retryAfter ? { retryAfter } : {}
        );
    }
    return bounce;
}

module.exports = { checkBounce };
