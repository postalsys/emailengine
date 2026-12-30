'use strict';

// A limit on what one event listing may hold. The listing is filtered and paged by EmailEngine, so all
// of it is in memory at once, and the caller chooses the window and the calendars. Counted while the
// provider is still answering: once the list is complete the memory is already used

const { statusError } = require('../utils/status-error');

const MAX_LISTED_EVENTS = 10000;
const MAX_LISTED_BYTES = 32 * 1024 * 1024;

/**
 * @returns {Function} (count, size) => void, adds to the listing and throws once it is too large
 */
function listingLimit() {
    let items = 0;
    let bytes = 0;
    return (count, size = 0) => {
        items += count;
        bytes += size;
        if (items > MAX_LISTED_EVENTS || bytes > MAX_LISTED_BYTES) {
            throw statusError('The window holds too many events, ask for a shorter one', 'ListingTooLarge', 400);
        }
    };
}

module.exports = { listingLimit, MAX_LISTED_EVENTS };
