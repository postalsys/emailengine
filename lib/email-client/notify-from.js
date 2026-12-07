'use strict';

// Whether a message was received before the account's notifyFrom, the point new messages are
// announced from. IMAP INTERNALDATE has whole seconds and notifyFrom milliseconds, so notifyFrom is
// taken at its whole second: a message from that second is announced. Dependency-free for its tests.

/**
 * @param {Date|string|number} internalDate - When the server received the message
 * @param {Date|string|number|null|undefined} notifyFrom - The account's notifyFrom, or nothing
 * @returns {boolean} true when the message predates notifyFrom and is not announced
 */
function isBeforeNotifyFrom(internalDate, notifyFrom) {
    // no notifyFrom, or a message without a date (a server that sent no INTERNALDATE is queued with
    // null, which new Date() would read as 1970): nothing to drop it for
    if (!notifyFrom || internalDate === null || internalDate === undefined || internalDate === '') {
        return false;
    }
    const from = new Date(notifyFrom).getTime();
    const received = new Date(internalDate).getTime();
    if (!Number.isFinite(from) || !Number.isFinite(received)) {
        // a date that does not parse is no reason to drop a message
        return false;
    }
    return received < Math.floor(from / 1000) * 1000;
}

module.exports = { isBeforeNotifyFrom };
