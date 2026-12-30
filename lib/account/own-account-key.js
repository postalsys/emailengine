'use strict';

// Which per-account Redis keys belong to one account.
//
// The per-account keys are `<prefix>iam:<account>:<suffix>`, and an account id is free text that
// may contain ":" itself. A glob of `iam:<account>:*` therefore also matches every key of an
// account whose id begins with this one and a colon (`iam:tenant:*` covers `tenant:x`), so a
// delete or a flush of one account used to take another tenant's index with it. The suffix is
// a fixed vocabulary, which is what tells the two apart: the key is this account's only when what
// follows its id is one of the shapes EmailEngine writes.

// `g` (the gateway counters), `announced-in` (the Graph announced set), `h:<hash>` (a mailbox
// status hash), `l:<hash>` and `n:<hash>` (a mailbox's message list and notifications). The hash
// is mailboxPathHash(), a base36 number
const ACCOUNT_KEY_SUFFIX = /^(?:g|announced-in|[hln]:[0-9a-z]+)$/;

// What lib/pim/index-store.js and lib/pim/backends/dav.js write. Kept apart because a flush, which
// rebuilds the mail index, leaves these in place: `pim:s` also holds the push subscriptions
const PIM_KEY_SUFFIX = /^pim:(?:s|st|dav|c:(?:calendar|contacts|tasks)|i:(?:calendar|contacts|tasks):[0-9a-f]{20})$/;

/**
 * A predicate telling whether a key matched by the account's `iam:<account>:*` glob really
 * belongs to the account, for filtering a scan.
 *
 * @param {String} prefix - REDIS_PREFIX
 * @param {String} account - the account id
 * @returns {Function} key => Boolean
 */
function ownAccountKeyFilter(prefix, account, { pim = false } = {}) {
    let head = `${prefix}iam:${account}:`;
    return key => {
        if (typeof key !== 'string' || !key.startsWith(head)) {
            return false;
        }
        const suffix = key.slice(head.length);
        return ACCOUNT_KEY_SUFFIX.test(suffix) || (pim && PIM_KEY_SUFFIX.test(suffix));
    };
}

/**
 * Whether one key belongs to the account, see ownAccountKeyFilter().
 *
 * @param {String} prefix - REDIS_PREFIX
 * @param {String} account - the account id
 * @param {String} key - a key the scan returned
 * @returns {Boolean}
 */
function isOwnAccountKey(prefix, account, key) {
    return ownAccountKeyFilter(prefix, account)(key);
}

module.exports = { isOwnAccountKey, ownAccountKeyFilter, ACCOUNT_KEY_SUFFIX, PIM_KEY_SUFFIX };
