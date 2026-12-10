'use strict';

// The calendars, contacts and tasks list pages of an account: load the account, read the list
// from the provider, and render the page. When the provider cannot be read (no CalDAV or CardDAV
// server found, syncing switched off, the provider refused) the answer is the page with its tabs
// and the reason, instead of the generic error page, which named a provider 404 "Requested page
// not found" and dropped why.

const { redis } = require('../db');
const { Account } = require('../account');
const getSecret = require('../get-secret');
const { browseNav } = require('../pim/ui-format');
const { throwAsBoom } = require('./route-helpers');

const PAGES = {
    calendars: { title: 'Calendars', icon: 'icon-[tabler--calendar]', noun: 'calendars' },
    contacts: { title: 'Contacts', icon: 'icon-[tabler--address-book]', noun: 'contacts' },
    tasks: { title: 'Tasks', icon: 'icon-[tabler--checklist]', noun: 'tasks' }
};

/**
 * @param {Object} request - hapi request (params.account)
 * @param {Object} h - hapi toolkit
 * @param {Function} call - the main thread call
 * @param {String} op - the pimCall operation that lists the page's collections
 * @param {String} page - calendars, contacts or tasks
 * @param {Function} render - `({ accountObject, accountData, result }) => response`
 */
async function listPage(request, h, call, op, page, render) {
    const accountObject = new Account({ redis, account: request.params.account, call, secret: await getSecret() });
    const accountData = await accountObject.loadAccountData().catch(throwAsBoom);
    let result;
    try {
        result = await accountObject.pimCall(op);
    } catch (err) {
        request.logger.warn({ msg: 'Failed to read from the provider', account: accountData.account, op, err });
        const status = (err.output && err.output.statusCode) || err.statusCode || 500;
        // a coded error explains itself (DavNotFound, NotSyncing); an unexpected one is not shown
        const reason = status < 500 || err.code ? err.message : 'The provider did not answer. Try again later.';
        // the page explains, the status still says it failed (as the error page's did)
        return h
            .view(
                'accounts/pim-unavailable',
                Object.assign({ pageTitle: `${PAGES[page].title} - ${accountData.email}`, menuAccounts: true, account: accountData, reason }, PAGES[page], {
                    browseNav: browseNav(accountData.account, page)
                })
            )
            .code(status);
    }
    return render({ accountObject, accountData, result });
}

module.exports = listPage;
