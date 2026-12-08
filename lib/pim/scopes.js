'use strict';

// The OAuth2 scopes calendar and contacts access adds to an application. Each feature is a
// three-way choice on the application record: none, read or write (calendarAccess,
// contactsAccess). Only the user's own data is asked for: no shared-calendar scopes, no other
// contacts, no directory.

const { normalizeMsGraphScope } = require('../oauth/scope-checker');

const ACCESS_LEVELS = ['none', 'read', 'write'];

// How the admin pages name each access level
const ACCESS_LABELS = { none: 'No access', read: 'Read only', write: 'Read and write' };

const GOOGLE_SCOPES = {
    calendar: {
        read: ['https://www.googleapis.com/auth/calendar.readonly'],
        write: ['https://www.googleapis.com/auth/calendar']
    },
    contacts: {
        read: ['https://www.googleapis.com/auth/contacts.readonly'],
        write: ['https://www.googleapis.com/auth/contacts']
    },
    tasks: {
        read: ['https://www.googleapis.com/auth/tasks.readonly'],
        write: ['https://www.googleapis.com/auth/tasks']
    }
};

// Graph permission names; the resource host differs per cloud
const GRAPH_PERMISSIONS = {
    calendar: { read: ['Calendars.Read'], write: ['Calendars.ReadWrite'] },
    contacts: { read: ['Contacts.Read'], write: ['Contacts.ReadWrite'] },
    tasks: { read: ['Tasks.Read'], write: ['Tasks.ReadWrite'] }
};

const GRAPH_RESOURCES = {
    global: 'https://graph.microsoft.com',
    'gcc-high': 'https://graph.microsoft.us',
    dod: 'https://dod-graph.microsoft.us',
    china: 'https://microsoftgraph.chinacloudapi.cn'
};

function graphResource(cloud) {
    return GRAPH_RESOURCES[cloud] || GRAPH_RESOURCES.global;
}

function accessOf(appData, feature) {
    const level = appData && appData[`${feature}Access`];
    return ACCESS_LEVELS.includes(level) ? level : 'none';
}

/**
 * The scopes an application asks for on top of its mail scopes
 * @param {string} provider - gmail, gmailService, outlook
 * @param {Object} appData - the application record (calendarAccess, contactsAccess, tasksAccess, cloud)
 * @returns {string[]}
 */
function pimScopes(provider, appData) {
    const scopes = [];
    for (const feature of ['calendar', 'contacts', 'tasks']) {
        const level = accessOf(appData, feature);
        if (level === 'none') {
            continue;
        }
        if (provider === 'gmail' || provider === 'gmailService') {
            scopes.push(...GOOGLE_SCOPES[feature][level]);
        } else if (provider === 'outlook') {
            const base = graphResource(appData.cloud);
            scopes.push(...GRAPH_PERMISSIONS[feature][level].map(permission => `${base}/${permission}`));
        }
    }
    return scopes;
}

/**
 * The scopes a Graph access token for calendar and contacts is requested with, when the account's
 * own token is for another resource (an Outlook account read over IMAP holds an
 * outlook.office.com token). Microsoft issues one access token per resource, and a refresh token
 * redeems for any resource the user consented to.
 * @param {Object} appData
 * @returns {string[]}
 */
function graphTokenScopes(appData) {
    return pimScopes('outlook', appData).concat('offline_access');
}

/**
 * Which access a granted scope list carries for a feature: write, read or none. Scope names are
 * compared without the Graph resource prefix
 * @param {string} provider
 * @param {string[]} grantedScopes
 * @param {string} feature - calendar, contacts or tasks
 * @returns {string}
 */
function grantedAccess(provider, grantedScopes, feature) {
    const graph = provider === 'outlook' || provider === 'outlookService';
    // Graph scopes compared by name, whatever cloud's resource host they carry
    const granted = new Set((grantedScopes || []).map(scope => (graph ? normalizeMsGraphScope(String(scope)) : String(scope))));
    const table = graph ? GRAPH_PERMISSIONS[feature] : GOOGLE_SCOPES[feature];
    if (table.write.some(scope => granted.has(scope))) {
        return 'write';
    }
    if (table.read.some(scope => granted.has(scope))) {
        return 'read';
    }
    return 'none';
}

module.exports = { ACCESS_LEVELS, ACCESS_LABELS, accessOf, pimScopes, graphTokenScopes, grantedAccess };
