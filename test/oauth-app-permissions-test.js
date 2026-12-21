'use strict';

// An OAuth2 application's page lists what the app has to be granted at the provider
// (lib/oauth/app-permissions.js). The page once hand-wrote the mail scopes and left out the calendar,
// contacts, tasks and custom scopes, so an Outlook app set to read and write calendars told the
// operator to enable Mail.ReadWrite and offline_access only, and every sign-in then failed consent.
// The checks below compare the list against the scopes the real client asks for, built from a
// stored app through oauth2Apps.getClient(), so the two cannot drift apart again.

const test = require('node:test');
const assert = require('node:assert').strict;

const { oauth2Apps } = require('../lib/oauth2-apps');
const { appPermissions } = require('../lib/oauth/app-permissions');
const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');

const createdIds = [];

registerRedisTeardown(redis, async () => {
    for (const id of createdIds) {
        try {
            await oauth2Apps.del(id);
        } catch (err) {
            // ignore
        }
    }
});

async function storedApp(data) {
    const res = await oauth2Apps.create(Object.assign({ name: 'Permissions test', clientId: 'cid', clientSecret: 'secret' }, data));
    createdIds.push(res.id);
    return oauth2Apps.get(res.id);
}

// Scope names compared without their resource host, which the page drops for Microsoft scopes
const bare = scope => scope.replace(/^https:\/\/[^/]+\/(auth\/)?/, '');

// every scope requested; the Left out row lists what is not
const listed = permissions =>
    permissions.rows
        .filter(row => row.id !== 'skip')
        .flatMap(row => row.scopes)
        .map(bare);

const row = (permissions, id) => permissions.rows.find(entry => entry.id === id);

test('the app page lists every scope the sign-in asks for', async t => {
    const cases = {
        'Outlook, MS Graph API': {
            provider: 'outlook',
            baseScopes: 'api',
            authority: 'common',
            redirectUrl: 'https://ee.example.com/oauth',
            calendarAccess: 'write',
            contactsAccess: 'read',
            extraScopes: ['https://graph.microsoft.com/Files.Read', 'User.Read'],
            skipScopes: ['Mail.Send']
        },
        'Outlook, IMAP and SMTP': {
            provider: 'outlook',
            baseScopes: 'imap',
            authority: 'organizations',
            redirectUrl: 'https://ee.example.com/oauth',
            tasksAccess: 'write'
        },
        'Outlook on GCC High': {
            provider: 'outlook',
            baseScopes: 'api',
            cloud: 'gcc-high',
            authority: 'common',
            redirectUrl: 'https://ee.example.com/oauth',
            calendarAccess: 'read'
        },
        'Google service account, Gmail API': {
            provider: 'gmailService',
            baseScopes: 'api',
            serviceClient: '1042261234',
            serviceClientEmail: 'svc@proj-12345.iam.gserviceaccount.com',
            serviceKey: '-----BEGIN PRIVATE KEY-----\nMII\n-----END PRIVATE KEY-----',
            googleProjectId: 'proj-12345',
            calendarAccess: 'read'
        },
        'Mail.ru': {
            provider: 'mailRu',
            redirectUrl: 'https://ee.example.com/oauth',
            extraScopes: ['other.scope'],
            skipScopes: ['userinfo']
        },
        'Gmail API': {
            provider: 'gmail',
            baseScopes: 'api',
            redirectUrl: 'https://ee.example.com/oauth',
            contactsAccess: 'write',
            extraScopes: ['https://www.googleapis.com/auth/drive.readonly']
        }
    };

    for (const [name, data] of Object.entries(cases)) {
        await t.test(name, async () => {
            const app = await storedApp(data);
            const client = await oauth2Apps.getClient(app.id);
            assert.deepEqual(listed(appPermissions(app)).sort(), [...new Set(client.scopes.map(bare))].sort());
        });
    }
});

test('the calendar, contacts and tasks access is listed with its scopes', async t => {
    await t.test('a delegated Outlook app', () => {
        const permissions = appPermissions({ provider: 'outlook', baseScopes: 'api', calendarAccess: 'write', contactsAccess: 'read' });
        assert.equal(permissions.consent, true);
        assert.deepEqual(row(permissions, 'calendar'), {
            id: 'calendar',
            label: 'Calendars',
            description: 'Events, free/busy and invitations',
            icon: 'icon-[tabler--calendar]',
            level: 'write',
            access: 'Read and write',
            muted: false,
            scopes: ['Calendars.ReadWrite']
        });
        assert.deepEqual(row(permissions, 'contacts').scopes, ['Contacts.Read']);
        assert.deepEqual(row(permissions, 'tasks'), {
            id: 'tasks',
            label: 'Tasks',
            description: 'Microsoft To Do task lists',
            icon: 'icon-[tabler--checklist]',
            level: 'none',
            access: 'Off',
            muted: true,
            scopes: []
        });
    });

    await t.test('an Outlook application app names the application permissions', () => {
        // client credentials request {resource}/.default, so nothing in a request names these
        const permissions = appPermissions({ provider: 'outlookService', baseScopes: 'api', calendarAccess: 'read', tasksAccess: 'write' });
        assert.equal(permissions.application, true);
        assert.deepEqual(row(permissions, 'mail').scopes, ['Mail.ReadWrite', 'Mail.Send']);
        assert.deepEqual(row(permissions, 'calendar').scopes, ['Calendars.Read']);
        assert.deepEqual(row(permissions, 'tasks').scopes, ['Tasks.ReadWrite']);
    });

    await t.test('a Google service account lists its delegation and the APIs to enable', () => {
        const permissions = appPermissions({ provider: 'gmailService', baseScopes: 'imap', serviceClient: '1042261234', contactsAccess: 'write' });
        assert.equal(permissions.delegation, true);
        assert.equal(row(permissions, 'signin'), undefined, 'a delegation takes no sign-in scopes');
        assert.deepEqual(row(permissions, 'contacts').scopes, ['https://www.googleapis.com/auth/contacts']);
        assert.deepEqual(permissions.googleApis, ['People API'], 'IMAP needs no Gmail API');
    });
});

test('custom and disabled scopes', async t => {
    await t.test('a disabled default is reported, not listed', () => {
        const permissions = appPermissions({ provider: 'outlook', baseScopes: 'api', skipScopes: ['Mail.Send'] });
        assert.deepEqual(permissions.skipped, ['Mail.Send']);
        assert.ok(!listed(permissions).includes('Mail.Send'));
        assert.deepEqual(row(permissions, 'skip').scopes, ['Mail.Send'], 'the Left out row names it');
        assert.equal(row(permissions, 'skip').optional, false);
    });

    await t.test('what a mail level leaves out is the level, not a Left out entry', () => {
        const permissions = appPermissions({ provider: 'outlook', baseScopes: 'api', extraScopes: ['Mail.Read'], skipScopes: ['Mail.ReadWrite', 'Mail.Send'] });
        assert.deepEqual(row(permissions, 'skip').scopes, []);
        assert.equal(row(permissions, 'skip').optional, true, 'the app page hides the empty row');
        assert.ok(!permissions.copyText.split('\n').includes('Mail.ReadWrite'));
    });

    await t.test('a custom scope naming a default is listed once', () => {
        const permissions = appPermissions({ provider: 'outlook', baseScopes: 'api', extraScopes: ['User.Read'] });
        assert.deepEqual(row(permissions, 'signin').scopes.slice().sort(), ['User.Read', 'offline_access']);
        assert.deepEqual(row(permissions, 'custom').scopes, []);
    });

    await t.test('a narrower Gmail scope added by a preset is mail access, not a custom extra', () => {
        const permissions = appPermissions({
            provider: 'gmail',
            baseScopes: 'api',
            skipScopes: ['gmail.modify'],
            extraScopes: ['https://www.googleapis.com/auth/gmail.send']
        });
        assert.deepEqual(row(permissions, 'mail').scopes, ['https://www.googleapis.com/auth/gmail.send']);
        assert.deepEqual(row(permissions, 'custom').scopes, []);
    });

    await t.test('a custom scope a feature also asks for is listed under the feature only', () => {
        const permissions = appPermissions({
            provider: 'outlook',
            baseScopes: 'api',
            calendarAccess: 'read',
            extraScopes: ['https://graph.microsoft.com/Calendars.Read']
        });
        assert.deepEqual(row(permissions, 'calendar').scopes, ['Calendars.Read']);
        assert.deepEqual(row(permissions, 'custom').scopes, []);
    });

    await t.test("another resource's scope keeps its full name", () => {
        // Entra lists an Exchange Online or an own API's permission under that API, not under Graph
        const permissions = appPermissions({
            provider: 'outlook',
            baseScopes: 'api',
            extraScopes: ['api://my-api/Read', 'https://outlook.office.com/EWS.AccessAsUser.All']
        });
        assert.deepEqual(row(permissions, 'custom').scopes, ['api://my-api/Read', 'https://outlook.office.com/EWS.AccessAsUser.All']);
    });

    await t.test('a short custom Gmail scope is shown as the sign-in sends it', () => {
        const permissions = appPermissions({ provider: 'gmail', baseScopes: 'api', extraScopes: ['gmail.send'] });
        assert.deepEqual(row(permissions, 'custom').scopes, ['gmail.send']);
    });
});

test('apps without a scope table', () => {
    assert.equal(appPermissions({ provider: 'gmailService', baseScopes: 'pubsub' }), null);
});

test('a Mail.ru app lists its scopes like the other consent providers', async t => {
    const permissions = appPermissions({ provider: 'mailRu' });

    await t.test('mail, then sign-in with the refresh token scope, and no calendars, contacts or tasks', () => {
        assert.deepEqual(
            permissions.rows.map(entry => entry.id),
            ['mail', 'signin', 'custom', 'skip']
        );
        assert.deepEqual(row(permissions, 'mail').scopes, ['mail.imap']);
        assert.equal(row(permissions, 'mail').access, 'Full access');
        assert.deepEqual(row(permissions, 'signin').scopes, ['userinfo', 'offline_access']);
        assert.equal(permissions.scopeCount, 3);
    });

    await t.test('no OpenID scopes are added and no Google API is named', () => {
        assert.ok(!listed(permissions).includes('openid'));
        assert.deepEqual(permissions.googleApis, []);
    });

    await t.test('the card says what grants the mail scope instead of where to paste a list', () => {
        assert.equal(permissions.mailRu, true);
        assert.equal(permissions.consent, true);
        assert.equal(permissions.microsoft, false);
    });

    await t.test('custom and left-out scopes', () => {
        const custom = appPermissions({ provider: 'mailRu', extraScopes: ['other.scope'], skipScopes: ['userinfo'] });
        assert.deepEqual(row(custom, 'custom').scopes, ['other.scope']);
        assert.deepEqual(row(custom, 'skip').scopes, ['userinfo']);
        assert.deepEqual(row(custom, 'signin').scopes, ['offline_access']);
    });
});

test('the Access card summary', async t => {
    await t.test('the mail row names the level the scope lists stand for', () => {
        assert.equal(row(appPermissions({ provider: 'outlook', baseScopes: 'api' }), 'mail').access, 'Full access');
        assert.equal(
            row(appPermissions({ provider: 'outlook', baseScopes: 'api', extraScopes: ['Mail.Read'], skipScopes: ['Mail.ReadWrite', 'Mail.Send'] }), 'mail')
                .access,
            'Read only'
        );
        assert.equal(row(appPermissions({ provider: 'outlook', baseScopes: 'api', skipScopes: ['Mail.Send'] }), 'mail').access, 'Custom');
        assert.equal(row(appPermissions({ provider: 'outlook', baseScopes: 'imap' }), 'mail').access, 'Full access');
        assert.equal(row(appPermissions({ provider: 'outlook', baseScopes: 'imap' }), 'mail').description, 'IMAP and SMTP');
    });

    await t.test('the footer counts every scope once and copies them one per line', () => {
        const permissions = appPermissions({ provider: 'outlook', baseScopes: 'api', calendarAccess: 'read', extraScopes: ['Files.Read'] });
        const names = [...new Set(permissions.rows.flatMap(entry => entry.scopes))];
        assert.equal(permissions.scopeCount, names.length);
        assert.equal(permissions.copyText, names.join('\n'));
        assert.ok(names.includes('Calendars.Read') && names.includes('Files.Read'));
    });

    await t.test('the custom row is always there for an app that takes custom scopes', () => {
        assert.deepEqual(row(appPermissions({ provider: 'gmail', baseScopes: 'imap' }), 'custom').scopes, []);
        assert.equal(row(appPermissions({ provider: 'outlookService', baseScopes: 'api' }), 'custom'), undefined, 'client credentials take no scope list');
    });
});

test('a Mail.ru app cannot be stored without the scopes EmailEngine needs', async t => {
    await t.test('on create', async () => {
        await assert.rejects(
            storedApp({ provider: 'mailRu', redirectUrl: 'https://ee.example.com/oauth', skipScopes: ['mail.imap'] }),
            err => err.code === 'RequiredScopeLeftOut' && err.statusCode === 400
        );
    });

    await t.test('on update, and an update that leaves the lists alone is not checked', async () => {
        const app = await storedApp({ provider: 'mailRu', redirectUrl: 'https://ee.example.com/oauth' });
        await assert.rejects(oauth2Apps.update(app.id, { skipScopes: ['offline_access'] }), err => err.code === 'RequiredScopeLeftOut');
        await oauth2Apps.update(app.id, { name: 'Renamed' });
        assert.equal((await oauth2Apps.get(app.id)).name, 'Renamed');
    });
});

test('a Google service account app lists no sign-in scopes, also before its client ID is stored', () => {
    for (const app of [
        { provider: 'gmailService', baseScopes: 'imap' },
        { provider: 'gmailService', baseScopes: 'api', serviceClient: '1042261234' }
    ]) {
        const permissions = appPermissions(app);
        assert.equal(row(permissions, 'signin'), undefined, JSON.stringify(app));
        assert.ok(!listed(permissions).includes('openid'), JSON.stringify(app));
    }
    assert.equal(appPermissions({ provider: 'gmailService', baseScopes: 'imap' }).scopeNoun, 'scope', 'one scope is not "1 scopes"');
    assert.equal(appPermissions({ provider: 'outlookService', baseScopes: 'api' }).scopeNoun, 'permissions');
    assert.deepEqual(row(appPermissions({ provider: 'gmail', baseScopes: 'imap' }), 'signin').scopes, ['openid', 'email', 'profile']);
});
