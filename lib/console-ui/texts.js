'use strict';

// Every text of the console, apart from the labels in the design files (*.json). English for now, and
// kept in one place so that a translation needs no change in the code.

const { version } = require('../../package.json');

module.exports = {
    windows: 'The console needs Linux, macOS or WSL. All other commands work on Windows, see "emailengine help".',
    noTerminal: 'The console needs an interactive terminal. In Docker, use "docker exec -it".',
    noRedis: message => `Redis can not be read: ${message}`,
    title: 'EmailEngine console',
    error: 'Error',
    done: 'Done',
    close: '~C~lose',
    copy: 'Co~p~y',
    cancel: 'Cancel',
    hidden: '\u2022'.repeat(8),
    empty: '(not set)',
    unlimited: 'no limit',
    working: 'Working...',
    stopped: 'Stopped. What was done until then stays.',

    menu: {
        file: '~F~ile',
        view: '~V~iew',
        security: '~S~ecurity',
        data: '~D~ata',
        help: '~H~elp',
        refresh: '~R~efresh now',
        zoom: '~Z~oom panel',
        next: '~N~ext panel',
        theme: 'Colour ~t~heme...',
        exit: 'E~x~it',
        keys: '~K~eys and help'
    },
    status: {
        help: '~F1~ Help',
        zoom: '~F5~ Zoom panel',
        next: '~F6~ Next panel',
        menu: '~F10~ Menu',
        exit: '~Alt+X~ Exit',
        close: '~Esc~ Close'
    },
    tasks: {
        password: ['Reset ~a~dmin password...', 'Sets a new password for the admin interface'],
        twoFactor: ['Turn off ~t~wo-factor...', 'For a lost phone. The password stays the same'],
        secret: ['Change ~e~ncryption secret...', 'Encrypts all stored credentials again with a new secret'],
        tokens: ['Access to~k~ens', 'Lists, creates and revokes access tokens'],
        license: ['~L~icense', 'Shows, adds and removes the license key'],
        accounts: ['Accounts with ~p~roblems', 'Accounts that are not connected, and why'],
        paused: ['Pa~u~sed accounts', 'Starts accounts that arrived with an import'],
        export: ['E~x~port data...', 'Accounts, settings and credentials, to move to another server'],
        import: ['~I~mport data...', 'Compares an export file with this server before anything changes'],
        doctor: ['~D~octor', 'Checks the database, and repairs known problems on request'],
        browse: ['~B~rowse database', 'Shows any record with its values decoded. Nothing can be changed'],
        bounce: ['~C~heck a bounce...', 'Tells why a message was returned']
    },
    unlock: ['S~h~ow secrets...', 'Shows passwords and tokens in clear until the console is closed'],

    help: `EmailEngine ${version}

The console works on the database directly. It needs no sign-in and no running server, so it also helps when nobody can sign in. Anyone who can start it has full access.

Enter runs the highlighted task, and Enter on a panel opens its details. Before anything dangerous you see what would change, and type a word to confirm.`,

    states: {
        init: 'starting',
        unset: 'not set up',
        connected: 'connected',
        connecting: 'connecting',
        syncing: 'syncing',
        authenticationError: 'cannot sign in',
        connectError: 'cannot connect',
        disconnected: 'disconnected',
        paused: 'paused'
    },
    accountsTitle: total => `Accounts: ${total}`,
    messagesTotal: total => `${total.toLocaleString('en-US')} in total`,
    redis: { memory: 'Memory', used: 'Used', ping: 'Reply time', policy: 'When full', keys: 'Keys', version: 'Version' },
    info: {
        server: 'Server',
        running: 'running',
        down: 'not running',
        unknown: 'unknown',
        secret: 'Secret',
        set: 'set',
        unset: 'not set',
        twoFactor: 'Two-factor',
        on: 'on',
        off: 'off',
        license: 'License',
        secrets: 'Secrets shown',
        yes: 'yes',
        no: 'no'
    },
    allFine: 'Nothing needs attention',

    password: {
        differ: 'The two passwords are different',
        confirm: 'The admin password will be replaced, two-factor sign-in turned off, all passkeys removed and every session ended.',
        word: 'RESET',
        button: '~R~eset',
        result: password => `The new admin password is\n\n${password}\n\nIt is shown only now.`,
        changed: 'The admin password has been changed.'
    },
    twoFactor: {
        off: 'Two-factor sign-in is not turned on.',
        confirm: 'Two-factor sign-in will be turned off. The password and the passkeys stay as they are.',
        word: 'OFF',
        button: '~T~urn off',
        done: 'Two-factor sign-in is off. Set it up again on the security page of the admin interface.'
    },
    secret: {
        differ: 'The two secrets are different',
        same: 'The new secret is the same as the current one',
        running: 'The server is running. Stop it first, or it cannot read the stored credentials any more.',
        steps: 'Afterwards, start the server with the new secret as EENGINE_SECRET.\n\nA backup of Redis is the only way back.',
        checking: 'Checking the current secret',
        wrong: count => `${count} stored values cannot be read with this secret. Nothing has been changed.`,
        confirm: records => `${records} records will be written again with the new secret.`,
        word: 'CHANGE',
        button: '~C~hange',
        saveTitle: 'Save the New Secret',
        save: secret =>
            `Save this secret somewhere safe now. As soon as the change starts, the stored credentials can only be read with it, also when the change is interrupted.\n\n${secret}`,
        saved: 'It is ~s~aved',
        stopped: reason =>
            `The change stopped halfway: ${reason}\n\nSome records are under the new secret already, so keep both secrets. To finish, run this task again with the same current secret and this new secret:`,
        progress: 'Changing the secret',
        done: count => `${count} records are encrypted with the new secret. Start the server with it as EENGINE_SECRET now:`,
        failed: count => `${count} values could not be converted. They still need the old secret.`
    },
    tokens: {
        title: 'Access Tokens',
        columns: { description: 'Description', account: 'Account', scopes: 'Scopes', created: 'Created', used: 'Last used' },
        all: 'all',
        never: 'never',
        create: '~F4~ New token',
        revoke: '~F8~ Revoke',
        confirm: name => `Revoke the token "${name}"? Programs that use it lose access at once.`,
        result: token => `The new token is\n\n${token}\n\nIt is shown only now.`,
        unknownAccount: id => `There is no account ${id}. Create the token anyway?`
    },
    license: {
        title: 'License',
        none: 'No license key is registered.',
        status: { active: 'Active', expired: 'Expired', suspended: 'Suspended', invalid: 'Not valid', none: 'None' },
        add: '~A~dd key...',
        remove: '~R~emove...',
        confirmRemove: 'Remove the license key? The server stops processing accounts without one.',
        paste: 'License key, with its first and last line',
        imported: 'The license key is registered. A running server has to be restarted.'
    },
    accounts: {
        title: 'Accounts with Problems',
        columns: { account: 'Account', email: 'Email', type: 'Type', state: 'State', since: 'For', error: 'Last error' },
        none: 'All accounts are fine',
        pause: '~F8~ Pause',
        details: '~Enter~ Details',
        paused: id => `${id} is paused.`,
        confirmPause: id => `Pause ${id}? It stays registered, but nothing connects or syncs until it is started again.`
    },
    paused: {
        title: 'Paused Accounts',
        columns: { account: 'Account', since: 'Paused since', reason: 'Reason' },
        reasons: { import: 'arrived with an import' },
        none: 'No account is paused',
        start: '~F4~ Start',
        startAll: '~F9~ Start all',
        confirmAll: count =>
            `Start all ${count} paused accounts?\n\nIf another server still uses the same accounts, stop it first. Otherwise webhooks arrive twice, and some providers sign one of the two out.`,
        applied: count => `${count} started. The running server connects them now.`,
        later: count => `${count} released. They connect when the server starts.`
    },
    export: {
        differ: 'The two passphrases are different',
        needed: 'An encrypted file needs a passphrase',
        noAccounts: 'Enter the IDs of the accounts to export',
        plain: 'The file will hold every password, token and secret readable for anyone who opens it.',
        word: 'READABLE',
        button: '~E~xport',
        exists: file => `${file} already exists. Replace it?`,
        progress: 'Exporting',
        done: (file, counts) => `${file} has been written.\n\n${counts}`,
        failed: count => `${count} records could not be read and are missing in the file. The doctor tells more.`
    },
    import: {
        open: 'Open an Export File',
        passphrase: 'Passphrase of the file',
        wrong: 'The passphrase is not right.',
        reading: 'Comparing with this server',
        title: file => `Import: ${file}`,
        kinds: 'In the file',
        kindColumns: { label: 'Kind', new: 'New', same: 'Same', different: 'Differ', invalid: 'Bad' },
        different: count => `Different on this server: ${count}`,
        differentColumns: { kind: 'Kind', name: 'Name', fields: 'Difference', action: 'Action' },
        skip: 'Skip',
        replace: 'Replace',
        compare: 'Compare',
        compareColumns: { field: 'Field', current: 'Here', incoming: 'In the file' },
        nothingDifferent: 'Nothing on this server is different',
        summary: 'What will happen',
        adds: (added, replaced) => `Adds ${added} records, replaces ${replaced}.`,
        skips: count => `Skips ${count} differences.`,
        invalid: count => `${count} records can not be used.`,
        notices: 'Check these, they give access to this server or run on it:',
        pausedNote: 'Accounts arrive paused. Stop the old server before you start them here.',
        restartNote: 'Restart this server afterwards.',
        keys: { toggle: '~Space~ Skip or replace', all: '~F8~ Replace all', apply: '~F9~ Import' },
        nothing: 'There is nothing to import.',
        confirm: (added, replaced) => `${added} records will be added and ${replaced} replaced.`,
        word: 'IMPORT',
        button: '~I~mport',
        unencrypted: 'This server has no encryption secret, so the credentials would be stored readable. Import them anyway?',
        progress: 'Importing',
        done: result => `${result.added} added, ${result.replaced} replaced, ${result.skipped} skipped.`,
        failed: count => `${count} records could not be imported.`,
        paused: count => `${count} accounts are paused. Start them under "Paused accounts" once the old server is stopped.`,
        restart: 'The server is running. Restart it, so that it reads the new records.'
    },
    doctor: {
        title: 'Doctor',
        results: 'Checks',
        progress: 'Checking the database',
        columns: { status: 'Result', title: 'What was checked', found: 'Found', repair: 'Repair' },
        status: { ok: 'OK', fix: 'Fix', warn: 'Warn', error: 'Error' },
        byHand: 'by hand',
        details: 'Details',
        fine: 'This is as it should be.',
        again: '~F9~ Check again',
        repair: '~F8~ Repair',
        save: '~F2~ Save report',
        noRepair: 'There is no automatic repair for this.',
        nothing: 'There is nothing to repair.',
        preview: 'What the Repair Changes',
        confirm: (what, count) => `${what}.\n\n${count} changes will be made.`,
        word: 'REPAIR',
        button: '~R~epair',
        repairing: 'Repairing',
        done: result => `${result.applied} changes made${result.skipped ? `, ${result.skipped} no longer needed` : ''}.`,
        failed: count => `${count} changes failed.`,
        more: (shown, total) => `Only the first ${shown} of ${total} are done in one run.`
    },
    browse: {
        title: 'Database, Browse Only',
        progress: 'Counting keys',
        groups: 'Groups',
        keys: 'Keys',
        value: 'Value',
        columns: { field: 'Field', value: 'Value' },
        more: 'more...',
        find: '~F3~ Find',
        unlock: '~F4~ Show secrets',
        filterLabel: 'Part of the key, for example an account ID',
        gone: 'This key no longer exists.',
        info: entry => `${entry.type}, ${entry.size} ${entry.size === 1 ? 'entry' : 'entries'}${entry.ttl > 0 ? `, expires in ${entry.ttl} s` : ''}`,
        unreadable: '(can not be decrypted)'
    },
    showSecrets: {
        confirm: 'Passwords, tokens and secrets will be shown in clear until the console is closed. Look around you first.',
        word: 'SHOW',
        button: '~S~how',
        already: 'Secrets are already shown.'
    },
    bounce: { open: 'Open a Message', title: 'Bounce', none: 'This does not look like a bounce.' }
};
