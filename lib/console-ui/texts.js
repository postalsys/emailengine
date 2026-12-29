'use strict';

// Every text of the console, apart from the labels in the design files (*.json). English for now, and
// kept in one place so that a translation needs no change in the code.

const { version } = require('../../package.json');
const { optionNote } = require('./command-line');

const ANOTHER_REDIS = 'emailengine console --dbs.redis="redis://..."';

/** The command that opens another database, and what keeps it from working here */
const anotherRedis = (indent = '') => [`${indent}${ANOTHER_REDIS}`, optionNote('--dbs.redis')].filter(Boolean).join('\n\n');

module.exports = {
    noTerminal: 'The console needs an interactive terminal. In Docker, use "docker exec -it".',
    title: 'EmailEngine console',
    error: 'Error',
    done: 'Done',
    close: '~C~lose',
    copy: 'Co~p~y',
    cancel: 'Cancel',
    hidden: '\u2022'.repeat(8),
    empty: '(not set)',
    working: 'Working...',
    stopped: 'Stopped. What was done until then stays.',

    menu: {
        file: '~F~ile',
        actions: '~A~ctions',
        more: '~M~ore',
        view: '~V~iew',
        help: '~H~elp',
        zoom: '~Z~oom panel',
        next: '~N~ext panel',
        theme: 'Colour ~t~heme...',
        exit: 'E~x~it',
        keys: '~K~eys and help'
    },
    status: {
        help: '~F1~ Help',
        menu: '~F10~ Menu',
        exit: '~Alt+X~ Exit',
        close: '~Esc~ Close'
    },
    // The items of the menus, with what the status line says about them
    tasks: {
        password: ['Reset ~a~dmin password...', 'Sets a new password for the web interface'],
        twoFactor: ['Turn off ~t~wo-factor...', 'For a lost phone. The password stays the same'],
        sessions: ['~E~nd all sessions...', 'Signs everybody out of the web interface. The password stays the same'],
        secret: ['Change encryption ~s~ecret...', 'Encrypts all stored credentials again with a new secret'],
        removeSecret: ['~R~emove encryption secret...', 'Stores the credentials readable, to run without a secret'],
        export: ['E~x~port...', 'Accounts, settings and credentials, to move to another server'],
        import: ['~I~mport an export...', 'Compares an export file with this server before anything changes'],
        paused: ['Start ~p~aused accounts', 'Starts accounts that arrived with an import'],
        doctor: ['~C~heck and repair', 'Checks the database, and repairs known problems on request'],
        browse: ['~B~rowse database', 'Shows any record with its values decoded. Nothing can be changed'],
        tokens: ['Access to~k~ens', 'Lists, creates and revokes access tokens. The web interface does this too'],
        license: ['~L~icense', 'Shows, adds and removes the license key. The web interface does this too'],
        bounce: ['Check a ~b~ounce...', 'Tells why a message was returned']
    },

    help: () => `EmailEngine ${version}

The console is for what the web interface can not do: a lost sign-in, a new encryption secret, a move to another server, and problems in the database.

It works on the database directly. It needs no sign-in and no running server. Anyone who can start it has full access.

Move through the list to read what an action does. Enter starts it, and before anything dangerous you type a word to confirm.

The corner shows the Redis the console works on, in purple when it is on another machine. To work on another one, start another console with its address:

${anotherRedis('  ')}

If that EmailEngine has another secret, the console asks for it when it is needed.`,

    actionsTitle: 'What do you need to do?',
    actions: {
        groups: { signIn: 'Sign-in', encryption: 'Encryption', move: 'Move to another server', database: 'Database' },
        effect: 'What it does',
        also: 'It also',
        before: 'Before you start them',
        afterwards: 'Afterwards',
        wayBack: 'The way back',
        protect: 'Your credentials',
        repairs: 'Repairs',
        server: 'EmailEngine',
        command: 'The same on the command line',
        serverUnknown: 'This Redis does not tell whether EmailEngine is running.',
        keepRunning: 'Can keep running.',
        noDifference: 'Is stopped, which makes no difference.',
        set: 'set',
        notSet: 'not set',
        on: 'on',
        off: 'off',
        inUse: 'in use',
        missing: 'in use',
        wrong: 'in use',
        notRun: 'not run',
        fine: 'fine',
        password: {
            label: 'Reset admin password',
            go: 'Reset...',
            effect: user => `Sets a new password for the user "${user}". For when nobody can sign in to the web interface.`,
            also: passkeys => [
                'turns off two-factor sign-in',
                ...(passkeys ? [passkeys === 1 ? 'removes the passkey' : `removes ${passkeys} passkeys`] : []),
                'ends every open session'
            ],
            running: 'Can keep running. The new password works at once.',
            stopped: 'Is stopped. The new password works as soon as it starts.'
        },
        twoFactor: {
            label: 'Turn off two-factor',
            go: 'Turn off...',
            effect: 'Lets the admin user sign in with the password alone, for example after a lost phone. The password and the passkeys stay as they are.',
            off: 'Two-factor sign-in is not turned on, so there is nothing to do.',
            running: 'Can keep running. It applies at once.',
            stopped: 'Is stopped. It applies when it starts.'
        },
        sessions: {
            label: 'End all sessions',
            go: 'End...',
            effect: 'Signs everybody out of the web interface: sessions opened with the password, a passkey or single sign-on. Access tokens of the API keep working.',
            stays: 'What stays',
            keeps: 'The password, two-factor sign-in and the passkeys, so whoever has them can sign in again. If somebody else knows the password, reset it instead. That ends the sessions too.',
            none: 'Not possible without an admin password. Sessions from single sign-on run out by themselves.',
            running: 'Is running. Sessions end with their next click.',
            stopped: 'Is stopped. Old sessions are refused when it starts.'
        },
        secret: {
            label: 'Change the secret',
            go: 'Change...',
            effect: 'Encrypts all stored credentials again with a new secret.',
            first: 'Credentials are stored readable now. This encrypts them with a secret.',
            running: 'Is running. Stop it first, or it can no longer read the credentials.',
            stopped: 'Is stopped, which is right for this.',
            afterwards:
                'Start EmailEngine with the new secret in --service.secret, or in EENGINE_SECRET if you set it there. If the change is interrupted, run it again to finish it.',
            wayBack: 'Only a backup of Redis. Make one before you begin.'
        },
        removeSecret: {
            label: 'Remove the secret',
            go: 'Remove...',
            effect: 'Decrypts all stored credentials, so that EmailEngine can run without a secret.',
            none: 'No credentials are encrypted, so there is no secret to remove.',
            protect: 'Every password and token is then stored readable. Whoever can read this Redis, or a backup of it, can use them.',
            running: 'Is running. Stop it first, or it goes on encrypting what it stores.',
            afterwards:
                'Take the secret (--service.secret or EENGINE_SECRET) out of the configuration and start EmailEngine. If this is interrupted, run it again to finish it.',
            wayBack: 'Change the secret, which encrypts everything again.'
        },
        export: {
            label: 'Export',
            go: 'Export...',
            effect: 'Writes accounts, OAuth2 apps, settings, gateways, templates, webhook routes and access tokens to one file, or only what you choose. Messages are not included.',
            protect: 'The file holds every password and token in full, so it is encrypted with a passphrase.'
        },
        import: {
            label: 'Import an export',
            go: 'Import...',
            effect: 'Adds the records of an export file to this server. First you see what is new and what differs, and choose.',
            afterwards: 'Accounts arrive paused, so that two servers do not use them at the same time. Start them when the old server is stopped.',
            running: 'Is running. Restart it after the import, so that it reads the new records.',
            stopped: 'Is stopped. It reads the new records when it starts.'
        },
        paused: {
            label: 'Start paused accounts',
            go: 'Open',
            effect: count =>
                count === 1
                    ? 'One account is paused. Starting it lets it connect.'
                    : `${count.toLocaleString('en-US')} accounts are paused. Starting them lets them connect.`,
            none: 'No account is paused. Accounts that arrive with an import are, until you start them here.',
            before: 'If they came from another server, stop that one. With two servers on the same accounts webhooks arrive twice, and some providers sign one of the two out.',
            running: 'Is running. They connect at once.',
            stopped: 'Is stopped. They connect when it starts.'
        },
        doctor: {
            label: 'Check and repair',
            go: 'Check',
            effect: checks => `Looks for problems that the web interface does not show, with ${checks} checks. For example`,
            examples: [
                'accounts that are stored but never connect',
                'credentials that the secret does not open',
                'records left behind by deleted accounts',
                'Redis settings that can lose data'
            ],
            repairs: 'Checking changes nothing. For every repair you first see the list of changes.'
        },
        browse: {
            label: 'Browse',
            go: 'Open',
            effect: 'Shows any record of the database with its values decoded. Nothing can be changed from there.',
            protect: 'Stay hidden until you choose to show them.'
        }
    },

    lost: {
        title: 'Not connected',
        badge: seconds => `no answer for ${seconds} s`,
        content: time => [
            { text: 'Redis does not answer', tone: 'problem' },
            { text: `The last answer came at ${time}. The console keeps trying, and nothing can be changed until Redis is back.`, indent: 2, tone: 'strong' },
            '',
            { text: 'What you can do', heading: true },
            { text: '- check that Redis is running', indent: 2, tone: 'strong' },
            { text: '- or start the console with another Redis:', indent: 2, tone: 'strong' },
            { text: ANOTHER_REDIS, indent: 4, tone: 'warning' },
            ...[optionNote('--dbs.redis')].filter(Boolean).map(text => ({ text, indent: 4, tone: 'strong' }))
        ]
    },
    reading: 'Reading the database...',
    emptyDatabase: {
        title: 'No EmailEngine Data Found',
        badge: 'no data',
        fact: 'no data in this database',
        warning: address =>
            `No EmailEngine has used the Redis database ${address} so far.\n\nIf you expected your server here, close the console and start it with the Redis address of that server:\n\n${anotherRedis()}\n\nCheck the database number at the end of the address too, and EENGINE_REDIS_PREFIX if your server uses a prefix.\n\nFor a new server you can go on, for example with an import.`
    },
    needSecret: {
        title: 'EmailEngine Encrypts Its Credentials',
        label: 'Encryption secret, kept until the console is closed',
        wrong: 'This is not the secret of this EmailEngine.',
        extra: 'The console was started with a secret, but EmailEngine last ran without one and could not read what is encrypted with this one.\n\nStart EmailEngine with the secret once, or start the console without it.'
    },

    server: {
        title: 'This server',
        emailengine: 'EmailEngine',
        running: 'running',
        stopped: 'stopped',
        unknown: 'unknown',
        redis: 'Redis',
        local: address => `${address}, on this machine`,
        remote: address => `${address}, on another machine`,
        noAnswer: 'no answer',
        admin: 'Admin sign-in',
        password: 'password',
        noPassword: 'no password',
        twoFactor: 'two-factor',
        passkeys: count => (count === 1 ? '1 passkey' : `${count} passkeys`),
        encryption: 'Encryption',
        secret: {
            opens: ['the secret opens the credentials', 'good'],
            unused: ['no credentials are encrypted', null],
            none: ['no secret, credentials are stored readable', 'warning'],
            extra: ['EmailEngine runs without the secret given here', 'warning'],
            missing: ['in use, you are asked for the secret when needed', null],
            wrong: ['the secret given here does not fit, you are asked for it', 'warning']
        },
        accounts: 'Accounts',
        count: (accounts, paused) => `${accounts.toLocaleString('en-US')}${paused ? `, of them ${paused.toLocaleString('en-US')} paused` : ''}`,
        shown: 'secrets shown'
    },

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
    sessions: {
        confirm: 'End every session of the web interface? Everybody has to sign in again.',
        done: 'All sessions are ended.',
        none: 'No admin password is set. Without one, sessions from single sign-on can not be ended from here.'
    },
    secret: {
        differ: 'The two secrets are different',
        same: 'The new secret is the same as the current one',
        running: 'The server is running. Stop it first, or it cannot read the stored credentials any more.',
        steps: 'Afterwards, start the server with the new secret in --service.secret, or in EENGINE_SECRET if you set it there.\n\nA backup of Redis is the only way back.',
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
        done: count =>
            `${count} records are encrypted with the new secret. Start the server with it now, in --service.secret, or in EENGINE_SECRET if you set it there:`,
        failed: count => `${count} values could not be converted. They still need the old secret.`
    },
    removeSecret: {
        running: 'EmailEngine is running. Stop it first, or it goes on encrypting what it stores.',
        nothing: 'No credentials are encrypted, so there is nothing to do.',
        confirm: count => `${count.toLocaleString('en-US')} encrypted values will be stored readable.`,
        word: 'REMOVE',
        button: '~R~emove',
        progress: 'Removing the encryption',
        stopped: reason =>
            `This stopped halfway: ${reason}\n\nSome credentials are readable already, and the others still need the secret. Keep it, and run this again to finish.`,
        done: count =>
            `${count.toLocaleString('en-US')} records are stored readable. Take the secret (--service.secret or EENGINE_SECRET) out of the configuration before you start EmailEngine.`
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
    paused: {
        title: 'Paused Accounts',
        columns: { account: 'Account', since: 'Paused since', reason: 'Reason' },
        reasons: { import: 'arrived with an import' },
        none: 'No account is paused',
        start: '~Enter~ Start',
        startAll: '~F9~ Start all',
        confirmAll: count =>
            `Start all ${count} paused accounts?\n\nIf another server still uses the same accounts, stop it first. Otherwise webhooks arrive twice, and some providers sign one of the two out.`,
        applied: count => `${count} started. The running server connects them now.`,
        later: count => `${count} released. They connect when the server starts.`
    },
    export: {
        differ: 'The two passphrases are different',
        needed: 'An encrypted file needs a passphrase',
        title: 'Export',
        ask: 'Everything but the admin password and the license key, or only the records you choose?',
        buttons: { everything: '~E~verything...', choose: '~C~hoose...', cancel: 'Cancel' },
        all: 'Everything but the admin password and the license key. Messages are not included.',
        summary: counts => `${counts}. Messages are not included.`,
        reading: 'Reading what there is',
        plain: 'The file will hold every password, token and secret readable for anyone who opens it.',
        word: 'READABLE',
        button: '~E~xport',
        exists: file => `${file} already exists. Replace it?`,
        progress: 'Exporting',
        done: (file, counts) => `${file} has been written.\n\n${counts}`,
        failed: count => `${count} records could not be read and are missing in the file. The doctor tells more.`,
        picker: {
            title: 'Export: Choose What Goes into the File',
            kinds: 'What',
            columns: { name: 'Name', id: 'ID', type: 'Type', note: 'Note' },
            keys: { save: '~F9~ Continue...', toggle: '~Space~ Choose', all: '~Ctrl+A~ All', add: '~F7~ Add needed', find: '~F3~ Find' },
            records: (label, chosen, total) => `${label}: ${chosen.toLocaleString('en-US')} of ${total.toLocaleString('en-US')}`,
            count: (chosen, total) =>
                !total
                    ? '-'
                    : !chosen
                      ? 'none'
                      : chosen === total
                        ? `all ${total.toLocaleString('en-US')}`
                        : `${chosen.toLocaleString('en-US')} of ${total.toLocaleString('en-US')}`,
            shared: 'shared mailbox',
            unreadable: 'can not be read',
            info: 'Before you continue',
            nothing: 'Nothing is chosen yet.',
            nothingYet: 'Nothing is chosen yet',
            howTo: 'Space chooses a record, and on the left everything of a kind. Ctrl+A chooses all that is listed, and on the left everything.',
            private: 'The admin password and the license key are only included when you choose them there.',
            complete: 'Nothing is missing. What the chosen records need is chosen too.',
            missing: 'The chosen records need something that is not in the file',
            notInFile: ', which is not in the file',
            fine: 'Fine if the other server has this already, under the same ID. If not, F7 adds it.',
            sameId: id => `Fine if the other server has it already under the same ID, ${id}. It does when it came there in an export.`,
            add: 'Space adds it. The import does not change what is there already, unless you tell it to.',
            otherwise: {
                app: 'An app that was created there by hand has another ID. The import then refuses these accounts.',
                login: 'Otherwise the shared mailbox arrives, but can not sign in.',
                notifications: 'Otherwise new mail is noticed later, by polling.',
                owner: 'Otherwise the import leaves out what belongs to it.'
            },
            target: { accounts: id => `the account ${id}`, oauth2: name => `the OAuth2 app ${name}` },
            it: 'it',
            and: ' and ',
            many: {
                app: count => `${count.toLocaleString('en-US')} accounts`,
                login: count => `${count.toLocaleString('en-US')} shared mailboxes`,
                notifications: count => `${count.toLocaleString('en-US')} apps`,
                owner: count => `${count.toLocaleString('en-US')} records`
            },
            why: {
                app: (who, target, many) => `${who} ${many ? 'sign' : 'signs'} in with ${target}`,
                login: (who, target, many) => `${who} ${many ? 'sign' : 'signs'} in through ${target}`,
                notifications: (who, target, many) => `${who} ${many ? 'get' : 'gets'} notifications through ${target}`,
                owner: (who, target, many) => `${who} ${many ? 'belong' : 'belongs'} to ${target}`
            },
            more: count => `and ${count.toLocaleString('en-US')} more`,
            belongs: counts => `Belongs to the chosen accounts, but is not chosen: ${counts}`,
            saveMissing: (names, more) =>
                `Not in the file, but needed: ${names}${more ? ` and ${more} more` : ''}. The other server must have this under the same ID.`
        }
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
        keys: { toggle: '~Space~ Skip or replace', all: '~Ctrl+A~ All', unlock: '~F4~ Show or hide secrets', apply: '~F9~ Import' },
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
        title: 'Check and Repair',
        results: 'Checks',
        progress: 'Checking the database',
        columns: { status: 'Result', title: 'What was checked', found: 'Found', repair: 'Repair' },
        status: { ok: 'OK', fix: 'Fix', warn: 'Warn', error: 'Error' },
        byHand: 'by hand',
        details: 'Details',
        fine: 'This is as it should be.',
        again: '~Ctrl+R~ Check again',
        repair: '~F9~ Repair',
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
        unlock: '~F4~ Show or hide secrets',
        filterLabel: 'Part of the key, for example an account ID',
        gone: 'This key no longer exists.',
        info: entry => `${entry.type}, ${entry.size} ${entry.size === 1 ? 'entry' : 'entries'}${entry.ttl > 0 ? `, expires in ${entry.ttl} s` : ''}`,
        unreadable: '(can not be decrypted)'
    },
    showSecrets: {
        confirm: 'Passwords, tokens and secrets will be shown in clear until you hide them again or close this window. Look around you first.',
        word: 'SHOW',
        button: '~S~how'
    },
    bounce: { open: 'Open a Message', title: 'Bounce', none: 'This does not look like a bounce.' }
};
