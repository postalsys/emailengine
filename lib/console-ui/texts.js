'use strict';

// Every text of the console, apart from the labels in the design files (*.json). English for now, and
// kept in one place so that a translation needs no change in the code.

const { version } = require('../../package.json');
const { bytes } = require('./units');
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
        console: '~C~onsole',
        actions: '~A~ctions',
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
        setup: ['Set ~u~p this server...', 'Prepares a new EmailEngine before its first start'],
        password: ['~R~eset admin password...', 'Sets a new password for the web interface'],
        twoFactor: ['Turn off ~t~wo-factor...', 'For a lost phone. The password stays the same'],
        sessions: ['~E~nd all sessions...', 'Signs everybody out of the web interface. The password stays the same'],
        access: ['Revie~w~ access', 'Shows everything that lets somebody in or sends data out'],
        accounts: ['~P~ause and start accounts', 'A paused account does not connect, sync or send'],
        export: ['E~x~port to a file...', 'Accounts, settings and credentials, to move to another server'],
        import: ['~I~mport from a file...', 'Compares an export file with this server before anything changes'],
        license: ['~L~icense key...', 'Shows, adds and removes the license key'],
        secret: ['Change encryption ~s~ecret...', 'Encrypts all stored credentials again with a new secret'],
        removeSecret: ['Remove encrypti~o~n...', 'Stores the credentials readable, to run without a secret'],
        doctor: ['~C~heck and repair', 'Checks the database, and repairs known problems on request'],
        memory: ['~M~emory use', 'Shows what fills Redis, and clears what is safe to lose'],
        browse: ['~B~rowse records', 'Shows any record with its values decoded. Nothing can be changed']
    },

    help: () => `EmailEngine ${version}

The console is for what the web interface can not do: the setup of a new server, a lost sign-in, a new encryption secret, a move to another server, and problems in the database.

It works on the database directly. It needs no sign-in and no running server. Anyone who can start it has full access.

The overview shows the state of the server and what needs attention. Move down the list to read what an action does. Enter starts it, and before anything dangerous you type a word to confirm.

The corner shows the Redis the console works on, in purple when it is on another machine. To work on another one, start another console with its address:

${anotherRedis('  ')}

If that EmailEngine has another secret, the console asks for it when it is needed.`,

    actionsTitle: `EmailEngine ${version}`,
    actions: {
        groups: { signIn: 'Sign-in', accounts: 'Accounts', server: 'Server', database: 'Database' },
        noData: 'There is nothing here yet. Set up this server first.',
        also: 'It also',
        when: 'When to use it',
        web: 'And the web interface',
        afterwards: 'Afterwards',
        wayBack: 'The way back',
        protect: 'Your credentials',
        repairs: 'Repairs',
        command: 'As a command',
        container: 'In a container',
        containerHow:
            'This console runs inside the container it asks you to stop. Stop that one, and run the console in a container of its own, with the same settings. With Docker Compose:',
        containerCommand: 'docker compose run --rm emailengine node bin/emailengine.js console',
        serverUnknown: 'This Redis does not tell whether EmailEngine is running.',
        keepRunning: 'EmailEngine can keep running.',
        noDifference: 'EmailEngine is stopped, which makes no difference.',
        notSet: 'not set',
        on: 'on',
        off: 'off',
        fine: 'fine',
        password: {
            label: 'Reset admin password',
            labelFirst: 'Set admin password',
            go: 'Reset...',
            effect: user => `Sets a new password for the user "${user}". For when nobody can sign in to the web interface.`,
            also: passkeys => [
                'turns off two-factor sign-in',
                ...(passkeys ? [passkeys === 1 ? 'removes the passkey' : `removes ${passkeys} passkeys`] : []),
                'ends every open session'
            ],
            first: 'Sets the password of the user "admin". Without one, everybody who can open the web interface has full access.',
            running: 'EmailEngine can keep running. The new password works at once.',
            stopped: 'EmailEngine is stopped. The new password works as soon as it starts.'
        },
        twoFactor: {
            label: 'Turn off two-factor',
            go: 'Turn off...',
            effect: 'Lets the admin user sign in with the password alone, for example after a lost phone. The password and the passkeys stay as they are.',
            off: 'Two-factor sign-in is not turned on, so there is nothing to do.',
            running: 'EmailEngine can keep running. It applies at once.',
            stopped: 'EmailEngine is stopped. It applies when it starts.'
        },
        sessions: {
            label: 'End all sessions',
            go: 'End...',
            effect: 'Signs everybody out of the web interface: sessions opened with the password, a passkey or single sign-on. Access tokens of the API keep working.',
            stays: 'What stays',
            keeps: 'The password, two-factor sign-in and the passkeys, so whoever has them can sign in again. If somebody else knows the password, reset it instead. That ends the sessions too.',
            noPassword: 'No admin password is set. Whoever can use single sign-on can sign in again.',
            running: 'EmailEngine can keep running. Sessions end with their next click.',
            stopped: 'EmailEngine is stopped. Old sessions are refused when it starts.'
        },
        secret: {
            label: 'Change encryption secret',
            go: 'Change...',
            effect: 'Encrypts all stored credentials again with a new secret.',
            first: 'Credentials are stored readable now. This encrypts them with a secret.',
            running: 'Stop EmailEngine first. It is running, and could no longer read the credentials.',
            stopped: 'EmailEngine is stopped, which is right for this.',
            afterwards:
                'Start EmailEngine with the new secret in --service.secret, or in EENGINE_SECRET if you set it there. If the change is interrupted, run it again to finish it.',
            wayBack: 'Only a backup of Redis. Make one before you begin.'
        },
        removeSecret: {
            label: 'Remove encryption',
            go: 'Remove...',
            effect: 'Decrypts all stored credentials, so that EmailEngine can run without a secret.',
            none: 'No credentials are encrypted, so there is no secret to remove.',
            protect: 'Every password and token is then stored readable. Whoever can read this Redis, or a backup of it, can use them.',
            running: 'Stop EmailEngine first. It is running, and goes on encrypting what it stores.',
            afterwards:
                'Take the secret (--service.secret or EENGINE_SECRET) out of the configuration and start EmailEngine. If this is interrupted, run it again to finish it.',
            wayBack: 'Change the secret, which encrypts everything again.'
        },
        export: {
            label: 'Export to a file',
            go: 'Export...',
            effect: 'Writes accounts, OAuth2 apps, settings, gateways, templates, webhook routes and access tokens to one file, or only what you choose. Messages are not included.',
            protect: 'The file holds every password and token in full, so it is encrypted with a passphrase.'
        },
        import: {
            label: 'Import from a file',
            go: 'Import...',
            effect: 'Adds the records of an export file to this server. First you see what is new and what differs, and choose.',
            afterwards: 'Accounts arrive paused, so that two servers do not use them at the same time. Start them when the old server is stopped.',
            running: 'EmailEngine is running. Restart it after the import, so that it reads the new records.',
            stopped: 'EmailEngine is stopped. It reads the new records when it starts.'
        },
        accounts: {
            label: 'Pause and start',
            go: 'Open',
            effect: 'Lists the accounts with their state. A paused account stays registered, but nothing connects, syncs or sends for it, whatever its type, also after a restart.',
            when: 'When one account causes trouble for the whole server, pause it. Accounts that arrive with an import are paused until you start them here.',
            some: count => `${count === 1 ? 'One account is' : `${count.toLocaleString('en-US')} accounts are`} paused now.`,
            web: 'This is more than "Pause" in the web interface, which only stops the syncing of IMAP accounts.',
            running: 'EmailEngine can keep running. It applies at once.',
            stopped: 'EmailEngine is stopped. It applies when it starts.'
        },
        access: {
            label: 'Review access',
            go: 'Open',
            note: tokens => (tokens === 1 ? '1 token' : `${tokens.toLocaleString('en-US')} tokens`),
            effect: 'Shows everything that lets somebody in or sends data out, the newest first: the admin sign-in, access tokens, webhook targets, OAuth2 apps and scripts.',
            when: 'For a regular look, or when somebody may have had access who should not. Access tokens and passkeys can be revoked here, and new tokens created.'
        },
        license: {
            label: 'License key',
            go: 'Open',
            notes: { none: 'none', expired: 'expired', suspended: 'suspended', invalid: 'not valid' },
            effect: 'Shows whose license this is and how long it lasts, and adds or removes the key.',
            none: 'Without a license EmailEngine stops syncing accounts a few minutes after its start.',
            running: 'EmailEngine is running. Restart it after a change.',
            stopped: 'EmailEngine is stopped. It reads the key when it starts.'
        },
        memory: {
            label: 'Memory use',
            go: 'Measure',
            effect: 'Shows what fills Redis, by kind and by account. The sizes are estimates from samples, so that a large database is not slowed down.',
            when: 'When Redis is full EmailEngine can not store anything, and stops syncing and sending.',
            clears: 'Account logs, finished and failed queue entries, and what deleted accounts have left. Each after a question.',
            clearsTitle: 'What can be cleared'
        },
        setup: {
            label: 'Set up this server',
            again: 'Change the setup',
            go: 'Set up...'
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
            label: 'Browse records',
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
    overview: {
        label: 'Overview',
        go: 'Go to the first problem',
        attention: 'Needs attention',
        server: 'This server',
        hint: 'Move down to read what an action does.',
        // [what is wrong, tone, the action that helps]
        problems: {
            open: 'No admin password is set. Without single sign-on, everybody who can open the web interface has full access.',
            evicts: 'Redis may delete keys (maxmemory-policy). It has to be "noeviction".',
            full: percent => `Redis has used ${percent}% of its memory`,
            license: {
                none: 'No license key is registered, so accounts stop syncing',
                expired: 'The license has expired',
                suspended: 'The license is suspended',
                invalid: 'The license key is not valid'
            },
            paused: count => (count === 1 ? '1 account is paused' : `${count.toLocaleString('en-US')} accounts are paused`),
            readable: 'No encryption secret is set, so credentials are stored readable',
            extra: 'EmailEngine runs without the secret given here',
            wrong: 'The secret given here does not fit',
            checks: count => (count === 1 ? 'The last check has found a problem' : `The last check has found ${count} problems`)
        },
        labels: {
            emailengine: 'EmailEngine',
            started: 'Started',
            redis: 'Redis',
            memory: 'Memory',
            accounts: 'Accounts',
            admin: 'Admin',
            encryption: 'Encryption',
            license: 'License'
        },
        running: 'running',
        stopped: 'stopped',
        unknown: 'may be running or not',
        remote: 'It is on another machine.',
        memory: ({ used, max }) => (max ? `${bytes(used)} of ${bytes(max)} used` : `${bytes(used)} used, no limit`),
        password: 'password',
        noPassword: 'no password',
        twoFactor: 'two-factor',
        passkeys: count => (count === 1 ? '1 passkey' : `${count} passkeys`),
        secret: {
            opens: 'on, the secret fits',
            unused: 'nothing is encrypted yet',
            none: 'off, no secret is set',
            extra: 'off, a secret is set here',
            missing: 'on, asked for if needed',
            wrong: 'on, with another secret'
        },
        count: (accounts, paused) => `${accounts.toLocaleString('en-US')}${paused ? `, of them ${paused.toLocaleString('en-US')} paused` : ''}`
    },
    setup: {
        badge: 'no data',
        badgeReady: 'not started',
        notUsed: 'No EmailEngine has used this database yet',
        place: ({ address, prefix }) => `${address}, ${prefix ? `key prefix ${prefix.replace(/:$/, '')}` : 'no key prefix'}`,
        beforeStart: 'Set it up before the first start',
        what: 'Six short steps, about two minutes. You can leave out what you like, and nothing is written before the last one.',
        noSecret: 'No encryption secret is set',
        noSecretHow: 'Mailbox passwords would be stored readable. Give EmailEngine and this console the same long random text:',
        noSecretLine: 'EENGINE_SECRET="..."',
        moving: 'Moving from another server?',
        movingHow: 'Choose "Import from a file" instead.',
        expected: 'Did you expect your server here?',
        expectedHow: 'Then this is the wrong address or prefix. Check the database number at the end too:',
        anotherRedis,
        ready: 'Ready for the first start',
        start: 'Start EmailEngine',
        startWith: { service: 'systemctl start emailengine', container: 'docker compose up -d', plain: 'emailengine' },
        waiting: 'Waiting for it to start...',
        waitingMore: 'This page tells when it runs. You can also close the console.',
        then: 'Then',
        signIn: address => `Sign in at ${address}/admin as "admin"`,
        signInAnywhere: 'Sign in to the web interface as "admin"',
        addAccount: 'Add the first account there',
        change: 'The setup can be changed until then.',

        title: 'Set Up This Server',
        steps: ['Admin password', 'Address and language', 'License', 'Webhooks', 'API access', 'Review and write'],
        stepOf: (step, steps, name) => `Step ${step} of ${steps}: ${name}`,
        done: 'done',
        skipped: 'skipped',
        untilLast: 'Nothing is written before step 6.',
        buttons: { back: '~B~ack', next: '~N~ext', skip: 'S~k~ip', skipAsk: 'S~k~ip...', write: '~W~rite' },
        fixed: 'EENGINE_SETTINGS sets it at every start.',
        fixedPassword: 'EENGINE_PREPARED_PASSWORD sets the password when EmailEngine starts.',
        fixedLicense: 'EENGINE_PREPARED_LICENSE registers the license when EmailEngine starts.',
        failed: reason => `The setup stopped after the password was stored: ${reason}`,
        leave: 'Leave the setup? Nothing has been written.',
        password: {
            text: 'Without a password, everybody who can open the admin interface has full access from the first start on.',
            isSet: 'A password is set already. Leave both fields empty to keep it.',
            user: 'User',
            field: '~P~assword',
            repeat: '~A~gain',
            generate: '~G~enerate one',
            generated: 'It is shown once, after everything is written.',
            more: 'Two-factor sign-in and passkeys can be added later in the admin interface.',
            skip: 'Go on without a password? The admin interface will be open to everybody who can reach it.',
            empty: 'Type a password, or skip this step',
            short: 'A password has at least 8 characters'
        },
        address: {
            text: 'The address people and mail providers reach this server at. Sign-in with Google or Microsoft, tracking links and hosted pages need it.',
            field: '~A~ddress',
            hint: 'Everything after the host is left out.',
            language: '~L~anguage',
            zone: '~T~ime zone',
            more: 'For the admin interface and the pages your users see.'
        },
        license: {
            text: 'Without a license EmailEngine stops syncing accounts a few minutes after each start.',
            options: { key: 'Paste a license ~k~ey', trial: 'Start a 14-day ~t~rial', later: '~L~ater, in the admin interface' },
            trial: 'A trial asks postalsys.com for a key at the last step, starts to count then and sends error reports, which you can turn off.',
            empty: 'Paste the license key, or choose another way',
            isSet: name => `Registered already: ${name}`
        },
        webhooks: {
            text: 'EmailEngine reports new messages, deliveries and errors to an address of your application. Leave it empty if there is none yet.',
            field: '~W~ebhook',
            send: 'Send',
            all: 'A~l~l events',
            messages: 'New ~m~essages only',
            more: 'It is not called now. Send a test event from the admin interface once EmailEngine runs.'
        },
        token: {
            text: 'Requests to the API need an access token. This one works for all accounts and everything the API can do.',
            field: 'Create an access ~t~oken',
            more: 'It is shown once, after everything is written. More tokens, also for a single account, can be created at any time.'
        },
        review: {
            text: address => `This is written to ${address}:`,
            labels: {
                password: 'Admin password',
                serviceUrl: 'Address',
                locale: 'Language',
                license: 'License',
                webhooks: 'Webhooks',
                token: 'API token',
                redis: 'Redis itself'
            },
            password: { given: 'as typed', random: 'a random one', kept: 'stays as it is', none: 'none, the interface is open' },
            license: { trial: '14-day trial', none: 'none yet', kept: 'stays as it is' },
            fixed: 'set by the configuration',
            none: 'none',
            allEvents: 'all events',
            newMessages: 'new messages',
            token: { yes: 'one for all accounts', no: 'none' },
            redis: { ok: 'OK: evicts nothing', evicts: 'may delete keys, set noeviction', unknown: 'does not tell its settings' },
            noSecret: 'No secret is set: mailbox passwords would be readable. Set EENGINE_SECRET before the first account is added.'
        },
        progress: 'Writing the setup',
        written: 'The setup is written.',
        writtenPassword: password => `Admin password, for the user "admin":\n${password}`,
        writtenToken: token => `Access token:\n${token}`,
        writtenOnce: 'This is shown only now.',
        copyPassword: 'Copy ~p~assword',
        copyToken: 'Copy ~t~oken'
    },
    needSecret: {
        title: 'EmailEngine Encrypts Its Credentials',
        label: 'Encryption secret, kept until the console is closed',
        wrong: 'This is not the secret of this EmailEngine.',
        extra: 'The console was started with a secret, but EmailEngine last ran without one and could not read what is encrypted with this one.\n\nStart EmailEngine with the secret once, or start the console without it.'
    },

    secretsShown: 'secrets shown',

    password: {
        differ: 'The two passwords are different',
        also: 'Two-factor sign-in is turned off, all passkeys are removed and every session ends.',
        word: 'RESET',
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
        done: 'All sessions are ended.'
    },
    secret: {
        differ: 'The two secrets are different',
        same: 'The new secret is the same as the current one',
        running: 'EmailEngine is running. Stop it first, or it can not read the stored credentials any more.',
        steps: 'Afterwards, start the server with the new secret in --service.secret, or in EENGINE_SECRET if you set it there.\n\nA backup of Redis is the only way back.',
        checking: 'Checking the current secret',
        wrong: count => `${count} stored values cannot be read with this secret. Nothing has been changed.`,
        word: 'CHANGE',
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
    access: {
        title: 'Review Access',
        progress: 'Reading who has access',
        kinds: 'Gives access',
        columns: { name: 'Name', detail: 'What it may do', created: 'Created', used: 'Last used' },
        never: 'never',
        none: 'Nothing here',
        usedFrom: (ip, time) => `Used last from ${ip}${time ? `, ${time}` : ''}`,
        advice: 'Do you not recognise it? Revoke it, then end all sessions and reset the admin password.',
        where: path => `Change it in the web interface: ${path}`,
        keys: { revoke: '~F8~ Revoke...', create: '~F4~ New token...', find: '~F3~ Find' },
        confirm: {
            tokens: name => `Revoke the token "${name}"? Programs that use it lose access at once.`,
            admin: name => `Remove ${name}? It can no longer sign in. Sessions opened with it go on until you end all sessions.`
        }
    },
    memory: {
        title: 'Memory Use',
        progress: 'Measuring',
        columns: { what: 'What', keys: 'Keys', size: 'About', share: 'Share', clear: 'Can be cleared' },
        usedOf: (used, max) => `${used} of ${max} used`,
        used: used => `${used} used, no limit`,
        unknown: 'What fills Redis',
        yes: 'yes',
        keys: { clear: '~F9~ Clear...', accounts: '~F4~ By account', groups: '~F4~ By kind', again: '~Ctrl+R~ Measure again' },
        account: 'What is stored for this account, without its entries in the queues. Most of it is the list of its messages.',
        about: {
            'message-lists': 'Which messages each folder holds, so that changes are noticed.',
            'folder-lists': 'The folders of the accounts.',
            accounts: 'The accounts with their settings and credentials.',
            'account-logs': 'The logs of accounts for which logging is turned on.',
            calendars: 'Which events, contacts and tasks there are, so that changes are noticed.',
            'queue-content': 'Messages that wait to be sent, with their content.',
            'queue-waiting': 'Webhooks, messages and exports that are still to be done.',
            'queue-finished': 'Entries that are done. How many are kept is set on the queues page of the web interface.',
            'failed-webhooks': 'Webhooks EmailEngine gave up on. They are kept so that you can retry them in the web interface.',
            'failed-messages': 'Messages that could not be sent, some of them with their content for another try.',
            'failed-exports': 'Exports that did not finish.',
            exports: 'Exports of messages, and what is still to be exported.',
            'token-logs': 'What access tokens were used for, when that log is turned on.',
            statistics: 'Counters for the dashboard.',
            leftovers: 'Records of accounts that no longer exist. Nothing reads them.',
            other: 'Settings, access tokens, OAuth2 apps, webhook routes, templates, certificates and sessions.'
        },
        clearing: 'Clearing',
        effects: {
            'account-logs': 'The logs are gone, and new lines are written again. Nothing else changes.',
            'queue-finished': 'Only the record that they were done is lost.',
            'failed-webhooks': 'Those events are lost, and can no longer be retried.',
            'failed-messages': 'Those messages are lost, and can no longer be retried.',
            'failed-exports': 'Only the record of the failure is lost.',
            leftovers: 'Nothing is lost that EmailEngine still uses.'
        },
        why: 'Why they failed',
        unknownTarget: 'an address that is no longer set',
        target: (count, sampled, url, answer, time) => `${count} of the newest ${sampled}: ${url}${answer ? `, ${answer}` : ''}${time ? `, ${time}` : ''}`,
        reason: (count, sampled, reason) => `${count} of the newest ${sampled}: ${reason}`,
        notMeasurable: 'This Redis does not tell how large its records are.',
        confirm: (label, effect) => `Clear "${label}"?\n\n${effect}\n\nEmailEngine can keep running.`,
        cleared: (removed, freed) => `${removed} removed${freed ? `, about ${freed} freed` : ''}.`
    },
    tokens: {
        result: token => `The new token is\n\n${token}\n\nIt is shown only now.`,
        unknownAccount: id => `There is no account ${id}.`
    },
    license: {
        title: 'License',
        none: 'No license key is registered.',
        status: { active: 'Active', expired: 'Expired', suspended: 'Suspended', invalid: 'Not valid', none: 'None' },
        labels: {
            licensedTo: 'Licensed to',
            tier: 'Plan',
            accounts: 'Accounts',
            created: 'Created',
            expires: 'Expires',
            due: 'Payment due'
        },
        never: 'never',
        noLimit: 'no limit',
        trial: 'trial',
        add: '~A~dd key...',
        remove: '~R~emove...',
        confirmRemove: 'Remove the license key? The server stops processing accounts without one.',
        paste: 'License key, with its first and last line',
        imported: 'The license key is registered. A running server has to be restarted.'
    },
    accounts: {
        title: 'Pause and Start Accounts',
        progress: 'Reading the accounts',
        list: (total, paused) => `Accounts: ${total.toLocaleString('en-US')}${paused ? `, of them ${paused.toLocaleString('en-US')} paused` : ''}`,
        listPaused: count => `Paused accounts: ${count.toLocaleString('en-US')}`,
        columns: { account: 'Account', email: 'Address', state: 'State', since: 'Paused since' },
        paused: 'paused',
        states: {
            init: 'starting',
            connecting: 'connecting',
            syncing: 'syncing',
            connected: 'connected',
            authenticationError: 'can not sign in',
            connectError: 'can not connect',
            disconnected: 'disconnected',
            unset: 'not started'
        },
        reasons: { import: 'import', operator: 'by hand' },
        none: 'There are no accounts',
        nonePaused: 'No account is paused',
        keys: {
            start: count => `~F9~ Start ${count}`,
            pause: count => `~F8~ Pause ${count}`,
            toggle: '~Space~ Choose',
            all: '~Ctrl+A~ All',
            onlyPaused: '~F4~ Paused only',
            everything: '~F4~ All accounts',
            find: '~F3~ Find'
        },
        chosen: count => (count ? `${count.toLocaleString('en-US')} chosen` : 'What pausing does'),
        oldServer: 'Is the old server stopped?',
        oldServerWhy:
            'Accounts among these came with an import. With two servers on one account webhooks arrive twice, and some providers sign one of the two out.',
        effect: 'Nothing connects, syncs or sends for a paused account, whatever its type, also after a restart. The account and its settings stay.',
        when: 'It helps when one account causes trouble for the whole server.',
        web: '"Pause" in the web interface only stops the syncing of an IMAP account. Resume that one there.',
        stateNote: 'EmailEngine is stopped, so these are the states it had last.',
        confirmStart: (count, imported) =>
            `Start ${count === 1 ? 'this account' : `these ${count.toLocaleString('en-US')} accounts`}?${imported ? '\n\nIf another server still uses them, stop it first. Otherwise webhooks arrive twice, and some providers sign one of the two out.' : ''}`,
        confirmPause: count =>
            `Pause ${count === 1 ? 'this account' : `these ${count.toLocaleString('en-US')} accounts`}? Nothing connects, syncs or sends for them until you start them again.`,
        started: (count, applied) =>
            `${count.toLocaleString('en-US')} started. ${applied ? 'The running server connects them now.' : 'They connect when the server starts.'}`,
        stopped: (count, applied) =>
            `${count.toLocaleString('en-US')} paused. ${applied ? 'The running server disconnects them now.' : 'It applies when the server starts.'}`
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
        paused: count => `${count} accounts are paused. Start them under "Pause and start" once the old server is stopped.`,
        restart: 'The server is running. Restart it, so that it reads the new records.'
    },
    doctor: {
        title: 'Check and Repair',
        results: (found, total) => (found ? `${found} of ${total} checks need attention` : `All ${total} checks passed`),
        passed: count => `${count} ${count === 1 ? 'check' : 'checks'} passed`,
        progress: 'Checking the database',
        columns: { status: 'Result', title: 'What was found', found: 'Found', repair: 'Repair' },
        status: { ok: 'OK', fix: 'Fix', warn: 'Warning', error: 'Error' },
        byHand: 'by hand',
        details: 'Details',
        repairTitle: 'Repair',
        repairNote: what => `${what}. You see the list of changes first.`,
        foundTitle: 'Found',
        again: '~Ctrl+R~ Check again',
        repair: '~F9~ Repair...',
        save: '~F2~ Support report...',
        reportProgress: 'Writing the report',
        reportSaved: file =>
            `${file} has been written.\n\nIt holds versions, counts and the results of the checks, and no addresses, names, account IDs or credentials. Send it to support@postalsys.com with your question.`,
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
    }
};
