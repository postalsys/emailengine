'use strict';

// The commands of the emailengine CLI (bin/emailengine.js), with what `emailengine help` prints for
// each. A module of its own so the list can be read without running the CLI: the conformance
// surface (test/conformance-surface-test.js) records it for the black-box suite, and a guardrail
// there checks that every command the CLI dispatches is either listed here or in INTERNAL_COMMANDS.

const COMMANDS = {
    '': {
        description: 'Start the EmailEngine server'
    },
    help: {
        description: 'Show help for a command'
    },
    version: {
        description: 'Show version number'
    },
    license: {
        description: 'Show license information',
        subcommands: {
            export: { description: 'Export license key for backup' },
            import: {
                description: 'Import license key',
                options: [{ name: '--license, -l', description: 'Encoded license key', type: 'string' }]
            }
        }
    },
    password: {
        description: 'Set or reset admin password',
        options: [
            { name: '--password, -p', description: 'Password to set (auto-generated if not provided)', type: 'string' },
            { name: '--hash, -r', description: 'Output password hash instead of plaintext', type: 'boolean' },
            { name: '--disable-2fa', description: 'Disable two-factor authentication and keep the password', type: 'boolean' },
            { name: '--end-sessions', description: 'End every admin session and keep the password', type: 'boolean' }
        ]
    },
    scan: {
        description: 'Scan Redis keyspace and output as CSV'
    },
    encrypt: {
        description: 'Manage field-level encryption for stored credentials',
        options: [{ name: '--decrypt', description: 'Previous secret for re-encryption (repeatable)', type: 'string' }]
    },
    tokens: {
        description: 'Manage API access tokens',
        subcommands: {
            issue: {
                description: 'Create a new access token',
                options: [
                    { name: '--description, -d', description: 'Token description', type: 'string' },
                    {
                        name: '--scope, -s',
                        description:
                            'Access scope, repeatable: "*", "api", "metrics", "smtp", "imap-proxy", "mcp-manage" or "mcp". An MCP scope requires an access level after a colon ("mcp-manage:observe", levels observe/operate/administer; "mcp:read", levels read/drafts/mail/full), and cannot be combined with the others',
                        type: 'string',
                        default: '*'
                    },
                    { name: '--account, -a', description: 'Limit token to specific account', type: 'string' }
                ]
            },
            export: {
                description: 'Export token for backup',
                options: [{ name: '--token, -t', description: 'Token to export', type: 'string' }]
            },
            import: {
                description: 'Import previously exported token',
                options: [{ name: '--token, -t', description: 'Exported token data', type: 'string' }]
            }
        }
    },
    export: {
        description: 'Export account data including credentials: one account to the output, or an instance to a file',
        options: [
            { name: '--account, -a', description: 'Account ID to export. Repeatable with --file, which then also exports what belongs to it', type: 'string' },
            { name: '--file', description: 'Write an export file for "emailengine import" instead of printing one account', type: 'string' },
            { name: '--all', description: 'Export every account (what --file does without --account)', type: 'boolean' },
            {
                name: '--include',
                description:
                    'What to export, separated by commas: accounts, oauth2, settings, gateways, webhooks, templates, tokens, admin, license. By default everything but admin and license',
                type: 'string'
            },
            {
                name: '--only',
                description: 'Export exactly this record, as KIND:ID (repeatable). Warns about what it needs that is not in the file',
                type: 'string'
            },
            {
                name: '--passphrase',
                description: 'Encrypts the file. "-" reads it from standard input; EENGINE_EXPORT_PASSPHRASE keeps it off the command line',
                type: 'string'
            },
            { name: '--plain', description: 'Write readable JSON, with every credential in it, instead of an encrypted file', type: 'boolean' },
            { name: '--force', description: 'Replace an existing file', type: 'boolean' }
        ],
        example: 'emailengine export --file backup.eedata'
    },
    import: {
        description: 'Import an export file. Shows what would change, --yes applies it. Imported accounts are paused until started',
        options: [
            { name: '--file, -f', description: 'Path to the export file', type: 'string' },
            {
                name: '--passphrase',
                description: 'Passphrase of the file. "-" reads it from standard input; EENGINE_EXPORT_PASSPHRASE keeps it off the command line',
                type: 'string'
            },
            { name: '--yes', description: 'Import the records', type: 'boolean' },
            {
                name: '--replace',
                description: 'Replace records that are here with other values: "all" (except the service URL), or KIND:ID (repeatable)',
                type: 'string'
            },
            { name: '--allow-unencrypted', description: 'Store credentials without encryption when this server has no secret', type: 'boolean' },
            { name: '--json', description: 'Output as JSON', type: 'boolean' }
        ],
        example: 'emailengine import --file backup.eedata --yes'
    },
    accounts: {
        description: 'Pause accounts and start them again',
        subcommands: {
            paused: {
                description: 'List the paused accounts',
                options: [{ name: '--json', description: 'Output as JSON', type: 'boolean' }]
            },
            pause: {
                description: 'Pause accounts: they stay, but do not connect, also after a restart',
                options: [{ name: '--account, -a', description: 'Account ID (repeatable)', type: 'string' }]
            },
            start: {
                description: 'Start paused accounts. A running server connects them at once',
                options: [
                    { name: '--account, -a', description: 'Account ID (repeatable)', type: 'string' },
                    { name: '--all', description: 'Start every paused account', type: 'boolean' }
                ]
            }
        }
    },
    console: {
        description: 'Open the console, a control panel in the terminal'
    },
    doctor: {
        description: 'Check the database for problems. Reads only, unless a repair is applied',
        options: [
            { name: '--check', description: 'Run only these checks, separated by commas', type: 'string' },
            { name: '--repair', description: 'List what the repair of a check would change', type: 'string' },
            { name: '--yes', description: 'Apply the repair', type: 'boolean' },
            { name: '--json', description: 'Output as JSON', type: 'boolean' }
        ],
        example: 'emailengine doctor --repair account-leftovers --yes'
    },
    memory: {
        description: 'Show what fills Redis. Reads only, unless something is cleared',
        options: [
            { name: '--clear', description: 'What to clear, as listed. Without --yes it only says what would go', type: 'string' },
            { name: '--yes', description: 'Clear it', type: 'boolean' },
            { name: '--json', description: 'Output as JSON', type: 'boolean' }
        ],
        example: 'emailengine memory --clear failed-webhooks --yes'
    },
    setup: {
        description: 'Set up a new server before its first start. Without options the console opens and asks',
        options: [
            { name: '--service-url', description: 'Address of this server, e.g. https://emailengine.example.com', type: 'string' },
            { name: '--random-password', description: 'Set a random admin password and print it', type: 'boolean' },
            { name: '--license', description: 'License key to register', type: 'string' },
            { name: '--trial', description: 'Request a 14-day trial license, which starts to count now. Needs --service-url', type: 'boolean' },
            { name: '--webhooks', description: 'Address that receives all webhook events', type: 'string' },
            { name: '--locale', description: 'Language of the web interface, e.g. en', type: 'string' },
            { name: '--timezone', description: 'Time zone of the web interface, e.g. Europe/Tallinn', type: 'string' },
            { name: '--token', description: 'Create an access token for the API and print it', type: 'boolean' },
            { name: '--json', description: 'Output as JSON', type: 'boolean' }
        ],
        example: 'emailengine setup --service-url https://emailengine.example.com --random-password'
    }
};

// Dispatched by the CLI but not part of what it offers: `webhooks` prints the webhook event table
// the documentation is generated from
const INTERNAL_COMMANDS = ['webhooks'];

module.exports = { COMMANDS, INTERNAL_COMMANDS };
