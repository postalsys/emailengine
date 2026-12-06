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
            { name: '--hash, -r', description: 'Output password hash instead of plaintext', type: 'boolean' }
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
        description: 'Export account data including credentials',
        options: [{ name: '--account, -a', description: 'Account ID to export', type: 'string' }]
    },
    'check-bounce': {
        description: 'Analyze a bounce email and classify it',
        options: [{ name: '--file, -f', description: 'Path to EML file', type: 'string' }],
        example: 'emailengine check-bounce /path/to/bounce.eml'
    }
};

// Dispatched by the CLI but not part of what it offers: `webhooks` prints the webhook event table
// the documentation is generated from
const INTERNAL_COMMANDS = ['webhooks'];

module.exports = { COMMANDS, INTERNAL_COMMANDS };
