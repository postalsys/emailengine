'use strict';

require('./lib/load-env').loadEnvOnce();

try {
    process.chdir(__dirname);
} catch (err) {
    // ignore
}

const { redis } = require('./lib/db');
const config = require('@zone-eu/wild-config');
const getSecret = require('./lib/get-secret');
const { reencryptAll } = require('./lib/console/encryption');
const { oneLine } = require('./lib/cli/output');

const DECRYPT_PASSWORDS = [].concat(config.decrypt || []);

// What the command prints for each kind of record: a rewritten one, one no secret opens, one that
// does not parse, and the summary
const REPORTS = {
    settings: {
        updated: ({ id }) => console.log(`${id}: Updated setting value`),
        failed: ({ id, err }) => {
            console.error(`${id}: Failed to process setting value`);
            console.error(err);
        }
    },
    accounts: {
        updated: ({ id }) => console.log(`${id}: updated`),
        failed: ({ id, field }) => console.error(`Could not process "${field}" for ${id}. Check decryption secrets.`),
        unreadable: ({ id, field, err }) => {
            console.error(`Failed to parse ${field} for ${id}`);
            console.error(err);
        },
        kind: ({ updated, total }) => console.log(`Updated ${updated}/${total} accounts`)
    },
    gateways: {
        updated: ({ id }) => console.log(`Gateway ${id}: updated`),
        failed: ({ id }) => console.error(`Could not process "pass" for ${id}. Check decryption secrets.`),
        kind: ({ updated, total }) => console.log(`Updated ${updated}/${total} SMTP gateways`)
    },
    oauth2: {
        updated: ({ id }) => console.log(`OAuth2 App ${id}: updated`),
        failed: ({ id }) => console.error(`Could not process encrypted values for OAuth2 App ${id}. Check decryption secrets.`),
        unreadable: ({ id }) => console.log(`OAuth2 App ${id}: failed to parse`),
        kind: ({ updated, total }) => console.log(`Updated ${updated}/${total} OAuth2 apps`)
    },
    webhooks: {
        updated: ({ id }) => console.log(`Webhook route ${id}: updated`),
        failed: ({ id }) => console.error(`Could not process encrypted values for webhook route ${id}. Check decryption secrets.`),
        unreadable: ({ id }) => console.log(`Webhook route ${id}: failed to parse`),
        kind: ({ updated, total }) => console.log(`Updated ${updated}/${total} webhook routes`)
    },
    certificates: {
        updated: ({ id }) => console.log(`Certificate entry ${id}: updated`),
        failed: ({ id }) => console.error(`Could not process "${id}". Check decryption secrets.`),
        unreadable: ({ id }) => console.log(`Certificate entry ${id}: failed to parse`),
        kind: ({ updated }) => console.log(`Updated ${updated} TLS private keys`)
    },
    tls: {
        updated: ({ id }) => console.log(`TLS entry ${id}: updated`),
        failed: ({ id }) => console.error(`Could not process "${id}". Check decryption secrets.`),
        unreadable: ({ id }) => console.log(`TLS entry ${id}: failed to parse`),
        kind: ({ updated }) => console.log(`Updated ${updated} stored TLS certificates`)
    }
};

function report(event) {
    const print = REPORTS[event.kind][event.type];
    if (print) {
        // an account can have been registered under any id, control characters of a terminal included
        print({ ...event, id: oneLine(event.id) });
    }
}

async function main() {
    console.error('EmailEngine account encryption tool');

    const encryptSecret = await getSecret();

    if (!encryptSecret && !DECRYPT_PASSWORDS.length) {
        console.error('Usage:');
        console.error('  emailengine encrypt --dbs.redis="redis://url" --service.secret="new-pass" --decrypt="old-pass"');
        console.error('Where');
        console.error(' --dbs.redis is a Redis configuration URL');
        console.error(' --service.secret is the secret value to use for encryption.');
        console.error('   Leave empty to remove encryption.');
        console.error(' --decrypt is the old secret value. Not needed if current passwords are not encrypted.');
        console.error('   You can set this value multiple times if accounts are encrypted with different secrets.');
        return 0;
    }

    const { failureCount } = await reencryptAll({ redis, decryptSecrets: DECRYPT_PASSWORDS, encryptSecret, onEvent: report });
    return failureCount;
}

main()
    // a script that goes on to delete the old secret has to learn that some values still need it
    .then(failures => process.exit(failures ? 1 : 0))
    .catch(err => {
        console.error(err);
        process.exit(1);
    })
    .finally();
