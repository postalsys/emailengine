![EmailEngine Logo](https://raw.githubusercontent.com/postalsys/emailengine/master/static/logo/EmailEngine_logo_vert.png)

# EmailEngine Email API

Self-hosted API for the email, calendars and contacts in Gmail, Microsoft 365 and IMAP accounts. Connect the mailboxes your users already have, and read, send and sync their email through one REST API with webhooks, on your own server. AI agents get the same access, with limits you set, through a built-in MCP server.

- Website: [emailengine.app](https://emailengine.app/)
- Documentation: [learn.emailengine.app](https://learn.emailengine.app/)
- Plans and prices: [emailengine.app/pricing](https://emailengine.app/pricing)

Start EmailEngine and Redis with Docker Compose, then open <http://127.0.0.1:3000> and start the free 14-day trial. It needs no sign-up or credit card:

```bash
$ curl -LO https://go.emailengine.app/docker-compose.yml
$ echo "EENGINE_SECRET=$(openssl rand -hex 32)" > .env
$ docker compose up -d
```

`EENGINE_SECRET` encrypts the stored credentials, and Compose does not start without it. Keep a copy of the `.env` file.

> [!NOTE]
> EmailEngine is source available, not open source. You can read and build the code, and running it needs a license key. Every instance includes a 14-day trial. After that, the [Developer plan](https://postalsys.com/developer) is free for development and testing, and production use needs a [paid plan](https://emailengine.app/pricing).

## Use Cases

- Sync users' emails with your service and send emails on their behalf.
- Integrate your app with a dedicated email account, such as your support email.
- [Monitor INBOX and Junk folders](https://learn.emailengine.app/docs/sending/deliverability/inbox-placement-testing) of a test email account to track where sent emails land.
- Ideal for lightweight webmail and mobile email apps that prefer to avoid direct IMAP and MIME processing.

## Features

- **One REST API for every provider.** IMAP/SMTP, the Gmail API, and Microsoft Graph are all exposed through the same endpoints, so your integration does not change when a user switches provider.
- **Real-time webhooks.** Get notified about new, deleted, and updated messages, sent mail, delivery errors, bounces, and account state changes. Optional [custom routes](https://learn.emailengine.app/docs/webhooks/webhook-routing) filter and reshape payloads per destination.
- **Sending.** Queued delivery with retries, stored [templates](https://learn.emailengine.app/docs/sending/templates), sending gateways, open and click tracking, unsubscribe handling, [suppression lists](https://learn.emailengine.app/docs/sending/deliverability/suppression-lists), and bounce classification.
- **Account onboarding.** A [hosted authentication form](https://learn.emailengine.app/docs/accounts/hosted-authentication) handles OAuth2 (Google, Microsoft) and IMAP credentials so you never touch the user's password.
- **Calendars, contacts and tasks.** The same accounts' calendars, address books and task lists through one API: Microsoft Graph, Google Calendar, Contacts and Tasks, and CalDAV/CardDAV for IMAP accounts. See [Calendars, Contacts and Tasks](#calendars-contacts-and-tasks).
- **Message bodies ready to use.** Sanitized web-safe HTML for display, or Markdown for integrations and AI models (`textType=markdown`), and `newContentOnly` to drop quoted history, signatures and disclaimers so only what the sender wrote this time remains. The same renderings can ride along in `messageNew` webhooks. See [Message bodies](#message-bodies).
- **Bulk export.** Export an account's mail to compressed NDJSON, optionally encrypted.
- **Protocol servers for legacy apps.** A built-in SMTP submission server (MSA) and an IMAP proxy let existing clients reach OAuth2-only mailboxes without implementing OAuth2 themselves.
- **AI agents.** A built-in [MCP endpoint](#ai-agents-and-mcp) gives agents scoped access to mail and instance management, off by default.
- **Admin interface.** Server-rendered dashboard with light and dark themes, an embedded API reference, queue inspection, and logs.
- **Admin authentication.** Password, passkeys (WebAuthn), TOTP two-factor, and SSO through Okta or any OpenID Connect provider (Keycloak, Authentik, Entra ID, Google).
- **Operations.** Prometheus metrics, health and readiness probes, a queue browser, and structured logging.
- **Localized public pages.** The hosted authentication form, sign-in, error and unsubscribe pages, and API validation messages in 16 languages.

## Quickstart

- [Setup Instructions](https://learn.emailengine.app/docs/getting-started/quick-start)

## Screenshots

![The EmailEngine dashboard, showing account, activity, and system counters](https://raw.githubusercontent.com/postalsys/emailengine/master/screenshots/dashboard.png)
![The accounts list, showing connected email accounts and their sync status](https://raw.githubusercontent.com/postalsys/emailengine/master/screenshots/accounts.png)
![The built-in API reference, listing the account endpoints](https://raw.githubusercontent.com/postalsys/emailengine/master/screenshots/api-reference.png)

## Requirements

- **Node.js** - 22.19 or newer (only when running from source or from npm; the prebuilt binaries and the Docker image bundle their own runtime)
- **Platform** - prebuilt binaries are published for Linux x64, Windows x64 and macOS on Apple silicon. Everywhere else, run EmailEngine from npm or with Docker
- **Redis** - any version

> [!IMPORTANT]
> EmailEngine uses Redis as its primary database, not as a cache. Set `maxmemory-policy` to `noeviction` and give Redis enough memory for your workload - with any other policy Redis can drop sync state, which makes already-synced messages look new and generates duplicate webhooks.
>
> Redis Cluster is **not** supported, and neither is anything that always runs as one: Amazon MemoryDB, and Amazon ElastiCache with cluster mode or the durability option enabled. Use a standard Redis primary instance. Amazon ElastiCache with cluster mode disabled works only with at least one replica and Multi-AZ automatic failover: a single ElastiCache node starts empty when AWS replaces it, and does not reload its snapshot. EmailEngine warns about all of the above on the dashboard when it detects them.

> [!NOTE]
> While Redis does not officially support Windows, alternatives like [Memurai](https://www.memurai.com/) are available.

> [!TIP]
> Minimize the latency between EmailEngine and Redis by running both on the same machine or in the same data center. Since EmailEngine runs a separate Redis command for each message in a folder during syncing, high latency can lead to slow sync times for folders with many messages.

## Documentation

- [Documentation](https://learn.emailengine.app/)
- [API Reference](https://learn.emailengine.app/docs/api/emailengine-api)
- OpenAPI specification for Postman and code generators: every instance serves its own at `/swagger.json`. To work against a specific version instead, download [the copy published with each release](https://go.emailengine.app/swagger.json) - it describes exactly the release it ships with, while [emailengine.dev/swagger.json](https://emailengine.dev/swagger.json) tracks the latest build.

## Calendars, Contacts and Tasks

EmailEngine reads and changes the calendars, contacts and tasks of the accounts it already holds, through the same REST API, permission checks and webhooks as mail.

- **One model for three backends.** Microsoft 365 accounts use Microsoft Graph (calendars, contact folders, Microsoft To Do), Google accounts use Google Calendar, Contacts and Tasks, and IMAP accounts use CalDAV and CardDAV, discovered from the email domain or set per account.
- **Events.** List events in a time window across calendars, create and change them with attendee notifications, change one occurrence, the whole series or an occurrence and every one after it, answer invitations, check free/busy, and read or write iCalendar.
- **Contacts and tasks.** Address books and contacts with vCard import and export and photos; task lists and tasks with due dates, priorities and completion.
- **Webhooks.** Sync is per account (`calendarSync`, `contactSync`, `taskSync`) and sends `calendarEventNew`, `contactUpdated`, `taskNew` and the other change events, including changes made through EmailEngine.
- **AI agents.** MCP tokens get the calendar, contacts and tasks tools through their own consent section, read-only or with write access.

An OAuth2 application asks for calendar, contacts and tasks access only when you choose it on the application's page, so existing applications keep their scopes. Microsoft 365 contact lists are not available, because Microsoft Graph has no API for them. Set `EENGINE_CALENDAR_CONTACTS_ENABLED=false` to leave the feature out entirely.

## Message bodies

`GET /v1/account/{account}/message/{message}` and `GET /v1/account/{account}/text/{text}` return the text parts as the server stores them, or one rendering of the body:

- **`webSafeHtml=true`** returns sanitized HTML that is safe to embed in your own pages. Quoted thread history is folded into a single `<details class="ee-collapsed-thread">` element.
- **`textType=markdown`** returns Markdown made from that sanitized HTML, for a program that reads the body: links, lists, tables and quotes are kept, text hidden by its own style and tracking images are left out, and inline images stay `cid:` references. Message text never turns into Markdown structure. If you turn the Markdown back into HTML to show it, sanitize the result like any other HTML from outside.
- **`newContentOnly=true`**, with either of the two, removes the quoted reply and forward history, and signatures and disclaimers when EmailEngine is confident it found one. The response's `removed` says what was taken out. Quoted history is found reliably and signatures less so; anything uncertain is kept.

For webhooks, the **Webhooks** settings page (or the `notifyWebSafeHtml`, `notifyMarkdown` and `notifyNewContentOnly` settings) adds the same renderings to `messageNew` payloads. Over MCP, `get_message` and `get_message_text` return Markdown and take `newContentOnly`.

## AI Agents and MCP

EmailEngine serves the [Model Context Protocol](https://modelcontextprotocol.io/) at `/mcp`, so AI agents such as Claude Code, Cursor or a claude.ai connector can work with your email accounts and the instance itself through the same permission checks as the REST API.

- **Tools per credential level.** An agent sees only the tools its access token allows. Instance management (`mcp-manage` scope) comes in Observe, Operate and Administer levels; email access (`mcp` scope) in Read-only, Drafts only, Mail agent and Full access. A token can also be limited to a single account.
- **Drafts only.** An agent can read, organize and write drafts for a person to review and send, without being able to send anything itself.
- **Send restrictions.** A token that can send can be limited to replies to existing messages and to a number of messages per time window.
- **Documentation and prompts.** Every agent gets built-in documentation resources and ready-made prompts for common workflows, so it can look up how EmailEngine behaves instead of guessing.
- **Event-driven agents.** With the Administer level an agent can create its own [webhook routes](https://learn.emailengine.app/docs/webhooks/webhook-routing) that wake it up when matching email arrives. Agents write only code-free filters, and only to target hosts you allow.

The endpoint is off by default. Turn it on under Configuration > MCP in the admin interface, where you can also generate access tokens with ready-to-paste client configuration, or enable OAuth sign-in for web connectors. See the [email MCP server](https://emailengine.app/email-mcp-server) overview and the [MCP documentation](https://learn.emailengine.app/docs/mcp) for details, and the [EmailEngine agent skills](https://github.com/postalsys/emailengine-skills) for coding agents that build on the EmailEngine API.

## Configuring EmailEngine

Refer to the [configuration documentation](https://learn.emailengine.app/docs/configuration) for details on setting up EmailEngine. [ENVIRONMENT.md](ENVIRONMENT.md) lists every environment variable EmailEngine reads, with its default.

## App Access

By default, EmailEngine only allows connections from localhost. To enable external access, either edit the config file or use the CLI option `--api.host="0.0.0.0"`. Ensure to secure external access with a firewall or proxy to allow only trusted sources.

### Content-Security-Policy

Since v2.79.9 the admin interface is served with a nonce-based Content-Security-Policy, so only the scripts EmailEngine rendered will run. A CDN or proxy that rewrites the HTML on its way to the browser breaks that, because the scripts it re-creates do not carry the nonce. Cloudflare's Rocket Loader is the common case: the admin pages still render, but nothing on them works, and the browser console reports blocked inline scripts. Turn such an optimizer off for the hostname EmailEngine is served from.

Set `EENGINE_CSP_MODE=report-only` to keep the policy out of the way while still logging violations to the browser console, or `EENGINE_CSP_MODE=off` to send only the framing protection. See the [configuration documentation](https://learn.emailengine.app/docs/configuration/environment-variables).

## Deployment

### Ubuntu or Debian

You can use the included install script to set up:

- Redis as the data store
- EmailEngine as a SystemD service
- Caddy as a reverse proxy and HTTPS certificate handler

The script must run as root, and takes the domain name for EmailEngine as its first argument:

```bash
$ wget https://raw.githubusercontent.com/postalsys/emailengine/master/install.sh
$ chmod +x install.sh
$ sudo ./install.sh example.com
```

Pass a version as the optional second argument to install a specific release instead of the latest one. Re-running the script on an existing installation, running or stopped, upgrades it in place and keeps its configuration and encryption secret. It also installs `/opt/upgrade-emailengine.sh` for later upgrades.

A new installation gets a random admin password, which the script prints at the end and stores in `/root/emailengine-credentials.txt`.

### SystemD

Learn more about running EmailEngine as a SystemD service [here](https://learn.emailengine.app/docs/deployment/systemd).

### Docker

![Docker Image Size](https://img.shields.io/docker/image-size/postalsys/emailengine/v2?label=Docker%20image%20size)

To execute EmailEngine-CLI commands within a Docker container:

1. Exec into the container:

    ```bash
    $ docker exec -it <container-id> /bin/sh
    ```

2. Run commands using `./bin/emailengine.js`:

    ```bash
    $ node bin/emailengine.js <command>
    ```

For full Docker usage documentation, visit [here](https://learn.emailengine.app/docs/installation/docker). This repository also ships a `docker-compose.yml` and a longer [Docker deployment guide](./DOCKER_DEPLOYMENT.md).

## Command Line Interface

Run `emailengine help` for the full list, or `emailengine help <command>` for a single one.

| Command                | Description                                           |
| ---------------------- | ----------------------------------------------------- |
| `emailengine`          | Start the EmailEngine server                          |
| `emailengine version`  | Show the version number                               |
| `emailengine license`  | Show the license terms, or import and export a key    |
| `emailengine password` | Set or reset the admin password, or disable 2FA       |
| `emailengine tokens`   | Issue, export, and import API access tokens           |
| `emailengine encrypt`  | Manage field-level encryption for stored credentials  |
| `emailengine export`   | Export account data, including credentials            |
| `emailengine import`   | Import an export file                                 |
| `emailengine accounts` | Pause accounts and start them again                   |
| `emailengine setup`    | Set up a new server before its first start            |
| `emailengine console`  | Open a control panel in the terminal                  |
| `emailengine doctor`   | Check the database and repair what can be repaired    |
| `emailengine memory`   | Show what fills Redis, and clear what is safe to lose |
| `emailengine scan`     | Scan the Redis keyspace and output a CSV report       |

The license terms of the bundled third-party modules are not part of `emailengine license` - a running instance serves them at [http://127.0.0.1:3000/licenses.html](http://127.0.0.1:3000/licenses.html).

### Console

`emailengine console` opens a control panel in the terminal. It works on the Redis database directly: it needs no sign-in and no running server, so it also helps when nobody can sign in. Anyone who can run it has full access to the instance.

It opens on the state of the server and what needs attention. It is for what the web interface can not do: setting up a new server, a lost sign-in, ending all sessions, reviewing who has access, pausing accounts, changing or removing the encryption secret, moving an instance with all credentials to another server, and checking the database or freeing memory in it. It explains every action before it starts, first whether EmailEngine may keep running meanwhile, and asks for a typed word before anything that can not be undone. If EmailEngine encrypts its credentials, the console asks for the encryption secret when an action needs it.

```bash
$ emailengine console
$ docker exec -it <container> node bin/emailengine.js console
```

The corner of the screen shows the Redis database it works on. To work on another one, start the console with its address:

```bash
$ emailengine console --dbs.redis="redis://10.0.0.5:6379/8"
```

The secret of that EmailEngine can be given with `--service.secret`. The variables `EENGINE_REDIS`, `REDIS_URL` and `EENGINE_SECRET` go before these options, so unset them first where they are set.

### Setting up a new server

On a Redis database no EmailEngine has used yet, `emailengine setup` asks for the admin password, the address of the server, a license key or a trial, a webhook address and an access token, and writes them before the first start. Without an admin password the web interface is open to everybody who can reach it, so do this before you start EmailEngine on a public address:

```bash
$ emailengine setup
$ docker compose run --rm emailengine node bin/emailengine.js setup
```

With options it asks nothing, for scripts:

```bash
$ emailengine setup --service-url https://emailengine.example.com --random-password
```

The encryption secret is not part of it, because it must not be stored in Redis. Set it with `EENGINE_SECRET` or `--service.secret`.

### Moving to another server

An export file holds the accounts, OAuth2 apps, settings, gateways, webhook routes, templates and access tokens with their credentials in full, so it is encrypted with a passphrase. The new server can use another encryption secret.

1. Export on the old server, then stop it. Both servers would otherwise use the same mailboxes and OAuth2 tokens:

    ```bash
    $ emailengine export --file backup.eedata
    ```

    To move only some records, choose them in the console, or name each one with `--only`:

    ```bash
    $ emailengine export --file part.eedata --only accounts:support --only oauth2:AAABkw
    ```

    Only these are written. The command warns when an account needs an OAuth2 app or another account that is not in the file. That is fine if the new server has it already under the same ID, for example from an earlier export.

2. On the new server, see what the import would change, then import:

    ```bash
    $ emailengine import --file backup.eedata
    $ emailengine import --file backup.eedata --yes
    ```

    Records that exist with other values are kept unless `--replace` names them. The service URL of the new server is always kept.

3. Imported accounts are paused. Start them when the old server is stopped:

    ```bash
    $ emailengine accounts start --all
    ```

Messages are not part of the export. The accounts sync again and announce the messages received since the export was made. IDs of messages in IMAP accounts can be different on the new server.

### Checking the database

`emailengine doctor` looks for keys left from deleted accounts, credentials that can not be decrypted, broken references and indexes, and Redis settings EmailEngine can not work with. It only reads, and ends with exit code 1 when it finds an error. `emailengine doctor --repair <check>` lists what a repair would change, and changes it with `--yes`.

## Resolving Issues with Redis

EmailEngine relies on Redis as its data store. Redis stores everything in RAM, so if an issue arises, EmailEngine may flood Redis, rendering the app unusable if space runs out.

To diagnose problems:

1. **Check the job queues:** Open the queue browser at [http://127.0.0.1:3000/admin/queues](http://127.0.0.1:3000/admin/queues) (requires an admin session) to see what is waiting, running and failed in the webhook, submission and export queues.
2. **See what fills it:** The console shows it under "Memory use", and so does this command. It lists what can be cleared without losing anything EmailEngine needs:

    ```bash
    $ emailengine memory
    $ emailengine memory --clear failed-webhooks --yes
    ```

## Monitoring

EmailEngine provides Prometheus metrics at the `/metrics` URL path. The endpoint requires an access token with the `metrics` or `*` scope:

```bash
$ curl -H "Authorization: Bearer $EE_TOKEN" http://127.0.0.1:3000/metrics
```

### Microsoft client secrets

Client secrets of Microsoft Entra apps expire after 24 months at most, and when one runs out every account on that OAuth2 app stops syncing. EmailEngine reads each Microsoft OAuth2 app's secret expiry from Microsoft Entra once a day (an app can read its own registration without extra permissions), shows it on the app's page, warns on every admin page from 30 days before the date, and sends the `oauthSecretExpiring` webhook at 30 days, at 7 days and on expiry. The date is also available as `secretExpiry` in `GET /v1/oauth2/{app}` and as the `oauth2_secret_expiry_timestamp_seconds` metric, for alerting in your own monitoring:

```
oauth2_secret_expiry_timestamp_seconds - time() < 30 * 86400
```

Where the date cannot be read (a multi-tenant app with no work or school account from its home tenant yet, which includes an app whose accounts are all personal Microsoft accounts, or a Conditional Access policy that blocks the request), the app's page says why and accepts the date from the Entra admin center by hand.

## Log Analysis

For information on logging options, read the documentation [here](https://learn.emailengine.app/docs/advanced/logging).

To trace the IMAP traffic of a single account, open that account in the admin interface and turn on logging for it. EmailEngine then keeps a rolling log for the account, which you can read on the same page or download as a text file.

To log raw IMAP traffic for every account instead, start EmailEngine with `--log.raw=true` (or `EENGINE_LOG_RAW=true`). This is verbose and includes message content, so keep it off in production.

## Security and Data Compliance

For detailed security and data compliance information, refer to [this guide](https://learn.emailengine.app/docs/deployment/compliance).

## Support

See [emailengine.app/support](https://emailengine.app/support) for support options, or email [support@postalsys.com](mailto:support@postalsys.com). GitHub issues are for reproducible bugs only and are not actively monitored.

## Licensing

EmailEngine is licensed under the commercial [EmailEngine License](./LICENSE_EMAILENGINE.txt).
