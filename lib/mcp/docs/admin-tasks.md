# Tasks for a person in the admin interface

What an MCP credential can not do on purpose, and the admin page where a person does it.

## How to hand a task over

When a request needs something listed here, do not look for another way to reach it. Tell the person which page to open and what to change there, then check the result with the read tools (`get_instance_health` shows what still needs attention). The pages are paths on the EmailEngine instance and need an admin sign-in.

## Protected settings

`get_settings` and `update_settings` do not offer these settings, and no access level adds them. They hold credentials, decide where credentials and events are sent, or control what a token may do.

| Settings | Admin page |
| --- | --- |
| `webhooks`, `webhooksCustomHeaders`, `webhookRouteTargetHosts`, `scriptEnv` | Webhooks, `/admin/config/webhooks` |
| `openAiAPIKey`, `openAiAPIUrl`, `openAiPreProcessingFn` | AI processing, `/admin/config/ai` |
| `serviceUrl`, `enableApiProxy` | General, `/admin/config/service` |
| `serviceSecret`, `ignoreMailCertErrors`, `dbscEnabled`, `tokenAuditLog`, `tokenLogEntries`, `tokenLogAge` | Security, `/admin/config/security` |
| `proxyEnabled`, `proxyUrl`, `httpProxyEnabled`, `httpProxyUrl`, `localAddresses` | Network, `/admin/config/network` |
| `smtpServerEnabled`, `smtpServerHost`, `smtpServerPort`, `smtpServerAuthEnabled`, `smtpServerPassword`, `smtpServerProxy`, `smtpServerTLSEnabled` | SMTP server, `/admin/config/smtp` |
| `imapProxyServerEnabled`, `imapProxyServerHost`, `imapProxyServerPort`, `imapProxyServerPassword`, `imapProxyServerProxy`, `imapProxyServerTLSEnabled` | IMAP proxy, `/admin/config/imap-proxy` |
| `tlsProvisioning`, `tlsHostnames`, `apiTLSCertificate`, `smtpServerTLSCertificate`, `imapProxyServerTLSCertificate` | TLS certificates, `/admin/config/tls` |
| `templateHeader`, `templateHtmlHead` | Branding, `/admin/config/branding` |
| `mcpEnabled`, `mcpOAuthEnabled` | MCP, `/admin/config/mcp` |
| `sentryEnabled`, `sentryDsn` | Logging, `/admin/config/logging` |
| `authServer` | No page. Set over REST with an unrestricted API token, `POST /v1/settings` |

The one exception: at the Administer level `set_webhook_target` can move the global webhook target to a host an administrator allowed, see `emailengine://docs/webhooks`.

## Other tasks for a person

| Task | Admin page |
| --- | --- |
| Create an access token, or give one more access | Access Tokens, `/admin/tokens`, or MCP, `/admin/config/mcp` |
| Export a mailbox and download the archive | The account's page, `/admin/accounts` |
| Set an account's proxy, webhook headers or calendar server | The account's page, `/admin/accounts` |
| Clear an account's connection log | The account's page, `/admin/accounts` |
| Write a webhook route filter or map script (deprecated) | Webhook Routes, `/admin/webhooks` |
| Clean a queue, or remove or run a queued webhook delivery | Queues, `/admin/queues` |
| Restart a worker, take a heap snapshot | Workers, `/admin/internals` |
| Request, upload or delete a certificate | TLS certificates, `/admin/config/tls` |
| Try an AI prompt on an email, reload the model list | AI processing, `/admin/config/ai` |
| Check a Microsoft client secret's expiry date now | OAuth2 Apps, `/admin/config/oauth` |
| Start a trial, check the subscription again, remove the license | License, `/admin/config/license` |
| Upgrade EmailEngine | Upgrade, `/admin/upgrade` |

## After the change

Settings take effect at once. A server that was turned on or moved restarts its listener by itself. Ask the person to confirm the change is saved before you continue with work that depends on it.
