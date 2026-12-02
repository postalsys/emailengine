# Webhook routes

How to create, change, test and delete custom webhook routes over MCP or REST with the code-free filter, and what restricted credentials can not do.

## What a route is

A custom webhook route posts the events it selects to its own target URL, independently of the global webhook target and the `webhookEvents` setting. Nothing is delivered while the instance-wide `webhooksEnabled` setting is off. Delivery, retries, headers and signatures work as described in `emailengine://docs/webhooks`. To wake an agent when its own mailbox receives mail, follow `emailengine://docs/agent-mailboxes`.

A route selects events in one of two ways:

- The code-free `filter` (plain data, evaluated by EmailEngine): what agents and every restricted token use.
- Filter and map scripts (`content.fn`, `content.map`): JavaScript that runs inside EmailEngine with full server privileges. Only the admin interface and an unrestricted API token may write them.

## Tools and endpoints

| MCP tool | REST | Needs |
| --- | --- | --- |
| `list_webhook_routes` | `GET /v1/webhookRoutes` | read `webhook` |
| `get_webhook_route` | `GET /v1/webhookRoutes/webhookRoute/{id}` | read `webhook` |
| `create_webhook_route` | `POST /v1/webhookRoutes` | write `webhook-routes` |
| `update_webhook_route` | `PUT /v1/webhookRoutes/webhookRoute/{id}` | write `webhook-routes` |
| `test_webhook_route` | `POST /v1/webhookRoutes/webhookRoute/{id}/test` | write `webhook-routes` |
| `delete_webhook_route` | `DELETE /v1/webhookRoutes/webhookRoute/{id}` | destructive `webhook-routes` |

Over MCP the write tools come with the instance management scope at the Administer level only. Always confirm the target URL and the selected events with the user before creating a route or changing its target: a route sends event data, message text included, to whoever runs that URL.

## The filter

```json
{
  "name": "New mail to CRM",
  "targetUrl": "https://hooks.example.com/emailengine",
  "account": "sales-inbox",
  "filter": {
    "events": ["messageNew"],
    "paths": ["\\Inbox"],
    "fields": ["account", "data.id", "data.subject", "data.from"]
  },
  "customHeaders": [{ "key": "Authorization", "value": "Bearer <receiver token>" }]
}
```

- `events` (required): event names such as `messageNew`, `messageBounce`, `messageFailed`, or `["*"]` for every event, including ones added later. The names are listed in `emailengine://docs/webhooks`.
- `accounts` (optional): only events of these account ids.
- `paths` (optional): only events of these folders. A folder path (`INBOX` matches whatever case the server uses), or a special-use flag such as `\Inbox`, `\Sent` or `\Junk`, which also matches Gmail messages by their label. Events that are not about a folder (account and sending events) never match a route with `paths`.
- `fields` (optional): deliver only these payload fields instead of the whole payload: top-level names (`account`, `path`, `date`) or `data.` paths up to three levels (`data.subject`, `data.from`, `data.text.plain`). `event` is always included. A field missing from an event is left out.
- All conditions must match. There are no regular expressions and no expressions; for anything the filter can not express, an operator can use scripts in the admin interface.

`enabled` defaults to `true` on create. Updates take only the fields you send; sending `filter` replaces the whole filter.

## Account binding

`account` binds a route to one account: it then delivers that account's events only, whatever the filter says, and this is checked again at delivery. A route created with an account-bound token is always bound to that token's account, and such a token sees, changes and deletes only routes bound to its account.

## What restricted credentials can not do

Every token except an unrestricted API token is restricted here: tokens with a permissions record, account-bound tokens, and every MCP token. A restricted credential:

- can not send `content` (scripts), and can not change or re-enable a route that runs scripts: updating such a route fails with `ScriptedRouteLocked`. Deleting one is allowed with the destructive grant.
- may target only https URLs whose host is listed in the `webhookRouteTargetHosts` setting (`TargetHostNotAllowed`). An entry is a host (`hooks.example.com`), a host and port (`hooks.example.com:8443`; without a port only 443 is allowed), or `*.example.com` for every subdomain. With the list empty, restricted credentials can not create or retarget routes at all. The setting is privileged: only an administrator can read or change it, in the admin interface (Configuration > Webhooks) or with an unrestricted token.
- can not target this EmailEngine instance itself (`SelfTarget`).
- may hold at most 50 routes per account-bound token, and all restricted credentials together at most 500 routes per instance (`RouteLimitReached`).
- loses the stored custom headers when it changes the target URL without sending `customHeaders` again, so a credential meant for one receiver never follows the route to another.

Deliveries of a route whose target a restricted credential set never follow redirects. The instance's egress policy applies to every route.

## Reading routes back

Target URLs and custom header values are masked on read. Send them again only when you change them; sending the masked value back unchanged keeps the stored one, any other masked value is refused.

Each route records `createdBy` and `updatedBy`: the id of the access token that wrote it, or `admin` for the admin interface. A route keeps working after the token that created it is revoked, and an administrator can see and edit every route in the admin interface.

## Testing a route

`test_webhook_route` posts a signed `test` event to the route's target with its custom headers and reports `success`, the `statusCode` and the `error`, without failing the call. Verify signatures as described in `emailengine://docs/webhooks`.
