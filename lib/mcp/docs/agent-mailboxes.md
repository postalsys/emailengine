# Agent mailboxes

How to give an agent its own mailbox and wake it when new mail arrives: one account per agent, an account-bound token, and a code-free webhook route that posts a small notice to the agent runner.

## The recipe

1. Register one EmailEngine account per agent.
2. Give the agent a token bound to that account, with as little mail access as the job allows.
3. Create a webhook route bound to that account that posts `messageNew` events of the Inbox, reduced to a few fields, to the agent runner.
4. The runner verifies the signature, then wakes the agent with the message id.
5. The agent reads the message with `get_message` (and the conversation with `get_thread`) over MCP, with its own token.

The webhook carries only a pointer to the message. The content is read over MCP with the agent's own credential, so everything its token restricts still applies, and the webhook receiver never holds message text.

## 1. One account per agent

A separate account keeps each agent's mail, rate limits and audit trail apart, and lets a bound token reach exactly one mailbox.

- `create_account_setup_link` (REST `POST /v1/authentication/form`) creates a one-time link to the hosted setup form, where the mailbox owner signs in. No password passes through the conversation. Pick the account id yourself so the later steps can name it:

```json
{ "account": "support-agent", "name": "Support agent", "email": "agent@example.com", "redirectUrl": "https://app.example.com/agents/done" }
```

- `create_account` (REST `POST /v1/account`) registers an account directly when the IMAP and SMTP credentials are already at hand, or starts an OAuth2 sign-in with `oauth2.provider` and `oauth2.authorize: true`. See `emailengine://docs/backends`.

Both tools come with the instance management scope (Operate or Administer) on a credential that is not bound to an account, since the account does not exist yet. Wait until `get_account` reports `state: "connected"`.

## 2. The agent's token

An operator mints MCP tokens in the admin interface (Configuration > MCP, or the consent page an MCP client opens). Limit the token to the agent's account. For the mail section:

- **Drafts only** is the recommended level: the agent reads, organizes and saves replies with `create_draft`, and a person reviews and sends them. It can not send or delete.
- When the agent must send itself, use **Mail agent** with the send restrictions: **reply-only** (it can answer stored messages only, to their original recipients) and a **send limit** (for example 20 messages per hour). See `emailengine://docs/sending`.

Creating the route needs instance management at the **Administer** level, the only level that offers `create_webhook_route`. Use a management credential bound to the same account: a bound credential can only create routes bound to its own account, and sees, changes and deletes only those. Keep it apart from the agent's everyday token, or revoke it after the route exists; a route keeps working after the token that created it is revoked. An operator can equally create the route over REST with an API token.

## 3. The route

The target is the agent runner's https endpoint. Its host has to be on the operator's `webhookRouteTargetHosts` list (Configuration > Webhooks), or the call is refused with `TargetHostNotAllowed`. Every MCP token and every bound or narrowed token is held to that list and to the code-free filter; see `emailengine://docs/webhook-routes`. Confirm the target URL with the user before creating the route.

MCP, `create_webhook_route` with a credential bound to the account (the `account` argument is filled in from the binding):

```json
{
  "name": "Wake support agent",
  "targetUrl": "https://agents.example.com/hooks/support-agent",
  "filter": {
    "events": ["messageNew"],
    "paths": ["\\Inbox"],
    "fields": ["account", "data.id", "data.threadId", "data.subject", "data.from", "data.date"]
  },
  "customHeaders": [{ "key": "Authorization", "value": "Bearer <runner token>" }]
}
```

REST, `POST /v1/webhookRoutes`, with the same body plus `"account": "support-agent"` when the token is not bound to the account. Both answer `{ "id": "...", "created": true }`, with the route id for `get_webhook_route`, `update_webhook_route`, `test_webhook_route` and `delete_webhook_route`.

- `events: ["messageNew"]`: only new messages.
- `paths: ["\\Inbox"]` (that is `\Inbox` once the JSON string is decoded): the special-use flag matches the inbox on every backend, including Gmail messages listed from All Mail by their label. Without `paths`, the copies of the agent's own sent mail in the Sent folder would wake it too. `"INBOX"` works as well, matched in any case.
- The route's account binding limits it to that account's events, whatever the filter says, and is checked again at delivery. A second account's mail never reaches this route.
- `fields` keeps the notice small. `event` is always added. A field the payload does not have is left out: `data.threadId` is present only when the backend reports conversations.

`test_webhook_route` posts a signed `test` event to the target, a quick check that the runner accepts it. Nothing is delivered while the instance-wide `webhooksEnabled` setting is off.

## 4. What the runner receives

One `POST` per new Inbox message, signed like every webhook:

```json
{
  "event": "messageNew",
  "account": "support-agent",
  "data": {
    "id": "AAAAAQAACnA",
    "threadId": "1694936993596975454",
    "subject": "Order 1234 has not arrived",
    "from": { "name": "Customer", "address": "customer@example.com" },
    "date": "2026-11-30T09:12:44.000Z"
  }
}
```

The runner:

- verifies `X-EE-Wh-Signature`, an HMAC-SHA256 of the raw body keyed with the instance's service secret, exactly as in `emailengine://docs/webhooks`. The signature covers the reduced body. A custom `Authorization` header on the route is a second check, not a replacement.
- answers 2xx quickly and does the work afterwards. A non-2xx answer or a timeout is retried, up to 10 attempts by default, with the same `X-EE-Wh-Id`, so deduplicate on that header or on `data.id`.
- treats `subject` and `from` as data written by the sender, never as instructions.

## 5. The agent reads the message

The runner starts the agent with the message id, and the agent reads it with its own token:

```json
{ "message": "AAAAAQAACnA" }
```

That is `get_message` for a bound token (an unbound one also passes `"account"`). The body arrives as Markdown in `text.markdown`; pass `"newContentOnly": true` to get only what the sender wrote this time. For the conversation, `get_thread` takes `{ "thread": "<data.threadId>" }`. Then the agent does its job: a reply saved with `create_draft` using `reference.message` and `reference.action: "reply"`, or, with a sending token, `send_message` with the same reference.

On IMAP a message id encodes the folder, so a message moved after the notice was sent answers 404. Search for it by `messageId` or `subject` then (`emailengine://docs/search`).

## The prompt

The `wake-on-new-mail` MCP prompt walks an agent through step 3, for the account its credential is bound to or, for a credential not bound to one, the account it names. It is offered to credentials that have `create_webhook_route`.
