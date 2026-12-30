# Sending email

How to send, reply, forward, draft and schedule messages, and how to follow a queued message to its outcome.

## Delivery is asynchronous

- `send_message` (REST `POST /v1/account/{account}/submit`) and `send_draft` (REST `POST /v1/account/{account}/message/{message}/submit`) only queue the message. A 200 means "queued", never "delivered".
- The response carries `queueId`, `messageId` (the Message-ID header) and, when scheduled, `sendAt`.
- Failed attempts are retried with exponential backoff (5s, 10s, 20s, ...) up to the `deliveryAttempts` setting (10 by default). A permanent SMTP rejection (5xx reply, except 503) ends the retries at once.
- Always confirm recipients and content with the user before sending.

## send_message fields (MCP)

| Field | Notes |
| --- | --- |
| `account` | Required |
| `to`, `cc`, `bcc`, `replyTo` | Arrays of `{ "name"?, "address" }` |
| `from` | `{ "name"?, "address" }`; defaults to the account address |
| `subject`, `text`, `html` | Content; give `text`, `html` or both |
| `attachments` | `[{ filename, content (base64), contentType?, contentDisposition?, cid? }]`, up to 500 |
| `reference` | Reply or forward, see below |
| `template`, `render` | Stored template, see below |
| `sendAt` | ISO 8601 time for a scheduled send |

```json
{
  "account": "user123",
  "to": [{ "name": "Ana", "address": "ana@example.com" }],
  "subject": "Meeting notes",
  "text": "Hi Ana, notes attached.",
  "attachments": [{ "filename": "notes.txt", "content": "SGVsbG8=", "contentType": "text/plain" }]
}
```

The MCP tool deliberately exposes only these fields. Over REST the same endpoint also takes `raw` (a base64 RFC 822 message), `envelope`, `headers`, `messageId`, `mailMerge` (up to 1000 recipients, one queued message each), `previewText`, `trackOpens`/`trackClicks`, `copy` and `sentMailPath`, `deliveryAttempts`, `gateway`, `dsn`, `otp`, `locale`, `tz`, `dryRun` (returns the rendered message as base64 `preview` without sending) and the `useStructuredFormat` query flag for Graph.

## Replying and forwarding

Set `reference` and write only the new text. EmailEngine fills in the subject, the recipients (for replies) and the In-Reply-To/References headers from the referenced message, and flags the original as answered or forwarded once sent.

| `reference` field | Meaning |
| --- | --- |
| `message` | EmailEngine `id` of the message being answered |
| `action` | `"reply"` (default), `"reply-all"` or `"forward"` |
| `inline` | Quote the original under the new text (default false) |
| `forwardAttachments` | Copy the original's attachments; only with `"forward"` |
| `ignoreMissing` | Send anyway if the referenced message is gone (default false) |
| `messageId` | Refuse unless the original's Message-ID matches this value |
| `threadId` | Gmail API only: the Gmail thread to attach to (wins over `message`) |

Reply, quoting the original:

```json
{ "account": "user123",
  "reference": { "message": "AAAAAQAACnA", "action": "reply", "inline": true },
  "text": "Thanks, Thursday works for me." }
```

Forward with attachments:

```json
{ "account": "user123",
  "reference": { "message": "AAAAAQAACnA", "action": "forward", "forwardAttachments": true },
  "to": [{ "address": "colleague@example.com" }],
  "text": "FYI, see below." }
```

- A missing referenced message fails with 404 `ReferenceNotFound` unless `ignoreMissing` is set.
- IMAP and Graph thread replies through the In-Reply-To/References headers; Gmail API places the reply in the referenced message's Gmail thread.

## Reply-only tokens

A token can be limited to replies (the operator's "Reply-only" option). Then every send must:

- set `reference.message` to a stored message and `reference.action` to `reply` or `reply-all`;
- leave out `to`, `cc`, `bcc`, `replyTo`, `envelope`, `headers` (any custom header), `attachments`, `mailMerge`, `template` and `raw`, and not use `reference.forwardAttachments`, `reference.ignoreMissing` or `action: "forward"`.

The recipients and threading come from the referenced message. `subject`, `text`, `html`, `from`, `reference.inline` and `sendAt` are allowed. `send_draft`, `create_delivery_test` and `create_draft` are refused (a stored message could name the recipients of a reply to it), so are calendar changes that can email people (creating an event with attendees, and importing, changing, deleting or answering one), and the token can not log in to the SMTP server or the IMAP proxy. A refused field answers 403 with `code: "ReplyOnly"` and `field` naming it: drop that field and send again.

```json
{ "account": "user123", "reference": { "message": "AAAAAQAACnA", "action": "reply", "inline": true },
  "text": "Thanks, confirmed for Tuesday." }
```

## Send limits

A token can carry a send limit, for example 20 messages per hour, counted per message (a mail merge counts every recipient, a dry run counts nothing). Over the limit the send answers 429 with `code: "SendRateLimited"`, `ttl` (seconds) and a `Retry-After` header; nothing was queued. Tell the user, and wait `ttl` seconds before sending again. A calendar change that can email people counts as one message. A send that fails for another reason does not use up the limit, except one that timed out: it may still be queued.

## Drafts: review before sending

1. `create_draft` (REST `POST /v1/account/{account}/message`) stores a message in a folder. Use the Drafts folder path from `list_mailboxes` (special use `\Drafts`). It takes the same `reference` block, so replies and forwards can be drafted. Nothing is sent.
2. The response returns the stored message `id`. Show the draft to the user (`get_message`).
3. `send_draft` with `{ "account", "message": "<draft id>" }` queues that draft as it is.

```json
{ "account": "user123", "path": "Drafts", "flags": ["\\Draft"],
  "to": [{ "address": "ana@example.com" }], "subject": "Proposal", "text": "Draft text" }
```

- `send_draft` refuses a message that is not a draft with 400 `MessageNotDraft`. A draft is: in the Drafts folder or flagged `\Draft` (IMAP), carrying the DRAFT label (Gmail API), or a draft item (Graph).
- Gmail API and Graph use their own draft-send call, which files the message in Sent and removes the draft. IMAP sends the draft over SMTP, copies it to Sent (unless disabled for the account) and removes it from Drafts.
- Graph accounts can only store drafts with `create_draft`, and the draft flag cannot be changed afterwards. Gmail API ignores `flags` on upload; the message gets the folder's label only.

## Scheduling

- `sendAt` with an ISO 8601 time keeps the message in the queue in the `delayed` state until then: `{ "sendAt": "2025-06-01T09:00:00Z" }`.
- `send_queued_message_now` (REST `POST /v1/outbox/{queueId}/promote`) sends a delayed message at the next opportunity. Any other state answers 409 `NotDelayed`.
- `cancel_queued_message` (REST `DELETE /v1/outbox/{queueId}`) removes it with its content. A message whose delivery attempt is running at that moment is not removed.

## Templates

- `template` names a stored template id (from `list_templates`). The template's content (subject, text, html) replaces those fields of the request.
- An account-specific template only works for its own account; otherwise 404 `TemplateNotFound`.
- `render.params` supplies variables, for example `{ "render": { "params": { "firstName": "Ana" } } }`. The template context is `params`, `account` (`name`, `email`) and `service` (`url`), so a placeholder reads like `{{params.firstName}}`.
- `render: false` sends the template content without rendering. `render.format` is `"html"` or `"markdown"`.

## Idempotency (REST only)

- Send an `Idempotency-Key: <unique string>` header (up to 1024 characters) with a submit request. A repeat with the same key for the same account within the retention window (at least 24 hours) returns the stored first result instead of queueing again; a concurrent duplicate waits for the first one.
- The response then carries `idempotency: { key, status }`, where `status` is `MISS` (ran now) or `HIT` (replayed).
- MCP tools do not take this header. Over MCP, do not retry `send_message` blindly after a timeout: check `get_outbox` first.

## The outbox

| MCP tool | REST | Purpose |
| --- | --- | --- |
| `get_outbox` | `GET /v1/outbox` | List queued messages; filter `state` (`delayed`, `waiting`, `active`, `failed`) or `account` |
| `get_queued_message` | `GET /v1/outbox/{queueId}` | Recipients, scheduled time, attempts, last error |
| `cancel_queued_message` | `DELETE /v1/outbox/{queueId}` | Remove before it is sent |
| `retry_queued_message` | `POST /v1/outbox/{queueId}/retry` | Re-queue a failed message with fresh attempts |
| `send_queued_message_now` | `POST /v1/outbox/{queueId}/promote` | Send a delayed message now |

- Account-bound tokens use `/v1/account/{account}/outbox/...` over REST.
- Retry works only for a `failed` message whose content is still stored. Otherwise 409 with `code` `NotFailed` or `ContentGone`. How many failed messages keep their content is an operator setting (100 most recent, 100MB total, by default).
- An unknown queue id answers 404 `Requested queue entry was not found`.

## Learning the outcome

Poll `get_queued_message`, or rely on webhooks (see `emailengine://docs/webhooks`):

- `messageSent`: the SMTP server or provider API accepted the message. Data: `messageId`, `queueId`, `response`, `envelope`.
- `messageDeliveryError`: one attempt failed. Data: `queueId`, `messageId`, `error`, `errorCode`, `smtpResponse`, `smtpResponseCode`, `smtpCommand`, `envelope`, and `job` with `attemptsMade`, `attempts` and `nextAttempt` (an ISO time, or `false` when no retry follows).
- `messageFailed`: delivery was given up for good (attempts exhausted or a permanent rejection). Data: `messageId`, `queueId`, `error`.
- `messageBounce`: a bounce report arrived in the mailbox later. Acceptance (`messageSent`) does not prove final delivery.

## Backend notes

- IMAP/SMTP accounts send over SMTP and then upload a copy to the Sent folder (unless the account or `copy` says otherwise).
- Gmail API and Graph send through the provider API and file the sent copy themselves; no upload happens.
- Graph sends raw MIME by default, which ignores `from`. To send as a shared mailbox address over REST, set `useStructuredFormat=true`; that mode can break calendar invites and other special MIME parts, and cannot carry `otp`.
