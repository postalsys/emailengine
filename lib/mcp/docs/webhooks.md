# Webhooks

Which events EmailEngine posts, what a delivery looks like, how to verify its signature, and how retries and routing work.

## Events

Message events:

- `messageNew`: a new message was found in a folder.
- `messageDeleted`: a message that was present is no longer found in a folder.
- `messageUpdated`: a message's flags changed.
- `messageMissing`: a message that should exist was not found, a sync problem.
- `messageBounce`: a bounce report was received; carries the bounce details and the id of the bounce message.
- `messageComplaint`: a feedback-loop (ARF) complaint was detected.

Sending events (see `emailengine://docs/sending`):

- `messageSent`: a queued message was accepted by the SMTP server or provider API.
- `messageDeliveryError`: one delivery attempt failed; it may be retried.
- `messageFailed`: delivery of a queued message was given up for good.

Folder events:

- `mailboxNew`: a new folder was found.
- `mailboxDeleted`: a folder is gone.
- `mailboxReset`: a folder's UIDVALIDITY changed (IMAP), so its message ids changed.

Account events:

- `accountAdded`: an account was registered.
- `accountInitialized`: an account connected and finished its first sync.
- `accountDeleted`: an account was removed.
- `authenticationSuccess`: the account authenticated.
- `authenticationError`: the account failed to authenticate.
- `connectError`: the server could not be reached.

`authenticationError` and `connectError` are sent when the error state changes, not on every retry.

Other events:

- `trackOpen`, `trackClick`: a recipient opened a tracked message or clicked a tracked link.
- `listUnsubscribe`, `listSubscribe`: a recipient left or rejoined a mail merge list.
- `exportCompleted`, `exportFailed`: a bulk export finished or failed.
- `oauthSecretExpiring`: the client secret of a Microsoft OAuth2 app expires within 30 days, within 7 days, or has expired; sent once per secret at each of the three. It is about the app, not an account: `account` is `null` and `data` carries `app`, `name`, `provider`, `expiresAt`, `daysLeft`, `level` (`warning`, `danger`, `expired`) and `source` (`graph` when read from Microsoft Entra, `manual` when entered by hand). It goes to the global webhook and to webhook routes, never to a webhook URL set on an account. `GET /v1/oauth2/{app}` reports the same date as `secretExpiry`.

Calendar, contacts and tasks events (`taskNew`, `calendarEventUpdated` and the rest) are sent only for accounts that sync them; see `emailengine://docs/calendar`.

## Which events are sent

- Nothing is queued unless the `webhooksEnabled` setting is on.
- The default target receives only the events listed in the `webhookEvents` setting (`"*"` means all).
- With `inboxNewOnly` on, the default target receives `messageNew` only for messages arriving in the Inbox.
- `notifyText`, `notifyWebSafeHtml`, `notifyTextSize`, `notifyAttachments`, `notifyHeaders` decide how much content a `messageNew` carries. The `otp` field appears only when `notifyHeaders` lists `OTP-Token` or `*`.

## The request

- `POST` with `Content-Type: application/json` to the target URL.
- Headers:
  - `X-EE-Wh-Id`: the delivery (queue job) id, the same on every retry of that delivery.
  - `X-EE-Wh-Event-Id`: a unique event id; use it to deduplicate.
  - `X-EE-Wh-Attempts-Made`: failed attempts before this one (0 on the first try).
  - `X-EE-Wh-Queued-Time`: seconds since the event was queued, such as `12s`.
  - `X-EE-Wh-Custom-Route`: the custom route id, only for custom route deliveries.
  - `X-EE-Wh-Signature`: HMAC signature of the body, see below.
  - Basic auth credentials in the target URL become an `Authorization` header; custom headers configured by the operator are added too.

## Payload envelope

| Field | Meaning |
| --- | --- |
| `serviceUrl` | The instance's configured service URL, or null |
| `account` | Account id |
| `date` | When the event was produced (ISO 8601) |
| `path` | Folder path, for folder and message events |
| `specialUse` | Special use of that folder, such as `\Inbox` |
| `event` | Event name |
| `data` | Event-specific content |

The event id travels in the `X-EE-Wh-Event-Id` header, not in the JSON body.

Trimmed `messageNew` example:

```json
{
  "serviceUrl": "https://emailengine.example.com",
  "account": "user123",
  "date": "2025-03-17T06:42:25.056Z",
  "path": "INBOX",
  "specialUse": "\\Inbox",
  "event": "messageNew",
  "data": {
    "id": "AAAADAAABy4",
    "uid": 1838,
    "path": "INBOX",
    "date": "2025-03-17T06:42:07.000Z",
    "flags": [],
    "unseen": true,
    "subject": "Quarterly report",
    "from": { "name": "Ana", "address": "ana@example.com" },
    "to": [{ "address": "user@example.com" }],
    "messageId": "<CAPacwgy@mail.example.com>",
    "attachments": [{ "id": "AAAADAAABy4y", "contentType": "application/pdf", "filename": "q1.pdf" }],
    "text": { "id": "AAAADAAABy6TkaMxLjGRozEuMpA", "encodedSize": { "plain": 34, "html": 66 } },
    "threadId": "1694936993596975454",
    "messageSpecialUse": "\\Inbox"
  }
}
```

Use `data.id` with `get_message`, and `data.text.id` with `get_message_text`. Gmail API payloads also carry `labels` and `category`; `uid` exists only for IMAP.

`messageSent` example data: `{ "messageId": "<...>", "queueId": "183e4b18f0ffe977476", "response": "250 2.0.0 Ok: queued as 9441D8220E", "envelope": { "from": "...", "to": ["..."] } }`.

## Verifying the signature

- `X-EE-Wh-Signature` is HMAC-SHA256 over the exact raw request body bytes, keyed with the instance's service secret (the `serviceSecret` setting, held by the operator), encoded as base64url without padding.
- Compute it over the raw bytes you received. Parsing and re-serializing the JSON changes the bytes and breaks the check.
- A custom route with a map script or a `fields` filter sends the reduced payload; the signature covers that body.

```js
const crypto = require('crypto');

function verifyWebhook(rawBody, signatureHeader, serviceSecret) {
    const expected = crypto.createHmac('sha256', serviceSecret).update(rawBody).digest('base64url');
    const a = Buffer.from(expected);
    const b = Buffer.from(String(signatureHeader || ''));
    return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// Express: app.post('/webhooks', express.raw({ type: 'application/json' }), (req, res) => {
//     if (!verifyWebhook(req.body, req.get('X-EE-Wh-Signature'), process.env.EE_SERVICE_SECRET)) {
//         return res.sendStatus(401);
//     }
//     const event = JSON.parse(req.body);
//     res.sendStatus(200); // answer fast, process asynchronously
// });
```

## Retries and failures

- Any 2xx answer counts as delivered. Every other answer, 4xx included, and network errors are retried.
- By default 10 attempts with exponential backoff starting at 5 seconds and doubling (settings `webhooksDeliveryAttempts`, up to 100, and `webhooksRetryDelay`, 1 second to 1 hour). Changes apply to events queued afterwards.
- Each attempt is capped at 30 seconds by default. A target that times out is penalised: further deliveries to the same origin wait for a while without spending their attempts.
- Redirects are not followed under the default egress policy: a 3xx answer fails the delivery for good, so configure the final URL. A target refused by the egress policy also fails at once.
- After the first failure the error is recorded on the level that chose the target (custom route, account or global setting) and shown to the operator.
- Deliveries that failed for good can be listed and handled: `list_failed_webhooks`, `retry_failed_webhook`, `remove_failed_webhook` (REST `/v1/webhooks/failed`, and `/v1/account/{account}/webhooks/failed` for bound tokens). Each entry has `event`, `eventId`, `account`, `attemptsMade`, `attempts` and `error` (`message`, `code`, `statusCode`, `permanent`).
- Deliveries that have not been made yet are listed by `list_queued_webhooks` (REST `/v1/webhooks/queued`), one `state` at a time: `waiting` for a worker or a resumed queue, `delayed` until `nextAttempt`, `active`. The place to look when a webhook has not arrived and is not among the failed ones either.
- Events produced while webhooks are disabled are not stored for later. Webhook events of a deleted account that are still queued are discarded.
- Receivers should answer 2xx quickly, deduplicate on `X-EE-Wh-Event-Id`, and not assume ordering.

## Routing: where events go

1. Custom webhook route: a target with its own selection of events, either a code-free filter or operator scripts (a filter `fn` and an optional map). Each matching route gets its own delivery, independent of `webhookEvents`. Routes can be created over MCP and REST with the code-free filter (`create_webhook_route`, see `emailengine://docs/webhook-routes`); scripts run with full server privileges, so only the admin interface and unrestricted API tokens may write them.
2. Per-account target: the account's `webhooks` URL (set with `create_account` / `update_account`) replaces the global target for that account's events.
3. Global target: the `webhooks` setting. It is a privileged setting: narrowed tokens, which includes every MCP token, cannot read it, and `update_settings` does not offer it. At the Administer level `set_webhook_target` (REST `PUT /v1/webhooks/target`, permission group `webhook-target`) can move it, see below.

Custom headers: a custom route sends only its own headers. The global headers go only to the global target. An account's headers go with its deliveries to whichever default target (account or global) receives them.

### Moving the global target

`set_webhook_target` takes `targetUrl`. Always confirm the exact URL with the user first: it receives the events of every account, message text, calendar events, contacts and tasks included, events already queued too. For a restricted token, which includes every MCP token:

- only https hosts on the operator's `webhookRouteTargetHosts` list are accepted (`TargetHostNotAllowed`), and never this instance (`SelfTarget`)
- it is refused while global custom headers are set (`CustomHeadersSet`), since they would be sent to the new receiver. A person then changes the target at `/admin/config/webhooks`
- until a person saves that page, deliveries to the new target follow no redirects and leave out the custom headers of accounts

It does not turn webhooks on: `webhooksEnabled` in the answer says whether they are, and `update_settings` changes it. Follow with `test_webhook_target`.

`POST /v1/webhooks/test` (REST) sends a test delivery to the configured global target or to a named custom route. Over MCP these are `test_webhook_target` and `test_webhook_route`. Both send a signed `test` event by default. With `event` set (`messageNew` or any other webhook event) they send a sample of that event instead, marked `test: true` and naming a placeholder account, and a route sends it through its own output whether or not its filter would match: the way to check that a receiver handles the payload it will get.
