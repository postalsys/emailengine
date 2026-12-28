# Errors and what to do about them

The error responses EmailEngine returns, what each one means, and the right next step for an agent.

## Shape

REST errors are JSON:

```json
{ "statusCode": 404, "error": "Not Found", "message": "Requested message was not found", "code": "MessageNotFound" }
```

- `code` is a machine-readable reason when one exists; branch on it rather than on `message`.
- 400 validation errors add `fields`: `[{ "message", "key", "path" }]`, naming each input that failed.
- A refusal from the mail server can add `details` or `info` (often `info.response`, the server's own text).
- 403 errors can add `requestedScope`, `requiredPermission` or `remoteAddress`. 429 adds `ttl`. Account state errors (503) add `state`.

Over MCP:

- A failed call returns a normal tool result with `isError: true` whose text is that same JSON body.
- Argument problems caught before the request is made read `Unknown tool argument: ...`, `Missing required tool argument: ...` or `Invalid value for tool argument: ...`. Fix the arguments to match the tool's input schema and call again.
- A credential that lacks a tool's grant does not see the tool in `tools/list`. Calling it anyway answers 403.

## By status

### 400 Bad Request

| `code` | Meaning | Next step |
| --- | --- | --- |
| none, with `fields` | Input failed validation | Correct the named fields |
| `UnsupportedSearchTerm` | The backend cannot search on that field | Remove it, or on Graph try `useOutlookSearch`; see search docs |
| `InvalidCursorType`, `InvalidCursorValue` | Cursor is from another backend, or malformed | Restart paging without a cursor |
| `SearchCursorExpired` | Graph `$search` cursor went stale | Run the search again |
| `UnsupportedOperation` | Not possible on this backend (for example replacing the whole Gmail label set) | Use `add`/`delete` instead of `set` |
| `MessageNotDraft` | `send_draft` on a message that is not a draft | Use `send_message`, or create a draft first |
| `EENVELOPE` | An address of the request can not be used; the message names it, invisible characters written as `\u200b` | Fix the address |
| `NoRecipients` | The message has no `to`, `cc` or `bcc`; only a reply takes its recipients from the referenced message | Add a recipient |
| `EOTP` | The `otp` value cannot be written as an OTP-Token header | Fix `otp.code` / `otp.origin` |
| `InvalidMessageId`, `InvalidRecipients` | Graph rejected the id or the recipients | Re-read the id; check addresses |

### 401 Unauthorized

The token is missing, unknown, revoked or expired (`Bad token`). The agent cannot fix this itself: report it so the user can supply or re-issue a credential. Do not retry in a loop.

### 403 Forbidden

| `message` | Meaning | Next step |
| --- | --- | --- |
| `Unauthorized scope` (+ `requestedScope`) | The token lacks the scope, for example an MCP token used on the plain REST API | Use the MCP endpoint, or a token with that scope |
| `Unauthorized permission` (+ `requiredPermission`) | A narrowed token lacks the grant for this operation | Tell the user which grant is missing; do not look for a workaround |
| `Unauthorized account` | An account-bound token named another account | Work only with the bound account |
| `Unauthorized address` / `Unauthorized referrer` | The token is restricted to other client addresses or referrers | Operator configuration; report it |
| `A token with restricted permissions can not ...` | A narrowed token sent a privileged setting or a network override (`proxy`) | Leave those fields out |
| `This token can only send replies ...` (`code: ReplyOnly`, + `field`) | A reply-only token set a field a reply may not have, or sent a draft | Drop `field`; reply with `reference.message` and `action: "reply"` (see `emailengine://docs/sending`) |

Provider refusals also arrive as 403: Graph `AccessDenied`, `SendAsDenied` (no right to send as that address), `MailboxNotEnabled` (mailbox has no REST access).

### 404 Not Found

| `code` / `message` | Meaning | Next step |
| --- | --- | --- |
| `Account record was not found for requested ID` (`code: NotFound`) | No such account id | Call `list_accounts` and use an exact id |
| `MessageNotFound` | The message id does not exist (any more) | It may have been moved or deleted; IMAP and Graph ids change on move. List or search again |
| `FolderNotFound`, or `NotFound` with `info.response` naming the path | Unknown folder | Take paths from `list_mailboxes` |
| `AllMailNotAvailable` | `"\\All"` on an IMAP account with no All Mail folder | Read or search one folder at a time |
| `ReferenceNotFound` | The message or attachment named in `reference` is gone | Re-find it, or set `reference.ignoreMissing` if sending anyway is right |
| `TemplateNotFound` | Unknown template id, or another account's template | Call `list_templates` |
| `SMTPUnavailable` | The account has no way to send (no SMTP settings, OAuth2 or gateway) | Report it; the operator has to configure sending |
| `Requested queue entry was not found` | Unknown or already finished queue id | Check `get_outbox` |

### 409 Conflict

| `code` | Meaning |
| --- | --- |
| `NotFailed` | Retry asked for a queued message that has not failed |
| `ContentGone` | The failed message's content is no longer stored, so it cannot be retried |
| `NotDelayed` | "Send now" asked for a message that is not waiting for its scheduled time |

Read the message's current state with `get_queued_message` before deciding anything else.

### 413 Payload Too Large

`MessageTooLarge` (Graph): the message exceeds the provider's size limit. Reduce attachments.

### 422 Unprocessable Entity

`MissingServerExtension`: the IMAP server lacks the extension a request needs (for example `labels`, `gmailRaw`, `emailId` or `threadId` search on a non-Gmail server without OBJECTID). Do not retry; use other criteria.

### 429 Too Many Requests

- `Rate limit exceeded` with `ttl` (seconds) and a `Retry-After` header: the token's own rate limit. Wait `ttl` seconds, then continue at a slower pace. One MCP call counts once.
- `Send limit reached` / `Send limit exceeded` (`code: SendRateLimited`, + `ttl`, `Retry-After`): the token's send limit. Nothing was queued. Tell the user; send again after `ttl` seconds. "Exceeded" means one request (a mail merge) is larger than the whole limit: split it.
- `QuotaExceeded`: Microsoft Graph throttled the mailbox. Back off and retry later.

### 503 Service Unavailable

| `code` | Account `state` | Meaning | Next step |
| --- | --- | --- | --- |
| `NotYetConnected` | `init` | Just added, not connected yet | Wait and retry, or watch for `accountInitialized` |
| `AuthenticationFails` | `authenticationError` | Credentials rejected | Needs re-authentication by a person; report it |
| `ConnectionError` | `connectError` | Server unreachable | Retried automatically; try later |
| `NotSyncing` | `unset` | Syncing is switched off or not configured | Report it |
| `AccountPaused` | `paused` | The operator paused the account, for example after an import | Report it |
| `NoAvailable` | other | Not available right now | Retry later |
| `WorkerNotAvailable` | | No worker is handling the account at the moment | Retry after a short wait |
| `IMAPUnavailable` | | The IMAP connection is not available right now | Retry after a short wait |

Check `get_account` for `state` before retrying repeatedly.

### 504 Gateway Timeout

`Timeout`: the worker did not answer within the command timeout (10 seconds by default). For a slow operation over REST, send a larger `X-EE-Timeout` header. Before repeating a call that changes something (send, move, delete), check whether the first one took effect.

### 500 Internal Server Error

Unexpected failure. Retry once; if it repeats, report the `message` instead of retrying.

## Asynchronous failures

Sending errors after queueing do not come back on the submit call. They show up in `get_queued_message` (last error, attempts) and in the `messageDeliveryError` and `messageFailed` webhooks. See `emailengine://docs/sending`.

## General rules for agents

- Never retry a 401 or 403; they do not change by themselves.
- Retry 429, 503 and 504 with a delay, and only a few times.
- After a 404 for a message, re-list rather than guessing ids.
- A send that timed out may still have been queued: look at `get_outbox` before sending again.
