# Searching messages

The search criteria object, which fields each backend honors, date handling, and common search recipes.

## Scope

- A search runs against the folder given as `path`. To search the whole account set `path` to `"\\All"`: it works on every Gmail API and Microsoft Graph account and on IMAP servers with an All Mail folder (Gmail and some others). Other IMAP servers answer 404 `AllMailNotAvailable`; search each folder you need there.
- MCP: `search_messages` with `{ account, path, search, cursor?, page?, pageSize?, useOutlookSearch? }`.
- REST: `POST /v1/account/{account}/search?path=INBOX` with body `{ "search": { ... } }`.
- Results have the same shape and paging as `list_messages`, newest first (except Graph `$search`, see below).
- Criteria are combined with AND. There is no OR in the criteria object.
- An empty result is a normal answer, not an error.

## Criteria fields

| Field | Type | Meaning |
| --- | --- | --- |
| `from`, `to`, `cc`, `bcc` | string | Address or name text in that header |
| `subject` | string | Text in the subject |
| `body` | string | Text in the body |
| `seen`, `unseen` | boolean | Read / unread |
| `flagged` | boolean | Flagged (starred) |
| `draft` | boolean | Draft messages |
| `answered`, `deleted` | boolean | IMAP flags `\Answered`, `\Deleted` |
| `since`, `before` | date | Received on or after / before |
| `sentSince`, `sentBefore` | date | Sent (Date header) on or after / before |
| `larger`, `smaller` | integer bytes | Size bounds |
| `header` | object | `{ "Header-Name": "value" }` |
| `emailId` | string | One message by its server id |
| `threadId` | string | Messages of one conversation |
| `gmailRaw` | string | Raw Gmail search syntax |
| `labels` | `{ has: [], not: [] }` | Gmail labels or Graph categories |
| `uid`, `seq` | string range | IMAP UID or sequence set, e.g. `"100:200"` |
| `modseq` | integer | IMAP CONDSTORE: changed since this modseq |
| `emailIds` | string[] | Explicit id list, see below |

## Which backend honors what

IMAP (criteria go to the server's SEARCH command):

- Every field above except `emailIds`.
- `header` accepts any header name.
- `emailId` and `threadId` need the server's OBJECTID or Gmail extension; `gmailRaw` and `labels` need the Gmail extension (Gmail over IMAP). Without it the request fails with 422 `MissingServerExtension`.
- An unknown key is refused rather than ignored.

Gmail API (criteria become a Gmail query string):

- Supported: `from`, `to`, `cc`, `bcc`, `subject`, `body` (free text), `seen`, `unseen`, `flagged` (starred), `since`/`sentSince` (both `after:`), `before`/`sentBefore` (both `before:`), `larger`, `smaller`, `labels`, `gmailRaw`, and `header` with `Message-ID` only.
- `emailId` returns that one message and `threadId` returns the messages of that thread; other criteria are not applied in those two modes.
- Refused with 400 `UnsupportedSearchTerm`: `seq`, `uid`, `modseq`, `answered`, `deleted`, `draft`, and any header other than `Message-ID`.
- Gmail has no separate sent date: `sentSince`/`sentBefore` behave like `since`/`before`.

Microsoft Graph, default mode (OData `$filter`):

- Supported: `from` (exact address, or name contains), `subject`, `body` (contains), `seen`, `unseen`, `flagged`, `draft`, `since`, `before`, `sentSince`, `sentBefore`, `emailId` (Graph message id), `threadId` (conversation id), `labels` (categories), `header` with `Message-ID` only.
- Refused with 400 `UnsupportedSearchTerm`: `to`, `cc`, `bcc`, `larger`, `smaller`, `seq`, `uid`, `modseq`, `answered`, `deleted`, other headers.

Microsoft Graph with `useOutlookSearch: true` (Graph `$search`, KQL):

- Accepts ONLY `from`, `to`, `cc`, `bcc`, `subject`, `body`, `larger`, `smaller`, `since`, `before`, `sentSince`, `sentBefore`. Any other key (flags, `labels`, `emailId`, `header`, ...) is refused with `UnsupportedSearchTerm`.
- Returns at most 1,000 results, no total or page count, ordered by relevance rather than date. Dates are matched by day.
- Use it only when you need `to`/`cc`/`bcc`/size or word-style body search on Graph.
- A stale `$search` cursor fails with `SearchCursorExpired`; start the search again.

`useOutlookSearch` is ignored by IMAP and Gmail API accounts.

## emailIds

`emailIds` names the messages directly and replaces every other criterion. It exists for the bulk tools (`update_messages`, `move_messages`, `delete_messages`) on Gmail API and Microsoft Graph accounts, when you already know the ids. Do not use it in `search_messages`.

## Dates

- Send dates as ISO 8601 strings: `"2025-03-01"` or `"2025-03-01T08:00:00Z"`.
- IMAP `SINCE`/`BEFORE`/`SENTSINCE`/`SENTBEFORE` compare whole days. If the server supports the WITHIN extension, `since` and `before` use it and become time-precise.
- Gmail API compares whole days (the date is reduced to its UTC day).
- Graph `$filter` compares the full timestamp (`receivedDateTime` / `sentDateTime`).
- Allow a day of slack when an exact boundary matters, then filter the results yourself by their `date`.

## Examples

Unread mail from one sender:

```json
{ "account": "user123", "path": "INBOX",
  "search": { "unseen": true, "from": "billing@example.com" } }
```

Subject text within a date range:

```json
{ "account": "user123", "path": "INBOX",
  "search": { "subject": "invoice", "since": "2025-01-01", "before": "2025-02-01" } }
```

Find a message by its Message-ID header (all three backends):

```json
{ "account": "user123", "path": "\\All",
  "search": { "header": { "Message-ID": "<abc123@example.com>" } } }
```

On a generic IMAP server without `\All`, search the likely folders (INBOX, Sent) one by one.

All messages of a conversation, oldest first: call `get_thread` with the `threadId` of one of its messages.

```json
{ "account": "user123", "thread": "1694936993596975454" }
```

Gmail raw query (Gmail API, or Gmail over IMAP):

```json
{ "account": "gmail-user", "path": "\\All",
  "search": { "gmailRaw": "has:attachment newer_than:7d" } }
```

Gmail label or Graph category filter:

```json
{ "account": "user123", "path": "INBOX",
  "search": { "labels": { "has": ["Clients"], "not": ["Archived"] } } }
```

Graph recipient search (needs `$search`):

```json
{ "account": "outlook-user", "path": "INBOX", "useOutlookSearch": true,
  "search": { "to": "team@example.com", "since": "2025-03-01" } }
```

Large messages (IMAP, Gmail API, Graph `$search`):

```json
{ "account": "user123", "path": "INBOX", "search": { "larger": 10485760 } }
```

## Bulk changes from a search

`update_messages`, `move_messages` and `delete_messages` take the same `search` object and act on every match in one folder. Run `search_messages` with identical `path` and criteria first, show the user what matches, then call the bulk tool with exactly the same criteria.

```json
{ "account": "user123", "path": "INBOX",
  "search": { "unseen": true, "from": "news@example.com" },
  "update": { "flags": { "add": ["\\Seen"] } } }
```

## Troubleshooting

- 400 `UnsupportedSearchTerm`: the backend cannot express that field; drop it, switch Graph mode, or filter the results yourself.
- 422 `MissingServerExtension`: the IMAP server lacks the extension (`emailId`, `threadId`, `gmailRaw`, `labels`).
- 400 with a `fields` list: a value failed validation (wrong type, too long).
- 404 with `info.response` naming the path: the folder does not exist; take paths from `list_mailboxes`.
