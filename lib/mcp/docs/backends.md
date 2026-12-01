# IMAP, Gmail API and Microsoft Graph

What changes for an agent depending on whether an account uses IMAP/SMTP, the Gmail API or Microsoft Graph.

## Telling them apart

- `get_account` shows how the account connects: `imap`/`smtp` settings for IMAP accounts, an `oauth2` block for OAuth2 accounts. A Gmail or Microsoft OAuth2 account can still use IMAP; it is an API account only when its OAuth2 app is set up for the Gmail API or Microsoft Graph.
- `list_accounts` filter `type`: `imap` (password IMAP), `sending` (SMTP-only, or syncing switched off), `gmail` (Gmail OAuth2 app, over IMAP or Gmail API), `outlook` (Microsoft OAuth2 app, over IMAP or Graph), `mailRu`, `delegated` (shared mailbox read with another account's credentials).
- Message cursors carry a backend prefix (`imap_...` for IMAP); a cursor from another backend is refused.
- In this document "IMAP" covers every IMAP account, including Gmail and Outlook mailboxes accessed over IMAP. Gmail over IMAP has extra abilities through Gmail's IMAP extension (`\All`, `gmailRaw`, `labels`, `emailId`, `threadId`).

## Folders

| | IMAP | Gmail API | Microsoft Graph |
| --- | --- | --- | --- |
| What a folder is | IMAP mailbox | Gmail label | Mail folder |
| A message can be in | one folder | several labels at once | one folder |
| `\All` path | only with an All Mail folder (Gmail and some others) | yes | yes |
| Folder subscription (`subscribed`) | yes | ignored | ignored |
| `mailboxReset` events | yes (UIDVALIDITY) | no | no |

- Always take paths from `list_mailboxes` and use special-use roles (`\Inbox`, `\Sent`, `\Drafts`, `\Trash`, `\Junk`) to find system folders, because names vary by provider and language.
- Gmail system labels map to special use: INBOX `\Inbox`, SENT `\Sent`, DRAFT `\Drafts`, TRASH `\Trash`, SPAM `\Junk`. UNREAD and STARRED are shown as flags, not folders.
- Gmail API message details do not include `path`, since a message can carry several labels; look at `labels`.

## Identifiers

| | IMAP | Gmail API | Microsoft Graph |
| --- | --- | --- | --- |
| `id` changes on move | yes (encodes folder and UID) | no | yes, the move returns the new id |
| `uid` | yes | no | no |
| `emailId` | when the server supports OBJECTID or Gmail's extension | Gmail message id | Graph message id |
| `threadId` | when the server supports OBJECTID or Gmail's extension | Gmail thread id | Graph `conversationId` |

After a move, keep using the `id` the move returned, not the old one.

## Flags and labels

| | IMAP | Gmail API | Microsoft Graph |
| --- | --- | --- | --- |
| Flags that can be changed | any flag or keyword the server allows | `\Seen`, `\Flagged` | `\Seen`, `\Flagged` |
| How they are stored | IMAP flags | `\Seen` = no UNREAD label, `\Flagged` = STARRED | `isRead`, follow-up flag |
| `answered` field and search | yes | no | no |
| `labels` on `update_message` | Gmail over IMAP only | add / delete, by label id or path; `set` is refused (400 `UnsupportedOperation`) | categories: add / delete / set |
| `category` (inbox tab) | no | `primary`, `social`, `promotions`, `updates`, `forums` | no |

Mark as read: `{ "account": "user123", "message": "AAAAAQAACnA", "flags": { "add": ["\\Seen"] } }`.

## Moving and deleting

- Gmail API `move_message` adds the target label. Pass `source` (the folder you found the message in) to remove that label too. Without `source`, the INBOX, SPAM and TRASH labels are dropped and user labels stay.
- IMAP and Graph move the message out of the source folder.
- `delete_message` on IMAP and Graph moves the message to Trash, or deletes it permanently when it is already in Trash. `force: true` deletes permanently from any folder.
- Gmail API always moves to Trash; `force` has no effect.

## Searching

Summary (details in `emailengine://docs/search`):

- IMAP: the full criteria set, passed to the server's SEARCH. Any `header`. `gmailRaw`/`labels` need Gmail over IMAP.
- Gmail API: compiled into a Gmail query. No `seq`, `uid`, `modseq`, `answered`, `deleted`, `draft`; `header` only Message-ID; `gmailRaw` and `labels` supported.
- Graph: OData `$filter` by default (no `to`, `cc`, `bcc`, `larger`, `smaller`); `useOutlookSearch: true` switches to `$search`, which reaches recipients and size but drops flags, labels and ids and caps results at 1,000.
- Listing totals: exact on IMAP, approximate on Gmail API, possibly absent on Graph. Page numbers (`page`) work on IMAP only; use cursors everywhere else.

## Threading

- IMAP and Graph build reply threads from the In-Reply-To/References headers that `reference` adds.
- Gmail API places a reply in the Gmail thread of the referenced message; `reference.threadId` names a Gmail thread directly.
- To read a conversation, call `get_thread` with the `threadId` of one of its messages. It searches the whole account where it can, and Inbox plus Sent on IMAP servers without All Mail.

## Drafts

| | IMAP | Gmail API | Microsoft Graph |
| --- | --- | --- | --- |
| `create_draft` | appends to the folder, flags honored | inserted with the folder's label; `flags` and `internalDate` ignored | only drafts can be stored; the draft flag cannot be changed later |
| What counts as a draft for `send_draft` | in Drafts or flagged `\Draft` | DRAFT label | Graph draft item |
| How `send_draft` sends | download, send over SMTP, copy to Sent, remove from Drafts | Gmail draft-send call | Graph draft-send call |

## Sending

- IMAP accounts send over SMTP (their own SMTP settings, or a gateway) and then upload a copy to Sent, unless disabled.
- Gmail API and Graph accounts send through the provider API, which files the Sent copy itself.
- Graph sends raw MIME by default, which does not honor `from`; REST `useStructuredFormat=true` honors it (shared mailboxes) at the cost of special MIME parts such as calendar invites.
- Graph provider errors appear with their own codes: `SendAsDenied` (403), `InvalidRecipients` (400), `MessageTooLarge` (413), `QuotaExceeded` (429), `MailboxNotEnabled` (403).

## Message details

- `size` is not returned for Graph message details.
- `preview` (a short text preview) is returned for Gmail API and Graph accounts only.
- Quota (`get_account` with `quota: true`) is reported for IMAP servers with QUOTA support only; Gmail API and Graph return `false`.

## Change detection

- IMAP: a live connection notices new mail, flag changes and deletions.
- Gmail API: Cloud Pub/Sub push notifications, with fallback polling every 10 minutes by default when none arrive.
- Graph: change notification subscriptions, which need the instance's service URL to be reachable, plus a recovery pass every 10 minutes by default. When the subscription cannot be created the account may still receive new messages through that pass only (no updates or deletions), or it goes to `connectError`.
- Expect `messageNew` on every backend. `messageUpdated` and `messageDeleted` depend on the provider telling EmailEngine about the change.

## Logs

`get_account_logs` returns stored entries only when logging is enabled for the account (or globally). IMAP accounts record the protocol trace, Gmail API and Graph accounts record their API requests, and SMTP transactions are recorded for any account sending over SMTP.
