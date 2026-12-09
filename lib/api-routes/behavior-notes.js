'use strict';

// Per-operation behavior notes: the things a caller has to know that the request and
// response schemas cannot express - whether the work is asynchronous, what a 200 actually
// promises, and where a provider's API behaves differently from IMAP.
//
// Routes declare each note TWICE, on purpose:
//   - appended to the route's `notes` array, which the generator joins into the standard
//     `description` field, so every consumer of /swagger.json sees it;
//   - listed under `plugins.openapi['x-ee-behavior']`, so the API reference can tell
//     these apart from the operation's own prose and render them as a callout.
// A vendor extension alone would be invisible to Postman, Redoc and code generators, which
// is exactly the audience that would otherwise ship "a 2xx means sent". A test asserts the
// two declarations stay in step.
//
// The provider notes are transcribed by hand from the transports, and nothing enforces the
// copy. When changing one, check the code that actually implements the limit - not the
// ASCII capability matrices at the top of those files, which are comments too:
//   NO_LABEL_SET_ON_GMAIL     lib/email-client/gmail-client.js, assertLabelSetSupported throw
//   GMAIL_DELETE_IS_TRASH     lib/email-client/gmail-client.js, deleteMessage
//   UPLOAD_DRAFTS_ONLY_GRAPH  lib/email-client/outlook-client.js, uploadMessage
//   UPLOAD_IGNORES_FLAGS_GMAIL lib/email-client/gmail-client.js, uploadMessage payload
//   NO_QUOTA_ON_API_ACCOUNTS  getQuota on both clients
//   ACCOUNT_LOG_SCOPE         lib/email-client/base-client.js, getLogger; workers/imap.js, getAccountLogger
// The calendar, contacts and tasks notes (PIM_*) come from the backends in lib/pim/backends/:
//   PIM_CALDAV_MEETING_MAIL   dav.js, notifyAttendees and respondToEvent (serverSchedules, mailer)
//   PIM_GRAPH_ALWAYS_NOTIFIES graph.js, the NotifyNotSupported throw
//   PIM_CALENDAR_RENAME_ONLY  graph.js and dav.js, updateCalendar
//   PIM_GOOGLE_DRIVE_ATTACHMENTS google.js, addEventAttachment and deleteEventAttachment
//   PIM_CALDAV_INLINE_ATTACHMENT dav.js, MAX_INLINE_ATTACHMENT
//   PIM_IMPORT_CHANGED_SERIES service.js, importEvent; dav.js, importEvent
//   PIM_CALDAV_FREEBUSY       dav.js, freeBusy
//   PIM_GOOGLE_GROUP_DELETE   google.js, deleteAddressBook
//   PIM_GRAPH_PHOTO_KEPT      graph.js, deleteContactPhoto
//   PIM_TASK_STATUSES         graph-tasks.js and google-tasks.js, the status mapping

module.exports = {
    // --- asynchronous work -------------------------------------------------------------
    QUEUED_DELIVERY:
        'Delivery is asynchronous. A 2xx means the message was queued, not that it was sent. Failed attempts are retried with exponential backoff up to the configured deliveryAttempts; follow the outcome through the Outbox endpoints or the messageSent, messageDeliveryError and messageFailed webhooks.',

    SENT_FOLDER_UPLOAD:
        'For SMTP accounts EmailEngine uploads the sent message to the Sent Mail folder after delivery. Gmail API and MS Graph accounts file sent messages themselves, so no upload is performed.',

    SCHEDULED_ON_WORKER:
        'The request only schedules the work and returns before it finishes. Watch the account state, or the accountInitialized and authenticationError webhooks, for the result.',

    BACKGROUND_JOB: 'Runs as a background job. Follow it either by polling the status endpoint or by waiting for the completion webhook.',

    CREDENTIALS_VERIFIED_LATER:
        'Credentials are not verified while handling this request. The account connects afterwards, and an authentication failure surfaces as an authenticationError state rather than an error here. Use the account verification endpoint to test credentials up front.',

    SSE_STREAM: 'A long-lived Server-Sent Events stream rather than a normal request and response. The connection stays open until the client closes it.',

    DELETION_SCOPE:
        'Removes the account, its credentials, its cached data and any messages still queued for delivery. Webhook events generated before the deletion are never delivered afterwards and are discarded once the queue reaches them. Records of deliveries that had already failed permanently are not removed here; they expire on the queue retention window, seven days by default.',

    // --- provider differences ----------------------------------------------------------
    NO_QUOTA_ON_API_ACCOUNTS:
        'Quota reporting is not available for Gmail API or MS Graph accounts; the quota field is returned as false for those, the same value an IMAP server without QUOTA support produces.',

    UPLOAD_DRAFTS_ONLY_GRAPH: 'For MS Graph accounts only drafts can be uploaded, and the draft flag cannot be changed afterwards.',

    UPLOAD_IGNORES_FLAGS_GMAIL:
        'For Gmail API accounts the flags and internalDate fields are ignored. The message is inserted with the target label only, and its internal date is taken from the Date header of the message itself.',

    NO_LABEL_SET_ON_GMAIL:
        'For Gmail API accounts the entire label set cannot be replaced in one call. Add and remove labels individually instead of using the set operation.',

    GMAIL_DELETE_IS_TRASH:
        'For Gmail API accounts the message is always moved to Trash. The force option, which permanently deletes on IMAP accounts, has no effect.',

    // --- calendars, contacts and tasks: provider differences -----------------------------
    PIM_CALDAV_MEETING_MAIL:
        "On CalDAV accounts whose server does not send meeting messages itself, EmailEngine emails the invitation, update, cancellation or reply through the account's own submit queue, so it is delivered like any other message the account sends.",

    PIM_GRAPH_ALWAYS_NOTIFIES: 'Microsoft 365 always emails the attendees of an event that has any, and refuses notify=none for such an event.',

    PIM_CALENDAR_RENAME_ONLY:
        'Only Google accounts can change the description and time zone of a calendar. On Microsoft 365 and CalDAV accounts a calendar can only be renamed, and a request changing anything else is refused.',

    PIM_GOOGLE_DRIVE_ATTACHMENTS:
        'On Google accounts the attachments of an event are links to Drive files. They are listed with their url, and they can not be downloaded, added or removed through this API.',

    PIM_CALDAV_INLINE_ATTACHMENT: 'On a CalDAV server that has no attachment store of its own, the file is stored inside the event, up to 1 MB.',

    PIM_IMPORT_CHANGED_SERIES:
        'On Microsoft 365 and Google accounts a recurring event whose occurrences were changed can not be imported; import the series alone. CalDAV accounts store the document as it is, and refuse it with a 409 when the calendar already holds an event with its UID.',

    PIM_CALDAV_FREEBUSY:
        "CalDAV accounts report the busy times of the account's own addresses only. Any other address gets an error in its entry instead of busy times.",

    PIM_GOOGLE_GROUP_DELETE:
        'On Google accounts this deletes the contact group only: the contacts in it stay in "myContacts", which holds every contact and can not be deleted itself.',

    PIM_GRAPH_PHOTO_KEPT: 'Not available on Microsoft 365 accounts, which only allow replacing a contact photo.',

    PIM_TASK_STATUSES:
        'Microsoft To Do has no cancelled status, and Google Tasks keeps only open (needsAction) and completed tasks. Any other status is refused on those accounts.',

    ACCOUNT_LOG_SCOPE:
        'Nothing is stored unless logging is enabled for the account, either with the account logs flag or the global logs.all setting. IMAP accounts record the protocol trace, Gmail API and MS Graph accounts record their API requests, and SMTP transactions are recorded for any account that sends over SMTP.'
};
