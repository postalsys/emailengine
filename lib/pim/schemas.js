'use strict';

// Request and response schemas of the calendar and contacts API. Every `.label()` is a public type
// name in /swagger.json.

const Joi = require('joi');

const MAX_METADATA_KEYS = 20;
const MAX_METADATA_VALUE = 1024;

// A dot segment would be resolved by the URL parser once it sits in a provider URL path, stepping
// out of the item it names
const idSchema = Joi.string().max(2048).invalid('.', '..');

const calendarIdSchema = idSchema.example('primary').description('Calendar ID. "primary" names the account\'s default calendar').label('CalendarId');
const eventIdSchema = idSchema.example('AAMkAGI2TG93AAA=').description('Event ID').label('EventId');
const addressBookIdSchema = idSchema
    .example('primary')
    .description('Address book ID. "primary" names the account\'s default address book')
    .label('AddressBookId');
const contactIdSchema = idSchema.example('c4859290147283371').description('Contact ID').label('ContactId');

const metadataSchema = Joi.object()
    .pattern(Joi.string().max(64), Joi.string().allow('').max(MAX_METADATA_VALUE))
    .max(MAX_METADATA_KEYS)
    .example({ crmId: 'A-1042' })
    .description(
        `Your own key-value pairs, stored with the provider (at most ${MAX_METADATA_KEYS} keys). Other software with access to the mailbox can read them`
    )
    .label('PimMetadata');

const timeSchema = Joi.object({
    dateTime: Joi.string()
        .max(40)
        .example('2027-01-12T09:00:00')
        .description('A date-time. With an offset or Z it is an instant; without one it is a wall time in timeZone. Responses give the instant in UTC'),
    date: Joi.string()
        .pattern(/^\d{4}-\d{2}-\d{2}$/)
        .example('2027-01-12')
        .description('A calendar date, for an all-day event. The end date is exclusive'),
    timeZone: Joi.string().max(100).example('Europe/Tallinn').description('IANA time zone (Windows names are accepted on input)')
})
    .xor('dateTime', 'date')
    .description('A start or end time')
    .label('EventTime');

const personSchema = Joi.object({
    name: Joi.string().max(256).allow('').example('Ann Example'),
    address: Joi.string().email({ tlds: false }).max(256).required().example('ann@example.com')
}).label('EventPerson');

const attendeeSchema = personSchema
    .keys({
        role: Joi.string().valid('required', 'optional', 'resource', 'chair').example('required').description('Attendee role').label('EventAttendeeRole'),
        status: Joi.string()
            .valid('needs-action', 'accepted', 'tentative', 'declined', 'delegated')
            .example('accepted')
            .description('Answer of the attendee. Ignored on input')
            .label('EventAttendeeStatus')
    })
    .label('EventAttendee');

const reminderSchema = Joi.object({
    minutesBefore: Joi.number().integer().min(0).max(40320).example(15)
}).label('EventReminder');

const eventInputKeys = {
    title: Joi.string().max(1024).allow('', null).example('Quarterly planning'),
    description: Joi.string().max(65536).allow('', null).example('Agenda in the shared document').description('Plain text'),
    location: Joi.string().max(1024).allow('', null).example('Room 4.12'),
    start: timeSchema,
    end: timeSchema,
    allDay: Joi.boolean().example(false).description('Derived from the times when not given'),
    recurrence: Joi.array()
        .items(Joi.string().max(1024).example('RRULE:FREQ=WEEKLY;BYDAY=TU'))
        .max(20)
        .allow(null)
        .description('RRULE (and on CalDAV also EXDATE and RDATE) lines of a series')
        .label('EventRecurrence'),
    attendees: Joi.array().items(attendeeSchema).max(500).label('EventAttendees'),
    busy: Joi.boolean().example(true).description('Whether the time shows as busy'),
    visibility: Joi.string().valid('default', 'private').example('default').label('EventVisibility'),
    reminders: Joi.array().items(reminderSchema).max(5).label('EventReminders'),
    conference: Joi.object({
        create: Joi.boolean().example(true).description('Create an online meeting with the event (Teams on Microsoft 365, Meet on Google)')
    }).label('EventConferenceRequest'),
    metadata: metadataSchema
};

const eventCreateSchema = Joi.object(eventInputKeys).keys({ start: timeSchema.required(), end: timeSchema }).label('CreateEvent');

const eventUpdateSchema = Joi.object(eventInputKeys).min(1).label('UpdateEvent');

const eventSchema = Joi.object({
    id: eventIdSchema,
    calendar: Joi.string().example('AAMkAGI2Calendar='),
    uid: Joi.string().allow(null).example('040000008200E00074C5B7101A82E008').description('iCalendar UID, shared by every copy of the event'),
    type: Joi.string()
        .valid('single', 'series', 'occurrence', 'exception')
        .example('single')
        .description(
            'single: one event; series: the series of a recurring event; occurrence: one occurrence of it; exception: an occurrence that differs from the series'
        )
        .label('EventType'),
    seriesId: Joi.string().allow(null).example('AAMkAGI2Series=').description('The series an occurrence or exception belongs to'),
    recurrenceId: timeSchema.allow(null).description('The original start of an occurrence or exception').label('EventOriginalStart'),
    status: Joi.string().example('confirmed').description('confirmed, tentative or cancelled'),
    title: Joi.string().allow(null).example('Quarterly planning'),
    description: Joi.string().allow(null).example('Agenda in the shared document'),
    location: Joi.string().allow(null).example('Room 4.12'),
    start: timeSchema.allow(null).label('EventTimeValue'),
    end: timeSchema.allow(null).label('EventTimeValue'),
    allDay: Joi.boolean(),
    recurrence: Joi.array().items(Joi.string()).example(['RRULE:FREQ=WEEKLY;BYDAY=TU']).label('EventRecurrenceRules'),
    organizer: personSchema.allow(null).label('EventOrganizer'),
    attendees: Joi.array().items(attendeeSchema).label('EventAttendeeList'),
    self: Joi.object({
        organizer: Joi.boolean().description('Whether the account organizes the event'),
        status: Joi.string().example('accepted').description("The account's own answer")
    }).label('EventSelf'),
    busy: Joi.boolean().example(true),
    visibility: Joi.string().example('default'),
    reminders: Joi.array().items(reminderSchema).label('EventReminderList'),
    conference: Joi.object({
        provider: Joi.string().example('teamsForBusiness'),
        url: Joi.string().example('https://teams.microsoft.com/l/meetup-join/...')
    })
        .allow(null)
        .label('EventConference'),
    kind: Joi.string().example('default').description('Google only: default, outOfOffice, focusTime, workingLocation, birthday or fromGmail'),
    created: Joi.string().allow(null).example('2026-12-01T08:11:02Z'),
    updated: Joi.string().allow(null).example('2026-12-05T14:30:40Z'),
    etag: Joi.string().allow(null).example('DwAAABYAAAA'),
    metadata: metadataSchema,
    providerData: Joi.object().unknown().description('Fields only one provider has').label('EventProviderData')
})
    .unknown()
    .label('CalendarEvent');

const calendarSchema = Joi.object({
    id: calendarIdSchema,
    name: Joi.string().example('Calendar'),
    description: Joi.string().allow(null).example('Team meetings'),
    color: Joi.string().allow(null).example('#0b8043'),
    timeZone: Joi.string().allow(null).example('Europe/Tallinn'),
    primary: Joi.boolean(),
    readOnly: Joi.boolean(),
    owner: personSchema.allow(null).label('CalendarOwner'),
    components: Joi.array().items(Joi.string()).example(['event']).label('CalendarComponents'),
    capabilities: Joi.object({
        rename: Joi.boolean(),
        delete: Joi.boolean(),
        update: Joi.array().items(Joi.string()).example(['name']).label('CalendarUpdatableFields')
    })
        .unknown()
        .label('CalendarCapabilities')
})
    .unknown()
    .label('Calendar');

const calendarInputSchema = Joi.object({
    name: Joi.string().max(256).example('Projects'),
    description: Joi.string().max(4096).allow('').example('Team meetings'),
    timeZone: Joi.string().max(100).example('Europe/Tallinn')
}).label('CalendarInput');

const typedText = (label, key, example) =>
    Joi.object({
        type: Joi.string().max(64).allow(null, '').example('work'),
        [key]: Joi.string().max(1024).required().example(example),
        pref: Joi.boolean()
    }).label(label);

const contactAddressSchema = Joi.object({
    type: Joi.string().max(64).allow(null, '').example('home'),
    poBox: Joi.string().max(256).allow('').example('PO Box 12'),
    extended: Joi.string().max(256).allow('').example('Suite 4'),
    street: Joi.string().max(512).allow('').example('Main street 1'),
    locality: Joi.string().max(256).allow('').example('Tallinn'),
    region: Joi.string().max(256).allow('').example('Harju'),
    postalCode: Joi.string().max(64).allow('').example('10111'),
    country: Joi.string().max(256).allow('').example('Estonia')
}).label('ContactAddress');

const contactInputKeys = {
    name: Joi.object({
        prefix: Joi.string().max(128).allow('').example('Dr.'),
        given: Joi.string().max(256).allow('').example('Ann'),
        middle: Joi.string().max(256).allow('').example('Maria'),
        family: Joi.string().max(256).allow('').example('Example'),
        suffix: Joi.string().max(128).allow('').example('Jr.'),
        full: Joi.string().max(512).allow('').example('Ann Example')
    }).label('ContactName'),
    nickname: Joi.string().max(256).allow('', null).example('Annie'),
    emails: Joi.array()
        .items(typedText('ContactEmail', 'address', 'ann@example.com'))
        .max(50)
        .label('ContactEmails'),
    phones: Joi.array()
        .items(typedText('ContactPhone', 'number', '+372 555 1234'))
        .max(50)
        .label('ContactPhones'),
    addresses: Joi.array()
        .items(contactAddressSchema)
        .max(20)
        .example([{ type: 'home', street: 'Main street 1', locality: 'Tallinn' }])
        .label('ContactAddresses'),
    urls: Joi.array()
        .items(typedText('ContactUrl', 'url', 'https://example.com'))
        .max(20)
        .label('ContactUrls'),
    organization: Joi.object({
        name: Joi.string().max(512).allow('').example('ACME'),
        department: Joi.string().max(512).allow('').example('Engineering'),
        title: Joi.string().max(512).allow('').example('Engineer')
    })
        .allow(null)
        .label('ContactOrganization'),
    birthday: Joi.string()
        .pattern(/^(\d{4}|-)-\d{2}-\d{2}$/)
        .allow(null)
        .example('1990-04-01')
        .description('YYYY-MM-DD, or --MM-DD without a year'),
    notes: Joi.string().max(65536).allow('', null).example('Met at the conference'),
    groups: Joi.array()
        .items(Joi.string().max(256))
        .max(100)
        .example(['Friends'])
        .description('Contact group IDs (Google) or category names (Microsoft 365, CardDAV)')
        .label('ContactGroups'),
    metadata: metadataSchema
};

const contactCreateSchema = Joi.object(contactInputKeys).label('CreateContact');
const contactUpdateSchema = Joi.object(contactInputKeys).min(1).label('UpdateContact');

const contactSchema = Joi.object(
    Object.assign({}, contactInputKeys, {
        id: contactIdSchema,
        addressBook: Joi.string().allow(null).example('AAMkAGI2Folder='),
        uid: Joi.string().allow(null).example('c4859290147283371'),
        photo: Joi.boolean().description('Whether the contact has a photo'),
        created: Joi.string().allow(null).example('2026-12-01T08:11:02Z'),
        updated: Joi.string().allow(null).example('2026-12-05T14:30:40Z'),
        etag: Joi.string().allow(null).example('%EgcBAgkLEC43')
    })
)
    .unknown()
    .label('Contact');

const addressBookSchema = Joi.object({
    id: addressBookIdSchema,
    name: Joi.string().example('Contacts'),
    kind: Joi.string()
        .valid('folder', 'group', 'collection')
        .example('folder')
        .description('folder (Microsoft 365), group (Google) or collection (CardDAV)')
        .label('AddressBookKind'),
    primary: Joi.boolean(),
    readOnly: Joi.boolean()
})
    .unknown()
    .label('AddressBook');

const addressBookInputSchema = Joi.object({
    name: Joi.string().max(256).required().example('Customers')
}).label('AddressBookInput');

// -- tasks

const taskListIdSchema = idSchema.example('primary').description('Task list ID. "primary" names the account\'s default task list').label('TaskListId');
const taskIdSchema = idSchema.example('AAMkAGI2Task=').description('Task ID').label('TaskId');

const TASK_STATUSES = ['needsAction', 'inProgress', 'completed', 'cancelled'];
const TASK_PRIORITIES = ['low', 'normal', 'high'];

const taskDueSchema = Joi.object({
    dateTime: Joi.string().max(40).example('2027-01-12T09:00:00Z').description('A due instant'),
    date: Joi.string()
        .pattern(/^\d{4}-\d{2}-\d{2}$/)
        .example('2027-01-12')
        .description('A due date, with no time of day')
})
    .xor('dateTime', 'date')
    .description('When the task is due. Google Tasks keeps only the date')
    .label('TaskDue');

const taskInputKeys = {
    title: Joi.string().max(1024).allow('').example('Send the quarterly report'),
    notes: Joi.string().max(65536).allow('', null).example('Figures from the finance sheet'),
    status: Joi.string()
        .valid(...TASK_STATUSES)
        .example('needsAction')
        .description('needsAction, inProgress, completed or cancelled. Google Tasks keeps only needsAction and completed')
        .label('TaskStatus'),
    due: taskDueSchema.allow(null),
    priority: Joi.string()
        .valid(...TASK_PRIORITIES)
        .allow(null)
        .example('high')
        .description('low, normal or high. Not kept by Google Tasks')
        .label('TaskPriority')
};
const taskCreateSchema = Joi.object(Object.assign({}, taskInputKeys, { title: taskInputKeys.title.required() })).label('CreateTask');
const taskUpdateSchema = Joi.object(taskInputKeys).min(1).label('UpdateTask');

const taskSchema = Joi.object({
    id: taskIdSchema,
    taskList: Joi.string().example('AAMkAGI2List='),
    title: Joi.string().allow('', null).example('Send the quarterly report'),
    notes: Joi.string().allow('', null).example('Figures from the finance sheet'),
    status: Joi.string().example('needsAction').label('TaskStatusValue'),
    due: taskDueSchema.allow(null).label('TaskDueValue'),
    completed: Joi.string().allow(null).example('2027-01-12T10:00:00Z').description('When the task was completed'),
    priority: Joi.string().allow(null).example('normal').label('TaskPriorityValue'),
    parentId: Joi.string().allow(null).example('AAMkAGI2Parent=').description('The task this one is a subtask of'),
    updated: Joi.string().allow(null).example('2027-01-11T09:00:00Z')
})
    .unknown()
    .label('Task');

const taskListSchema = Joi.object({
    id: taskListIdSchema,
    name: Joi.string().example('Tasks'),
    primary: Joi.boolean(),
    readOnly: Joi.boolean()
}).label('TaskList');

const taskListInputSchema = Joi.object({
    name: Joi.string().max(256).required().example('Work')
}).label('TaskListInput');

module.exports = {
    MAX_METADATA_KEYS,
    taskListIdSchema,
    taskIdSchema,
    taskCreateSchema,
    taskUpdateSchema,
    taskSchema,
    taskListSchema,
    taskListInputSchema,
    TASK_STATUSES,
    calendarIdSchema,
    eventIdSchema,
    addressBookIdSchema,
    contactIdSchema,
    metadataSchema,
    timeSchema,
    eventCreateSchema,
    eventUpdateSchema,
    eventSchema,
    calendarSchema,
    calendarInputSchema,
    contactCreateSchema,
    contactUpdateSchema,
    contactSchema,
    addressBookSchema,
    addressBookInputSchema
};
