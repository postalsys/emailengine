'use strict';

// Presentation of the token permission vocabulary for the admin UI: the checkbox rows on the token
// form, the presets above them, and the one-line summary on the token list.
//
// Its own module because two views need the same labels, and because the labels have to be derived
// from lib/api-routes/permission-map.js rather than typed again - a group added there without a
// label here would render as a blank checkbox, and one removed would leave a control that posts a
// value the API refuses.

const {
    ACTION,
    GROUP,
    PIM_GROUPS,
    GRANTABLE_GROUPS,
    IMPLICIT_GROUPS,
    SURFACE_GRANTS,
    PER_REQUEST_SURFACES,
    MCP_SCOPES
} = require('./api-routes/permission-map');
const tokenPermissions = require('./token-permissions');
const { ENUM_DESCRIPTIONS, EVENT_CONTENT } = require('./enum-descriptions');

// Sentence-case labels for the checkbox rows. The slug itself is shown beside each one, so this only
// has to read well - it is not the identifier. The same labels are also lowercased into running
// prose (the grant wording of the MCP access levels below), so each one has to work as a sentence fragment too.
const ACTION_LABELS = {
    [ACTION.READ]: 'Read',
    [ACTION.WRITE]: 'Create and modify',
    [ACTION.SEND]: 'Send email',
    [ACTION.DESTRUCTIVE]: 'Delete'
};

const GROUP_LABELS = {
    [GROUP.ACCOUNT]: 'Accounts',
    [GROUP.MAILBOX]: 'Folders',
    [GROUP.MESSAGE]: 'Messages',
    [GROUP.SUBMIT]: 'Sending',
    [GROUP.OUTBOX]: 'Sending queue',
    [GROUP.EXPORT]: 'Bulk export',
    [GROUP.TEMPLATE]: 'Templates',
    [GROUP.BLOCKLIST]: 'Suppression lists',
    [GROUP.WEBHOOK]: 'Webhook routes',
    [GROUP.GATEWAY]: 'SMTP gateways',
    [GROUP.EVENTS]: 'Change stream',
    [GROUP.DIAGNOSTICS]: 'Statistics and status',
    [GROUP.LOGS]: 'Connection logs',
    [GROUP.SETTINGS]: 'Instance settings',
    [GROUP.OAUTH2]: 'OAuth2 applications',
    [GROUP.LICENSE]: 'License',
    [GROUP.TOKEN]: 'Access tokens',
    [GROUP.PROVISIONING]: 'Account and gateway setup',
    [GROUP.WEBHOOK_DELIVERIES]: 'Webhook deliveries',
    [GROUP.WEBHOOK_ROUTES]: 'Webhook route setup',
    [GROUP.WEBHOOK_TARGET]: 'Default webhook target',
    ...(GROUP.CALENDAR ? { [GROUP.CALENDAR]: 'Calendars', [GROUP.CONTACTS]: 'Contacts', [GROUP.TASKS]: 'Tasks' } : {})
};

// The one spelling of the slug-to-label lookup. Object.hasOwn rather than a bare lookup: a slug
// of `constructor` would otherwise render an Object.prototype member.
const mapLabels = (values, labels) => values.map(value => (Object.hasOwn(labels, value) ? labels[value] : value));

// The `action:group` spelling of a pair, for keyed lookups and the browser-side lists
const grantKey = grant => `${grant.action}:${grant.group}`;

// The same vocabulary as a sentence fragment: lowercased and joined as an English list, for
// prose like the consent screen's grant sentences ("read, create and modify, and send email").
// Only a leading capital that starts an ordinary word is lowered: a label opening with an acronym
// ("OAuth2 applications", "SMTP gateways") keeps it, where a blanket toLowerCase() printed
// "oauth2 applications" and "smtp gateways" on the consent prompt.
const GRANT_LIST_FORMAT = new Intl.ListFormat('en', { style: 'long', type: 'conjunction' });
const inSentence = label => label.replace(/^[A-Z](?![A-Z0-9])/, letter => letter.toLowerCase());
const humanGrantList = (values, labels) => GRANT_LIST_FORMAT.format(mapLabels(values, labels).map(inSentence));

// Clusters for the section list. Eighteen rows at identical weight is a scan rather than a choice,
// and the split is the one a reader already has: the mail itself, the things that act on it, the
// things that only watch, and the instance underneath all of it.
const GROUP_CLUSTERS = [
    { label: 'Mail', groups: [GROUP.ACCOUNT, GROUP.MAILBOX, GROUP.MESSAGE, GROUP.SUBMIT, GROUP.OUTBOX, GROUP.EXPORT] },
    { label: 'Configuration', groups: [GROUP.TEMPLATE, GROUP.BLOCKLIST, GROUP.WEBHOOK, GROUP.GATEWAY] },
    { label: 'Monitoring', groups: [GROUP.EVENTS, GROUP.DIAGNOSTICS, GROUP.LOGS] },
    {
        label: 'Instance',
        groups: [
            GROUP.SETTINGS,
            GROUP.WEBHOOK_DELIVERIES,
            GROUP.WEBHOOK_ROUTES,
            GROUP.WEBHOOK_TARGET,
            GROUP.PROVISIONING,
            GROUP.OAUTH2,
            GROUP.TOKEN,
            GROUP.LICENSE
        ]
    },
    // present while calendar and contacts support is registered
    ...(PIM_GROUPS.length ? [{ label: 'Calendars, contacts and tasks', groups: PIM_GROUPS }] : [])
];

// How the token list names the sections an absent `groups` axis reaches (IMPLICIT_GROUPS): by
// what it leaves out, because that is the interesting part. The difference is rendered as the
// cluster heading the token form shows when it is exactly one cluster, and as the section labels
// otherwise, so a section added outside the implicit set changes the wording rather than hiding
// behind a heading that no longer covers it.
const IMPLICIT_GROUPS_LABEL = (() => {
    const left = GRANTABLE_GROUPS.filter(group => !IMPLICIT_GROUPS.includes(group));
    // the clusters that lie wholly outside the implicit set, when together they are exactly it
    const clusters = GROUP_CLUSTERS.filter(entry => entry.groups.every(group => left.includes(group)));
    const covered = clusters.flatMap(entry => entry.groups);
    const byCluster = covered.length === left.length && left.every(group => covered.includes(group));
    return `every section except ${byCluster ? GRANT_LIST_FORMAT.format(clusters.map(entry => entry.label)) : GRANT_LIST_FORMAT.format(mapLabels(left, GROUP_LABELS))}`;
})();

// Starting points, because a fourteen-row matrix is not how anyone begins. Each is a real shape
// somebody asks for rather than an illustration of the axes.
const PRESETS = [
    {
        label: 'Read only',
        title: 'Read messages, folders and accounts. Cannot change or send anything',
        actions: [ACTION.READ],
        groups: [GROUP.ACCOUNT, GROUP.MAILBOX, GROUP.MESSAGE, GROUP.OUTBOX, GROUP.DIAGNOSTICS]
    },
    {
        // Not "never delete it". Filing mail is the same operation as deleting it here - the delete
        // endpoint moves the message to Trash, which this preset allows the token to do directly -
        // so the honest claim is about the endpoints, not the outcome. See the note on
        // ACTION.DESTRUCTIVE in lib/api-routes/permission-map.js.
        label: 'Mail agent',
        title: 'Read, file and send mail, without reaching the delete endpoints',
        actions: [ACTION.READ, ACTION.WRITE, ACTION.SEND],
        groups: [GROUP.ACCOUNT, GROUP.MAILBOX, GROUP.MESSAGE, GROUP.SUBMIT, GROUP.OUTBOX]
    },
    {
        // Deliberately not described as "no access to stored messages": a submit payload may carry
        // `reference: {message, action: 'forward'}`, which reads a stored message and delivers it, so
        // sending implies read-through of a message the holder can name. The grant is route-level and
        // does not inspect the payload, so the claim would have been false.
        label: 'Send only',
        title: 'Submit mail and watch the sending queue',
        actions: [ACTION.READ, ACTION.SEND],
        groups: [GROUP.SUBMIT, GROUP.OUTBOX]
    },
    {
        label: 'Everything allowed',
        title: 'Every action on every section that can be granted. Still cannot create tokens or read stored credentials',
        actions: Object.values(ACTION),
        groups: GRANTABLE_GROUPS
    }
];

// How each non-API scope reads in a sentence. The grants themselves come from SURFACE_GRANTS, which
// is what the enforcement reads, so this cannot describe rules that have since changed.
const SURFACE_LABELS = {
    smtp: 'send over SMTP',
    'imap-proxy': 'connect through the IMAP proxy',
    metrics: 'read the metrics endpoint',
    'mcp-manage': 'call the MCP management tools',
    mcp: 'call the MCP mail tools'
};

// The MCP access levels: what the OAuth consent prompt, the MCP config page's generator and the
// token form offer, and what each choice mints. Two sections, because the endpoint has two tool
// sets behind two scopes and a person approving an agent decides about them separately -
// managing the instance is the default question, mailbox contents the opt-in one. Each level is
// a pair list rather than a two-axis record: one token can hold a management level and a mail
// level at once, and the cross product of two axes cannot keep "operate the instance" from
// leaking write access onto the messages. Derived once at load from the surface tables the
// enforcement reads, nothing else; lives here because this module owns how permission records
// are presented, and a second derivation had already drifted once.
//
// A section is declined with the `none` level, which every section has and which mints nothing:
// one value per section, so no page has to carry "is this section on" beside the level. The
// consent prompt and the generator offer it as a radio; the token form declines a section by
// leaving its scope unticked and offers the other levels only.
//
// A minted token always carries the pair list of the levels approved, never an absent record:
// a consent given for the tools of today must not grow to include a tool shipped next release.
const pairsOf = (scope, predicate) => SURFACE_GRANTS[scope].filter(predicate).map(grant => ({ action: grant.action, group: grant.group }));

// The calendar and contacts groups ride on the mail scope but are offered in a section of their
// own, so an agent can be given mail without contacts or a calendar without mail
const mailPairsOf = predicate => pairsOf(MCP_SCOPES.mail, grant => !PIM_GROUPS.includes(grant.group) && predicate(grant));
// with the account listing, so a client given only this section can find the account it works on
const pimPairsOf = predicate =>
    pairsOf(
        MCP_SCOPES.mail,
        grant => (grant.action === ACTION.READ && grant.group === GROUP.ACCOUNT) || (PIM_GROUPS.includes(grant.group) && predicate(grant))
    );

// Everything a level carries: `caveat` is the sentence the consent prompt shows under the derived
// grant list - what the level still cannot do, and what it can that a reader might not expect -
// and `lead` on the section opens that sentence. The wording of the pairs themselves, and the
// alert severity, are computed onto each level below.
const MCP_SECTIONS = {
    manage: {
        scope: MCP_SCOPES.manage,
        label: 'Instance management',
        lead: 'Through the management tools the client will be able to',
        defaultLevel: 'observe',
        none: { label: 'No management access', hint: 'The client gets only what is granted below.' },
        levels: [
            {
                value: 'observe',
                label: 'Observe',
                hint: 'Recommended. Read accounts, settings, queues, OAuth2 applications, gateways, tokens and logs. Cannot change anything.',
                caveat: 'It cannot change anything, create tokens or read stored credentials. Connection logs name folders and subjects, and the token audit log records who read which account.',
                // Less read/provisioning, which is POST /v1/verifyAccount and POST /v1/autoconfig:
                // both take credentials the caller supplies and offer them to a host the caller's
                // input decides. The other reads that leave the instance (the credential-free
                // GET /v1/autoconfig, the OAuth2 application check) go where the caller's own
                // domain or a stored record points and carry no password; these two are a port and
                // password probe for whatever network the instance sits on, which a level sold as
                // unable to change anything must not be. test/mcp-tools-test.js pins the pair to
                // those routes, so the group is the whole of the exclusion.
                pairs: pairsOf(MCP_SCOPES.manage, grant => grant.action === ACTION.READ && grant.group !== GROUP.PROVISIONING)
            },
            {
                value: 'operate',
                label: 'Operate',
                hint: 'Also reconnect, add and test accounts, change settings, retry or expedite queued messages and failed webhook deliveries, and manage OAuth2 applications, gateways and templates.',
                caveat: 'Settings changes take effect at once, and can add message text to the webhooks. An account can be given a webhook target of its own, which then receives its events. Reconfiguring an account or gateway can send its stored credential to a new host, and reconfiguring an OAuth2 application can redirect where future sign-ins deliver their authorization codes. It cannot delete anything, create tokens or read stored credentials.',
                // Less what aims webhooks at a host, which is Administer only: a route and the
                // global target both stream events, message text included, to the host they name
                pairs: pairsOf(
                    MCP_SCOPES.manage,
                    grant => grant.action !== ACTION.DESTRUCTIVE && ![GROUP.WEBHOOK_ROUTES, GROUP.WEBHOOK_TARGET].includes(grant.group)
                )
            },
            {
                value: 'administer',
                label: 'Administer',
                hint: 'Also delete accounts, applications, gateways and templates, revoke tokens, flush accounts, manage webhook routes and move the default webhook target.',
                caveat: `Everything Operate allows, plus deletion, webhook routes and the default webhook target, which send events, ${EVENT_CONTENT}, to hosts the webhook settings allow. It still cannot create tokens or read stored credentials.`,
                pairs: pairsOf(MCP_SCOPES.manage, () => true)
            }
        ]
    },
    mail: {
        scope: MCP_SCOPES.mail,
        label: 'Email access',
        lead: 'Through the mail tools the client will be able to',
        defaultLevel: 'none',
        none: {
            label: 'No mail access',
            hint: 'Recommended unless the client should read mail. Email content then flows into whatever model the connected client runs.'
        },
        levels: [
            {
                value: 'read',
                label: 'Read-only',
                hint: 'List, search and read mail - cannot send, delete or change anything.',
                caveat: 'It cannot send email, delete anything or change anything in the mailboxes.',
                pairs: mailPairsOf(grant => grant.action === ACTION.READ)
            },
            {
                // Everything a person needs an assistant for short of the send button: the drafts
                // are saved where the person reviews and sends them. The pairs are the table's own
                // minus send and delete, so a tool added later lands here only if it neither
                // sends nor deletes.
                value: 'drafts',
                label: 'Drafts only',
                hint: 'Read, organize and save drafts - cannot send or delete. A person sends the drafts.',
                caveat: 'It cannot send email or delete anything. Drafts it saves wait in the mailbox until a person sends them.',
                pairs: mailPairsOf(grant => grant.action !== ACTION.SEND && grant.action !== ACTION.DESTRUCTIVE)
            },
            {
                value: 'mail',
                label: 'Mail agent',
                hint: 'Read, organize, draft and send mail, and create and rename folders - everything except deleting.',
                caveat: 'Everything except deleting messages and folders. Instructions inside received mail are a real prompt-injection risk once sending is granted.',
                pairs: mailPairsOf(grant => grant.action !== ACTION.DESTRUCTIVE)
            },
            {
                value: 'full',
                label: 'Full access',
                hint: 'Every mail tool, including deleting messages and folders.',
                caveat: 'Instructions inside received mail are a real prompt-injection risk once sending is granted.',
                pairs: mailPairsOf(() => true)
            }
        ]
    },
    // While the feature is on. Its own section on the mail scope: the scope is the door, the
    // section's pairs are what the minted record allows
    ...(PIM_GROUPS.length
        ? {
              calendar: {
                  scope: MCP_SCOPES.mail,
                  groups: PIM_GROUPS,
                  label: 'Calendars, contacts and tasks',
                  lead: 'Through the calendar, contacts and tasks tools the client will be able to',
                  defaultLevel: 'none',
                  none: { label: 'No calendar, contacts or tasks access', hint: 'The client gets no calendar, contacts or tasks tools.' },
                  levels: [
                      {
                          value: 'read',
                          label: 'Read-only',
                          hint: 'List calendars and events, check availability, look up contacts and read tasks - cannot change anything.',
                          caveat: 'It cannot create, change, answer or delete events, contacts or tasks, so it never emails anyone.',
                          pairs: pimPairsOf(grant => grant.action === ACTION.READ)
                      },
                      {
                          value: 'write',
                          label: 'Calendar assistant',
                          hint: 'Also create and change events, answer invitations, add and edit contacts, and add and complete tasks - everything except deleting.',
                          caveat: 'Creating, changing or answering an event emails its attendees or organizer, as a calendar client would. It cannot delete events, calendars, contacts, address books, tasks or task lists.',
                          pairs: pimPairsOf(grant => grant.action !== ACTION.DESTRUCTIVE)
                      },
                      {
                          value: 'full',
                          label: 'Full access',
                          hint: 'Every calendar, contacts and tasks tool, including deleting events, contacts and tasks.',
                          caveat: 'Creating, changing, answering or cancelling an event emails its attendees or organizer, as a calendar client would.',
                          pairs: pimPairsOf(() => true)
                      }
                  ]
              }
          }
        : {})
};

// What each level's grants mean in plain words, and how the consent prompt colours it: the
// narrowest level of a section is information, every wider one a warning. Computed once at load
// onto the level itself, so a level cannot be offered without wording.
for (const section of Object.values(MCP_SECTIONS)) {
    // Where the token form starts a section once its scope is ticked: the narrowest level, except
    // for a section that shares its scope with another (calendars and contacts on the mail scope),
    // which ticking the scope does not ask for
    section.formStartLevel = section.groups ? 'none' : section.levels[0].value;
    // Whether a client asking for the section's scope is asking for this section: only the first
    // section of a scope is, so a client asking for `mcp` asks for mail and not for calendars
    section.hintedByScope = Object.values(MCP_SECTIONS).find(entry => entry.scope === section.scope) === section;
    section.levels.forEach((level, index) => {
        level.actions = humanGrantList([...new Set(level.pairs.map(grant => grant.action))], ACTION_LABELS);
        level.groups = humanGrantList([...new Set(level.pairs.map(grant => grant.group))], GROUP_LABELS);
        level.variant = index ? 'warning' : 'info';
        // Whether the level can send email, which is what decides if the pages offer the send
        // restrictions (reply-only, send limit) beside it
        level.canSend = level.pairs.some(grant => grant.action === ACTION.SEND);
    });
}

/**
 * The section a tool belongs to, by the scopes that admit it and its group: the first section
 * whose scope admits it, where a section that names its groups (calendars and contacts) takes
 * those groups from the other sections on its scope. Null when no section's scope admits it
 * @param {Array<String>} surfaces - the MCP scopes whose tables admit the tool
 * @param {String} group - the tool's permission group
 * @returns {String|null} the MCP_SECTIONS key
 */
function mcpSectionKey(surfaces, group) {
    const entry = Object.entries(MCP_SECTIONS).find(
        ([, section]) => surfaces.includes(section.scope) && (section.groups ? section.groups.includes(group) : !PIM_GROUPS.includes(group))
    );
    return entry ? entry[0] : null;
}

/**
 * The level record a section offers under a name, or null for `none` and for a name it does not
 * have. Callers that need to tell those two apart check the name first; declining is not a level.
 */
function mcpLevel(section, value) {
    return section.levels.find(level => level.value === value) || null;
}

/**
 * What a choice of levels mints: the scopes of the sections that were not declined, management
 * first, and the union of their pair lists as a permissions record.
 *
 * The single spelling for the three pages that mint an MCP token, so the same choice means the
 * same credential on all of them. An unknown level throws rather than minting something narrower
 * or wider than asked - the routes validate the level names against MCP_SECTIONS before calling
 * this, so a throw here is a page posting a vocabulary this table does not have.
 *
 * @param {Object} choice - a level per section key (`manage`, `mail`, `calendar`); absent or 'none' declines it
 * @returns {{scopes: Array<String>, permissions: {grants: Array}}} empty scopes when everything was declined
 */
function mcpGrantsFor(choice) {
    const scopes = new Set();
    const grants = [];
    const seen = new Set();

    for (const [key, section] of Object.entries(MCP_SECTIONS)) {
        const value = choice && choice[key];
        if (!value || value === 'none') {
            continue;
        }
        const level = mcpLevel(section, value);
        if (!level) {
            throw new Error(`Unknown ${key} access level: ${value}`);
        }
        scopes.add(section.scope);
        for (const grant of level.pairs) {
            const pairKey = grantKey(grant);
            if (!seen.has(pairKey)) {
                seen.add(pairKey);
                grants.push({ action: grant.action, group: grant.group });
            }
        }
    }

    return { scopes: [...scopes], permissions: { grants } };
}

/**
 * The level names a section's form control may post: its levels plus `none`. The one spelling
 * of the vocabulary the consent route validates against.
 */
function mcpLevelNames(section) {
    return ['none'].concat(section.levels.map(level => level.value));
}

/**
 * View model for the permission controls on the token form.
 *
 * @returns {Object} { permissionActions, permissionGroups, permissionPresets }
 */
function formModel() {
    return {
        permissionActions: Object.values(ACTION).map(value => ({
            value,
            inputId: `permissionAction_${value}`,
            label: ACTION_LABELS[value] || value,
            description: ENUM_DESCRIPTIONS.tokenAction[value] || ''
        })),

        // Clustered rather than flat. Asserted against GRANTABLE_GROUPS in the tests, so a group
        // added without a cluster cannot silently vanish from the form.
        permissionGroupClusters: GROUP_CLUSTERS.map(cluster => ({
            label: cluster.label,
            groups: cluster.groups.map(value => ({
                value,
                inputId: `permissionGroup_${value}`,
                label: GROUP_LABELS[value] || value,
                description: ENUM_DESCRIPTIONS.tokenGroup[value] || ''
            }))
        })),

        // What each non-API scope needs before it can be used, derived from the tables that enforce
        // it rather than restated in the page script. A hand-copied mirror would let the form keep
        // showing an old warning after the grant list changed, which is exactly the drift
        // lib/auth-token.js exists to prevent.
        //
        // `mode` is the surface's quantifier (see PER_REQUEST_SURFACES): 'all' surfaces are checked
        // once at login and need every listed grant, 'any' surfaces are checked per request and
        // work as long as a single grant pair remains allowed - the page script warns accordingly,
        // which is why the exact (action, group) pairs ride along in `grantList`.
        permissionSurfaces: Object.entries(SURFACE_LABELS).map(([scope, label]) => ({
            scope,
            label,
            mode: PER_REQUEST_SURFACES.has(scope) ? 'any' : 'all',
            actionList: [...new Set(SURFACE_GRANTS[scope].map(grant => grant.action))].join(','),
            groupList: [...new Set(SURFACE_GRANTS[scope].map(grant => grant.group))].join(','),
            grantList: SURFACE_GRANTS[scope].map(grantKey).join(',')
        })),

        // data-actions/data-groups are read by the preset buttons in views/tokens/new.hbs
        permissionPresets: PRESETS.map(preset => ({
            label: preset.label,
            title: preset.title,
            actionList: preset.actions.join(','),
            groupList: preset.groups.join(',')
        }))
    };
}

// Phrases the two axes as something a person reads rather than as two labelled fields. An absent
// actions axis is not a restriction, so it is left out of the sentence entirely - saying "every
// action" would imply a grant the record does not make. (An absent groups axis IS one, and arrives
// here already labelled by what it leaves out.)
//
// An axis that names everything is collapsed rather than enumerated. Spelling out all thirteen
// sections produced a line long enough to push the table sideways, and it read as a detailed
// restriction when it is the opposite: the interesting fact about such a token is what it still
// cannot reach.
function sentenceFor(actions, groups, coversAllActions, coversAllGroups) {
    // An empty allowlist allows nothing, so the token authenticates and then refuses everything.
    // "Can none only" said the record; this says what it means.
    if (actions === 'none' || groups === 'none') {
        return 'Allows nothing - this token cannot make any request';
    }
    const verb = coversAllActions ? 'Full access' : actions && `Can ${actions.toLowerCase()}`;
    const where = coversAllGroups ? 'every section' : groups;

    if (verb && where) {
        return coversAllActions && coversAllGroups ? 'Full access, except creating tokens and reading credentials' : `${verb} in ${where}`;
    }
    if (verb) {
        return coversAllActions ? 'Full access' : `${verb} only`;
    }
    if (where) {
        return coversAllGroups ? 'Every section' : `Limited to ${where}`;
    }
    return 'Restricted';
}

// An axis as labels: null for an absent axis (not a restriction), 'none' for an empty allowlist
// (which allows nothing, the opposite of absent), otherwise the labels in the record's order
const labelAxis = (values, labels) => {
    if (!Array.isArray(values)) {
        return null;
    }
    if (!values.length) {
        return 'none';
    }
    return mapLabels(values, labels).join(', ');
};

const coversAll = (values, whole) => Array.isArray(values) && values.length === whole.length && whole.every(entry => values.includes(entry));

// Every choice of levels the MCP pages can mint, as a set of `action:group` keys, so a stored
// pair list can be recognised as one of them. Built once at load from the table the pages mint
// from, so a level whose pairs change is recognised by its new pairs.
const MCP_LEVEL_COMBINATIONS = (() => {
    const optionsOf = key => ['none'].concat(MCP_SECTIONS[key].levels.map(level => level.value));
    const combinations = [];
    for (const manage of optionsOf('manage')) {
        for (const mail of optionsOf('mail')) {
            if (manage === 'none' && mail === 'none') {
                continue;
            }
            const choice = { manage, mail };
            const keys = new Set(mcpGrantsFor(choice).permissions.grants.map(grantKey));
            const named = Object.entries(choice)
                .filter(([, value]) => value !== 'none')
                .map(([key, value]) => ({ section: MCP_SECTIONS[key].label, level: mcpLevel(MCP_SECTIONS[key], value).label }));
            combinations.push({ keys, named });
        }
    }
    return combinations;
})();

/**
 * The MCP levels a pair list was minted from, when it is exactly one of the combinations the MCP
 * pages offer; null otherwise (a custom record, or one the levels have since moved away from).
 *
 * @param {Array<{action: String, group: String}>} grants
 * @returns {Array<{section: String, level: String}>|null}
 */
function mcpLevelsOf(grants) {
    const keys = new Set(grants.map(grantKey));
    const match = MCP_LEVEL_COMBINATIONS.find(entry => entry.keys.size === keys.size && [...keys].every(key => entry.keys.has(key)));
    return match ? match.named : null;
}

/**
 * One-line description of what a stored `permissions` record allows, for the token list.
 *
 * @param {*} permissions - the record's `permissions` field
 * @returns {Object|null} { actions, groups, sentence, unreadable } or null when the token is not narrowed
 */
function summarize(permissions) {
    // Asked of the module that enforces it rather than re-derived here. `{}`, an unknown axis and a
    // slug outside the vocabulary are all refusals, so a view that only looked for a non-object
    // would render them as working narrow credentials - which is the opposite of the truth, since
    // every request such a token makes is denied.
    const verdict = tokenPermissions.inspect({ permissions });

    if (!verdict.narrowed) {
        return null;
    }

    if (verdict.malformed) {
        return { actions: null, groups: null, unreadable: true };
    }

    if (!Array.isArray(permissions.grants)) {
        // The two-axis form, read out as written rather than through effectiveGrants(): an absent
        // actions axis is not a restriction and stays out of the sentence, and an absent groups
        // axis is what the enforcement makes of it, named by what it leaves out
        const actions = labelAxis(permissions.actions, ACTION_LABELS);
        const groups = labelAxis(permissions.groups, GROUP_LABELS) ?? IMPLICIT_GROUPS_LABEL;

        return {
            actions,
            groups,
            // One line a person can read, rather than two labelled fragments. "Can: Read / In:
            // Messages" is the record read out loud; this is what the record means.
            sentence: sentenceFor(actions, groups, coversAll(permissions.actions, Object.values(ACTION)), coversAll(permissions.groups, GRANTABLE_GROUPS)),
            unreadable: false
        };
    }

    // The pair-list form, through the reader the enforcement shares. A list that happens to be a
    // full cross product is the two-axis record in another spelling and gets that record's
    // sentence; anything else is described section by section, in declaration order rather than
    // list order so two records granting the same pairs read the same however they were written,
    // because "read on Messages, write on Templates" is the shape the form exists for and it has
    // no two-axis sentence.
    const grants = tokenPermissions.effectiveGrants(permissions);

    // A record minted from the MCP access levels (the consent prompt, the MCP config page's
    // generator, the token form) is named by the levels it was minted from. Spelled out pair by
    // pair, an Observe grant is a list of fourteen sections, which turned its row on the token
    // list into a column of single words.
    const levels = mcpLevelsOf(grants);
    if (levels) {
        return {
            actions: null,
            groups: null,
            mcpLevels: levels,
            sentence: levels.map(entry => `${entry.section}: ${entry.level}`).join('; '),
            unreadable: false
        };
    }

    const actionOrder = Object.values(ACTION);
    const actions = actionOrder.filter(action => grants.some(grant => grant.action === action));
    const groups = Object.values(GROUP).filter(group => grants.some(grant => grant.group === group));

    const summary = {
        actions: labelAxis(actions, ACTION_LABELS),
        groups: labelAxis(groups, GROUP_LABELS),
        unreadable: false
    };

    if (!grants.length || grants.length === actions.length * groups.length) {
        summary.sentence = sentenceFor(summary.actions, summary.groups, coversAll(actions, actionOrder), coversAll(groups, GRANTABLE_GROUPS));
        return summary;
    }

    summary.sentence = groups
        .map(group => {
            const granted = actions.filter(action => grants.some(grant => grant.action === action && grant.group === group));
            return `${mapLabels([group], GROUP_LABELS)[0]}: ${humanGrantList(granted, ACTION_LABELS)}`;
        })
        .join('; ');

    return summary;
}

module.exports = {
    formModel,
    summarize,
    ACTION_LABELS,
    GROUP_LABELS,
    MCP_SECTIONS,
    mcpSectionKey,
    mcpLevel,
    mcpLevelNames,
    mcpGrantsFor
};
