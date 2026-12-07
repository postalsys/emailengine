'use strict';

// Meeting invitations received by email, against a live Ethereal account: store an invitation in
// INBOX, read it back through GET /message/{message}/invitations, answer it through
// POST /message/{message}/rsvp, and check what went out. Ethereal routes every sent message back
// into the sending account's own INBOX, so the reply can be read there: it has to be an ordinary
// sent message (queued, messageSent webhook) carrying a text/calendar part with METHOD:REPLY and
// the account's PARTSTAT, threaded under the invitation.

require('../../lib/load-env').loadEnvFile();

const config = require('@zone-eu/wild-config');
const testConfig = require('./test-config');
const supertest = require('supertest');
const test = require('node:test');
const assert = require('node:assert').strict;
const webhooksServer = require('./webhooks-server');
const {
    createUsableTestAccount,
    waitForAccountConnected,
    waitForMessageSent,
    waitForListing,
    etherealAccountPayload,
    ACCESS_TOKEN: accessToken
} = require('./helpers');

const server = supertest.agent(`http://127.0.0.1:${config.api.port}`).auth(accessToken, { type: 'bearer' });

const accountId = 'invitation-rsvp-account';

function invitationIcs(uid, attendee) {
    return [
        'BEGIN:VCALENDAR',
        'PRODID:-//Test//EN',
        'VERSION:2.0',
        'METHOD:REQUEST',
        'BEGIN:VEVENT',
        `UID:${uid}`,
        'SEQUENCE:0',
        'DTSTAMP:20261201T100000Z',
        'DTSTART:20270112T090000Z',
        'DTEND:20270112T100000Z',
        'SUMMARY:Integration planning',
        'DESCRIPTION:Private agenda',
        'ORGANIZER;CN=Organizer:mailto:organizer@example.com',
        `ATTENDEE;CN=Invitee;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:${attendee}`,
        'ATTENDEE;CN=Other;PARTSTAT=ACCEPTED:mailto:other@example.com',
        'END:VEVENT',
        'END:VCALENDAR'
    ].join('\r\n');
}

test('Meeting invitations - read and answer by email', async t => {
    let testAccount;
    const stamp = Date.now();
    const uid = `rsvp-${stamp}@example.com`;
    const invitationMessageId = `<invitation-${stamp}@example.com>`;
    let invitationId;
    let queueId;
    let replyMessageId;

    t.before(async () => {
        testAccount = await createUsableTestAccount();
        await webhooksServer.init();
    });

    t.after(async () => {
        await webhooksServer.quit();
    });

    await t.test('Register the Ethereal account', { timeout: 30000 }, async () => {
        await server
            .post('/v1/account')
            .send(Object.assign({ account: accountId, name: 'Invitee' }, etherealAccountPayload(testAccount)))
            .expect(200);
        await waitForAccountConnected(server, accountId, testConfig.CONNECTION_TIMEOUT);
    });

    await t.test('Store an invitation in INBOX', { timeout: 30000 }, async () => {
        const response = await server
            .post(`/v1/account/${accountId}/message`)
            .send({
                path: 'INBOX',
                from: { name: 'Organizer', address: 'organizer@example.com' },
                to: [{ name: 'Invitee', address: testAccount.user }],
                subject: 'Invitation: Integration planning',
                text: 'You are invited',
                messageId: invitationMessageId,
                attachments: [
                    {
                        filename: 'invite.ics',
                        contentType: 'text/calendar',
                        encoding: 'base64',
                        content: Buffer.from(invitationIcs(uid, testAccount.user)).toString('base64')
                    }
                ]
            })
            .expect(200);
        invitationId = response.body.id;
        assert.ok(invitationId);
    });

    await t.test('The invitation reads back with the account as an attendee', { timeout: 30000 }, async () => {
        const response = await server.get(`/v1/account/${accountId}/message/${invitationId}/invitations`).expect(200);
        const [invitation] = response.body.invitations;

        assert.equal(response.body.invitations.length, 1);
        assert.equal(invitation.method, 'REQUEST');
        assert.equal(invitation.attendee.address, testAccount.user.toLowerCase());
        assert.equal(invitation.events[0].uid, uid);
        assert.equal(invitation.events[0].title, 'Integration planning');
        assert.deepEqual(invitation.events[0].organizer, { name: 'Organizer', address: 'organizer@example.com' });
        assert.equal(invitation.events[0].start.dateTime, '2027-01-12T09:00:00.000Z');
    });

    await t.test('A message without calendar parts has no invitations', { timeout: 30000 }, async () => {
        const plain = await server
            .post(`/v1/account/${accountId}/message`)
            .send({ path: 'INBOX', from: { address: 'someone@example.com' }, to: [{ address: testAccount.user }], subject: 'Plain', text: 'Nothing here' })
            .expect(200);
        const response = await server.get(`/v1/account/${accountId}/message/${plain.body.id}/invitations`).expect(200);
        assert.deepEqual(response.body.invitations, []);

        const rsvp = await server.post(`/v1/account/${accountId}/message/${plain.body.id}/rsvp`).send({ status: 'accepted' }).expect(404);
        assert.equal(rsvp.body.code, 'InvitationNotFound');
    });

    await t.test('An unknown answer is refused', { timeout: 30000 }, async () => {
        await server.post(`/v1/account/${accountId}/message/${invitationId}/rsvp`).send({ status: 'maybe' }).expect(400);
    });

    await t.test('Accept the invitation', { timeout: 30000 }, async () => {
        const response = await server
            .post(`/v1/account/${accountId}/message/${invitationId}/rsvp`)
            .send({ status: 'accepted', comment: 'See you there' })
            .expect(200);

        assert.equal(response.body.uid, uid);
        assert.equal(response.body.status, 'accepted');
        assert.equal(response.body.organizer, 'organizer@example.com');
        assert.equal(response.body.calendarUpdated, false);
        assert.ok(response.body.queueId);
        queueId = response.body.queueId;
        replyMessageId = response.body.messageId;
    });

    await t.test('The reply is sent like any other message', { timeout: 60000 }, async () => {
        const webhook = await waitForMessageSent(accountId, queueId, testConfig.WEBHOOK_TIMEOUT, 'messageSent webhook timeout');
        assert.deepEqual(webhook.data.envelope.to, ['organizer@example.com']);
    });

    await t.test('The reply carries an iCalendar REPLY threaded under the invitation', { timeout: 180000 }, async () => {
        const reply = await waitForListing(
            server,
            accountId,
            'INBOX',
            messages => messages.find(msg => msg.messageId === replyMessageId) || false,
            120000,
            'the reply did not arrive in INBOX'
        );

        assert.equal(reply.subject, 'Accepted: Integration planning');

        const source = await server.get(`/v1/account/${accountId}/message/${reply.id}/source`).expect(200);
        const raw = source.text.replace(/[=]\r?\n/g, '');

        assert.ok(raw.includes(`In-Reply-To: ${invitationMessageId}`), 'threaded under the invitation');
        assert.match(raw, /text\/calendar; charset=utf-8; method=REPLY/i);

        const invitations = await server.get(`/v1/account/${accountId}/message/${reply.id}/invitations`).expect(200);
        const [answer] = invitations.body.invitations;
        assert.equal(answer.method, 'REPLY');
        assert.equal(answer.events[0].uid, uid);
        assert.equal(answer.events[0].attendees.length, 1, 'only the account answers');
        assert.equal(answer.events[0].attendees[0].address, testAccount.user.toLowerCase());
        assert.equal(answer.events[0].attendees[0].status, 'accepted');
        assert.equal(answer.events[0].description, null, "the organizer's own description is not echoed back");
    });

    await t.test('A reply is not itself answerable', { timeout: 30000 }, async () => {
        const reply = await waitForListing(
            server,
            accountId,
            'INBOX',
            messages => messages.find(msg => msg.messageId === replyMessageId) || false,
            30000,
            'reply lookup timeout'
        );
        const response = await server.post(`/v1/account/${accountId}/message/${reply.id}/rsvp`).send({ status: 'declined' }).expect(400);
        assert.equal(response.body.code, 'NotAnInvitation');
    });
});
