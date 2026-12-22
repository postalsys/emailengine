'use strict';

// Unit tests for lib/autodetect-imap-settings.js, which discovers a domain's
// IMAP/SMTP settings. The module's only network-free, deterministic surface is
// split across three pure helpers (XML escaping, app-password matching, and
// Mozilla-autoconfig XML parsing) plus the MX-driven resolver, which picks a
// hard-coded provider config from the primary MX exchange.
//
// The pure helpers are exercised directly. The resolver is exercised through the
// public autodetectImapSettings() with dns.promises mocked, staying on the MX
// branch (and the Gmail -> SRV branch) so no real DNS or HTTP is performed - the
// network halves of the HTTP-based fallback resolvers (autoconfig/well-known/
// mozilla) are intentionally out of scope here, while their response processing is
// covered via processAutoconfigFile/processAutodiscoverResponse.
//
// Exchange autodiscovery is the exception: its request sequence is what the whole
// feature turns on, so runAutodiscovery() is driven with an injected fetch that
// records what would have gone on the wire.

const test = require('node:test');
const { mock } = require('node:test');
const assert = require('node:assert').strict;

const dns = require('dns').promises;
const http = require('http');
const { fetch: fetchCmd } = require('undici');

const {
    autodetectImapSettings,
    processAutoconfigFile,
    processAutodiscoverResponse,
    processAutodiscoverSoapResponse,
    buildAutodiscoverRequest,
    buildAutodiscoverSoapRequest,
    runAutodiscovery,
    resolver,
    resolveUsingSRV,
    timedFunction,
    MAX_AUTODISCOVERY_BODY,
    MAX_AUTODISCOVER_REDIRECTS,
    autodiscoverRedirectOrigin,
    poxRedirectUrl,
    resolveUsingAutodiscovery,
    hasResolvedHost,
    getAppPassword,
    escapeXml
} = require('../lib/autodetect-imap-settings');
const { redis } = require('../lib/db');
const registerRedisTeardown = require('./helpers/redis-teardown');
const { textResponse, autoconfigDoc } = require('./helpers/autodetect-stand-ins');

registerRedisTeardown(redis);

const { getAppPasswords } = require('../lib/app-password-providers');

// Minimal gettext stub - only the Microsoft app-password entry calls gt.gettext().
const gt = { gettext: s => s };

test('escapeXml', async t => {
    await t.test('escapes the five XML metacharacters', () => {
        assert.strictEqual(escapeXml(`<>&'"`), '&lt;&gt;&amp;&apos;&quot;');
    });

    await t.test('leaves ordinary characters untouched', () => {
        assert.strictEqual(escapeXml('user.name+tag@example.com'), 'user.name+tag@example.com');
    });

    await t.test('neutralizes an attempted XML injection in an email address', () => {
        const escaped = escapeXml('a@b.com</EMailAddress><injected>x');
        assert.doesNotMatch(escaped, /</);
        assert.doesNotMatch(escaped, />/);
        assert.match(escaped, /&lt;injected&gt;/);
    });

    await t.test('escapes each character independently (ampersand is not special-cased)', () => {
        assert.strictEqual(escapeXml('&lt;'), '&amp;lt;');
    });
});

test('getAppPassword', async t => {
    await t.test('matches by recipient domain (AOL)', () => {
        const result = getAppPassword('user@aol.com', 'whatever.example.com', gt);
        assert.strictEqual(result.provider, 'AOL');
        assert.strictEqual(result.required, true);
    });

    await t.test('matches the domain case-insensitively', () => {
        assert.strictEqual(getAppPassword('User@AOL.COM', null, gt).provider, 'AOL');
    });

    await t.test('matches the canonical provider domains without an exchange lookup', () => {
        // The hosted form's failAction re-render resolves the hint with exchange=false (no MX
        // lookup, no probe budget), so the big providers must match by domain alone.
        for (const [email, provider] of [
            ['user@gmail.com', 'Gmail'],
            ['user@googlemail.com', 'Gmail'],
            ['user@icloud.com', 'iCloud'],
            ['user@me.com', 'iCloud'],
            ['user@mac.com', 'iCloud'],
            ['user@outlook.com', 'Microsoft'],
            ['user@hotmail.com', 'Microsoft'],
            ['user@live.com', 'Microsoft'],
            ['user@t-online.de', 'T-Online']
        ]) {
            assert.strictEqual(getAppPassword(email, false, gt).provider, provider, `${email} should match ${provider} by domain`);
        }
    });

    await t.test('matches by MX exchange when the domain does not match (iCloud)', () => {
        const result = getAppPassword('user@customdomain.com', 'mx01.mail.icloud.com', gt);
        assert.strictEqual(result.provider, 'iCloud');
    });

    await t.test('matches Yahoo by its yahoodns.net exchange for a custom domain', () => {
        const result = getAppPassword('user@customdomain.com', 'mta5.am0.yahoodns.net', gt);
        assert.strictEqual(result.provider, 'Yahoo');
    });

    await t.test('matches Gmail by its l.google.com exchange', () => {
        assert.strictEqual(getAppPassword('user@customdomain.com', 'gmail-smtp-in.l.google.com', gt).provider, 'Gmail');
    });

    await t.test('matches Gmail by the single smtp.google.com exchange Google Workspace uses', () => {
        assert.strictEqual(getAppPassword('user@customdomain.com', 'smtp.google.com', gt).provider, 'Gmail');
        assert.strictEqual(getAppPassword('user@customdomain.com', 'smtp.google.com.example.net', gt), false);
    });

    await t.test('returns the Microsoft warning for outlook.com exchanges', () => {
        const result = getAppPassword('user@customdomain.com', 'customdomain.mail.protection.outlook.com', gt);
        assert.strictEqual(result.provider, 'Microsoft');
        assert.match(result.warning, /no longer accepts passwords.*IMAP connections/i);
    });

    await t.test('matches T-Online by exchange', () => {
        assert.strictEqual(getAppPassword('user@customdomain.com', 'mx00.t-online.de', gt).provider, 'T-Online');
    });

    await t.test('tells the providers behind Yahoo exchanges apart', () => {
        // They share the yahoodns.net suffix, but each has its own instructions
        for (const [exchange, provider] of [
            ['mx-aol.mail.gm0.yahoodns.net', 'AOL'],
            ['mx-att.mail.am0.yahoodns.net', 'AT&T'],
            ['mx-rogers.mail.am0.yahoodns.net', 'Rogers'],
            ['mta5.am0.yahoodns.net', 'Yahoo'],
            ['mx-apac.mail.gm0.yahoodns.net', 'Yahoo'],
            ['europe.mta.mail.yahoo.com', 'Yahoo']
        ]) {
            assert.strictEqual(getAppPassword('user@customdomain.com', exchange, gt).provider, provider, exchange);
        }
        // A domain match wins over the exchange of an earlier entry
        assert.strictEqual(getAppPassword('user@sky.com', 'mx-eu.mail.am0.yahoodns.net', gt).provider, 'Sky');
        // Takes the regular password
        assert.strictEqual(getAppPassword('user@yahoo.co.jp', 'mx1.mail.yahoo.co.jp', gt), false);
    });

    await t.test('tells a required password from one only some accounts need', () => {
        assert.strictEqual(getAppPassword('user@fastmail.com', false, gt).required, true);
        assert.strictEqual(getAppPassword('user@web.de', false, gt).required, false);
        assert.strictEqual(getAppPassword('user@customdomain.com', 'mx1.zone.eu', gt).required, false);
    });

    await t.test('names the credential where the provider has its own term', () => {
        assert.strictEqual(getAppPassword('user@att.net', false, gt).credential, 'Secure mail key');
        assert.strictEqual(getAppPassword('user@gmail.com', false, gt).credential, undefined);
    });

    await t.test('warns where no new password would work', () => {
        assert.match(getAppPassword('user@rogers.com', false, gt).warning, /^Rogers no longer provides new app passwords/);
        assert.match(getAppPassword('user@customdomain.com', 'mail.protonmail.ch', gt).warning, /Proton Mail Bridge/);
    });

    await t.test('the provider table is well formed', () => {
        const seen = new Set();
        for (const { trigger, value } of getAppPasswords(gt)) {
            assert.ok(trigger.domains || trigger.exchange, `${value.provider} has a trigger`);
            assert.strictEqual(typeof value.required, 'boolean', value.provider);
            assert.strictEqual(new URL(value.instructions).protocol, 'https:', value.provider);
            for (const domain of trigger.domains || []) {
                assert.strictEqual(domain, domain.toLowerCase());
                assert.ok(!seen.has(domain), `${domain} is listed once`);
                seen.add(domain);
            }
        }
    });

    await t.test('returns false when nothing matches', () => {
        assert.strictEqual(getAppPassword('user@example.com', 'mx.example.com', gt), false);
    });

    await t.test('returns false when there is no exchange and no domain match', () => {
        assert.strictEqual(getAppPassword('user@example.com', null, gt), false);
    });
});

test('processAutoconfigFile', async t => {
    const xml = (incoming, outgoing) => `<?xml version="1.0" encoding="UTF-8"?>
<clientConfig version="1.1">
  <emailProvider id="example.com">
    ${incoming}
    ${outgoing}
  </emailProvider>
</clientConfig>`;

    await t.test('parses IMAP and SMTP servers with placeholder substitution', async () => {
        const text = xml(
            `<incomingServer type="imap">
        <hostname>imap.example.com</hostname>
        <port>993</port>
        <socketType>SSL</socketType>
        <username>%EMAILADDRESS%</username>
      </incomingServer>`,
            `<outgoingServer type="smtp">
        <hostname>smtp.example.com</hostname>
        <port>587</port>
        <socketType>STARTTLS</socketType>
        <username>%EMAILLOCALPART%</username>
      </outgoingServer>`
        );

        const res = await processAutoconfigFile('john.doe@example.com', null, text, 'autoconfig');

        assert.deepStrictEqual(res.imap, {
            host: 'imap.example.com',
            port: 993,
            secure: true,
            auth: { user: 'john.doe@example.com' }
        });
        assert.deepStrictEqual(res.smtp, {
            host: 'smtp.example.com',
            port: 587,
            // Only "SSL" maps to secure:true; STARTTLS is secure:false.
            secure: false,
            auth: { user: 'john.doe' }
        });
        assert.strictEqual(res._source, 'autoconfig');
    });

    await t.test('substitutes %EMAILDOMAIN% in hostname and username', async () => {
        const text = xml(
            `<incomingServer type="imap">
        <hostname>%EMAILDOMAIN%</hostname>
        <port>143</port>
        <socketType>plain</socketType>
        <username>%EMAILDOMAIN%</username>
      </incomingServer>`,
            ''
        );
        const res = await processAutoconfigFile('john@sub.example.com', null, text, 'mozilla');
        assert.strictEqual(res.imap.host, 'sub.example.com');
        assert.strictEqual(res.imap.secure, false);
        assert.strictEqual(res.imap.auth.user, 'sub.example.com');
    });

    await t.test('returns false for imap/smtp when no matching servers are present', async () => {
        const res = await processAutoconfigFile('john@example.com', null, xml('', ''), 'autoconfig');
        assert.strictEqual(res.imap, false);
        assert.strictEqual(res.smtp, false);
    });

    await t.test('skips a POP3 incoming server and selects the IMAP one', async () => {
        const text = xml(
            `<incomingServer type="pop3">
        <hostname>pop.example.com</hostname>
        <port>995</port>
        <socketType>SSL</socketType>
      </incomingServer>
      <incomingServer type="imap">
        <hostname>imap.example.com</hostname>
        <port>993</port>
        <socketType>SSL</socketType>
      </incomingServer>`,
            ''
        );
        const res = await processAutoconfigFile('john@example.com', null, text, 'autoconfig');
        assert.strictEqual(res.imap.host, 'imap.example.com');
        // No <username> element -> no auth block is added.
        assert.strictEqual(res.imap.auth, undefined);
    });

    await t.test('a server element with an empty hostname is not a server', async () => {
        // The entry used to be built anyway, with `host: undefined` - truthy, naming nothing, and
        // read as an answer by the resolver race and by GET /v1/autoconfig alike.
        const text = xml(
            `<incomingServer type="imap">
        <hostname></hostname>
        <port>993</port>
        <socketType>SSL</socketType>
      </incomingServer>`,
            `<outgoingServer type="smtp">
        <hostname>smtp.example.com</hostname>
        <port>587</port>
        <socketType>STARTTLS</socketType>
      </outgoingServer>`
        );

        const res = await processAutoconfigFile('john@example.com', null, text, 'autoconfig');

        assert.strictEqual(res.imap, false);
        assert.strictEqual(res.smtp.host, 'smtp.example.com', 'the half that does name a server stands');
        assert.strictEqual(hasResolvedHost(res), true);
    });

    await t.test('a hostless server element does not shadow a later one that names a host', async () => {
        // The selection took the first element of the matching type and only then checked for a
        // hostname, so a leading empty one hid a usable sibling and the lookup resolved nothing.
        const text = xml(
            `<incomingServer type="imap">
        <hostname></hostname>
        <port>143</port>
        <socketType>plain</socketType>
      </incomingServer>
      <incomingServer type="imap">
        <hostname>imap.example.com</hostname>
        <port>993</port>
        <socketType>SSL</socketType>
      </incomingServer>`,
            `<outgoingServer type="smtp">
        <hostname></hostname>
        <port>25</port>
        <socketType>plain</socketType>
      </outgoingServer>
      <outgoingServer type="smtp">
        <hostname>smtp.example.com</hostname>
        <port>587</port>
        <socketType>STARTTLS</socketType>
      </outgoingServer>`
        );

        const res = await processAutoconfigFile('john@example.com', null, text, 'autoconfig');

        assert.strictEqual(res.imap.host, 'imap.example.com');
        assert.strictEqual(res.imap.port, 993);
        assert.strictEqual(res.smtp.host, 'smtp.example.com');
        assert.strictEqual(hasResolvedHost(res), true);
    });

    await t.test('rejects a malformed document (HTML error page)', async () => {
        await assert.rejects(processAutoconfigFile('john@example.com', null, '<html><body><p>Not found<br></body></html>', 'autoconfig'));
    });

    await t.test('decodes XML entities in element values', async () => {
        const text = xml(
            `<incomingServer type="imap">
        <hostname>imap.example.com</hostname>
        <port>993</port>
        <socketType>SSL</socketType>
        <username>john&amp;doe@example.com</username>
      </incomingServer>`,
            ''
        );
        const res = await processAutoconfigFile('john&doe@example.com', null, text, 'autoconfig');
        assert.strictEqual(res.imap.auth.user, 'john&doe@example.com');
    });
});

// The POX autodiscovery envelope, shared by the response-parsing tests and the request-sequence
// ones, so the two differ only in the <Protocol> children that matter to each.
const pox = accounts => `<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006">
  <Response xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a">
    ${accounts}
  </Response>
</Autodiscover>`;

test('processAutodiscoverResponse', async t => {
    const emailAccount = `<Account>
      <AccountType>email</AccountType>
      <Action>settings</Action>
      <Protocol>
        <Type>IMAP</Type>
        <Server>imap.example.com</Server>
        <Port>993</Port>
        <LoginName>john@example.com</LoginName>
        <SSL>on</SSL>
      </Protocol>
      <Protocol>
        <Type>SMTP</Type>
        <Server>smtp.example.com</Server>
        <Port>587</Port>
        <LoginName>john@example.com</LoginName>
        <SSL>off</SSL>
      </Protocol>
    </Account>`;

    await t.test('parses IMAP and SMTP protocol entries of an email account', async () => {
        const res = await processAutodiscoverResponse(pox(emailAccount), 'autodiscover');
        assert.deepStrictEqual(res, {
            imap: { host: 'imap.example.com', port: 993, secure: true, auth: { user: 'john@example.com' } },
            smtp: { host: 'smtp.example.com', port: 587, secure: false, auth: { user: 'john@example.com' } },
            _source: 'autodiscover'
        });
    });

    await t.test('defaults the source label', async () => {
        const res = await processAutodiscoverResponse(pox(emailAccount));
        assert.strictEqual(res._source, 'autodiscover');
    });

    await t.test('ignores accounts that are not of type email', async () => {
        const res = await processAutodiscoverResponse(pox(emailAccount.replace(/email/, 'notes')), 'autodiscover');
        assert.strictEqual(res.imap, false);
        assert.strictEqual(res.smtp, false);
    });

    await t.test('returns false entries for an empty response body', async () => {
        const res = await processAutodiscoverResponse('', 'autodiscover');
        assert.strictEqual(res.imap, false);
        assert.strictEqual(res.smtp, false);
    });

    await t.test('rejects a malformed document', () => {
        assert.throws(() => processAutodiscoverResponse('<Autodiscover><Response>', 'autodiscover'));
    });

    await t.test('a hostless block of the same type does not discard the one that names a host', () => {
        // Exchange emits several <Protocol> blocks per type (internal and external variants, and
        // Type-only blocks). The parser overwrote on every match, so a hostless sibling further
        // down demoted a perfectly good entry to false and the whole answer was dropped.
        const res = processAutodiscoverResponse(
            pox(`<Account>
              <AccountType>email</AccountType>
              <Protocol>
                <Type>IMAP</Type>
                <Server>imap.example.com</Server>
                <Port>993</Port>
                <SSL>on</SSL>
              </Protocol>
              <Protocol><Type>IMAP</Type></Protocol>
              <Protocol>
                <Type>SMTP</Type>
                <Server>smtp.example.com</Server>
                <Port>587</Port>
                <SSL>off</SSL>
              </Protocol>
              <Protocol><Type>SMTP</Type><Port>25</Port></Protocol>
            </Account>`),
            'autodiscover'
        );

        assert.strictEqual(res.imap.host, 'imap.example.com');
        assert.strictEqual(res.smtp.host, 'smtp.example.com');
        assert.strictEqual(hasResolvedHost(res), true);
    });

    await t.test('reads the TLS mode from <Encryption> when there is no <SSL> (IONOS)', () => {
        // IONOS answers with <Encryption> only. Reading <SSL> alone left `secure` unset, and the
        // hosted form defaulted it to false, so IMAP on 993 was attempted without TLS.
        const res = processAutodiscoverResponse(
            pox(`<Account>
              <AccountType>email</AccountType>
              <Protocol><Type>IMAP</Type><Server>imap.ionos.fr</Server><Port>993</Port><Encryption>SSL</Encryption></Protocol>
              <Protocol><Type>SMTP</Type><Server>smtp.ionos.fr</Server><Port>587</Port><Encryption>Auto</Encryption></Protocol>
            </Account>`),
            'autodiscover'
        );
        assert.deepStrictEqual(res.imap, { host: 'imap.ionos.fr', port: 993, secure: true });
        assert.deepStrictEqual(res.smtp, { host: 'smtp.ionos.fr', port: 587, secure: false });
    });

    await t.test('maps every <Encryption> value, and it overrides <SSL>', () => {
        const parse = (encryption, port, ssl) =>
            processAutodiscoverResponse(
                pox(`<Account>
                  <AccountType>email</AccountType>
                  <Protocol><Type>IMAP</Type><Server>imap.example.com</Server><Port>${port}</Port>${ssl ? `<SSL>${ssl}</SSL>` : ''}<Encryption>${encryption}</Encryption></Protocol>
                </Account>`)
            ).imap.secure;

        assert.strictEqual(parse('SSL', 993), true);
        assert.strictEqual(parse('ssl', 993), true, 'case-insensitive');
        assert.strictEqual(parse('TLS', 143), false, 'TLS is STARTTLS');
        assert.strictEqual(parse('None', 143), false);
        assert.strictEqual(parse('Auto', 993), true, 'Auto on an implicit TLS port');
        assert.strictEqual(parse('Auto', 143), false, 'Auto on a cleartext port');
        assert.strictEqual(parse('SSL', 993, 'off'), true, '<Encryption> wins over <SSL>');
        assert.strictEqual(parse('TLS', 143, 'on'), false, '<Encryption> wins over <SSL>');
        assert.strictEqual(parse('Bogus', 993, 'on'), true, 'an unknown value falls back to <SSL>');
        assert.strictEqual(parse('Bogus', 993), undefined, 'nothing to go by leaves it unset');
    });

    await t.test('a protocol block with no Server names nothing, so it is not an entry', () => {
        // The parser used to build the entry out of whatever elements were present, which made
        // this one an object that was truthy and named no server at all.
        const res = processAutodiscoverResponse(
            pox(`<Account>
              <AccountType>email</AccountType>
              <Protocol><Type>IMAP</Type><Port>993</Port><SSL>on</SSL></Protocol>
            </Account>`),
            'autodiscover'
        );
        assert.strictEqual(res.imap, false);
        assert.strictEqual(hasResolvedHost(res), false, 'and it is not an answer');
    });
});

test('hasResolvedHost', async t => {
    // The predicate every resolver result is judged by. A truthy `imap`/`smtp` entry is not the
    // same thing as a resolved server: an autoconfig file with an empty <hostname> and an
    // autodiscover <Protocol> without a <Server> both build one that names nothing, and treating
    // that as an answer both won the resolver race against the branch that had the real settings
    // and rendered the hosted setup form with empty server fields.
    await t.test('accepts a result that names an IMAP host', () => {
        assert.strictEqual(hasResolvedHost({ imap: { host: 'imap.example.com' }, smtp: false }), true);
    });

    await t.test('accepts a result that names only an SMTP host', () => {
        assert.strictEqual(hasResolvedHost({ imap: false, smtp: { host: 'smtp.example.com' } }), true);
    });

    await t.test('rejects entries that carry everything but a host', () => {
        assert.strictEqual(hasResolvedHost({ imap: { port: 993, secure: true }, smtp: {} }), false);
    });

    await t.test('rejects an undefined host', () => {
        // What processAutoconfigFile() builds from an empty <hostname> element
        assert.strictEqual(hasResolvedHost({ imap: { host: undefined, port: 993, secure: true }, smtp: false }), false);
    });

    await t.test('rejects a result with no entries at all', () => {
        assert.strictEqual(hasResolvedHost({ imap: false, smtp: false }), false);
        assert.strictEqual(hasResolvedHost(false), false);
        assert.strictEqual(hasResolvedHost(undefined), false);
    });
});

test('autodetectImapSettings (MX resolver, mocked DNS)', async t => {
    t.afterEach(() => mock.restoreAll());

    const mockMx = exchange => mock.method(dns, 'resolveMx', async () => [{ priority: 10, exchange }]);

    // Each entry: the primary MX exchange and the static config the resolver returns.
    const staticProviders = [
        {
            name: 'Microsoft 365',
            exchange: 'contoso.mail.protection.outlook.com',
            imap: { host: 'outlook.office365.com', port: 993, secure: true },
            smtp: { host: 'smtp.office365.com', port: 587, secure: false },
            appPassword: 'Microsoft'
        },
        {
            name: 'Zoho EU',
            exchange: 'mx.zoho.eu',
            imap: { host: 'imappro.zoho.eu', port: 993, secure: true },
            smtp: { host: 'smtppro.zoho.eu', port: 465, secure: true },
            appPassword: 'Zoho'
        },
        {
            name: 'Zoho international',
            exchange: 'mx2.zoho.com',
            imap: { host: 'imappro.zoho.com', port: 993, secure: true },
            smtp: { host: 'smtppro.zoho.com', port: 465, secure: true },
            appPassword: 'Zoho'
        },
        {
            name: 'Zone.ee',
            exchange: 'mx1.zone.eu',
            imap: { host: 'mail.zone.ee', port: 993, secure: true },
            smtp: { host: 'smtp.zone.ee', port: 465, secure: true },
            appPassword: 'Zone'
        },
        {
            name: 'AWS WorkMail',
            exchange: 'inbound-smtp.eu-west-1.amazonaws.com',
            imap: { host: 'imap.mail.eu-west-1.awsapps.com', port: 993, secure: true },
            smtp: { host: 'smtp.mail.eu-west-1.awsapps.com', port: 465, secure: true }
        },
        {
            name: 'Lark Mail',
            exchange: 'mailfwd.larksuite.com',
            imap: { host: 'imap.larksuite.com', port: 993, secure: true },
            smtp: { host: 'smtp.larksuite.com', port: 465, secure: true },
            appPassword: 'Lark Mail'
        },
        {
            name: 'Naver',
            exchange: 'mx1.naver.com',
            imap: { host: 'imap.naver.com', port: 993, secure: true },
            smtp: { host: 'smtp.naver.com', port: 587, secure: false }
        },
        {
            name: 'QQ enterprise',
            exchange: 'mxbiz1.qq.com',
            imap: { host: 'imap.exmail.qq.com', port: 993, secure: true },
            smtp: { host: 'smtp.exmail.qq.com', port: 465, secure: true },
            appPassword: 'Tencent Exmail'
        },
        {
            name: 'Alibaba Mail',
            exchange: 'mx1.sg.aliyun.com',
            imap: { host: 'imap.sg.aliyun.com', port: 993, secure: true },
            smtp: { host: 'smtp.sg.aliyun.com', port: 465, secure: true },
            appPassword: 'Alibaba Mail'
        },
        {
            name: 'AT&T',
            exchange: 'mx-vip1.prodigy.net',
            imap: { host: 'imap.mail.att.net', port: 993, secure: true },
            smtp: { host: 'smtp.mail.att.net', port: 465, secure: true }
        },
        {
            name: 'Inbox.com',
            exchange: 'mx.dka.mailcore.net',
            imap: { host: 'imap.dka.mailcore.net', port: 993, secure: true },
            smtp: { host: 'smtp.dka.mailcore.net', port: 587, secure: false }
        },
        {
            name: 'Ekiri',
            exchange: 'ekiri.ee',
            imap: { host: 'turvaline.ekiri.ee', port: 993, secure: true },
            smtp: { host: 'turvaline.ekiri.ee', port: 465, secure: true }
        }
    ];

    for (const provider of staticProviders) {
        await t.test(`maps the ${provider.name} MX exchange to a fixed config`, async () => {
            mockMx(provider.exchange);
            const res = await autodetectImapSettings('user@customdomain.com', gt);

            assert.deepStrictEqual(res.imap, provider.imap);
            assert.deepStrictEqual(res.smtp, provider.smtp);
            assert.strictEqual(res._source, 'mx');

            if (provider.appPassword) {
                assert.strictEqual(res.appPassword.provider, provider.appPassword);
            } else {
                assert.strictEqual(res.appPassword, undefined);
            }
        });
    }

    await t.test('picks the lowest-priority MX record as the exchange', async () => {
        mock.method(dns, 'resolveMx', async () => [
            { priority: 50, exchange: 'backup.example.com' },
            { priority: 10, exchange: 'mx1.naver.com' }
        ]);
        const res = await autodetectImapSettings('user@customdomain.com', gt);
        assert.strictEqual(res.imap.host, 'imap.naver.com');
    });

    await t.test('resolves Gmail via SRV and attaches the Gmail app password', async () => {
        mockMx('gmail-smtp-in.l.google.com');
        mock.method(dns, 'resolveSrv', async name => {
            switch (name) {
                case '_imaps._tcp.gmail.com':
                    return [{ name: 'imap.gmail.com', port: 993, priority: 5, weight: 1 }];
                case '_submissions._tcp.gmail.com':
                    return [{ name: 'smtp.gmail.com', port: 465, priority: 5, weight: 1 }];
                default:
                    throw Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' });
            }
        });

        const res = await autodetectImapSettings('user@gmail.com', gt);
        assert.deepStrictEqual(res.imap, { host: 'imap.gmail.com', port: 993, secure: true });
        assert.deepStrictEqual(res.smtp, { host: 'smtp.gmail.com', port: 465, secure: true });
        assert.strictEqual(res._source, 'mx');
        assert.strictEqual(res.appPassword.provider, 'Gmail');
    });

    await t.test('falls back from _imaps to _imap and from _submissions to _submission', async () => {
        mockMx('alt.l.google.com');
        mock.method(dns, 'resolveSrv', async name => {
            switch (name) {
                case '_imap._tcp.gmail.com':
                    return [{ name: 'imap.legacy.gmail.com', port: 143, priority: 1, weight: 1 }];
                case '_submission._tcp.gmail.com':
                    // Some providers invalidly use _submission for an implicit-TLS port.
                    return [{ name: 'smtp.legacy.gmail.com', port: 465, priority: 1, weight: 1 }];
                default:
                    // _imaps and _submissions are absent.
                    throw Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' });
            }
        });

        const res = await autodetectImapSettings('user@gmail.com', gt);
        // _imap (non-implicit-TLS) -> secure:false
        assert.deepStrictEqual(res.imap, { host: 'imap.legacy.gmail.com', port: 143, secure: false });
        // _submission on port 465 -> treated as secure:true
        assert.deepStrictEqual(res.smtp, { host: 'smtp.legacy.gmail.com', port: 465, secure: true });
    });
});

// A SOAP GetUserSettings response shaped like the one hosted Exchange returns: namespace prefixes
// throughout, and the same connection repeated once per client access server.
const soapResponse = settings => `<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
  <s:Body>
    <GetUserSettingsResponseMessage xmlns="http://schemas.microsoft.com/exchange/2010/Autodiscover">
      <Response>
        <ErrorCode>NoError</ErrorCode>
        <UserResponses>
          <UserResponse>
            <ErrorCode>NoError</ErrorCode>
            <UserSettings>${settings}</UserSettings>
          </UserResponse>
        </UserResponses>
      </Response>
    </GetUserSettingsResponseMessage>
  </s:Body>
</s:Envelope>`;

const connectionSetting = (name, connections) => `
  <UserSetting i:type="ProtocolConnectionCollectionSetting" xmlns:i="http://www.w3.org/2001/XMLSchema-instance">
    <Name>${name}</Name>
    <ProtocolConnections>${connections
        .map(
            ([hostname, port, encryption]) =>
                `<ProtocolConnection><Hostname>${hostname}</Hostname><Port>${port}</Port><EncryptionMethod>${encryption}</EncryptionMethod></ProtocolConnection>`
        )
        .join('')}</ProtocolConnections>
  </UserSetting>`;

// The shape hosted Exchange actually answers with: IMAP on the implicit-TLS and the STARTTLS port,
// SMTP on the submission port only, every entry repeated.
const ovhStyleSettings =
    connectionSetting('ExternalImap4Connections', [
        ['pro2.mail.ovh.net', 993, 'SSL'],
        ['pro2.mail.ovh.net', 143, 'TLS'],
        ['pro2.mail.ovh.net', 993, 'SSL'],
        ['pro2.mail.ovh.net', 143, 'TLS']
    ]) +
    connectionSetting('ExternalSmtpConnections', [
        ['pro2.mail.ovh.net', 587, 'TLS'],
        ['pro2.mail.ovh.net', 587, 'TLS']
    ]);

test('buildAutodiscoverRequest', async t => {
    await t.test('puts EMailAddress ahead of AcceptableResponseSchema', () => {
        const body = buildAutodiscoverRequest('user@example.com');
        // Exchange answers ErrorCode 600 ("Invalid Request") when these arrive the other way round
        assert.ok(body.indexOf('<EMailAddress>') < body.indexOf('<AcceptableResponseSchema>'), 'the request schema declares a sequence');
    });

    await t.test('escapes the address', () => {
        const body = buildAutodiscoverRequest('a<b>@example.com');
        assert.ok(body.includes('<EMailAddress>a&lt;b&gt;@example.com</EMailAddress>'));
    });
});

test('buildAutodiscoverSoapRequest', async t => {
    await t.test('asks for the external IMAP and SMTP endpoints', () => {
        const body = buildAutodiscoverSoapRequest('user@example.com');
        assert.ok(body.includes('<a:Setting>ExternalImap4Connections</a:Setting>'));
        assert.ok(body.includes('<a:Setting>ExternalSmtpConnections</a:Setting>'));
        assert.ok(body.includes('<a:Mailbox>user@example.com</a:Mailbox>'));
    });

    await t.test('escapes the address', () => {
        assert.ok(buildAutodiscoverSoapRequest('a&b@example.com').includes('<a:Mailbox>a&amp;b@example.com</a:Mailbox>'));
    });
});

test('processAutodiscoverSoapResponse', async t => {
    await t.test('reads IMAP and SMTP out of a hosted Exchange response', () => {
        const res = processAutodiscoverSoapResponse(soapResponse(ovhStyleSettings));
        // SSL is implicit TLS, so the 993 entry wins over the 143 STARTTLS one
        assert.deepStrictEqual(res.imap, { host: 'pro2.mail.ovh.net', port: 993, secure: true });
        // Only STARTTLS is offered for submission, which is secure:false for our purposes
        assert.deepStrictEqual(res.smtp, { host: 'pro2.mail.ovh.net', port: 587, secure: false });
        assert.strictEqual(res._source, 'autodiscover');
    });

    await t.test('falls back to the STARTTLS entry when no implicit-TLS port is offered', () => {
        const res = processAutodiscoverSoapResponse(soapResponse(connectionSetting('ExternalImap4Connections', [['mail.example.com', 143, 'TLS']])));
        assert.deepStrictEqual(res.imap, { host: 'mail.example.com', port: 143, secure: false });
        assert.strictEqual(res.smtp, false);
    });

    await t.test('reports false for a setting the server did not list', () => {
        const res = processAutodiscoverSoapResponse(soapResponse(connectionSetting('ExternalSmtpConnections', [['mail.example.com', 587, 'TLS']])));
        assert.strictEqual(res.imap, false);
        assert.deepStrictEqual(res.smtp, { host: 'mail.example.com', port: 587, secure: false });
    });

    await t.test('ignores an entry with no usable host or port', () => {
        const res = processAutodiscoverSoapResponse(
            soapResponse(
                connectionSetting('ExternalImap4Connections', [
                    ['', 993, 'SSL'],
                    ['mail.example.com', 0, 'SSL']
                ])
            )
        );
        assert.strictEqual(res.imap, false);
    });

    await t.test('survives an empty settings block', () => {
        const res = processAutodiscoverSoapResponse(soapResponse(''));
        assert.deepStrictEqual(res, { imap: false, smtp: false, _source: 'autodiscover' });
    });

    await t.test('survives a document that is not a settings response at all', () => {
        const res = processAutodiscoverSoapResponse('<?xml version="1.0"?><nothing/>');
        assert.deepStrictEqual(res, { imap: false, smtp: false, _source: 'autodiscover' });
    });
});

test('runAutodiscovery', async t => {
    // Records every request and answers from a table keyed by path, so a test states only what the
    // endpoints return and then asserts what went out.
    const stubFetch = handlers => {
        const calls = [];
        const fetchResource = async (url, opts) => {
            const path = new URL(url).pathname;
            calls.push({ url, path, headers: opts.headers });
            const handler = handlers[path];
            // Awaited, so a test can hand back a promise and hold an endpoint open
            const answer = (await (typeof handler === 'function' ? handler(calls.length) : handler)) || { status: 404 };
            // A 401 carries the Basic challenge a real Exchange sends, unless a test says otherwise
            const wwwAuthenticate = 'wwwAuthenticate' in answer ? answer.wwwAuthenticate : answer.status === 401 ? 'Basic realm="test", Negotiate, NTLM' : null;
            return {
                ok: answer.status >= 200 && answer.status < 300,
                status: answer.status,
                // fetch reports where the request ended up, which is what a redirect changes
                url: answer.url || url,
                headers: { get: name => (name.toLowerCase() === 'www-authenticate' ? wwwAuthenticate : null) },
                text: async () => answer.body || ''
            };
        };
        return { calls, fetchResource };
    };

    const POX = '/autodiscover/autodiscover.xml';
    const SOAP = '/autodiscover/autodiscover.svc';

    // A POX response carrying real IMAP settings, as a server that answers anonymously would
    const poxWithImap = pox(`<Account>
      <AccountType>email</AccountType>
      <Protocol><Type>IMAP</Type><Server>imap.example.com</Server><Port>993</Port><SSL>on</SSL><LoginName>real-login</LoginName></Protocol>
      <Protocol><Type>SMTP</Type><Server>smtp.example.com</Server><Port>587</Port><SSL>off</SSL></Protocol>
    </Account>`);

    // What hosted Exchange answers an authenticated POX request with: webmail only, no IMAP
    const poxWebOnly = pox(`<Account>
      <AccountType>email</AccountType>
      <Protocol><Type>WEB</Type></Protocol>
    </Account>`);

    const credentials = { user: 'user@example.com', pass: 'secret' };

    await t.test('announces every request as text/xml', async () => {
        // Exchange answers application/xml with 415 before it ever looks at the body
        const { calls, fetchResource } = stubFetch({ [POX]: { status: 200, body: poxWithImap } });
        await runAutodiscovery('https://autodiscover.example.com', 'user@example.com', undefined, { fetchResource });
        assert.strictEqual(calls[0].headers['Content-type'], 'text/xml; charset=utf-8');
    });

    await t.test('never sends credentials to a server that answers anonymously', async () => {
        const { calls, fetchResource } = stubFetch({ [POX]: { status: 200, body: poxWithImap } });

        const res = await runAutodiscovery('https://autodiscover.example.com', 'user@example.com', credentials, { fetchResource });

        assert.deepStrictEqual(res.imap, { host: 'imap.example.com', port: 993, secure: true, auth: { user: 'real-login' } });
        assert.strictEqual(calls.length, 1, 'one request is enough when it is answered');
        assert.ok(!calls[0].headers.Authorization, 'the password must not be offered before it is asked for');
    });

    await t.test('asks anonymously first, then repeats the request with credentials', async () => {
        const { calls, fetchResource } = stubFetch({
            [POX]: callNr => (callNr === 1 ? { status: 401 } : { status: 200, body: poxWithImap }),
            [SOAP]: { status: 401 }
        });

        const res = await runAutodiscovery('https://autodiscover.example.com', 'user@example.com', credentials, { fetchResource });

        assert.deepStrictEqual(res.smtp, { host: 'smtp.example.com', port: 587, secure: false });
        assert.ok(!calls[0].headers.Authorization, 'the first request is anonymous');
        const authorization = calls.find(call => call.headers.Authorization).headers.Authorization;
        assert.strictEqual(authorization, `Basic ${Buffer.from('user@example.com:secret').toString('base64')}`);
    });

    await t.test('a protocol block without a Server is not a usable answer', async () => {
        // The parser builds an entry from whatever elements were there, so this one is truthy and
        // names no host. Answering the caller with it produced a form with empty server fields.
        const poxNoServer = pox(`<Account>
          <AccountType>email</AccountType>
          <Protocol><Type>IMAP</Type><Port>993</Port><SSL>on</SSL></Protocol>
        </Account>`);
        const { calls, fetchResource } = stubFetch({ [POX]: { status: 200, body: poxNoServer }, [SOAP]: { status: 401 } });

        await assert.rejects(
            () => runAutodiscovery('https://autodiscover.example.com', 'user@example.com', credentials, { fetchResource }),
            /Invalid response/
        );
        assert.strictEqual(calls.length, 1, 'and it still counts as an anonymous answer, so no password is offered');
    });

    await t.test('does not offer the password to a host that answered anonymously with nothing usable', async () => {
        // A 200 is not a request for credentials, however unhelpful its body
        const { calls, fetchResource } = stubFetch({ [POX]: { status: 200, body: poxWebOnly }, [SOAP]: { status: 401 } });

        await assert.rejects(
            () => runAutodiscovery('https://autodiscover.example.com', 'user@example.com', credentials, { fetchResource }),
            /Invalid response/
        );
        assert.strictEqual(calls.length, 1, 'an answer without a challenge ends the lookup');
    });

    await t.test('ignores a challenge that does not offer Basic', async () => {
        // Basic is the only scheme implemented, and a server that never offered it would reject it
        const { calls, fetchResource } = stubFetch({
            [POX]: { status: 401, wwwAuthenticate: 'Negotiate, NTLM' },
            [SOAP]: { status: 200, body: soapResponse(ovhStyleSettings) }
        });

        await assert.rejects(
            () => runAutodiscovery('https://autodiscover.example.com', 'user@example.com', credentials, { fetchResource }),
            /Invalid response/
        );
        assert.strictEqual(calls.length, 1);
    });

    await t.test('falls back to the SOAP endpoint when the legacy one carries no IMAP settings', async () => {
        // The hosted Exchange case: both endpoints challenge, and only SOAP knows about IMAP
        const { calls, fetchResource } = stubFetch({
            [POX]: callNr => (callNr === 1 ? { status: 401 } : { status: 200, body: poxWebOnly }),
            [SOAP]: { status: 200, body: soapResponse(ovhStyleSettings) }
        });

        const res = await runAutodiscovery('https://autodiscover.example.com', 'user@example.com', credentials, { fetchResource });

        assert.deepStrictEqual(res.imap, { host: 'pro2.mail.ovh.net', port: 993, secure: true });
        assert.deepStrictEqual(res.smtp, { host: 'pro2.mail.ovh.net', port: 587, secure: false });
        assert.ok(
            calls.some(call => call.path === SOAP && call.headers.Authorization),
            'the SOAP endpoint refuses anonymous requests too'
        );
    });

    await t.test('prefers the legacy endpoint when both answer, because only it names the login', async () => {
        const { calls, fetchResource } = stubFetch({
            [POX]: callNr => (callNr === 1 ? { status: 401 } : { status: 200, body: poxWithImap }),
            [SOAP]: { status: 200, body: soapResponse(ovhStyleSettings) }
        });

        const res = await runAutodiscovery('https://autodiscover.example.com', 'user@example.com', credentials, { fetchResource });

        assert.deepStrictEqual(res.imap.auth, { user: 'real-login' });
        assert.strictEqual(calls.filter(call => call.path === SOAP).length, 1, 'both are asked at once rather than one after the other');
    });

    await t.test('answers from the endpoint that replied, without waiting for the other one', async () => {
        // Both requests are in flight together, but collecting them - `[await pox, await soap]` -
        // awaited both before either was looked at. The resolver runs against a five second budget
        // shared with four other lookups, so a stalled endpoint could spend it while the settings
        // sat in a promise that had already resolved.
        let releaseSoap;
        const { fetchResource } = stubFetch({
            [POX]: callNr => (callNr === 1 ? { status: 401 } : { status: 200, body: poxWithImap }),
            [SOAP]: () => new Promise(resolve => (releaseSoap = resolve))
        });

        const res = await runAutodiscovery('https://autodiscover.example.com', 'user@example.com', credentials, { fetchResource });

        assert.deepStrictEqual(res.imap, { host: 'imap.example.com', port: 993, secure: true, auth: { user: 'real-login' } });
        assert.ok(releaseSoap, 'the SOAP endpoint was asked, and had still not answered');
        releaseSoap({ status: 500 });
    });

    await t.test('answers from SOAP while the legacy endpoint is still stalled', async () => {
        // The same the other way round: hosted Exchange keeps its IMAP settings in the SOAP
        // response, so POX is as able to be the slow one as it is to be the useful one.
        let releasePox;
        const { fetchResource } = stubFetch({
            [POX]: callNr => (callNr === 1 ? { status: 401 } : new Promise(resolve => (releasePox = resolve))),
            [SOAP]: { status: 200, body: soapResponse(ovhStyleSettings) }
        });

        const res = await runAutodiscovery('https://autodiscover.example.com', 'user@example.com', credentials, { fetchResource });

        assert.deepStrictEqual(res.imap, { host: 'pro2.mail.ovh.net', port: 993, secure: true });
        assert.ok(releasePox, 'the legacy endpoint was asked, and had still not answered');
        releasePox({ status: 500 });
    });

    await t.test('gives up without credentials rather than guessing', async () => {
        const { calls, fetchResource } = stubFetch({ [POX]: { status: 401 }, [SOAP]: { status: 200, body: soapResponse(ovhStyleSettings) } });

        await assert.rejects(() => runAutodiscovery('https://autodiscover.example.com', 'user@example.com', undefined, { fetchResource }), /Invalid response/);
        assert.strictEqual(calls.length, 1, 'nothing is asked that cannot be answered without a password');
    });

    await t.test('does not offer the password to a host that answered something other than a challenge', async () => {
        // Wildcard DNS makes "something answers at autodiscover.<domain>" common, and a 404 from a
        // parking host is not a request for credentials
        const { calls, fetchResource } = stubFetch({ [POX]: { status: 404 }, [SOAP]: { status: 200, body: soapResponse(ovhStyleSettings) } });

        await assert.rejects(
            () => runAutodiscovery('https://autodiscover.example.com', 'user@example.com', credentials, { fetchResource }),
            /Invalid response/
        );
        assert.strictEqual(calls.length, 1, 'no credentialed retry against a host that never challenged');
    });

    await t.test('sends the credentials to the host that issued the challenge, not the one that redirected', async () => {
        // fetchWithVettedRedirects strips Authorization on a cross-origin hop, so retrying from the
        // original URL would arrive without the very header the retry exists to carry
        const { calls, fetchResource } = stubFetch({
            [POX]: callNr => (callNr === 1 ? { status: 401, url: 'https://mail.example.net/autodiscover/autodiscover.xml' } : { status: 401 }),
            [SOAP]: { status: 200, body: soapResponse(ovhStyleSettings) }
        });

        const res = await runAutodiscovery('https://autodiscover.example.com', 'user@example.com', credentials, { fetchResource });

        assert.deepStrictEqual(res.imap, { host: 'pro2.mail.ovh.net', port: 993, secure: true });
        for (let call of calls.slice(1)) {
            assert.ok(call.url.startsWith('https://mail.example.net/'), `retry went to ${call.url}`);
        }
    });

    await t.test('refuses to answer a challenge that arrived over plain http', async () => {
        // A redirect may lead to http - the anonymous lookup carries nothing worth protecting - so
        // the challenging host is not necessarily on https, and Basic there is a cleartext password
        const { calls, fetchResource } = stubFetch({
            [POX]: { status: 401, url: 'http://downgraded.example.net/autodiscover/autodiscover.xml' },
            [SOAP]: { status: 200, body: soapResponse(ovhStyleSettings) }
        });

        await assert.rejects(
            () => runAutodiscovery('https://autodiscover.example.com', 'user@example.com', credentials, { fetchResource }),
            /Invalid response/
        );
        assert.strictEqual(calls.length, 1, 'no credential is sent anywhere once the challenge came over http');
    });

    await t.test('gives up when the credentials are refused', async () => {
        const { fetchResource } = stubFetch({ [POX]: { status: 401 }, [SOAP]: { status: 401 } });

        await assert.rejects(
            () => runAutodiscovery('https://autodiscover.example.com', 'user@example.com', credentials, { fetchResource }),
            /Invalid response/
        );
    });

    await t.test('survives one endpoint throwing outright', async () => {
        const { fetchResource } = stubFetch({
            [POX]: callNr => {
                if (callNr > 1) {
                    throw new Error('connection reset');
                }
                return { status: 401 };
            },
            [SOAP]: { status: 200, body: soapResponse(ovhStyleSettings) }
        });

        const res = await runAutodiscovery('https://autodiscover.example.com', 'user@example.com', credentials, { fetchResource });
        assert.deepStrictEqual(res.imap, { host: 'pro2.mail.ovh.net', port: 993, secure: true });
    });

    await t.test('uses the address as the login name when no separate one is configured', async () => {
        const { calls, fetchResource } = stubFetch({
            [POX]: callNr => (callNr === 1 ? { status: 401 } : { status: 200, body: poxWithImap }),
            [SOAP]: { status: 401 }
        });

        await runAutodiscovery('https://autodiscover.example.com', 'user@example.com', { pass: 'secret' }, { fetchResource });

        const authorization = calls.find(call => call.headers.Authorization).headers.Authorization;
        assert.strictEqual(authorization, `Basic ${Buffer.from('user@example.com:secret').toString('base64')}`);
    });
});

const noDns = {
    resolveMx: async () => {
        throw Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' });
    },
    resolveSrv: async () => {
        throw Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' });
    }
};

test('processAutoconfigFile tolerates a server without port or socketType', async t => {
    await t.test('a missing <port> and <socketType> do not discard the document', async () => {
        const text = `<?xml version="1.0"?>
<clientConfig version="1.1"><emailProvider id="example.com">
  <incomingServer type="imap"><hostname>imap.example.com</hostname></incomingServer>
  <outgoingServer type="smtp"><hostname>smtp.example.com</hostname><port>465</port><socketType>SSL</socketType></outgoingServer>
</emailProvider></clientConfig>`;
        // Used to throw "Cannot read properties of undefined (reading 'filter')"
        const res = await processAutoconfigFile('user@example.com', 'example.com', text, 'test');
        assert.deepStrictEqual(res.imap, { host: 'imap.example.com', secure: false });
        assert.deepStrictEqual(res.smtp, { host: 'smtp.example.com', port: 465, secure: true });
    });
});

test('resolveUsingSRV', async t => {
    await t.test('keeps the IMAP answer when the domain has no _submission record', async () => {
        const srvDns = {
            resolveSrv: async name => {
                if (name === '_imaps._tcp.example.com') {
                    return [{ name: 'imap.example.com', port: 993, priority: 1, weight: 1 }];
                }
                // Every SMTP record is missing; the last lookup used to be the unguarded one
                throw Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' });
            }
        };
        const res = await resolveUsingSRV('user@example.com', { dns: srvDns });
        assert.deepStrictEqual(res.imap, { host: 'imap.example.com', port: 993, secure: true });
        assert.strictEqual(res.smtp, false);
    });

    await t.test('reports nothing rather than throwing when no record exists at all', async () => {
        const res = await resolveUsingSRV('user@example.com', { dns: noDns });
        assert.deepStrictEqual(res, { imap: false, smtp: false, _source: 'srv' });
    });

    await t.test('looks up the IMAP and SMTP records at the same time', async () => {
        // The two chains used to run one after the other inside a budget shared with four other
        // resolvers. Every lookup is held until both first lookups have been asked for.
        const asked = [];
        let release;
        const gate = new Promise(resolve => {
            release = resolve;
        });
        const dns = {
            resolveSrv: async name => {
                asked.push(name);
                if (asked.length === 2) {
                    release();
                }
                await gate;
                if (name === '_imaps._tcp.example.com') {
                    return [{ name: 'imap.example.com', port: 993, priority: 1, weight: 1 }];
                }
                if (name === '_submission._tcp.example.com') {
                    return [{ name: 'smtp.example.com', port: 587, priority: 1, weight: 1 }];
                }
                throw Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' });
            }
        };
        const res = await resolveUsingSRV('user@example.com', { dns });
        assert.deepStrictEqual(asked.slice(0, 2).sort(), ['_imaps._tcp.example.com', '_submissions._tcp.example.com']);
        assert.deepStrictEqual(res.imap, { host: 'imap.example.com', port: 993, secure: true });
        assert.deepStrictEqual(res.smtp, { host: 'smtp.example.com', port: 587, secure: false });
    });
});

test('timedFunction', async t => {
    await t.test('aborts the lookup it was handed when the budget runs out', async () => {
        let seenSignal;
        const started = Date.now();
        await assert.rejects(
            timedFunction(
                signal => {
                    seenSignal = signal;
                    return new Promise(() => {});
                },
                50,
                'test'
            ),
            err => err._source === 'test' && /timed out/.test(err.message)
        );
        assert.ok(Date.now() - started < 1000);
        assert.strictEqual(seenSignal.aborted, true);
    });

    await t.test('does not abort a lookup that finished in time', async () => {
        let seenSignal;
        const res = await timedFunction(
            async signal => {
                seenSignal = signal;
                return 'done';
            },
            1000,
            'test'
        );
        assert.strictEqual(res, 'done');
        assert.strictEqual(seenSignal.aborted, false);
    });

    await t.test('still races a plain promise', async () => {
        assert.strictEqual(await timedFunction(Promise.resolve(1), 1000), 1);
    });
});

test('resolver (stand-in DNS and fetch)', async t => {
    // Answers per URL host, so a test states which lookup returns what
    const fetchByHost = table => async (url, opts) => {
        const host = new URL(url).hostname;
        const handler = table[host];
        if (!handler) {
            return textResponse(404);
        }
        return await handler(url, opts);
    };

    await t.test('the first lookup to name a server wins', async () => {
        const res = await resolver('user@example.com', gt, null, {
            dns: noDns,
            timeout: 2000,
            fetchResource: fetchByHost({
                // Answers first, but names nothing: a loss, not a win
                'example.com': async () => textResponse(200, '<clientConfig version="1.1"></clientConfig>'),
                'autoconfig.example.com': async () => {
                    await new Promise(resolve => setTimeout(resolve, 20));
                    return textResponse(200, autoconfigDoc('imap.autoconfig.example.com'));
                },
                'autoconfig.thunderbird.net': async () => {
                    await new Promise(resolve => setTimeout(resolve, 200));
                    return textResponse(200, autoconfigDoc('imap.mozilla.example.com'));
                }
            })
        });
        assert.strictEqual(res.imap.host, 'imap.autoconfig.example.com');
        assert.strictEqual(res._source, 'autoconfig');
    });

    await t.test('reports the last failure once every lookup came back empty', async () => {
        await assert.rejects(
            resolver('user@example.com', gt, null, { dns: noDns, timeout: 2000, fetchResource: fetchByHost({}) }),
            err => err._is_last === true
        );
    });

    await t.test('a lookup that outlives its budget loses to one that answers', async () => {
        const res = await resolver('user@example.com', gt, null, {
            dns: noDns,
            timeout: 100,
            fetchResource: fetchByHost({
                'autoconfig.example.com': () => new Promise(() => {}),
                'autoconfig.thunderbird.net': async () => textResponse(200, autoconfigDoc('imap.mozilla.example.com'))
            })
        });
        assert.strictEqual(res.imap.host, 'imap.mozilla.example.com');
    });

    await t.test('an oversize document is refused', async () => {
        const padding = 'x'.repeat(MAX_AUTODISCOVERY_BODY);
        await assert.rejects(
            resolver('user@example.com', gt, null, {
                dns: noDns,
                timeout: 2000,
                fetchResource: fetchByHost({ 'autoconfig.example.com': async () => textResponse(200, autoconfigDoc('imap.example.com', padding)) })
            }),
            err => err._is_last === true
        );

        // The same document without the padding resolves, so it is the size that was refused
        const res = await resolver('user@example.com', gt, null, {
            dns: noDns,
            timeout: 2000,
            fetchResource: fetchByHost({ 'autoconfig.example.com': async () => textResponse(200, autoconfigDoc('imap.example.com')) })
        });
        assert.strictEqual(res.imap.host, 'imap.example.com');
    });
});

test('resolver cuts off hosts that never stop sending', async t => {
    // Every lookup is sent to one local server, whatever host it was meant for, through the real
    // fetch, so the abort and the body cap act on actual sockets
    async function streamingServer(t, writeChunk) {
        const closed = [];
        const server = http.createServer((req, res) => {
            res.writeHead(200, { 'Content-Type': 'text/xml' });
            res.write('<?xml version="1.0"?><clientConfig><!--');
            const timer = setInterval(() => res.write(writeChunk), 10);
            res.on('close', () => {
                clearInterval(timer);
                closed.push(Date.now());
            });
        });
        await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
        t.after(() => {
            server.closeAllConnections();
            server.close();
        });
        const base = `http://127.0.0.1:${server.address().port}`;
        let opened = 0;
        const fetchResource = (url, opts) => {
            opened++;
            return fetchCmd(`${base}${new URL(url).pathname}`, Object.assign({}, opts, { redirect: 'manual' }));
        };
        return { closed, fetchResource, opened: () => opened };
    }

    const waitFor = async (check, timeout) => {
        const until = Date.now() + timeout;
        while (!check() && Date.now() < until) {
            await new Promise(resolve => setTimeout(resolve, 20));
        }
        return check();
    };

    await t.test('a slow endless body is aborted when the budget runs out', async () => {
        const { closed, fetchResource, opened } = await streamingServer(t, 'x');
        const started = Date.now();

        await assert.rejects(resolver('user@example.com', gt, null, { dns: noDns, timeout: 300, fetchResource }), err => err._is_last === true);
        assert.ok(Date.now() - started < 2000, 'the race gave up within the budget');
        assert.ok(opened() >= 4, 'the HTTP lookups reached the server');

        // Before the abort existed, the race was decided but every response kept streaming
        assert.ok(await waitFor(() => closed.length === opened(), 2000), `every response was cut off (${closed.length}/${opened()})`);
        assert.ok(Math.max(...closed) - started < 2500);
    });

    await t.test('a fast endless body stops at the size cap, well before the budget', async () => {
        const { closed, fetchResource, opened } = await streamingServer(t, 'x'.repeat(64 * 1024));
        const started = Date.now();

        await assert.rejects(resolver('user@example.com', gt, null, { dns: noDns, timeout: 10000, fetchResource }), err => err._is_last === true);
        // Refused on size, not on the ten second budget
        assert.ok(Date.now() - started < 5000);
        assert.ok(await waitFor(() => closed.length === opened(), 2000), `every response was cut off (${closed.length}/${opened()})`);
    });
});

// Three steps of Microsoft's documented autodiscovery sequence used to be missing, and a provider can
// publish only the ones that were missing: IONOS/1&1 points autodiscover.<domain> at a redirector that
// listens on port 80 only, so the single https POST could not connect and the whole Exchange branch
// failed for every domain on that provider.
test('autodiscovery reaches the endpoints the sequence names', async t => {
    const POX = '/autodiscover/autodiscover.xml';
    const SOAP = '/autodiscover/autodiscover.svc';

    const poxWithImap = pox(`<Account>
      <AccountType>email</AccountType>
      <Protocol><Type>IMAP</Type><Server>imap.example.com</Server><Port>993</Port><SSL>on</SSL></Protocol>
    </Account>`);

    const poxWebOnly = pox(`<Account>
      <AccountType>email</AccountType>
      <Protocol><Type>WEB</Type></Protocol>
    </Account>`);

    // Keyed by `METHOD origin+path` rather than by path alone, because which ORIGIN is asked is the
    // whole question here. `redirectsTo` is what fetch reports after following a redirect: the final
    // URL, which is all the http GET reads.
    const stubFetch = handlers => {
        const calls = [];
        const fetchResource = async (url, opts) => {
            const method = (opts.method || 'get').toLowerCase();
            const key = `${method} ${url}`;
            calls.push(key);
            const answer = (await (typeof handlers[key] === 'function' ? handlers[key]() : handlers[key])) || { status: 404 };
            if (answer.error) {
                throw Object.assign(new Error(answer.error), { code: answer.code });
            }
            return {
                ok: answer.status >= 200 && answer.status < 300,
                status: answer.status,
                url: answer.redirectsTo || url,
                headers: { get: () => (answer.status === 401 ? 'Basic realm="test"' : null) },
                text: async () => answer.body || ''
            };
        };
        return { calls, fetchResource };
    };

    // No SRV record, so the subdomain is the candidate the old code built on its own
    const noSrvDns = { resolveSrv: async () => [] };

    await t.test('poxRedirectUrl reads only a response that says it is a redirect', () => {
        const redirecting = pox(
            '<Account><Action>redirectUrl</Action><RedirectUrl>https://real.example.net/autodiscover/autodiscover.xml</RedirectUrl></Account>'
        );
        assert.strictEqual(poxRedirectUrl(redirecting), 'https://real.example.net/autodiscover/autodiscover.xml');

        // A stray RedirectUrl without the action is not a redirect
        assert.strictEqual(poxRedirectUrl(pox('<Account><RedirectUrl>https://real.example.net/x</RedirectUrl></Account>')), false);
        // A RedirectAddr names another ADDRESS, and following it would offer that mailbox's host the
        // password supplied for this one
        assert.strictEqual(poxRedirectUrl(pox('<Account><Action>redirectAddr</Action><RedirectAddr>other@example.net</RedirectAddr></Account>')), false);
        assert.strictEqual(poxRedirectUrl(poxWithImap), false);
        assert.strictEqual(poxRedirectUrl('not xml at all'), false);
    });

    await t.test('the plain-http GET names the endpoint its redirect points at', async () => {
        const { calls, fetchResource } = stubFetch({
            'get http://autodiscover.example.com/autodiscover/autodiscover.xml': {
                status: 200,
                redirectsTo: 'https://autodiscover.1and1.info/Autodiscover/Autodiscover.xml'
            }
        });

        assert.strictEqual(await autodiscoverRedirectOrigin('example.com', { fetchResource }), 'https://autodiscover.1and1.info');
        assert.deepStrictEqual(calls, ['get http://autodiscover.example.com/autodiscover/autodiscover.xml']);
    });

    await t.test('a plain http-to-https upgrade on the same host names nothing new', async () => {
        // That origin is already one of the raced candidates, so returning it would only duplicate work
        const { fetchResource } = stubFetch({
            'get http://autodiscover.example.com/autodiscover/autodiscover.xml': {
                status: 200,
                redirectsTo: 'https://autodiscover.example.com/autodiscover/autodiscover.xml'
            }
        });

        assert.strictEqual(await autodiscoverRedirectOrigin('example.com', { fetchResource }), false);
    });

    await t.test('a redirect that lands on http names nothing, so no password can follow it', async () => {
        const { fetchResource } = stubFetch({
            'get http://autodiscover.example.com/autodiscover/autodiscover.xml': {
                status: 200,
                redirectsTo: 'http://cleartext.example.net/autodiscover/autodiscover.xml'
            }
        });

        assert.strictEqual(await autodiscoverRedirectOrigin('example.com', { fetchResource }), false);
    });

    await t.test('a refused http GET is a loss rather than a throw', async () => {
        const { fetchResource } = stubFetch({
            'get http://autodiscover.example.com/autodiscover/autodiscover.xml': { error: 'connect ECONNREFUSED', code: 'ECONNREFUSED' }
        });

        assert.strictEqual(await autodiscoverRedirectOrigin('example.com', { fetchResource }), false);
    });

    await t.test('the IONOS shape resolves: https refused, the http redirect answers', async () => {
        // Exactly what cabinet-courtillat.fr publishes - the subdomain is a CNAME to a redirector on
        // port 80, so the only request the resolver used to make could not connect
        const { calls, fetchResource } = stubFetch({
            [`post https://autodiscover.example.com${POX}`]: { error: 'connect ECONNREFUSED 195.20.225.174:443', code: 'ECONNREFUSED' },
            [`post https://example.com${POX}`]: { error: 'connect ECONNREFUSED', code: 'ECONNREFUSED' },
            'get http://autodiscover.example.com/autodiscover/autodiscover.xml': {
                status: 200,
                redirectsTo: 'https://autodiscover.1and1.info/Autodiscover/Autodiscover.xml'
            },
            [`post https://autodiscover.1and1.info${POX}`]: { status: 200, body: poxWithImap }
        });

        const res = await resolveUsingAutodiscovery('user@example.com', { fetchResource, dns: noSrvDns }, undefined);

        assert.strictEqual(res.imap.host, 'imap.example.com');
        assert.ok(calls.includes('get http://autodiscover.example.com/autodiscover/autodiscover.xml'), 'the http GET is made');
        assert.ok(calls.includes(`post https://autodiscover.1and1.info${POX}`), 'the endpoint the redirect named is asked');
    });

    await t.test('the root domain is tried as well as the subdomain', async () => {
        // Microsoft lists https://<domain>/autodiscover/autodiscover.xml first, and only the
        // subdomain was ever built
        const { calls, fetchResource } = stubFetch({
            [`post https://autodiscover.example.com${POX}`]: { status: 404 },
            [`post https://example.com${POX}`]: { status: 200, body: poxWithImap },
            'get http://autodiscover.example.com/autodiscover/autodiscover.xml': { status: 404 }
        });

        const res = await resolveUsingAutodiscovery('user@example.com', { fetchResource, dns: noSrvDns }, undefined);

        assert.strictEqual(res.imap.host, 'imap.example.com');
        assert.ok(calls.includes(`post https://example.com${POX}`), 'the root domain endpoint is asked');
    });

    await t.test('an in-response redirect is followed anonymously, never with the password', async () => {
        // The origin comes out of the body of a server that answered 200 without asking for anything.
        // Letting it collect the password would make the host the address domain points at the one
        // that decides where that password goes.
        const redirecting = pox(
            '<Account><Action>redirectUrl</Action><RedirectUrl>https://real.example.net/autodiscover/autodiscover.xml</RedirectUrl></Account>'
        );
        const seen = [];
        const fetchResource = async (url, opts) => {
            seen.push({ url, authorization: (opts.headers || {}).Authorization });
            if (url.startsWith('https://autodiscover.example.com')) {
                return { ok: true, status: 200, url, headers: { get: () => null }, text: async () => redirecting };
            }
            // The endpoint the redirect named asks for a password, and does not get one
            return { ok: false, status: 401, url, headers: { get: () => 'Basic realm="test"' }, text: async () => '' };
        };

        await assert.rejects(
            () => runAutodiscovery('https://autodiscover.example.com', 'user@example.com', { user: 'user@example.com', pass: 'secret' }, { fetchResource }),
            /Invalid response/
        );

        assert.ok(
            seen.some(call => call.url.startsWith('https://real.example.net')),
            'the named endpoint is asked'
        );
        for (const call of seen) {
            assert.ok(!call.authorization, `${call.url} must carry no Authorization header`);
        }
    });

    await t.test('an in-response redirect is followed to the endpoint it names', async () => {
        const redirecting = pox(`<Account>
          <Action>redirectUrl</Action>
          <RedirectUrl>https://real.example.net/autodiscover/autodiscover.xml</RedirectUrl>
        </Account>`);

        const { calls, fetchResource } = stubFetch({
            [`post https://autodiscover.example.com${POX}`]: { status: 200, body: redirecting },
            [`post https://real.example.net${POX}`]: { status: 200, body: poxWithImap }
        });

        const res = await runAutodiscovery('https://autodiscover.example.com', 'user@example.com', undefined, { fetchResource });

        assert.strictEqual(res.imap.host, 'imap.example.com');
        assert.deepStrictEqual(calls, [`post https://autodiscover.example.com${POX}`, `post https://real.example.net${POX}`]);
    });

    await t.test('a redirect loop is bounded rather than followed forever', async () => {
        const to = url => pox(`<Account><Action>redirectUrl</Action><RedirectUrl>${url}</RedirectUrl></Account>`);
        const { calls, fetchResource } = stubFetch({
            [`post https://a.example.com${POX}`]: { status: 200, body: to(`https://b.example.com${POX}`) },
            [`post https://b.example.com${POX}`]: { status: 200, body: to(`https://a.example.com${POX}`) }
        });

        await assert.rejects(() => runAutodiscovery('https://a.example.com', 'user@example.com', undefined, { fetchResource }), /Invalid response/);
        // The first request plus MAX_AUTODISCOVER_REDIRECTS hops, and no more
        assert.strictEqual(calls.length, MAX_AUTODISCOVER_REDIRECTS + 1);
    });

    await t.test('an answer naming no server is still a loss, whichever candidate gave it', async () => {
        const { fetchResource } = stubFetch({
            [`post https://autodiscover.example.com${POX}`]: { status: 200, body: poxWebOnly },
            [`post https://example.com${POX}`]: { status: 200, body: poxWebOnly },
            'get http://autodiscover.example.com/autodiscover/autodiscover.xml': { status: 404 },
            [`post https://autodiscover.example.com${SOAP}`]: { status: 404 }
        });

        await assert.rejects(() => resolveUsingAutodiscovery('user@example.com', { fetchResource, dns: noSrvDns }, undefined), /Invalid response/);
    });

    await t.test('no credential is ever attached to the http GET', async () => {
        const seen = [];
        const fetchResource = async (url, opts) => {
            seen.push({ url, headers: opts.headers || {} });
            if (url.startsWith('http://')) {
                return {
                    ok: true,
                    status: 200,
                    url: 'https://autodiscover.1and1.info/Autodiscover/Autodiscover.xml',
                    headers: { get: () => null },
                    text: async () => ''
                };
            }
            return { ok: false, status: 404, url, headers: { get: () => null }, text: async () => '' };
        };

        await assert.rejects(
            () => resolveUsingAutodiscovery('user@example.com', { fetchResource, dns: noSrvDns }, { user: 'user@example.com', pass: 'secret' }),
            /Invalid response/
        );

        for (const call of seen.filter(entry => entry.url.startsWith('http://'))) {
            assert.ok(!call.headers.Authorization, `${call.url} must carry no Authorization header`);
        }
    });
});

test('MX provider chain (stand-in DNS and fetch)', async t => {
    const mxDns = exchange => ({
        resolveMx: async () => [{ priority: 10, exchange }],
        resolveSrv: async name => {
            switch (name) {
                case '_imaps._tcp.gmail.com':
                    return [{ name: 'imap.gmail.com', port: 993, priority: 5, weight: 1 }];
                case '_submissions._tcp.gmail.com':
                    return [{ name: 'smtp.gmail.com', port: 465, priority: 5, weight: 1 }];
                default:
                    throw Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' });
            }
        }
    });

    // Records every request, and answers an autoconfig document for the hosts listed
    const recordingFetch = (seen, answers) => async url => {
        const host = new URL(url).hostname;
        seen.push(host);
        if (answers[host]) {
            return textResponse(200, autoconfigDoc(answers[host]));
        }
        return textResponse(404);
    };

    const resolveFor = async (exchange, answers) => {
        const seen = [];
        const res = await resolver('user@customdomain.com', gt, null, {
            dns: mxDns(exchange),
            timeout: 2000,
            fetchResource: recordingFetch(seen, answers || {})
        });
        return { res, seen };
    };

    // Each row: the exchange, the IMAP host the chain resolves it to, and the hosts it asks over HTTP
    const cases = [
        { exchange: 'gmail-smtp-in.l.google.com', imap: 'imap.gmail.com', fetched: [] },
        { exchange: 'smtp.google.com', imap: 'imap.gmail.com', fetched: [] },
        { exchange: 'mx.yandex.net', imap: 'imap.yandex.example', fetched: ['autoconfig.yandex.ru'] },
        { exchange: 'mx3.zone.eu', imap: 'mail.zone.ee', fetched: [] },
        { exchange: 'emx.mail.larksuite.com', imap: 'imap.larksuite.com', fetched: [] },
        { exchange: 'mx1.zonemx.eu', imap: 'imap.zonemx.example', fetched: ['autoconfig.zone.ee'] },
        { exchange: 'inbound-smtp.us-east-1.amazonaws.com', imap: 'imap.mail.us-east-1.awsapps.com', fetched: [] },
        { exchange: 'mx.zoho.eu', imap: 'imappro.zoho.eu', fetched: [] },
        { exchange: 'mx.zoho.com', imap: 'imappro.zoho.com', fetched: [] },
        { exchange: 'example-com.mail.protection.outlook.com', imap: 'outlook.office365.com', fetched: [] },
        { exchange: 'mx.dka.mailcore.net', imap: 'imap.dka.mailcore.net', fetched: [] },
        { exchange: 'ekiri.ee', imap: 'turvaline.ekiri.ee', fetched: [] },
        { exchange: 'mx2.sg.aliyun.com', imap: 'imap.sg.aliyun.com', fetched: [] },
        { exchange: 'al-ip4-mx-vip2.prodigy.net', imap: 'imap.mail.att.net', fetched: [] },
        { exchange: 'mx3.naver.com', imap: 'imap.naver.com', fetched: [] },
        { exchange: 'mxbiz2.qq.com', imap: 'imap.exmail.qq.com', fetched: [] }
    ];

    const answers = { 'autoconfig.yandex.ru': 'imap.yandex.example', 'autoconfig.zone.ee': 'imap.zonemx.example' };

    for (const row of cases) {
        await t.test(`${row.exchange} resolves from the MX table`, async () => {
            const { res, seen } = await resolveFor(row.exchange, answers);
            assert.strictEqual(res.imap.host, row.imap);
            assert.strictEqual(res._source, 'mx');
            // A match never falls through to the racing resolvers
            assert.deepStrictEqual(seen, row.fetched);
        });
    }

    await t.test('the WorkMail pattern matches only a real inbound-smtp exchange', async () => {
        for (const region of ['us-east-1', 'eu-west-1', 'ap-southeast-2']) {
            const { res } = await resolveFor(`inbound-smtp.${region}.amazonaws.com`);
            assert.strictEqual(res.imap.host, `imap.mail.${region}.awsapps.com`);
            assert.strictEqual(res.smtp.host, `smtp.mail.${region}.awsapps.com`);
        }

        // A name that only contains a WorkMail exchange belongs to whoever owns its suffix, and an
        // unescaped dot let a different domain stand in for amazonaws.com
        const fallback = { 'autoconfig.customdomain.com': 'imap.fallback.example' };
        for (const exchange of [
            'inbound-smtp.eu-west-1.amazonaws.com.attacker.example',
            'mx.inbound-smtp.eu-west-1.amazonaws.com',
            'inbound-smtp.eu-west-1.amazonawsxcom'
        ]) {
            const { res } = await resolveFor(exchange, fallback);
            assert.strictEqual(res.imap.host, 'imap.fallback.example', exchange);
        }

        // So an exchange under protection.outlook.com is Microsoft 365, whatever it starts with
        const { res } = await resolveFor('inbound-smtp.eu-west-1.amazonaws.com.mail.protection.outlook.com');
        assert.strictEqual(res.imap.host, 'outlook.office365.com');
    });

    await t.test('the two exact entries match only the exact exchange', async () => {
        for (const exchange of ['mx2.dka.mailcore.net', 'mx.ekiri.ee']) {
            const { res, seen } = await resolveFor(exchange, { 'autoconfig.customdomain.com': 'imap.fallback.example' });
            assert.strictEqual(res.imap.host, 'imap.fallback.example', exchange);
            assert.strictEqual(res._source, 'autoconfig');
            assert.ok(seen.includes('autoconfig.customdomain.com'));
        }
    });

    await t.test('an unknown exchange falls through to the racing resolvers', async () => {
        const { res } = await resolveFor('mx.unknown-provider.example', { 'autoconfig.customdomain.com': 'imap.fallback.example' });
        assert.strictEqual(res.imap.host, 'imap.fallback.example');
        assert.strictEqual(res._source, 'autoconfig');
    });

    await t.test('a delegated lookup that names no server falls through too', async () => {
        const { res, seen } = await resolveFor('mx.yandex.net', { 'autoconfig.customdomain.com': 'imap.fallback.example' });
        assert.strictEqual(res.imap.host, 'imap.fallback.example');
        assert.ok(seen.includes('autoconfig.yandex.ru'));
    });

    await t.test('an upper-case exchange is lowered before matching', async () => {
        const { res } = await resolveFor('MX1.NAVER.COM');
        assert.strictEqual(res.imap.host, 'imap.naver.com');
    });
});

test('processAutoconfigFile reads the CalDAV and CardDAV servers a document names', async () => {
    const text = `<?xml version="1.0" encoding="UTF-8"?>
<clientConfig version="1.1">
  <emailProvider id="example.com">
    <incomingServer type="imap"><hostname>imap.example.com</hostname><port>993</port><socketType>SSL</socketType></incomingServer>
    <calendar type="caldav"><url>https://dav.example.com/caldav/</url></calendar>
    <addressBook type="carddav"><url>http://dav.example.com/carddav/</url></addressBook>
    <addressBook type="carddav"><url>https://user:pw@internal.example/</url></addressBook>
  </emailProvider>
</clientConfig>`;
    const res = await processAutoconfigFile('ann@example.com', null, text, 'autoconfig');
    // calendar and contacts support is on by default; only https URLs without a login are taken
    assert.deepStrictEqual(res.dav, { caldavUrl: 'https://dav.example.com/caldav/' });

    const without = await processAutoconfigFile(
        'ann@example.com',
        null,
        '<clientConfig><emailProvider><incomingServer type="imap"><hostname>imap.example.com</hostname></incomingServer></emailProvider></clientConfig>',
        'autoconfig'
    );
    assert.ok(!('dav' in without));
});
