'use strict';

// Which mailbox providers refuse the regular account password over IMAP and SMTP, and what the
// mailbox owner has to use instead. Drives the password hint of the hosted setup form and the
// `appPassword` part of the /v1/autoconfig answer.
//
// Every entry was checked against the provider's own help pages on 2026-12-22. An entry is either
//
// - `required: true`: the regular password is documented not to work. `credential` is set when the
//   provider does not call its replacement an app password, or when it is not one (a mailbox
//   password of its own), and holds the name to look for in the provider's settings, untranslated.
// - `required: false`: it depends on the mailbox, which the address does not tell. Usually it is
//   two-step verification being on; also an administrator's policy (Alibaba Mail), where the
//   connection comes from (GMX, WEB.DE), a password created earlier (Orange), or a migration that is
//   under way (Comcast to Yahoo, Virgin Media to Junara).
// - with a `warning`: no password the visitor could create would work.
//
// Left out on purpose: Yahoo! JAPAN and BT Mail take the regular password.

const util = require('node:util');

// Google's inbound MX hosts: the classic `*.l.google.com` set, and `smtp.google.com`, the single MX
// Google Workspace has given domains set up since 2023
const GOOGLE_MX = /(?:\bl\.google\.com|^smtp\.google\.com)$/i;

// Mailboxes Yahoo runs for a provider that has stopped giving out app passwords. Yahoo's own
// instructions would send their owners to a page that has no such option.
const noNewAppPasswords = (gt, provider) =>
    util.format(
        gt.gettext(
            '%s no longer provides new app passwords, so you may not be able to connect this mailbox over IMAP. If you already have an app password, use it here.'
        ),
        provider
    );

// A function instead of a constant, to prevent translations before the locale is set.
// The canonical consumer domains are listed alongside the exchange patterns so a plain domain match
// resolves the big providers without any MX lookup. Domains are matched before exchanges, and
// exchanges in table order, so the providers with an exchange under yahoodns.net precede Yahoo.
const getAppPasswords = gt => [
    {
        trigger: {
            domains: ['gmail.com', 'googlemail.com'],
            exchange: GOOGLE_MX
        },
        // The OAuth2 provider id (as in GET /v1/oauth2) these mailboxes sign in with, see getProviderHint()
        oauth2Provider: 'gmail',
        value: {
            required: true,
            provider: 'Gmail',
            instructions: 'https://support.google.com/accounts/answer/185833'
        }
    },

    {
        trigger: {
            domains: ['icloud.com', 'me.com', 'mac.com'],
            exchange: /\.icloud\.com$/i
        },
        value: {
            required: true,
            provider: 'iCloud',
            instructions: 'https://support.apple.com/en-us/102654'
        }
    },

    {
        trigger: {
            domains: ['aol.com', 'aol.co.uk', 'aim.com', 'netscape.net', 'cs.com', 'compuserve.com', 'verizon.net'],
            exchange: /^mx-aol\.mail\..*\.yahoodns\.net$/i
        },
        value: {
            required: true,
            provider: 'AOL',
            instructions: 'https://help.aol.com/articles/create-and-manage-app-password'
        }
    },

    {
        trigger: {
            domains: [
                'att.net',
                'ameritech.net',
                'bellsouth.net',
                'currently.com',
                'flash.net',
                'nvbell.net',
                'pacbell.net',
                'prodigy.net',
                'sbcglobal.net',
                'snet.net',
                'swbell.net',
                'wans.net'
            ],
            exchange: /^mx-att\.mail\..*\.yahoodns\.net$/i
        },
        value: {
            required: true,
            provider: 'AT&T',
            credential: 'Secure mail key',
            instructions: 'https://www.att.com/support/article/email-support/KM1240308/'
        }
    },

    {
        trigger: {
            domains: ['rogers.com', 'nl.rogers.com'],
            exchange: /^mx-rogers\.mail\..*\.yahoodns\.net$/i
        },
        value: {
            required: true,
            warning: noNewAppPasswords(gt, 'Rogers'),
            provider: 'Rogers',
            instructions: 'https://www.rogers.com/support/internet/cant-sign-in-to-your-yahoo-mail-account'
        }
    },

    {
        trigger: {
            domains: ['sky.com']
        },
        value: {
            required: true,
            warning: noNewAppPasswords(gt, 'Sky'),
            provider: 'Sky',
            instructions: 'https://www.sky.com/help/articles/problems-accessing-sky-mail-from-your-email-app'
        }
    },

    {
        // yahoo.co.jp is a separate service that takes the regular password, on exchanges of its own
        trigger: {
            domains: ['yahoo.com', 'myyahoo.com', 'ymail.com', 'rocketmail.com', 'yahoo.co.uk', 'yahoo.fr', 'yahoo.de', 'yahoo.it', 'yahoo.es', 'yahoo.ca'],
            exchange: /\.yahoodns\.net$|\.mta\.mail\.yahoo\.com$/i
        },
        value: {
            required: true,
            provider: 'Yahoo',
            instructions: 'https://help.yahoo.com/kb/SLN15241.html'
        }
    },

    {
        trigger: {
            domains: ['comcast.net']
        },
        value: {
            required: false,
            provider: 'Comcast',
            instructions: 'https://help.yahoo.com/kb/SLN36803.html'
        }
    },

    {
        trigger: {
            domains: ['outlook.com', 'hotmail.com', 'live.com', 'msn.com'],
            exchange: /\.outlook\.com$/i
        },
        oauth2Provider: 'outlook',
        value: {
            required: true,
            warning: gt.gettext(
                'Microsoft no longer accepts passwords, including app passwords, for IMAP connections to Outlook.com, Hotmail.com, or Microsoft 365. Connect your account using Microsoft sign-in.'
            ),
            provider: 'Microsoft',
            instructions: 'https://support.microsoft.com/en-us/account-billing/how-to-get-and-use-app-passwords-5896ed9b-4263-e681-128a-a6f2979a7944'
        }
    },

    {
        trigger: {
            domains: ['proton.me', 'protonmail.com', 'protonmail.ch', 'pm.me'],
            exchange: /\.protonmail\.ch$/i
        },
        value: {
            required: true,
            warning: gt.gettext(
                'Proton Mail supports IMAP only through Proton Mail Bridge, which requires a paid plan and normally accepts connections only from the computer it runs on. You may not be able to connect this mailbox here.'
            ),
            provider: 'Proton Mail',
            instructions: 'https://proton.me/support/imap-smtp-and-pop3-setup'
        }
    },

    {
        trigger: {
            domains: ['fastmail.com', 'fastmail.fm', 'fastmail.net', 'fastmail.org'],
            exchange: /\.messagingengine\.com$/i
        },
        value: {
            required: true,
            provider: 'Fastmail',
            instructions: 'https://www.fastmail.com/help/articles/360058752854/'
        }
    },

    {
        trigger: {
            domains: ['t-online.de', 'magenta.de'],
            exchange: /\.(?:t-online|magenta)\.de$/i
        },
        value: {
            required: true,
            provider: 'T-Online',
            credential: 'Passwort für E-Mail-Programme',
            instructions: 'https://www.telekom.de/hilfe/apps-dienste/e-mail/programm-passwort-verwalten'
        }
    },

    {
        trigger: {
            domains: ['gmx.net', 'gmx.de', 'gmx.at', 'gmx.ch', 'gmx.eu'],
            exchange: /\.emig\.gmx\.net$/i
        },
        value: {
            required: false,
            provider: 'GMX',
            instructions: 'https://hilfe.gmx.net/sicherheit/2fa/anwendungsspezifisches-passwort.html'
        }
    },

    {
        trigger: {
            domains: ['gmx.com', 'gmx.us', 'gmx.co.uk', 'gmx.fr'],
            exchange: /^mx\d*\.gmx\.net$/i
        },
        value: {
            required: false,
            provider: 'GMX',
            instructions: 'https://support.gmx.com/security/2fa/application-specific-passwords.html'
        }
    },

    {
        trigger: {
            domains: ['web.de']
        },
        value: {
            required: false,
            provider: 'WEB.DE',
            instructions: 'https://hilfe.web.de/sicherheit/2fa/anwendungsspezifisches-passwort.html'
        }
    },

    {
        // The exchange covers the couple of hundred other domains mail.com offers
        trigger: {
            domains: ['mail.com', 'email.com'],
            exchange: /^mx\d*\.mail\.com$/i
        },
        value: {
            required: false,
            provider: 'mail.com',
            instructions: 'https://support.mail.com/security/2fa/application-specific-passwords.html'
        }
    },

    {
        trigger: {
            domains: ['mailbox.org'],
            exchange: /^mx\d*\.mailbox\.org$/i
        },
        value: {
            required: false,
            provider: 'mailbox.org',
            instructions: 'https://kb.mailbox.org/en/private/security-and-privacy/e-mail-password/'
        }
    },

    {
        trigger: {
            domains: ['posteo.de', 'posteo.net'],
            exchange: /^mx\d*\.posteo\.de$/i
        },
        value: {
            required: false,
            provider: 'Posteo',
            instructions: 'https://posteo.de/en/help/activating-additional-email-account-protection'
        }
    },

    {
        trigger: {
            domains: ['runbox.com'],
            exchange: /^mx\d*\.runbox\.com$/i
        },
        value: {
            required: false,
            provider: 'Runbox',
            instructions: 'https://help.runbox.com/more-about-two-factor-authentication-and-app-passwords/'
        }
    },

    {
        trigger: {
            exchange: /^mx\d*\.zone\.eu$|\bzonemx\.eu$/i
        },
        value: {
            required: false,
            provider: 'Zone',
            instructions: 'https://www.zone.ee/help/en/kb/e-mail-2fa/'
        }
    },

    {
        trigger: {
            domains: ['mail.ee']
        },
        value: {
            required: true,
            provider: 'mail.ee',
            credential: 'E-posti programmi parool',
            instructions: 'https://help.mail.ee/pop3-imap-access-password-for-mail-programs'
        }
    },

    {
        trigger: {
            domains: ['inbox.lv']
        },
        value: {
            required: true,
            provider: 'Inbox.lv',
            instructions: 'https://help.inbox.lv/pop3-imap-access-password-for-mail-programs'
        }
    },

    {
        trigger: {
            domains: ['virginmedia.com', 'ntlworld.com', 'blueyonder.co.uk', 'virgin.net']
        },
        value: {
            required: false,
            provider: 'Virgin Media',
            instructions: 'https://www.virginmedia.com/help/broadband/manage-email-settings'
        }
    },

    {
        trigger: {
            domains: ['bluewin.ch', 'bluemail.ch']
        },
        value: {
            required: true,
            provider: 'Swisscom',
            credential: 'E-mail password',
            instructions: 'https://www.swisscom.ch/en/residential/help/e-mail/subscription-account.html'
        }
    },

    {
        trigger: {
            domains: ['orange.fr', 'wanadoo.fr']
        },
        value: {
            required: false,
            provider: 'Orange',
            instructions: 'https://assistance.orange.fr/oid/964290'
        }
    },

    {
        trigger: {
            domains: ['libero.it', 'iol.it', 'inwind.it', 'blu.it', 'giallo.it']
        },
        value: {
            required: false,
            provider: 'Libero',
            instructions: 'https://aiuto.libero.it/articolo/tutorial/password-specifica-per-app/'
        }
    },

    {
        trigger: {
            domains: ['virgilio.it']
        },
        value: {
            required: false,
            provider: 'Virgilio',
            instructions: 'https://aiuto.virgilio.it/articolo/sicurezza/password-sicura-specifica-applicazioni-client/'
        }
    },

    {
        // The regular password stops working on 2027-01-13. App passwords already work, so asking
        // for one before that spares a new account from breaking on the day.
        trigger: {
            domains: [
                'onet.pl',
                'op.pl',
                'vp.pl',
                'poczta.onet.pl',
                'onet.eu',
                'poczta.onet.eu',
                'onet.com.pl',
                'vip.onet.pl',
                'autograf.pl',
                'spoko.pl',
                'opoczta.pl',
                'buziaczek.pl',
                'amorki.pl'
            ]
        },
        value: {
            required: true,
            provider: 'Onet Poczta',
            instructions: 'https://pomoc.poczta.onet.pl/hasla-do-aplikacji/5m492k4'
        }
    },

    {
        trigger: {
            domains: ['wp.pl']
        },
        value: {
            required: false,
            provider: 'WP Poczta',
            instructions: 'https://pomoc.wp.pl/wpkonto/hasla-do-aplikacji-zewnetrznej'
        }
    },

    {
        trigger: {
            domains: ['o2.pl', 'tlen.pl', 'go2.pl', 'prokonto.pl']
        },
        value: {
            required: false,
            provider: 'o2 Poczta',
            instructions: 'https://pomoc.o2.pl/wpkonto/hasla-do-aplikacji-zewnetrznej'
        }
    },

    {
        trigger: {
            domains: ['seznam.cz', 'email.cz', 'post.cz', 'spoluzaci.cz']
        },
        value: {
            required: false,
            provider: 'Seznam',
            instructions: 'https://o-seznam.cz/napoveda/ucet/dvoufazove-overeni/postovni-programy/'
        }
    },

    {
        trigger: {
            domains: ['ukr.net']
        },
        value: {
            required: true,
            provider: 'UKR.NET',
            credential: 'Пароль для зовнішньої програми',
            instructions: 'https://wiki.ukr.net/ManageIMAPAccess'
        }
    },

    {
        trigger: {
            domains: ['yandex.ru', 'yandex.com', 'ya.ru', 'narod.ru', 'yandex.by', 'yandex.kz', 'yandex.uz', 'yandex.com.tr'],
            exchange: /^mx\d*\.yandex\.(?:net|ru)$/i
        },
        value: {
            required: true,
            provider: 'Yandex',
            instructions: 'https://yandex.com/support/id/en/authorization/app-passwords'
        }
    },

    {
        trigger: {
            domains: ['mail.ru', 'inbox.ru', 'list.ru', 'bk.ru', 'internet.ru', 'xmail.ru']
        },
        value: {
            required: true,
            provider: 'Mail.ru',
            credential: 'Пароль для внешнего приложения',
            instructions: 'https://help.mail.ru/mail/login/mailer/#password'
        }
    },

    {
        trigger: {
            domains: ['rambler.ru', 'lenta.ru', 'autorambler.ru', 'myrambler.ru', 'ro.ru', 'r0.ru', 'rambler.ua']
        },
        value: {
            required: true,
            provider: 'Rambler',
            credential: 'Специальный пароль',
            instructions: 'https://help.rambler.ru/mail/mail-nastrojki-pochtovogo-yashika/2129'
        }
    },

    {
        trigger: {
            domains: ['zoho.com', 'zohomail.com', 'zohomail.eu', 'zohomail.in'],
            exchange: /^(?:mx|smtpin)\d*\.zoho\.[a-z.]+$/i
        },
        value: {
            required: false,
            provider: 'Zoho',
            instructions: 'https://help.zoho.com/portal/en/kb/accounts/manage-your-zoho-account/articles/securing-your-zoho-account'
        }
    },

    {
        trigger: {
            domains: ['qq.com', 'vip.qq.com', 'foxmail.com']
        },
        value: {
            required: true,
            provider: 'QQ Mail',
            credential: '授权码',
            instructions: 'https://help.mail.qq.com/detail/0/1087'
        }
    },

    {
        // Tencent's business mail, unlike QQ Mail, asks for one only with secure login turned on
        trigger: {
            exchange: /^mxbiz\d*\.qq\.com$/i
        },
        value: {
            required: false,
            provider: 'Tencent Exmail',
            instructions: 'https://open.work.weixin.qq.com/help2/pc/19902'
        }
    },

    {
        trigger: {
            domains: ['163.com', '126.com', 'yeah.net', 'vip.163.com', 'vip.126.com', '188.com']
        },
        value: {
            required: true,
            provider: 'NetEase Mail',
            credential: '客户端授权码',
            instructions: 'https://help.mail.126.com/faqDetail.do?code=d7a5dc8471cd0c0e8b4b8f4f8e49998b374173cfe9171305fa1ce630d7f67ac286624f309a1a7089'
        }
    },

    {
        trigger: {
            domains: ['sina.com', 'sina.cn']
        },
        value: {
            required: false,
            provider: 'Sina Mail',
            instructions: 'https://help.sina.com.cn/comquestiondetail/view/1566/'
        }
    },

    {
        // The business service. aliyun.com, the free personal one, is a separate product
        trigger: {
            exchange: /^mx\w*\.(?:(?:qiye|sg)\.aliyun|mxhichina)\.com$/i
        },
        value: {
            required: false,
            provider: 'Alibaba Mail',
            instructions: 'https://help.aliyun.com/zh/document_detail/444269.html'
        }
    },

    {
        trigger: {
            exchange: /\.feishu\.cn$/i
        },
        value: {
            required: true,
            provider: 'Feishu Mail',
            instructions: 'https://www.feishu.cn/hc/en-US/articles/902478147400-log-in-to-feishu-mail-through-a-third-party-email-client'
        }
    },

    {
        trigger: {
            exchange: /\.larksuite\.com$/i
        },
        value: {
            required: true,
            provider: 'Lark Mail',
            instructions: 'https://www.larksuite.com/hc/en-US/articles/378111206512-log-in-to-lark-mail-through-a-third-party-email-client'
        }
    },

    {
        trigger: {
            domains: ['naver.com']
        },
        value: {
            required: true,
            provider: 'NAVER',
            instructions: 'https://help.naver.com/service/30029/contents/21344'
        }
    },

    {
        trigger: {
            domains: ['daum.net', 'hanmail.net']
        },
        value: {
            required: true,
            provider: 'Daum',
            instructions: 'https://cs.daum.net/faq/service/43/category/9234/detail/35945'
        }
    },

    {
        // Shares Daum's rule, but the password is created in the Kakao account
        trigger: {
            domains: ['kakao.com']
        },
        value: {
            required: true,
            provider: 'Kakao Mail',
            instructions: 'https://cs.kakao.com/helps_html/1073209983'
        }
    },

    {
        trigger: {
            domains: ['docomo.ne.jp']
        },
        value: {
            required: true,
            provider: 'docomo',
            credential: 'IMAP専用パスワード',
            instructions: 'https://www.docomo.ne.jp/service/docomo_mail/security/'
        }
    },

    {
        // The password has no name of its own, it is listed on the mail settings page
        trigger: {
            domains: ['au.com', 'ezweb.ne.jp']
        },
        value: {
            required: true,
            provider: 'au',
            credential: 'メール設定情報のパスワード',
            instructions: 'https://www.au.com/mobile/service/email/other/'
        }
    },

    {
        trigger: {
            domains: ['i.softbank.jp']
        },
        value: {
            required: true,
            provider: 'SoftBank',
            credential: 'Eメール(i)のパスワード',
            instructions: 'https://www.softbank.jp/mobile/service/mail-address-portability/email-i/'
        }
    }
];

module.exports = { getAppPasswords, GOOGLE_MX };
