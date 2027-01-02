# Changelog

## [2.102.0](https://github.com/postalsys/emailengine/compare/v2.101.0...v2.102.0) (2027-01-02)


### Features

* start a trial over the API with POST /v1/license/trial ([1eaec08](https://github.com/postalsys/emailengine/commit/1eaec08d6522e61a23af01b9092ea7d928cdfcdc))


### Bug Fixes

* hold an IMAP account the mail server throttled, instead of reporting bad credentials ([80e4d08](https://github.com/postalsys/emailengine/commit/80e4d0842bd1ad4105b268535cf534545c8dd476))
* let an export wait for a throttled account instead of failing ([dec1636](https://github.com/postalsys/emailengine/commit/dec163695efe19517543d9279479d41b5d6a2009))
* read the text of an IMAP message with one command ([76914f3](https://github.com/postalsys/emailengine/commit/76914f319ba90ae032cb679f25c021b0c153f460))
* update dependencies ([52c3b03](https://github.com/postalsys/emailengine/commit/52c3b0325ff5dde544d865baf6c5cd444783383f))
* update dependencies ([ab89771](https://github.com/postalsys/emailengine/commit/ab8977153f1f7376474f1215b70539d44bd6f8ca))

## [2.101.0](https://github.com/postalsys/emailengine/compare/v2.100.2...v2.101.0) (2026-12-30)


### Features

* set up a new server in the console, and see who has access and what fills Redis ([7c2e253](https://github.com/postalsys/emailengine/commit/7c2e25389a62e91c6abaefa4b573d1f3250cf42c))


### Bug Fixes

* set an admin password when the install script sets up a new server ([91cab5a](https://github.com/postalsys/emailengine/commit/91cab5a80ccf1cc50356799a26bd8a3bd6f71cec))

## [2.100.2](https://github.com/postalsys/emailengine/compare/v2.100.1...v2.100.2) (2026-12-30)


### Bug Fixes

* accept an admin session only from a configured sign-in, and age every session ([4070ecf](https://github.com/postalsys/emailengine/commit/4070ecf1b5a8a02f8ce0d9b3891535111e2924e5))
* answer a meeting invitation only in the meeting it belongs to ([2ba6d2c](https://github.com/postalsys/emailengine/commit/2ba6d2c8ec1cbbcf7a620f2af07d356158f97a2d))
* bound the work a received message can cause ([e12d096](https://github.com/postalsys/emailengine/commit/e12d0968187d950f6dbc7609aefa8bc21bd5a674))
* bound the work and memory a submission can take ([03d1a9b](https://github.com/postalsys/emailengine/commit/03d1a9bad918a8fe860a79600343361d4cdf97bd))
* count an IPv6 /64 as one client for the MCP registration limit ([e3deb8d](https://github.com/postalsys/emailengine/commit/e3deb8d57ac8db9251ecf39c3e89c87962ca3cee))
* count the calendar login check of the setup form against the link ([797ed72](https://github.com/postalsys/emailengine/commit/797ed720157a2ed24a956e33eef395740ec8b9e2))
* harden the install scripts and the release workflows ([6388865](https://github.com/postalsys/emailengine/commit/6388865f80249533afd7e02aae80aa366bb12c53))
* hold a restricted token to the OAuth2 user of the account it may change ([55b3b91](https://github.com/postalsys/emailengine/commit/55b3b9188eb047ebe03068a890e8427d8cc75c90))
* hold bound and restricted tokens to what they were given ([01d1751](https://github.com/postalsys/emailengine/commit/01d1751e0d4e300826007a81012888564db2534c))
* keep the credentials and the identity of an account inside it ([fa277d6](https://github.com/postalsys/emailengine/commit/fa277d6016fdb9a914a4cc04f64f995326d05141))
* keep the upgrade instructions inside the page on a narrow screen ([b3cab71](https://github.com/postalsys/emailengine/commit/b3cab7129bdd813f6eb83f864fdca733a02c7d5d))
* leave nothing of a deleted or replaced account to the next one ([cb759c8](https://github.com/postalsys/emailengine/commit/cb759c89a5e2d58a76a58e1e8f95f265671effe6))
* limit the time spent reading calendar data ([9710e5e](https://github.com/postalsys/emailengine/commit/9710e5e1bc8fca8ec70e5b6f9b518d9390f91b8c))
* list the events of every CalDAV calendar when one holds tasks only ([797973d](https://github.com/postalsys/emailengine/commit/797973dfafc66f0b778f93ce9d3929b65d5cc73e))
* parse IMAP proxy command lines in linear time, and read no further than the client does ([0dc55b7](https://github.com/postalsys/emailengine/commit/0dc55b750e4cc7924855c4a04e70effba023fc50))
* say when a CalDAV password and Markdown need another step ([daa99c3](https://github.com/postalsys/emailengine/commit/daa99c309b95c08d8936c831997ed8b4c41cd103))
* security hardening of sign-in, tokens, accounts and received content ([c5380cb](https://github.com/postalsys/emailengine/commit/c5380cbb2797ce9ec2bd1ce306aec8ce7716e779))
* share the wait for missing messages across the notification queue ([28380ba](https://github.com/postalsys/emailengine/commit/28380ba41ef68d78615be67dcebe780ad3459f7a))
* share the webhook and calendar workers fairly between accounts ([cde558b](https://github.com/postalsys/emailengine/commit/cde558bdc0f799e5b94b452b629503d925ea3567))
* show the full return address of an app scheme on the MCP consent page ([dd7102f](https://github.com/postalsys/emailengine/commit/dd7102f1a9218992218f1222f16d8cd4a4c9a3a4))
* tighten configuration parsing, the console and message headers ([0495e4e](https://github.com/postalsys/emailengine/commit/0495e4ef342e00ab0f705e9938fe568f27f19344))
* update dependencies ([a4df235](https://github.com/postalsys/emailengine/commit/a4df235b83a145a95ad1f02d1df377df1008412b))

## [2.100.1](https://github.com/postalsys/emailengine/compare/v2.100.0...v2.100.1) (2026-12-29)


### Bug Fixes

* open the console on Windows too ([8c79107](https://github.com/postalsys/emailengine/commit/8c79107071e792a2f9459f692378a68040501ef1))
* suggest options instead of variables for another Redis or secret ([0a67b6e](https://github.com/postalsys/emailengine/commit/0a67b6ea299d917b59665186c9ecea9ca9294c12))
* update dependencies ([3293468](https://github.com/postalsys/emailengine/commit/3293468fd05863e40687d1451d16824511c19fb8))
* warn in the console about a database without EmailEngine ([7184b32](https://github.com/postalsys/emailengine/commit/7184b32916f3613c4c70412b3c699aefa26a666e))

## [2.100.0](https://github.com/postalsys/emailengine/compare/v2.99.1...v2.100.0) (2026-12-29)


### Features

* choose the records of an export, in the console and with export --only ([9602262](https://github.com/postalsys/emailengine/commit/9602262ecb68aac8b9ab6db72439485dfcdb326f))
* choose the records of an export, in the console and with export --only ([62692c8](https://github.com/postalsys/emailengine/commit/62692c84e88616c7f1beb5287465a8c4eab8a206))
* end all admin sessions from the console and the command line ([384cb91](https://github.com/postalsys/emailengine/commit/384cb91e101831a4e9b5ac0cd2bc0c76b97fa5f2))
* keep accounts paused across restarts ([223a6a8](https://github.com/postalsys/emailengine/commit/223a6a8866008367778cbbaa44159e1f9b2e187b))
* make the console about admin actions, and let the server say whether it encrypts ([1a94c35](https://github.com/postalsys/emailengine/commit/1a94c356c8c40fb3aa67891a89d9bc3aca6a5dbc))
* make the console about admin actions, and let the server say whether it encrypts ([f53d94c](https://github.com/postalsys/emailengine/commit/f53d94c0ba33b295f126486ae3b80a6f34954760))
* move an instance to another server and check its database from the command line ([95de32f](https://github.com/postalsys/emailengine/commit/95de32f307808c598d979d7aed0d5b55ab9e420e))
* open a control panel in the terminal with emailengine console ([472db6c](https://github.com/postalsys/emailengine/commit/472db6ca0fc45ff19428f8136fd595d70cfef5e0))
* remove the encryption secret from the console, and show secrets only where there are some ([136662f](https://github.com/postalsys/emailengine/commit/136662fd5f7db2968572b2b1ff417b0e4fa14898))
* remove the encryption secret from the console, and show secrets only where there are some ([a535dec](https://github.com/postalsys/emailengine/commit/a535dec09932a9e1dfd1e6d9ef24bda4f159057d))
* terminal console, export and import, doctor ([05144ce](https://github.com/postalsys/emailengine/commit/05144ce6853c7c8a4f814957e7a33da6c64bd08a))
* warn in the console when the Redis database holds no EmailEngine ([fded8f8](https://github.com/postalsys/emailengine/commit/fded8f80053bad11adcb5ddf9e7914eeede2e794))


### Bug Fixes

* do not overwrite a credential that changes while it is re-encrypted ([a15efbd](https://github.com/postalsys/emailengine/commit/a15efbd52f39dbb4136526a995aeacbf4cbd3622))
* findings of the security review of the console ([fc6b29c](https://github.com/postalsys/emailengine/commit/fc6b29ce4b9d8ed1c64eca17a1f34af3a0639fec))
* judge a secret by what the server says first, and never undo a password change ([de148af](https://github.com/postalsys/emailengine/commit/de148af9b44b7f3659662f486569aa548c990d56))
* keep a new encryption secret, queued mail and paused accounts safe when something is interrupted ([72a7aa0](https://github.com/postalsys/emailengine/commit/72a7aa0ed1067cadc56b369e6023fda51ae3fe23))
* keep red for the warning in the dialog for the encryption secret ([a50fa18](https://github.com/postalsys/emailengine/commit/a50fa18f5c5f1c5c43e888c2a91c239b10da2a9e))
* keep the encryption secret when the installer runs again, and give the service a home directory ([09fdf09](https://github.com/postalsys/emailengine/commit/09fdf09a965a318fbd326f5c08b8ecb09ae56988))
* keep the paused state of an IMAP account when its connection closes ([9009870](https://github.com/postalsys/emailengine/commit/900987082f225e7b96749c6dcf7f9a74e4ad8b8a))
* keep the paused state of an IMAP account when its connection closes ([442993e](https://github.com/postalsys/emailengine/commit/442993e0885a570919f94f6bf8ef896d7b67459c))
* list every runtime package in the SBOM ([1e4ce50](https://github.com/postalsys/emailengine/commit/1e4ce501441b7f4df3c4d107649c324e3d3e98b2))
* look up the attachments of a compact Gmail page along with the listing ([ec9dd56](https://github.com/postalsys/emailengine/commit/ec9dd565e43160411e21402ab3ec3d4b80f9cab4))
* make compact message listings cheap, and say which messages have attachments ([b1210ec](https://github.com/postalsys/emailengine/commit/b1210ec8c545e6719ec6ca961506fa1918082a73))
* make compact message listings cheap, and say which messages have attachments ([4897cf7](https://github.com/postalsys/emailengine/commit/4897cf75540aba74a0dae3ee1c11ca623efcefca))
* start the packaged binary without a writable home directory ([d346234](https://github.com/postalsys/emailengine/commit/d346234c992b3907d3b84641d9465237fc4d6f25))
* stop the fast indexer from announcing a new message twice ([dbbfe93](https://github.com/postalsys/emailengine/commit/dbbfe933a79fa8ef51213b4b23752c00702af0d0))
* stop the fast indexer from announcing a new message twice ([9f31754](https://github.com/postalsys/emailengine/commit/9f317549bb378b539ba072f82b00a51ed4715e03))
* tell a client that the account is paused, and test it with Microsoft 365 as well ([ea1b559](https://github.com/postalsys/emailengine/commit/ea1b55968655d97aeaf5dcdbd28c46c16179c5ed))
* the fast indexer announces a new message once ([5373cb0](https://github.com/postalsys/emailengine/commit/5373cb0674dd8be26c51e53fee31f6535da5b4fd))
* update dependencies ([61944b6](https://github.com/postalsys/emailengine/commit/61944b6c93a9a6df055b93fb2c114e40ff9c7b06))
* update ee-client to 2.2.0, for compact lists and message previews ([eaeebd5](https://github.com/postalsys/emailengine/commit/eaeebd521ec4c76a1243ceef0ea2cb4ed1d57e68))


### Reverts

* the fast indexer announces a new message once ([d6868f9](https://github.com/postalsys/emailengine/commit/d6868f9aac66452255f5812ac6a3cedba7fd6dd7))

## [2.99.1](https://github.com/postalsys/emailengine/compare/v2.99.0...v2.99.1) (2026-12-28)


### Bug Fixes

* decide the license and the admin sign-in before the first request ([813035f](https://github.com/postalsys/emailengine/commit/813035fd39ac4871c470762f2d1e652c4e618554))
* describe EmailEngine the same way on npm and in the Docker image ([f5b7262](https://github.com/postalsys/emailengine/commit/f5b7262787742fecbdd27992f288592713f7930f))
* encrypt CalDAV and CardDAV passwords, and warn about a .env that is not loaded ([124aa93](https://github.com/postalsys/emailengine/commit/124aa9388233c27b821f680bbf58b9ed28e2a34a))
* hosted form shows its whole button label and keeps the sub-connections of the link ([54ebf28](https://github.com/postalsys/emailengine/commit/54ebf2853e2ce6c000c9342673ffdc18fdc6eb8d))
* make the API, webhook tests, MCP and admin texts match what EmailEngine does ([3e29c70](https://github.com/postalsys/emailengine/commit/3e29c7016d1912c88f2efbbc15c7136ff7fdf1af))
* name the released version in the SBOM ([544a87f](https://github.com/postalsys/emailengine/commit/544a87f6cf1fe6d8386d51aa03a2ab7873152419))
* report failed moves, deliveries, exports and delegated accounts as what they are ([7b65ecb](https://github.com/postalsys/emailengine/commit/7b65ecb0c832fa76dec2386c390b75ec614db66f))
* update dependencies ([2f4b3be](https://github.com/postalsys/emailengine/commit/2f4b3be2d6279292df98871a4f3940d1817a8457))
* update dependencies ([7b8f558](https://github.com/postalsys/emailengine/commit/7b8f558398824757d329606d4be739a3e01bb5a3))
* use the brand indigo behind the hosted sign-in, unsubscribe and error pages ([3517b02](https://github.com/postalsys/emailengine/commit/3517b02c53bd6b9c93602af5bd13c612ac721644))

## [2.99.0](https://github.com/postalsys/emailengine/compare/v2.98.0...v2.99.0) (2026-12-26)


### Features

* check what a webhook route filter or the AI processing filter selects ([8c9ebee](https://github.com/postalsys/emailengine/commit/8c9ebee1cf9e29bd69de0aaf56344678d2d131a7))
* let an access token move the global webhook target to an allowed host ([e4ba851](https://github.com/postalsys/emailengine/commit/e4ba8513d1bdb33c0a52810f49f8ed86a84de87b))
* list queued webhook deliveries, and test the global webhook target over MCP ([260ff7d](https://github.com/postalsys/emailengine/commit/260ff7df57690c0dcf7dac7e71cb780decf54d77))
* report the health of the instance ([7c773fd](https://github.com/postalsys/emailengine/commit/7c773fd207ab2f2ea102f14d93f8c83a43183f81))


### Bug Fixes

* correct the MCP tool descriptions and tell agents where a person does the rest ([be7f21e](https://github.com/postalsys/emailengine/commit/be7f21e5ea155f220e044b1fc15af9ba19e88047))
* detect new mail reliably on Coremail servers (126.com, 163.com, 188.com) ([d617993](https://github.com/postalsys/emailengine/commit/d617993cf958f3c7f403746db8542ef20ddf65c5))
* hosted form tells which password more mail providers want ([f4094a7](https://github.com/postalsys/emailengine/commit/f4094a7e98868b2dd36b3b72fbb8a515109ced71))
* plainer wording on the hosted account setup form, in every language ([04b6462](https://github.com/postalsys/emailengine/commit/04b6462e3cc419981a07a9b0f3ce79fa7daa7088))
* stop shipping a binary for Intel Macs ([a80ca7b](https://github.com/postalsys/emailengine/commit/a80ca7b072ead332676c8d81c447f53002852e4d))
* update dependencies ([583162d](https://github.com/postalsys/emailengine/commit/583162d8183fe03d9feb0e9ede801dc5ae454a74))
* update dependencies, with the domutils fix for CVE-2026-145164 and CVE-2026-145165 ([209dddc](https://github.com/postalsys/emailengine/commit/209dddcdf1afddfa4f0537737a8264dc5f878779))
* update dependencies, with the nodemailer fix for GHSA-6jq5-7362-344c ([1b2cfd1](https://github.com/postalsys/emailengine/commit/1b2cfd1574d548bf710e6f5950b9939788c3ba1f))
* update dependencies, with the nodemailer fixes for GHSA-7pv9-32cg-2c45 and GHSA-hx48-g5f7-gf47 ([2f0eec7](https://github.com/postalsys/emailengine/commit/2f0eec743ef00e8b3f3a3e1402fc7c3df496922b))
* update dependencies, with the parse5 fix for CVE-2026-133245 ([bdf9ea8](https://github.com/postalsys/emailengine/commit/bdf9ea8265d99679196009fd953a3c3dd76d4525))
* update nodemailer to 11 and refuse addresses that can not be used ([c8b963e](https://github.com/postalsys/emailengine/commit/c8b963e76ee28a8c968cd3e62d9a24059c731801))

## [2.98.0](https://github.com/postalsys/emailengine/compare/v2.97.0...v2.98.0) (2026-12-21)


### Features

* Russian and Ukrainian translations for the public pages ([7d8b330](https://github.com/postalsys/emailengine/commit/7d8b330024d6b4e15c3461f2dbdfeb7be21a212d))


### Bug Fixes

* a new Google service account app no longer lists sign-in scopes to delegate ([3fda958](https://github.com/postalsys/emailengine/commit/3fda9588d4c6057a752f03822e72904ce4930850))
* bump node from `0b01959` to `deb5d66` ([5f1e8f6](https://github.com/postalsys/emailengine/commit/5f1e8f610ca6554fe47ecff0b0732b8fff68d739))
* bump node from `0b01959` to `deb5d66` ([29955d1](https://github.com/postalsys/emailengine/commit/29955d1676b4cdae11765d1528df832c509c9a40))
* Mail.ru OAuth2 accounts keep working past the first hour ([1bce578](https://github.com/postalsys/emailengine/commit/1bce578e0b06f3eddad4e4b05f1854b2d0066690))
* Mail.ru OAuth2 apps show their scopes in the Access card like the other providers ([7d9b75a](https://github.com/postalsys/emailengine/commit/7d9b75a0e523ce2a4e26d10795485b391b3f95c7))
* the Access card says 1 scope, not 1 scopes ([6dcf659](https://github.com/postalsys/emailengine/commit/6dcf659dc5b6e518941f24682f5778b9c9ea9c49))
* the Mail.ru e2e test waits for the re-rendered form before removing a scope ([e0aaf6e](https://github.com/postalsys/emailengine/commit/e0aaf6e7a1a9408631317eec50684eea8f63b7e6))
* update dependencies ([0fdd45c](https://github.com/postalsys/emailengine/commit/0fdd45ca6a954346eb73d9bff1585f5f154232b1))
* update dependencies ([2be4633](https://github.com/postalsys/emailengine/commit/2be46334e08c433d569580b6991d5966956d22c2))

## [2.97.0](https://github.com/postalsys/emailengine/compare/v2.96.1...v2.97.0) (2026-12-19)


### Features

* Markdown message bodies and newContentOnly ([a9403b4](https://github.com/postalsys/emailengine/commit/a9403b4be6edd0b1a58366f7ae9a9b85667fc0b8))
* test a webhook target with a sample of a real event ([1f51436](https://github.com/postalsys/emailengine/commit/1f51436c51105eafbc41541fb5c0d1493169af65))


### Bug Fixes

* a filter starts without condition rows, and the last row can be removed ([54d126d](https://github.com/postalsys/emailengine/commit/54d126da5ec08a5e247f8f30b07022f71b0e8459))
* a form no longer fails with 403 after the device-bound session refresh ([739ad74](https://github.com/postalsys/emailengine/commit/739ad7477cb9c7da5194f33bbd78d03457ea6937))
* a webhook receiver can ask for a pause with Retry-After ([634d10e](https://github.com/postalsys/emailengine/commit/634d10e455904a3245dae196eb5a402a83ca658f))
* an account moved to another IMAP host is no longer counted as having a learned IDLE interval ([7d49aad](https://github.com/postalsys/emailengine/commit/7d49aad4eb228cd3d9620f7b544c810dcd27250d))
* Enter in the account and folder pickers takes the typed text while suggestions are loading ([5fe1a81](https://github.com/postalsys/emailengine/commit/5fe1a81e64c754de8db822009a698f6478e5fcae))
* every response names its request in an X-Request-Id header ([aa1c34e](https://github.com/postalsys/emailengine/commit/aa1c34e6620fcf8eaae9aee35468b78cc4c29458))
* sample webhook payloads for every event, with current fields and fictional data ([80787cd](https://github.com/postalsys/emailengine/commit/80787cdaf2a471e62e577f9a8c69570aaacd8420))
* the Conditions group of the webhook route form and the AI page has its accessible name back ([8eae852](https://github.com/postalsys/emailengine/commit/8eae8522deb6ea90d7a1d0c53603147f4414c320))
* the script variables of the webhook settings only show while a script uses them ([5c46a05](https://github.com/postalsys/emailengine/commit/5c46a0554c227fd48ef7fb5348d0cf14a64cf4f2))
* the two size limits on the webhook settings page have names of their own ([e67c1a2](https://github.com/postalsys/emailengine/commit/e67c1a2889712aeb4ca90f85d623d0bf06d86e97))
* update dependencies ([09a7bba](https://github.com/postalsys/emailengine/commit/09a7bbadbfdf9310e82b60e3cfbce1dd0a85b8f9))
* update dependencies ([ca58cda](https://github.com/postalsys/emailengine/commit/ca58cda7751ce225b17e3740651102c0ac2a7d0c))
* update dependencies ([411c748](https://github.com/postalsys/emailengine/commit/411c7481e31d12a8322e4f52858c8f2e04f0f1aa))

## [2.96.1](https://github.com/postalsys/emailengine/compare/v2.96.0...v2.96.1) (2026-12-14)


### Bug Fixes

* accounts on zxcs.nl (Vimexx) do not learn an IDLE restart interval ([1f830fc](https://github.com/postalsys/emailengine/commit/1f830fc78364c67e3c76e8a0e8a1e2458595a707))
* bump node from `116b800` to `0b01959` ([d7392b4](https://github.com/postalsys/emailengine/commit/d7392b4b5d2ad64c93365da690edb4fcb0a85241))
* compact webhook route and AI filter forms, truncation in route templates ([4bb30a8](https://github.com/postalsys/emailengine/commit/4bb30a83ead69c534ec10dcf8ccc9588d256b0e2))
* learn the IDLE restart interval per account instead of sharing it per server host ([7cae8bb](https://github.com/postalsys/emailengine/commit/7cae8bb53400e055689769ab4fc86fcd325c9bc4))
* report the same operating system in the IMAP ID command from every instance ([de71b07](https://github.com/postalsys/emailengine/commit/de71b07d871765fc72107d3a9af0ef47ee6ebcc2))
* update dependencies ([26635cd](https://github.com/postalsys/emailengine/commit/26635cdb5fd49f71ef2f502b67ccc695b92fe3ad))

## [2.96.0](https://github.com/postalsys/emailengine/compare/v2.95.0...v2.96.0) (2026-12-13)


### Features

* offer the Developer plan and the Starter tier to every instance without a license ([f139866](https://github.com/postalsys/emailengine/commit/f1398660f5c36b16f770ca4867fdeb2f06def431))
* warn before the client secret of a Microsoft OAuth2 app expires ([4968fe8](https://github.com/postalsys/emailengine/commit/4968fe8e6d5d3d8ffdaf99246665edc2597d2bcd))


### Bug Fixes

* check the main mailbox view of Feishu and Lark Mail accounts by default ([3ecbfe0](https://github.com/postalsys/emailengine/commit/3ecbfe0f8de45245ec6196a4c1b6bf6637703767))
* connect the IMAP check of account verification from the configured local address ([62583ae](https://github.com/postalsys/emailengine/commit/62583ae0f0449876ca05d076471d2f20405e92ac))
* download a message another connection just stored on servers that report it late ([e629e58](https://github.com/postalsys/emailengine/commit/e629e5863fa9bb50daf83fadfbf8675f605dc9b5))
* report token renewal failures of API accounts like IMAP ones and reconnect on a new refresh token alone ([5a782c4](https://github.com/postalsys/emailengine/commit/5a782c47ad5eba65c36cebb514f3d5a9dfc800f8))
* say why a multi-tenant app whose accounts are all personal cannot find its home tenant ([e9cb7b7](https://github.com/postalsys/emailengine/commit/e9cb7b7be4b681255bd20a81b870aca6c6b2e630))
* store an account's error before the error state that reports it ([9a96cd6](https://github.com/postalsys/emailengine/commit/9a96cd64d0cf56515dba85b40996e5e9c9793696))
* update dependencies ([0dce94a](https://github.com/postalsys/emailengine/commit/0dce94ad34eee358a81ed8d19591bcb13937078e))

## [2.95.0](https://github.com/postalsys/emailengine/compare/v2.94.0...v2.95.0) (2026-12-10)


### Features

* Finnish, Latvian and Lithuanian translations of the public pages ([24a9eb2](https://github.com/postalsys/emailengine/commit/24a9eb29eede0439d35c0e5c7b10c85ff8ede3b0))


### Bug Fixes

* explain unreadable calendars, keep today's events and the typed address ([bde2cd2](https://github.com/postalsys/emailengine/commit/bde2cd2b35a845837171eb3361ca0bdfcf20e187))
* give the hosted form steps their own headings, and translate the app password step ([0cd46bd](https://github.com/postalsys/emailengine/commit/0cd46bdcd5a659ddb0e29b8f9eab7a8616f220c9))
* keep the choice tab's name and value attributes together ([3c7b0f2](https://github.com/postalsys/emailengine/commit/3c7b0f25bdc40f5ec7433c40fd0611427d784bed))
* keep the segment input's name and value together in the markup ([396feaa](https://github.com/postalsys/emailengine/commit/396feaa9559d79f14fdd4963bd4612e1c8b6b135))
* lay out a tooltip's trigger as a flex box, so a sized marker inside keeps its size ([d6cfec6](https://github.com/postalsys/emailengine/commit/d6cfec68b04416ea365c2b2ca9b59a014a21aba6))
* mark the chosen card with a check instead of a radio circle ([f8d93fa](https://github.com/postalsys/emailengine/commit/f8d93fa8e0de80d2aa00b630dee17f541d47577b))
* name the overflow menu after its toggle for assistive technology ([327de19](https://github.com/postalsys/emailengine/commit/327de1973b92cf7b6e76aff3eddf6e6bef565461))
* replace the radio lists on the MCP and TLS pages with segmented controls ([b64a649](https://github.com/postalsys/emailengine/commit/b64a649e77dc31d439de05d46fa45fa88dcdb8f1))
* restructure the AI, MCP, TLS and Network settings pages ([126a1fb](https://github.com/postalsys/emailengine/commit/126a1fbacc2a2f401aaa791f933be7e51acffa5e))
* say the risk of a security setting in words, and show env-only ones as status ([d9d7b67](https://github.com/postalsys/emailengine/commit/d9d7b67ad9bfe8f0855bb102b48198353efe641a))
* share the toggle card, segmented choice and event picker markup ([4b5a5fd](https://github.com/postalsys/emailengine/commit/4b5a5fd1aa726af6a3b3913607a71a76ee3e0fd1))
* show the worker health dots and keep the queue empty state short ([4830182](https://github.com/postalsys/emailengine/commit/4830182c52414fa4460ab0884adf8d9037dfa9ed))
* tidy the account, gateway, template and email processing pages ([2f9a8f2](https://github.com/postalsys/emailengine/commit/2f9a8f261a4da1f178609af01525562f26f15b0c))
* tidy the webhook, SMTP server and IMAP proxy settings pages ([a4fcad0](https://github.com/postalsys/emailengine/commit/a4fcad053f3e6c2382c3738f64cbd369a3e7f443))
* update dependencies ([ecf3918](https://github.com/postalsys/emailengine/commit/ecf39184620a421895ff1e89830d4e20f8373678))
* write the delivery test result in its summary badges ([b8cb707](https://github.com/postalsys/emailengine/commit/b8cb7070b418fc1d466b96bf09ad7527839d5f49))

## [2.94.0](https://github.com/postalsys/emailengine/compare/v2.93.0...v2.94.0) (2026-12-09)


### Features

* limited licenses for the Developer plan and the Starter tier ([5a57064](https://github.com/postalsys/emailengine/commit/5a57064bc74365a3791282c01e0d3a417356fded))


### Bug Fixes

* an account held over the account cap does not send either ([7fa0c1d](https://github.com/postalsys/emailengine/commit/7fa0c1d740a76059c5dcd57fa339ff2cbba06050))
* choose an OAuth2 app's connection by what each mode trades off ([c05433d](https://github.com/postalsys/emailengine/commit/c05433d35b51f0e8d8aea4ba4e77a8a4ad149a9e))
* connect a Gmail API app only to a Pub/Sub app of its own project ([a3d5a97](https://github.com/postalsys/emailengine/commit/a3d5a97751b7be677efabf1a9f0c295bea6416c5))
* describe every calendar, contacts and tasks endpoint in the API reference ([15eb0ee](https://github.com/postalsys/emailengine/commit/15eb0eef1de4eb625a3653867bc3f6043ceb334c))
* harden limited licenses after the security review ([00b3c9a](https://github.com/postalsys/emailengine/commit/00b3c9aa3038da46ff2b271ff6766e817ee40a65))
* lay out an OAuth2 app's page like its form ([34ecacd](https://github.com/postalsys/emailengine/commit/34ecacd3d2853c75d88b91a31f4d47005abfe588))
* limited license review fixes ([ee75dcf](https://github.com/postalsys/emailengine/commit/ee75dcf6ff7d6575294cd9aa2b086c9325f90b5e))
* list every scope an OAuth2 app asks for on its page ([70d2878](https://github.com/postalsys/emailengine/commit/70d2878b9d4e0a36f30fe8554ba9f7587e0845b4))
* offer the Left out row on every OAuth2 app form ([9a32c4b](https://github.com/postalsys/emailengine/commit/9a32c4bb92b00db4bdc8f0b06ed5a7bd22eb4255))
* regroup the OAuth2 app form's application, credential and sign-in fields ([fb38e86](https://github.com/postalsys/emailengine/commit/fb38e86626bd11e44b0c48466e09c5a4618da5af))
* return the id a managed CalDAV attachment is read and deleted by ([7851933](https://github.com/postalsys/emailengine/commit/7851933a1c4d80d1f40a1a637cbfbab16dfeb48f))
* send an empty Mail.ru payload as no body so a throttled call is still retried ([6821ec9](https://github.com/postalsys/emailengine/commit/6821ec92ac1a0f06fe9c723257db8312234a1be1))
* send Google API updates as PATCH, not patch ([af4891b](https://github.com/postalsys/emailengine/commit/af4891bae1542f8e2628eec2575aafd165018840))
* set an OAuth2 app's access in one table that shows the scopes it requests ([3365102](https://github.com/postalsys/emailengine/commit/33651025c0cc85ad12d157b9f38a66372b838cf5))
* show the scopes to grant while an OAuth2 app is being set up ([44381c1](https://github.com/postalsys/emailengine/commit/44381c1306cb05d9dccab499d1b5342d4dd6601f))
* update dependencies ([04bb5e5](https://github.com/postalsys/emailengine/commit/04bb5e55fe861dafef68e7b4662ccecdd5afb832))

## [2.93.0](https://github.com/postalsys/emailengine/compare/v2.92.0...v2.93.0) (2026-12-08)


### Features

* calendars, contacts and tasks for Microsoft 365, Google and IMAP accounts ([b9f2e05](https://github.com/postalsys/emailengine/commit/b9f2e05eb08da465c35235c1ed74a95ef948684c))
* read and answer meeting invitations received by email ([5160207](https://github.com/postalsys/emailengine/commit/5160207715e7854c06c1764fa9cd7aac793eafb1))


### Bug Fixes

* ask for a CalDAV app password at sign-up when new accounts sync only tasks ([46e4d41](https://github.com/postalsys/emailengine/commit/46e4d4128807c6d1c9c950ac106176fc7fb1978a))
* create a Graph account's change subscription before announcing it connected ([a568c69](https://github.com/postalsys/emailengine/commit/a568c69e8eb79a46783757078b3755b4ae4de503))
* keep the exports of another install on the same host ([d2e45de](https://github.com/postalsys/emailengine/commit/d2e45de918c656d404a8f91e867e12ca09070273))
* name each MCP access section as its own group on the token form ([54609a4](https://github.com/postalsys/emailengine/commit/54609a4a621677ecab42d217ec21a6471c1b92a1))
* say the same thing about the optional User.Read.All permission on the app form and page ([b9cdb93](https://github.com/postalsys/emailengine/commit/b9cdb93a52f15e74dd695077c08d46f149905fff))
* Verify setup no longer says all checks passed when some were skipped ([24999b6](https://github.com/postalsys/emailengine/commit/24999b6268484c3bf31b4181067e18365a64b379))

## [2.92.0](https://github.com/postalsys/emailengine/compare/v2.91.5...v2.92.0) (2026-12-07)


### Features

* code-free filter for which emails go to the AI provider, deprecate the filter script ([2608faa](https://github.com/postalsys/emailengine/commit/2608faacf3fac1b4fe561d3c223d7b567f54f7bb))
* code-free webhook route conditions and JSON templates, deprecate route scripts ([6d09ed4](https://github.com/postalsys/emailengine/commit/6d09ed43c91c5bf93b10e986d97e8bec4539d712))
* create and change webhook routes through the API ([33508aa](https://github.com/postalsys/emailengine/commit/33508aa827e26b1e6a4a4131b45e358df812d93e))
* take the MCP endpoint out of beta ([0e233bb](https://github.com/postalsys/emailengine/commit/0e233bb3f46d65144c679e3861e60223ca36044d))
* trust extra certificate authorities for every outbound TLS connection with EENGINE_EXTRA_CA_CERTS ([cc03527](https://github.com/postalsys/emailengine/commit/cc03527f28791a8207f827f53ba46d5ba894e1a6))


### Bug Fixes

* /health/ready waits until an enabled SMTP server and IMAP proxy are listening ([4b18413](https://github.com/postalsys/emailengine/commit/4b18413c56a1da9b4b823e61dbe22a721532975c))
* a Gmail Pub/Sub notification is no longer held back 30 seconds when its pull loop is replaced ([512d841](https://github.com/postalsys/emailengine/commit/512d841c2bdfa11db7f0ebc6026abbdc699a18b3))
* a hosted form signup with a redirect URL works on an instance without a Service URL ([a63380d](https://github.com/postalsys/emailengine/commit/a63380dde9486e87cf83ae23234326a560e73c40))
* a request the license precondition refuses no longer runs its handler ([ebebc66](https://github.com/postalsys/emailengine/commit/ebebc668c3ad631c4ae30aefc42a3e0296794ed0))
* add safety controls for agents that send mail ([113a6f3](https://github.com/postalsys/emailengine/commit/113a6f304138ef3ed5b83515d823cf589eec436b))
* an instance without a license answers its API with 403 LicenseRequired, and an unknown API path with a JSON 404 ([cf228a2](https://github.com/postalsys/emailengine/commit/cf228a2006d0c731a65c04d0e25a06f2c7c76638))
* announce a Graph message that arrives in the second its account was added ([4b740ed](https://github.com/postalsys/emailengine/commit/4b740ed022a8176b3e40800f6d81766b805f396e))
* announce a new IMAP message that arrives in the second its account was added, or with an older Date header ([133a813](https://github.com/postalsys/emailengine/commit/133a813f83ad2ca537fbe0d5ef19445b82f3aaa1))
* answer MCP initialize again when the builtin tool is in the catalog ([e173aa1](https://github.com/postalsys/emailengine/commit/e173aa15effc4d21e942b50f9625810a7de5e0da))
* connect a Graph account that reads another user's mailbox without User.Read.All ([cd548e9](https://github.com/postalsys/emailengine/commit/cd548e9243a7335b9a4e28c9b63f66d356801f56))
* count outbox retries and send-now against a token's send limit ([63bfc20](https://github.com/postalsys/emailengine/commit/63bfc2033c0a16aaf228f47e7632d3d618fb532d))
* document requiredPermission as the action and group pair it is ([1d17e54](https://github.com/postalsys/emailengine/commit/1d17e54cc9e1aff88e8141096eace6dd41651469))
* generating a hosted form link without a Service URL answers 409, not 500 ([89bcb00](https://github.com/postalsys/emailengine/commit/89bcb008e4c89a1b8afdeb6939e094be7965e914))
* give the admin dropdown menus their menu item roles ([a4204ee](https://github.com/postalsys/emailengine/commit/a4204ee63c7c6b1b0d40909c1962fd34dd9538ac))
* give the admin pages a main landmark and name every dialog by its heading ([cfe525c](https://github.com/postalsys/emailengine/commit/cfe525c686ad52339d25b1fa69c61921b9756887))
* group the account edit form's IMAP and SMTP fields under their headings ([e5241be](https://github.com/postalsys/emailengine/commit/e5241be011c75716c81fb1739c82ced765ec26fb))
* guide agents to their own mailbox and a wake-up route ([47864d1](https://github.com/postalsys/emailengine/commit/47864d1b8e50f5758c05066f1fc1437cb5d46ee5))
* keep a passkey's transports at registration, so the list says what kind of authenticator it is ([e8db251](https://github.com/postalsys/emailengine/commit/e8db2516d8616fc6c5df6fb2b9bd50f91d0d46b9))
* keep reply-only tokens from storing a message to reply to ([a45f85e](https://github.com/postalsys/emailengine/commit/a45f85ec6be21c5a8f9457d80d5ed8c8e7d788de))
* let a test suite shorten the timers it has to wait for through EENGINE_* durations ([0e1850c](https://github.com/postalsys/emailengine/commit/0e1850cf461c6346fff08039f13d62b203280e68))
* let EENGINE_GOOGLE_API_URL, EENGINE_MICROSOFT_LOGIN_URL and EENGINE_MICROSOFT_GRAPH_URL move the provider APIs ([04a42fa](https://github.com/postalsys/emailengine/commit/04a42fa48dd0782cb97f0070115c0f90ed211431))
* let EENGINE_LICENSE_SERVER_URL and EENGINE_RELEASE_INFO_URL move the license server and the release feed ([e45d047](https://github.com/postalsys/emailengine/commit/e45d0471add41f600f083d1bd90b1ed358a2f55b))
* make the code editor toolbar actions buttons instead of links ([914d3ae](https://github.com/postalsys/emailengine/commit/914d3aeed36a59efa5e3eafc34713860c5311834))
* mark the current menu entry and a revealed secret for screen readers, and close a notice before the page has loaded ([3b61ee9](https://github.com/postalsys/emailengine/commit/3b61ee96deae93daf3dd385f7381868f0c2be07f))
* name a reply's recipients in the MCP send confirmation ([8eac36c](https://github.com/postalsys/emailengine/commit/8eac36c9172903d27977e569130949d4fd67208f))
* name each API reference anchor link for its operation, and tell screen readers what is required ([ecb4ad6](https://github.com/postalsys/emailengine/commit/ecb4ad630b26f41446af6f8b2991728795eb9866))
* name each code editor and its controls for the field they edit ([0fcfd3e](https://github.com/postalsys/emailengine/commit/0fcfd3e80c16a1d7aecfabd1427e614c7131b4a9))
* name the condition rows and the hosted form's server sections, and mark the current queue tab ([3f66a3a](https://github.com/postalsys/emailengine/commit/3f66a3a780b6ec1f7403272b629d4312ef0370dc))
* name the TLS page's certificate selects and file buttons, and stack the upload buttons on narrow screens ([678f18b](https://github.com/postalsys/emailengine/commit/678f18b3ff1e5f6f31628da75ae75ec6367c11fe))
* offer a reply-only credential only the tools it can call ([5150230](https://github.com/postalsys/emailengine/commit/5150230fbfec8dd0108c0626a73d70b72a9b0334))
* put the admin sidebar links in a Main navigation landmark, and name the top bar ([a3200d5](https://github.com/postalsys/emailengine/commit/a3200d567fd63f7cf6ad7dabdd7bd6545324cc13))
* read a message the IMAP session has not seen yet ([81bd387](https://github.com/postalsys/emailengine/commit/81bd387ecf8a3c169912717ff52ace2b8279dea0))
* read whole conversations and short message listings ([d79bc43](https://github.com/postalsys/emailengine/commit/d79bc433285df3be03fb0081b6fa3d4731737c40))
* send no TLS server name for an address literal ([a3c34cc](https://github.com/postalsys/emailengine/commit/a3c34ccb9cdc212457fe1884bc172fa7114483ad))
* serve agent documentation and prompts from the MCP endpoint ([5801f85](https://github.com/postalsys/emailengine/commit/5801f8568680c87fbea9075ce8a82ff8c3ca9ee2))
* the webhook route and AI filter forms show the section of an option the browser restores on Back ([3947790](https://github.com/postalsys/emailengine/commit/394779071f9a02fec9c28b7c79e6e5673508a684))
* the webhook route and AI filter forms show the section of the option chosen while the page was loading ([ba9997c](https://github.com/postalsys/emailengine/commit/ba9997c2ea9ef9b44bb66cbcab56e7c713d05e3a))
* tidy the access token and MCP access pages ([35e9287](https://github.com/postalsys/emailengine/commit/35e9287bb204c6f1c2062d4a8331b069f7459c5f))
* update dependencies ([4078249](https://github.com/postalsys/emailengine/commit/407824958fa60d781d5dbcb00cb56b1f75e10396))
* update dependencies ([1e7ea9c](https://github.com/postalsys/emailengine/commit/1e7ea9cac3a4d522d8ad2a02c09190563ca64d9b))
* update dependencies ([7bc01ce](https://github.com/postalsys/emailengine/commit/7bc01cec4eb0147cce24eba29ba11e34a03ef5f1))
* use sentence case across the configuration pages ([c88a1c2](https://github.com/postalsys/emailengine/commit/c88a1c24ad5048a5b5d1e67f56931c3cfac2dfe3))

## [2.91.5](https://github.com/postalsys/emailengine/compare/v2.91.4...v2.91.5) (2026-11-29)


### Bug Fixes

* summarize with email-ai-tools 3.1.0 and convert with email-text-tools 3.1.5 ([01a44a5](https://github.com/postalsys/emailengine/commit/01a44a5185d2e993406725c854eba8121263b47e))
* summarize with email-ai-tools 3.1.0 and convert with email-text-tools 3.1.5 ([5711036](https://github.com/postalsys/emailengine/commit/57110367e7106dcb8f241b5e400d40324adba673))

## [2.91.4](https://github.com/postalsys/emailengine/compare/v2.91.3...v2.91.4) (2026-11-29)


### Bug Fixes

* convert HTML holding a table cell span in the thousands ([2cd6779](https://github.com/postalsys/emailengine/commit/2cd6779d7eb126ec2f899a3cdfdaf92da6d41c9f))
* summarize with email-ai-tools 3.0.10 ([d997afb](https://github.com/postalsys/emailengine/commit/d997afb7addf91fbbc203a42d00e1fef3c75712b))
* summarize with email-ai-tools 3.0.11 ([0cd2502](https://github.com/postalsys/emailengine/commit/0cd25024b91e0a3a705fb1c91a229dd8e120afe2))
* summarize with email-ai-tools 3.0.12 ([a9bf091](https://github.com/postalsys/emailengine/commit/a9bf09125f1cf964f54f40c2b600e7cd290b34c1))
* summarize with email-ai-tools 3.0.13 and convert with email-text-tools 3.1.4 ([c25a9da](https://github.com/postalsys/emailengine/commit/c25a9daac3d0f4c66bbd2ac3c0a8804613dd88c4))

## [2.91.3](https://github.com/postalsys/emailengine/compare/v2.91.2...v2.91.3) (2026-11-28)


### Bug Fixes

* summarize with email-ai-tools 3.0.9 ([d7777e4](https://github.com/postalsys/emailengine/commit/d7777e417f72a6a3e9a285a0d6eb77f51a5ccc33))
* summarize with email-ai-tools 3.0.9 ([46097a9](https://github.com/postalsys/emailengine/commit/46097a91e444b366b68c7f41ec1272062cc758db))

## [2.91.2](https://github.com/postalsys/emailengine/compare/v2.91.1...v2.91.2) (2026-11-28)


### Bug Fixes

* convert HTML holding an element named "constructor" ([0ba609a](https://github.com/postalsys/emailengine/commit/0ba609a82c0306b08bca3def910abd429c82c958))
* summarize with email-ai-tools 3.0.7 ([3ba8b48](https://github.com/postalsys/emailengine/commit/3ba8b4850e2dbb4c2f4c64147378c0376c6af830))
* summarize with email-ai-tools 3.0.8 and convert with email-text-tools 3.1.3 ([fd85907](https://github.com/postalsys/emailengine/commit/fd85907bac38cf27d7e22a4bb7d55947a81c3dd4))

## [2.91.1](https://github.com/postalsys/emailengine/compare/v2.91.0...v2.91.1) (2026-11-28)


### Bug Fixes

* derive the MCP sender-content note from each tool's grant ([d00e1df](https://github.com/postalsys/emailengine/commit/d00e1df6e3c70c00b0f1cb41798aa25bff971675))
* filter a suppression list by reason, source and account ([f94d6a5](https://github.com/postalsys/emailengine/commit/f94d6a59e87f864adb41629cf8bac25a619cda3e))
* filter a suppression list by reason, source and account ([80b69e9](https://github.com/postalsys/emailengine/commit/80b69e9f6359771c40d0e62fb47497da6f14cc19))
* filter pills on the other admin lists and bulk delete on access tokens ([31f6d11](https://github.com/postalsys/emailengine/commit/31f6d11fe8e5614a94c8955c285b0c2eafe57f9c))
* filter pills on the other admin lists and bulk delete on the access tokens list ([781f71c](https://github.com/postalsys/emailengine/commit/781f71ccbc65fdf6bfcaf1aa730c9baabdc41bd4))
* filter the accounts list and act on selected accounts in bulk ([4ad7cd4](https://github.com/postalsys/emailengine/commit/4ad7cd4e7703049c8a9591e27bfe3c1c427c388c))
* filter the accounts list by status, type and domain, and act on selected accounts in bulk ([4cc6d3a](https://github.com/postalsys/emailengine/commit/4cc6d3ac9269d39814f6810d64a564ef8448864c))
* harden the AI summary and the MCP guidance against content written by the sender ([1d924e2](https://github.com/postalsys/emailengine/commit/1d924e2ed24eb28e3c97607cc1cd5cbd33b5b1bf))
* summarize with email-ai-tools 3.0.5 ([1173602](https://github.com/postalsys/emailengine/commit/117360224967983c03d74554420b71e0e43ac735))
* summarize with email-ai-tools 3.0.6 ([bf65bd1](https://github.com/postalsys/emailengine/commit/bf65bd175cdf17da029c378016dffdc861b7724a))
* summarize with email-ai-tools 3.0.6 ([d6ec687](https://github.com/postalsys/emailengine/commit/d6ec68708a08b3a26a66df8e3767ad276bd4ca57))
* tell MCP agents that message content is written by its sender ([6d6af99](https://github.com/postalsys/emailengine/commit/6d6af99175e367a80c4eff07916769d91734b156))

## [2.91.0](https://github.com/postalsys/emailengine/compare/v2.90.0...v2.91.0) (2026-11-26)


### Features

* name the OAuth2 provider in autodiscovery results ([a3c2151](https://github.com/postalsys/emailengine/commit/a3c21513217218a10dad8b7194e19d6cb49145bb))
* offer OAuth2 sign-in when autodiscovery recognizes Gmail or Microsoft 365 ([ff3189c](https://github.com/postalsys/emailengine/commit/ff3189c5de184cbf420085c9e6de6dfac7d6710f))
* offer OAuth2 sign-in when the hosted form detects Gmail or Microsoft 365 ([bba7313](https://github.com/postalsys/emailengine/commit/bba731370e9f083f62df6bf0f5eb19269a9723a8))


### Bug Fixes

* balance line breaks in the hosted form's headings and sign-in copy ([878bf4c](https://github.com/postalsys/emailengine/commit/878bf4c469ba3b0de6f128b5224186c6424d43b4))
* balance line breaks in the hosted form's headings and sign-in copy ([2e829fb](https://github.com/postalsys/emailengine/commit/2e829fb61e30ebdae89e28983a20f0b4e5014b70))
* bump node from `8a32c8c` to `116b800` ([517616b](https://github.com/postalsys/emailengine/commit/517616b6127095c763851ce1abe6155a5c5dead1))
* bump node from `8a32c8c` to `116b800` ([fd78f06](https://github.com/postalsys/emailengine/commit/fd78f062fa86b1a6e1299f41e30e3cabae5c92da))
* flag a rejected Mail.ru OAuth client on the app ([7490e6b](https://github.com/postalsys/emailengine/commit/7490e6b3ecc98b468df0b72468d9334eb5ccd7fc))
* honor a file-backed log level in the main process, add EENGINE_LOG_REDACT_HEADERS ([d2fea14](https://github.com/postalsys/emailengine/commit/d2fea14670afa53617c3da7e8ce7d959a198f55a))
* polish public UI copy and translations ([96a1f01](https://github.com/postalsys/emailengine/commit/96a1f01f36e6fb061f3768888c9270a577d1c43c))
* recognize smtp.google.com as a Google Workspace MX ([c4bb501](https://github.com/postalsys/emailengine/commit/c4bb5010a7deb48a33582ea5f562525493a02ed8))
* recover accounts whose assignment or worker dispatch was lost ([92cfab9](https://github.com/postalsys/emailengine/commit/92cfab95de7e985d4fee67d1074c34c0df339314))
* resolve mail settings for domains that publish none ([90ed041](https://github.com/postalsys/emailengine/commit/90ed0412e9193575e958b4a36467faa0eb7f538e))
* resolve mail settings for domains that publish none ([5cb4bd4](https://github.com/postalsys/emailengine/commit/5cb4bd4c047424e293dd4cf4d896aa8000542666))
* update dependencies ([740e988](https://github.com/postalsys/emailengine/commit/740e9886ffdb37b11d2161632dab55a03adb62bd))
* update dependencies ([d066d88](https://github.com/postalsys/emailengine/commit/d066d8822490772e0c24c606d01ed0f13bbfafd3))
* update dependencies ([e6f506b](https://github.com/postalsys/emailengine/commit/e6f506b82757d66a871da857d3fa6071b4288829))
* update dependencies ([9c73807](https://github.com/postalsys/emailengine/commit/9c73807861a97018fcdbd444fab0789a170ab28c))
* warn about Amazon ElastiCache only when the primary has no replica ([2a97862](https://github.com/postalsys/emailengine/commit/2a97862e8398627c6f1147978ac51caa4e4628c4))

## [2.90.0](https://github.com/postalsys/emailengine/compare/v2.89.0...v2.90.0) (2026-11-20)


### Features

* write inline reply and forward headers in the language of the locale ([454a6dd](https://github.com/postalsys/emailengine/commit/454a6ddc23f9de95f326e8ba55e3e8e0cb67b9a0))


### Bug Fixes

* anchor the AWS WorkMail MX pattern ([1cc357e](https://github.com/postalsys/emailengine/commit/1cc357e58f8678a60a4aeff5a9b5c773126646df))
* connect a Gmail account whose profile carries no history ID ([c7cb645](https://github.com/postalsys/emailengine/commit/c7cb64595c8f868a9c2ea4c6196a501a13f5803b))
* fetch listed Gmail messages ten at a time, not eleven ([ac2e0d3](https://github.com/postalsys/emailengine/commit/ac2e0d31447bf73b1c7a7ed0425bb7b9706b1f9c))
* give a reply or forward a text part when it has no text of its own ([86522b7](https://github.com/postalsys/emailengine/commit/86522b7a3c4547ad72fc8accc5f6266f6353e9d3))
* keep account counter names off Object.prototype ([35d62b0](https://github.com/postalsys/emailengine/commit/35d62b0ee10a3206ee128d941cb0b719f68cf8d0))
* keep an unsaved message in the message browser when its save question is dismissed ([aace267](https://github.com/postalsys/emailengine/commit/aace267ddd763b7647ce92b72b48b4a8bd7e285a))
* keep complaint recipients collected before the feedback report ([09b5e84](https://github.com/postalsys/emailengine/commit/09b5e848b51a8ebb24f2ca584f0466ddcfa0110c))
* leave an account field holding undefined out of the stored hash ([9e96857](https://github.com/postalsys/emailengine/commit/9e968579b165c7462f0c3fb547ed1fd0e011f03f))
* leave optional packages out of the Docker image ([6d00ea1](https://github.com/postalsys/emailengine/commit/6d00ea121364872da597bf07bda2f064ca83c1e1))
* link straight to a message in the admin message browser ([9d881a6](https://github.com/postalsys/emailengine/commit/9d881a6706aae3bc002eeb6295bfa932cd20f7ea))
* load .env with Node's own parser instead of dotenv ([23fd4ad](https://github.com/postalsys/emailengine/commit/23fd4adf0396690557de837b8a2e609f0285de1e))
* load the passkey library on the first passkey request ([2f4280b](https://github.com/postalsys/emailengine/commit/2f4280b4f09eb084ca1d81f6e6519b55a1a543a3))
* look up registrable domains through tldts ([942bd43](https://github.com/postalsys/emailengine/commit/942bd4368dc5c59ea99d8a880f518403df014e05))
* mark a forwarded message $Forwarded only, and even when it was answered ([c52084a](https://github.com/postalsys/emailengine/commit/c52084a86966661bca74f48a5c9cf447d8b7ca99))
* move the Prometheus metrics to @prometheus-io/client ([a2c6f63](https://github.com/postalsys/emailengine/commit/a2c6f63c75c2c3a12bcca62e29fbe932990b74d1))
* plain-text quotes, web-safe font and attachment file size ([779082e](https://github.com/postalsys/emailengine/commit/779082ee6735b475f26fdfcacc52af7a5028ef2a))
* quote a plain-text original in the HTML part of a reply or forward ([2f6a02a](https://github.com/postalsys/emailengine/commit/2f6a02a9f8074ac2070025f03cd2715da48bcd7f))
* raise the Outlook client secret flag when no secret is configured ([6667e8d](https://github.com/postalsys/emailengine/commit/6667e8dea9b42a836b32929606f1e5da29f4479a))
* refuse a missing API token with a 401 instead of a TypeError ([140d88d](https://github.com/postalsys/emailengine/commit/140d88de63c5e7243a46c535c9035072f4561088))
* register the OIDC sign-in route at boot, before discovery succeeds ([a81ee0b](https://github.com/postalsys/emailengine/commit/a81ee0bed1419941ae824718fd316104f5dcc637))
* report the file size of attachments ([79386b3](https://github.com/postalsys/emailengine/commit/79386b39355f3cb023dc5f591460fabb97e68f89))
* resolve @hapi/bell to the root joi 18 ([0b77d15](https://github.com/postalsys/emailengine/commit/0b77d154ee8471f8d665f917b9eec65634a861db))
* return the usual shape from the IMAP attachment list without a body structure ([caaaba9](https://github.com/postalsys/emailengine/commit/caaaba9f7d8c4f588239bc76a5e84f71b6175611))
* send error reports through @sentry/core 11 ([b6531e5](https://github.com/postalsys/emailengine/commit/b6531e52445a059a6f70b44b83887b28015f960d))
* stop an untouched account edit save from reconnecting IMAP ([65ee163](https://github.com/postalsys/emailengine/commit/65ee1639a91ed4ad7a4e57059b0227ddba4f70fa))
* stop re-downloading an API message that came back without content ([ba5e272](https://github.com/postalsys/emailengine/commit/ba5e2721db068abe5345ce3a49b7d67d3f3b99e7))
* stop storing account objects as '[object Object]' ([324c803](https://github.com/postalsys/emailengine/commit/324c8035c1343c0cf904b8feb40efd7dbd451643))
* treat an uppercase GET as a GET when placing an Outlook request payload ([7a55420](https://github.com/postalsys/emailengine/commit/7a55420c93c075048b061b8a98550fce8a32a4ac))
* update dependencies ([d116dbc](https://github.com/postalsys/emailengine/commit/d116dbc09112f170133c22608fd8b880eb78247d))
* update dependencies ([aa47701](https://github.com/postalsys/emailengine/commit/aa47701d5cd9dbe3a0b78effaf4499cab93d0548))
* update dependencies ([2bf0f1b](https://github.com/postalsys/emailengine/commit/2bf0f1b6542dac24e291db973de6f663159de52d))
* update dependencies ([a61a043](https://github.com/postalsys/emailengine/commit/a61a043b8d6b36c21abeebe3cc304b188fba6cd4))
* web-safe HTML of plain-text mail no longer fixes the font ([484c601](https://github.com/postalsys/emailengine/commit/484c6016c6ac10094dde44af3989fef4a4a8ef22))

## [2.89.0](https://github.com/postalsys/emailengine/compare/v2.88.0...v2.89.0) (2026-11-15)


### Bug Fixes

* check a newly registered subscription key soon instead of on the replaced key's schedule ([07e0512](https://github.com/postalsys/emailengine/commit/07e05120483178684c98a604f6549ebdcfa0d895))
* stop the IMAP workers retaining every web-safe HTML message, require Node.js 22.19 ([8b0bc06](https://github.com/postalsys/emailengine/commit/8b0bc064e2485b7b30a6ec1d2f4e1a9b42767125))
* update dependencies ([1e08d01](https://github.com/postalsys/emailengine/commit/1e08d01cca2d381ef7ce9f4702c0d3c0cdcf59c5))


### Miscellaneous Chores

* release 2.89.0 ([ac15c96](https://github.com/postalsys/emailengine/commit/ac15c9699c3a1e59de2389bad8b8daa4a77873d6))

## [2.88.0](https://github.com/postalsys/emailengine/compare/v2.87.2...v2.88.0) (2026-11-10)


### Features

* monthly-plan licenses, and pause instead of removing a lapsed subscription license ([9250815](https://github.com/postalsys/emailengine/commit/92508150ec250fd4d307665ac3cd4dabdbf2aed2))


### Bug Fixes

* accept only provider-verified identities when pinning an OAuth2 account setup ([1e9b6c1](https://github.com/postalsys/emailengine/commit/1e9b6c1ef2360446227b7bee9cd5c328cd573b56))
* close admin sign-in gaps around passkeys, SSO and the password check ([a4c4409](https://github.com/postalsys/emailengine/commit/a4c44090532e423d7cef3e5ee9492e466a67c102))
* do not retry an SMTP delivery that ran into the deadline, and report final failures as final ([48d0983](https://github.com/postalsys/emailengine/commit/48d098362043e5aa080a42addcbec450eee64075))
* e2e overlay flakes, and a confirmation OK that could read as declined ([b3559b3](https://github.com/postalsys/emailengine/commit/b3559b3187e484c781b37c1ce484d7a19095685c))
* end change streams on revocation, remove exports with their account, refuse queue metadata as a job ([53e7948](https://github.com/postalsys/emailengine/commit/53e7948da6b5cbee161a611ebe444696e020a7a3))
* end IMAP proxy sessions on revocation and stop NIL arguments from crashing the proxy ([6e2756e](https://github.com/postalsys/emailengine/commit/6e2756e963780fe285affed519c48f3e79a0d787))
* find an account's exports through an index instead of a keyspace scan ([2ab5ba1](https://github.com/postalsys/emailengine/commit/2ab5ba17bf347deff0467b8d7fc597906bf4a31b))
* keep one account's mail, webhooks and senders from monopolising the shared workers ([381c4fd](https://github.com/postalsys/emailengine/commit/381c4fd03e700b6bfb9be6222b3e5421e90e8720))
* record a confirmation's OK click before the dialog reports closing ([c754c9f](https://github.com/postalsys/emailengine/commit/c754c9fa0207941c601991d3d3ca26098f0b45d1))
* refuse to start when a _FILE secret can not be read and stop disabling TLS checks on Heroku ([71d4191](https://github.com/postalsys/emailengine/commit/71d419116758e40e98d0f94c7c9f398ea2ce536f))
* replace Microsoft 365 IMAP sessions before their access token expires ([500e4d2](https://github.com/postalsys/emailengine/commit/500e4d2b7714337c9bf35b6c3447035c0280dba0))
* update dependencies ([5997ced](https://github.com/postalsys/emailengine/commit/5997cedd1fefd00d4951d0a3d76879d0341e02af))

## [2.87.2](https://github.com/postalsys/emailengine/compare/v2.87.1...v2.87.2) (2026-11-05)


### Bug Fixes

* bind admin sessions to the signing-in device (beta, off by default) ([a62a421](https://github.com/postalsys/emailengine/commit/a62a421eb26ada313c5f556d49477082c5f639b4))
* bind admin sessions to the signing-in device (beta, off by default) ([da02403](https://github.com/postalsys/emailengine/commit/da02403b4f386af47324cfdcf9d505fe5a91ccf7))

## [2.87.1](https://github.com/postalsys/emailengine/compare/v2.87.0...v2.87.1) (2026-11-05)


### Bug Fixes

* bind export encryption chunks to their position in the file ([c138b61](https://github.com/postalsys/emailengine/commit/c138b6145ad0dab33b92d8d5f1571ffd32fc96c3))
* export recovery ownership and sent-marker durability (2.87.1 review) ([5c24113](https://github.com/postalsys/emailengine/commit/5c2411311ee1652ed4580fd53d40f0fdc81bd7f4))
* keep the sent marker until the submit job is recorded as completed ([aecf19f](https://github.com/postalsys/emailengine/commit/aecf19f6ac7a431f87441102e3302228ab1728ad))
* make the Docker health check follow the API's TLS setting, port and bind address ([957dec0](https://github.com/postalsys/emailengine/commit/957dec0923ab359355761bd531d6d08003a3dd05))
* never fail an export another export worker is still running ([74d1755](https://github.com/postalsys/emailengine/commit/74d1755aa2fec63565bae64fcad55153e5294c5d))
* read the TLS mode from &lt;Encryption&gt; in Exchange autodiscover answers ([5a1b7e9](https://github.com/postalsys/emailengine/commit/5a1b7e9e3df33a38b65b80447e6628a8e908223e))
* report a template id with an out-of-range timestamp as not found ([ac043db](https://github.com/postalsys/emailengine/commit/ac043db8d1540a025d8143d1d261cf3d2f1400cb))
* set text.hasMore when an IMAP text part is cut at maxBytes ([f070b5e](https://github.com/postalsys/emailengine/commit/f070b5ea91ad3763936c975a302a23d20d768e69))
* share the worker RPC, token check and new-message steps instead of copies ([ac4cf28](https://github.com/postalsys/emailengine/commit/ac4cf28ae3925bcf4a01373f3c05d51a5c4da8f3))
* standalone fixes for new-folder ids, Redis-refused work, duplicate sends, CLI password and queued exports ([#685](https://github.com/postalsys/emailengine/issues/685)) ([8e934c0](https://github.com/postalsys/emailengine/commit/8e934c0cf9cda2e33cfbdb7a42cfe2a77172523d))
* update dependencies ([56df020](https://github.com/postalsys/emailengine/commit/56df02073fb6a76e984531710fd97fee0163e58b))
* update dependencies ([25ee28f](https://github.com/postalsys/emailengine/commit/25ee28fc5bd5623c4b73b55e0890c027832825cf))
* update dependencies (bullmq 6.5.4, fast-xml-parser 5.12.0) ([5624ee1](https://github.com/postalsys/emailengine/commit/5624ee1844c6ed2f377bbbe7161f21f035d7c943))

## [2.87.0](https://github.com/postalsys/emailengine/compare/v2.86.0...v2.87.0) (2026-10-29)


### Features

* send and read one-time passcodes through the OTP-Token header ([ad2f388](https://github.com/postalsys/emailengine/commit/ad2f388e7fb5532bbd581f5c37c0f5c65525cc96))


### Bug Fixes

* bump bullmq to 6.5.0 and @sentry/node-core to 10.77.1 ([250ec90](https://github.com/postalsys/emailengine/commit/250ec9060e1c392977961f6617e884071e426f86))
* bump nodemailer to 10.3.0, mailparser to 3.13.0 and other dependencies ([ad88bc7](https://github.com/postalsys/emailengine/commit/ad88bc79f5f1c4958ffb3012b09ce7f7f533824b))
* let the AI summary trust Google's authentication header on Gmail API accounts ([78038c5](https://github.com/postalsys/emailengine/commit/78038c5d7828050fd1c94af8d268e7c50081d8df))
* move the Docker image to Node 24.22.2 for the Brotli decoder fix (CVE-2026-111497) ([b6efd8e](https://github.com/postalsys/emailengine/commit/b6efd8e4dc81199cf427185c17e0ffb0933f08be))
* point support links at emailengine.app/support and support@postalsys.com ([795b217](https://github.com/postalsys/emailengine/commit/795b217458cf379699f68e333935ae8066310c1b))
* report the OAuth2 revocation outcome on account delete, and add revoke=required ([cc5908d](https://github.com/postalsys/emailengine/commit/cc5908de9e286ade29e1ad50a835d81f144c827c))
* separate the admin footer links into a labelled link list ([65aa96d](https://github.com/postalsys/emailengine/commit/65aa96d1b4ca540b670ae5c11ca441afa09b67e7))
* update @postalsys/certs to 2.0.3 and smtp-server to 3.21.2 ([d4a1946](https://github.com/postalsys/emailengine/commit/d4a194607a083a47fcc7b9ca772fa52c5d0b67d6))
* update bullmq to 6.4.2 ([4af5825](https://github.com/postalsys/emailengine/commit/4af582514507306dd7b677ad7d3ca4fe3f557e1c))
* update ee-client to 1.10.0 ([6595d46](https://github.com/postalsys/emailengine/commit/6595d46f23dd7cfd7e388641f763d1310c6a3883))
* update imapflow to 2.10.0 ([06928a5](https://github.com/postalsys/emailengine/commit/06928a507fb52696ecae1204e0641a24b43f9359))
* update nodemailer to 10.3.1, mailparser to 3.14.1, ee-client to 1.9.0 and email-ai-tools to 2.4.0 ([8aeafb4](https://github.com/postalsys/emailengine/commit/8aeafb498f663fc749e13da7f1f497a7d577b9ba))

## [2.86.0](https://github.com/postalsys/emailengine/compare/v2.85.0...v2.86.0) (2026-10-22)


### Features

* make the failed-job retention, token log and thread collapse limits settings ([6d297cf](https://github.com/postalsys/emailengine/commit/6d297cf18701827a32ce8ec80a717c289975f781))
* per-account outbox endpoints and account and state filters on GET /v1/outbox ([9536c3d](https://github.com/postalsys/emailengine/commit/9536c3dfba6bf81aed0ac0f01742684e275d594b))
* REST endpoints for failed webhook deliveries ([3dfd5cf](https://github.com/postalsys/emailengine/commit/3dfd5cfe2fa307ed54dd78c7f3f1a7661f8dae19))
* REST endpoints for the admin UI actions that had none ([7a0bc67](https://github.com/postalsys/emailengine/commit/7a0bc6749f683af2e804dc96500774352b2383f3))
* webhooksDeliveryAttempts and webhooksRetryDelay settings for the webhook retry policy ([4e54e99](https://github.com/postalsys/emailengine/commit/4e54e9911cad156ee24f16c77c7b0a2034baedc3))


### Bug Fixes

* accept a duration for EENGINE_GMAIL_FALLBACK_POLL_INTERVAL ([431be3a](https://github.com/postalsys/emailengine/commit/431be3a2e98299f3772727aa2b48cb856b17a524))
* announce that the pre-2.79 token endpoints and legacy SMTP options go after 2027-01-01 ([1a81df4](https://github.com/postalsys/emailengine/commit/1a81df4e67a89b537f12aaf41b66caa66eec1b88))
* announce the removal of the leftover deprecated request fields and the bull-board redirects ([531c411](https://github.com/postalsys/emailengine/commit/531c411d96a1fd2e5e6f6dfd5fca72b3df6a5068))
* answer every API 404 with code NotFound ([ff9c5c9](https://github.com/postalsys/emailengine/commit/ff9c5c9f399a9b55cd6c1f32569d8198e84cfd13))
* bump bullmq to 6.4.0 ([e687a87](https://github.com/postalsys/emailengine/commit/e687a877d644961a7a75447867412b76e59807f6))
* clean failed queue jobs by EENGINE_QUEUE_KEEP_FAILED_AGE instead of a fixed week ([3a404a5](https://github.com/postalsys/emailengine/commit/3a404a5fcd94fed1c1466a5fc69a7fa4fb8477df))
* clean failed queue jobs by the failed-job retention setting ([95fc040](https://github.com/postalsys/emailengine/commit/95fc04085e88a2c22b9a586eb849427847ad426f))
* close the IMAP command connection within the IDLE restart interval ([a659c26](https://github.com/postalsys/emailengine/commit/a659c266b9fb8d48004f1b3022e7dcb5d4229a54))
* count each queue's failed jobs in the same read and the three queues at once for /metrics ([7c47e8d](https://github.com/postalsys/emailengine/commit/7c47e8dcda6d86db626d0a01f8c566a5743304a1))
* cut per-account and per-message Redis round trips on the sync paths ([7e2cefe](https://github.com/postalsys/emailengine/commit/7e2cefed2470a49b2ca4e03466cacf8737c99081))
* declare Node 20.19.0 in engines and warn at startup on an older 20.x ([95b8d53](https://github.com/postalsys/emailengine/commit/95b8d53f7d131eb637cfc878858dad3f957a9d9e))
* decode outbound text parts with libmime and leave a part it can not decode untouched ([efa6406](https://github.com/postalsys/emailengine/commit/efa6406f8d44e8d01c5212e49fd213bb451e9859))
* derive account credential keys off the event loop when loading account data ([a530179](https://github.com/postalsys/emailengine/commit/a53017938e22bc26a8fda4d34664c253f7f0af2b))
* encode custom headers on the raw send path and use nodemailer's own delivery details ([d59b382](https://github.com/postalsys/emailengine/commit/d59b382427ae449907e364b92bef59bdb5691bf6))
* end an IMAP sync pass when ImapFlow finds no mailbox selected, and use its public client API ([8521aeb](https://github.com/postalsys/emailengine/commit/8521aebbd791115f08fbc47ec0f05197547effab))
* extend the export job lock per message, not per batch of 100 ([f22b1d1](https://github.com/postalsys/emailengine/commit/f22b1d1015830e4831f406b94f876a8e37db586f))
* filter a queue listing by account or route on the job data alone ([08300f9](https://github.com/postalsys/emailengine/commit/08300f9e44427fc1a82af267d42b5148548f7f2f))
* give the Docker image a health check and keep its application tree read-only ([0c0b70d](https://github.com/postalsys/emailengine/commit/0c0b70d014645f513ab8db261c0ad8c23265cb14))
* index a full sync's changed messages a chunk at a time and drop deleted ones in the same round trip ([8b49c09](https://github.com/postalsys/emailengine/commit/8b49c0996eb4c73ba9bf3eefd07db501e01166db))
* keep retrying account assignment after the quick retries at startup ([de1c8d6](https://github.com/postalsys/emailengine/commit/de1c8d6b38e436fe01e05def11315a0f713b60db))
* learn the IDLE restart interval of a server that drops idle sessions ([19c3844](https://github.com/postalsys/emailengine/commit/19c384493261881af18f58053191f1850257072c))
* let EENGINE_REDIS_PREFIX and the other lib/consts.js variables be read from a file ([de9ba70](https://github.com/postalsys/emailengine/commit/de9ba705dfa3653f84e3dccf8e91a93fb4579f36))
* let POST /v1/settings clear the overridable settings, and parse their values in one place ([7bcd190](https://github.com/postalsys/emailengine/commit/7bcd1902de9ea078dc947bf64e48304c466a46c4))
* list the GET /v1/settings include flags as chips again in the API reference ([7b5c122](https://github.com/postalsys/emailengine/commit/7b5c122d658eea0bbcaeeb217acc6bf26095e0c0))
* make account flush and delete complete on Gmail API and MS Graph accounts ([7484bdc](https://github.com/postalsys/emailengine/commit/7484bdc9b8976e6502cd628d496cf74f4ab493e8))
* MCP tools for the new endpoints, server signatures and raw message source ([aeb1ae5](https://github.com/postalsys/emailengine/commit/aeb1ae57aaf99ac84a6762316835971ef1bcb9d3))
* name every OpenAPI schema deliberately and describe the terse operations ([4e7bddc](https://github.com/postalsys/emailengine/commit/4e7bddc4f392196190788775b20dc116d1d5d7a9))
* parse envelope recipients and header addresses with mailparser ([378b003](https://github.com/postalsys/emailengine/commit/378b003800d5c9ba0e7b3bc7dec6639cd661f124))
* queue a message through outbox.enqueue() and read its queue settings in one round trip ([54c66d4](https://github.com/postalsys/emailengine/commit/54c66d4407a26fc53d9495feaf5ed88a419b8e61))
* queue export messages a page at a time and write export progress once per batch ([d22d9f0](https://github.com/postalsys/emailengine/commit/d22d9f0e052f0abfbf264051fe0d53b757d207e3))
* queue new messages of an IMAP fast sync in one transaction instead of two round trips each ([ed8cc3f](https://github.com/postalsys/emailengine/commit/ed8cc3f1966615871d4d551eced2c50f467e4a86))
* read only the jobs of the page shown when listing one account's outbox ([2ffbcfe](https://github.com/postalsys/emailengine/commit/2ffbcfe034d705b3e2128638b414ebf1a29e049a))
* read only what the category lookup, webhook clears and account teardown need ([6c3d081](https://github.com/postalsys/emailengine/commit/6c3d081d019a1790b6d14dd3b06efd1b375d180e))
* read the IMAP message index once per chunk in a full sync and stop deleting the wrong entries ([34ca00b](https://github.com/postalsys/emailengine/commit/34ca00bd5d444b9125130263590725747451c317))
* refresh an open IMAP folder before searching it and share waiting sync passes ([2e5c436](https://github.com/postalsys/emailengine/commit/2e5c43693ce7bd5588ddf6fcc8167e42ee3bc3dd))
* refresh the public suffix list ([c72b1e1](https://github.com/postalsys/emailengine/commit/c72b1e1603f9a983557225a147f0383f35e79184))
* refresh the public suffix list ([eed6753](https://github.com/postalsys/emailengine/commit/eed67531b5cbeef1d313fff4f5bbd5bec70051c1))
* report export queue depth, failed jobs, API latency and per-thread heap in /metrics ([269876c](https://github.com/postalsys/emailengine/commit/269876c37366bce9916d771471f97fa01accfb5c))
* report missing IMAP workers from /health and add liveness and readiness endpoints ([f30f561](https://github.com/postalsys/emailengine/commit/f30f5611497b7627c10843283394beb75cad5825))
* resolve a sent message's tracking flags in one place ([1873f3c](https://github.com/postalsys/emailengine/commit/1873f3cabdcf3b000c8fecd1a0b833a9abec2073))
* resolve Gmail categories over IMAP for a whole pass of new messages at once ([710fc6b](https://github.com/postalsys/emailengine/commit/710fc6b9f2e0bd84b58c11b2175a6bb68c9c631a))
* restore the newer public suffix list, and never replace it with an older download ([3f2399a](https://github.com/postalsys/emailengine/commit/3f2399a1f558bad11ed56e386f5b478dcde8ae44))
* resume IDLE after an upload only once the connection is free ([1276c48](https://github.com/postalsys/emailengine/commit/1276c48ca81c6453df7b30da0744711ac296298e))
* search webhook routes by their target URL without its credentials ([c155541](https://github.com/postalsys/emailengine/commit/c155541254209605f11b9b903ed36fb16aee2ce6))
* send an API call's latency with its counter instead of a second message per request ([2822fe2](https://github.com/postalsys/emailengine/commit/2822fe262bc5c4b9f256cf5ae871f5d9f8999d2a))
* show why a first TLS certificate order failed instead of a guessed reason ([43bbdf5](https://github.com/postalsys/emailengine/commit/43bbdf5c6a66dd636cd67a8e0c468f0e228c4a68))
* skip messages deleted mid-listing on Gmail and stop leaking outbox content and download streams ([048b7d6](https://github.com/postalsys/emailengine/commit/048b7d61a2472d955305c5ed91f86d8ce2cd0648))
* stop a full Redis from turning into a worker restart loop ([936b937](https://github.com/postalsys/emailengine/commit/936b9379e22e73668765d48ed97bf9461fcc31bc))
* switch SMTP server authentication per session instead of for every open connection ([2a7c9de](https://github.com/postalsys/emailengine/commit/2a7c9deab05cb0099d848e0a5df181fef0a29936))
* the Gmail watch check reads the stored field through the account's own decoding ([5cbb53d](https://github.com/postalsys/emailengine/commit/5cbb53dd7c009f3f545717e677c88d48956b5765))
* the learned IDLE interval holds on hosts with several accounts and no longer reads its own side effects as a session cap ([808dd58](https://github.com/postalsys/emailengine/commit/808dd58969d8a5497bc2747c2852d019479e0567))
* update dependencies ([e2adc4f](https://github.com/postalsys/emailengine/commit/e2adc4f911e7745ec56ecd9ddb1361f7b222ee64))
* update dotenv to 18.0.9 ([ba55217](https://github.com/postalsys/emailengine/commit/ba55217b67d8682aa1a904265c8e80c742edec87))
* update ImapFlow to 2.6.0, nodemailer to 10.2.0, mailparser to 3.11.0 and the other libraries we own ([a98b458](https://github.com/postalsys/emailengine/commit/a98b458764e25c377379d3d6455f8bc86e17130c))
* update ImapFlow to 2.7.0 and ioredfour to 2.2.0 ([6bed980](https://github.com/postalsys/emailengine/commit/6bed980c867e64707d23b124a4c416df5c68f6e5))
* update ImapFlow to 2.8.0 and mailparser to 3.12.0 ([18023a1](https://github.com/postalsys/emailengine/commit/18023a185024615bad5e28844c4b284bd689a6d1))
* update ImapFlow to 2.9.0 ([1ec9a62](https://github.com/postalsys/emailengine/commit/1ec9a621df418554bc7981d5727e2ffa9ace3f52))
* update mailparser to 3.12.2 ([55cc131](https://github.com/postalsys/emailengine/commit/55cc1310f962bdd99c1e9de2815de5be5978d761))
* write a full sync's new and deleted messages a chunk at a time, and share the new-message enrichment ([bd60313](https://github.com/postalsys/emailengine/commit/bd603135dd1bf81df61f04de9c3614bc2e30e1ba))

## [2.85.0](https://github.com/postalsys/emailengine/compare/v2.84.2...v2.85.0) (2026-10-20)


### Features

* add an API endpoint to resume an account switched off after authentication failures ([6914729](https://github.com/postalsys/emailengine/commit/69147294647ba61dda1554aa67a0f402fa1ab3d9))


### Bug Fixes

* accept cpus for the webhook, submit and export worker counts ([dc19eae](https://github.com/postalsys/emailengine/commit/dc19eaeaf8a6ee364d987b2683daa5e8a2ff4607))
* add resume_account to the MCP tools ([2c61fb2](https://github.com/postalsys/emailengine/commit/2c61fb2ffb180558b52eab13146f67abb92734c8))
* bump imapflow to 2.5.6 and bullmq to 6.3.17 ([5d9dccd](https://github.com/postalsys/emailengine/commit/5d9dccdba899d8e28929f47924feba91b8563cdb))
* bump imapflow to 2.5.8, gettext to 4.2.0, joi-messages to 1.4.0 and templates to 2.1.0 ([8891e9f](https://github.com/postalsys/emailengine/commit/8891e9f67ffa5fd87f1ad6e8954bdbab3314655d))
* bump imapflow to 2.5.9, bullmq to 6.3.19 and email-ai-tools to 2.3.1 ([a9ad209](https://github.com/postalsys/emailengine/commit/a9ad20985a0565d37999b8567298650e5c3ccf1a))
* bump ioredfour to 2.0.0, certs to 2.0.0 and pubface to 1.2.0 ([ec5ae18](https://github.com/postalsys/emailengine/commit/ec5ae18afb371a38f92b1c94c0f652b8a02feede))
* bump libmime to 5.5.2, gettext to 4.1.2, wild-config to 1.7.10 and bounce-classifier to 3.0.2 ([40482cd](https://github.com/postalsys/emailengine/commit/40482cd9558295f10512f29fcb2a7f28ac314f27))
* bump templates to 2.1.1, which formats dates without moment ([63bb897](https://github.com/postalsys/emailengine/commit/63bb89709b7130cd340113fc78000dca9ccb2b1c))
* cap the V8 young generation in the Docker image and the binaries ([7864aa5](https://github.com/postalsys/emailengine/commit/7864aa5a725b93edb60aa365b35a607605e51af0))
* complete the OAuth2 account setup the way the hosted form does ([1a33ecc](https://github.com/postalsys/emailengine/commit/1a33ecc987001e3205a251f8161c89acda76e045))
* decide webhook queueing before formatting the payload ([1b96844](https://github.com/postalsys/emailengine/commit/1b9684485a8c8541b80fc432bab7008a216c1985))
* drop psl and timezones-list for the source data and Intl ([55d9c7b](https://github.com/postalsys/emailengine/commit/55d9c7b8216c9afd2080bfe406165aa1cf8bb7e3))
* expose drafts, bulk message operations and more as MCP tools ([68ef849](https://github.com/postalsys/emailengine/commit/68ef8495b39858b14ada898e613218beaf34cae4))
* expose mailbox create, rename and delete as MCP tools ([faece57](https://github.com/postalsys/emailengine/commit/faece57b4525aa02ad5b799b629216252ec60077))
* log a resumed account once, with the reason it was re-enabled ([d752ed3](https://github.com/postalsys/emailengine/commit/d752ed3d9e1299eb13c3110afc9163ee1ef080a8))
* point the documentation links at the pages' current addresses ([7ce2ca8](https://github.com/postalsys/emailengine/commit/7ce2ca8bf6deb9f4c2df7b0f28ce24cc229eacb9))
* read .mo catalogs with @postalsys/gettext and bump owned packages ([5cf93a9](https://github.com/postalsys/emailengine/commit/5cf93a90f56c00f640a5c9340a83413bef398a6f))
* replace five small dependencies with in-house modules ([93da438](https://github.com/postalsys/emailengine/commit/93da43887c733fe09ea2d722eef4bfb40b3d4b21))
* report the event loop delay of every thread ([2b001fc](https://github.com/postalsys/emailengine/commit/2b001fcf5e1d352a0baeab3f9e2e7846d1db8382))
* stop downloading inline images for messageNew when nothing uses them ([7d63a88](https://github.com/postalsys/emailengine/commit/7d63a881259540c51fabd66fc05c43a49e542b9b))
* stop queueing webhook events that no delivery would send ([5a4921c](https://github.com/postalsys/emailengine/commit/5a4921c06a527ec5911eef78fed1019a07fedc5c))
* use a placeholder for the OAuth2 client secret example ([cd96134](https://github.com/postalsys/emailengine/commit/cd96134fdbd2a396d66f25f0261cf5dbe2166204))

## [2.84.2](https://github.com/postalsys/emailengine/compare/v2.84.1...v2.84.2) (2026-10-18)


### Bug Fixes

* bound what hostile message content and mail servers can make a worker do ([02daa27](https://github.com/postalsys/emailengine/commit/02daa27df82680dfa59c572258c88a576d74d2ad))
* bump @postalsys/email-text-tools to 2.4.24 and @postalsys/ee-client to 1.8.2, embed cid: images only in image attributes ([3d40506](https://github.com/postalsys/emailengine/commit/3d405060828e529156b4df954a3f6b8a5d8e25ae))
* bump @zone-eu/mailsplit to 5.4.24, mailparser to 3.9.41 and imapflow to 2.5.3 ([3266d8d](https://github.com/postalsys/emailengine/commit/3266d8d2518e37b3c40c947a87d258a68e364497))
* bump @zone-eu/mailsplit to 5.4.25, mailparser to 3.9.42 and imapflow to 2.5.4 ([76415b0](https://github.com/postalsys/emailengine/commit/76415b0dd58ea202a671e198f6fe9cae9d35d6f0))
* bump libmime to 5.5.1, libqp to 3.0.1, libbase64 to 1.4.1 and nodemailer to 10.1.7 ([a934ba7](https://github.com/postalsys/emailengine/commit/a934ba79964c2b58abae056adcb0a4544f872eb4))
* bump node from `ebfe2f9` to `44fce69` ([#676](https://github.com/postalsys/emailengine/issues/676)) ([54a6b87](https://github.com/postalsys/emailengine/commit/54a6b87ad04a9dbad0e91ed20bc179dd11235c48))
* bump nodemailer to 10.1.5, joi to 18.3.0 and the owned packages that pinned the previous releases ([8faa692](https://github.com/postalsys/emailengine/commit/8faa6926c6d025e77ba17eac027e671782d7b527))
* bump nodemailer to 10.1.6, smtp-server to 3.20.1 and mailparser to 3.9.45 ([bcf583e](https://github.com/postalsys/emailengine/commit/bcf583e94390c90574733e76ec04f7ac78558402))
* bump the owned dependencies to the releases of the 2026-10-16 security scan ([2cbd569](https://github.com/postalsys/emailengine/commit/2cbd5691cfed2a9103e021b334c62451228504fe))
* close the paths a bound or narrowed API token could use to reach other accounts ([c87c861](https://github.com/postalsys/emailengine/commit/c87c8612e41e92bc5abf79c8d3e42978b4d91364))
* derive a separate signing key per purpose from the service secret ([1fa3368](https://github.com/postalsys/emailengine/commit/1fa336891015dab0b184689412fd02d263dcb6c2))
* document the TLS options in the API reference and keep the admin modules within their size budgets ([9d96a0c](https://github.com/postalsys/emailengine/commit/9d96a0c5d2f5a17f7a2bbc4beff6869f3be919c1))
* give admin sessions a lifetime, count only failed sign-ins and ask for the password before enabling TOTP ([d08d3ab](https://github.com/postalsys/emailengine/commit/d08d3ab6c0af99652699b9d007a3e8678f97b115))
* harden the IMAP proxy and the SMTP listener against unauthenticated clients ([34ebdad](https://github.com/postalsys/emailengine/commit/34ebdad6201ba7ba73d3c20e25bf029782e80beb))
* keep account ids apart in Redis keys and URLs, and bound licenses, mail merges and stored secrets ([c9d3547](https://github.com/postalsys/emailengine/commit/c9d3547ddf06033022eb8833186efeb00b78847a))
* keep narrowed tokens off the webhook target, bound slow webhook targets and stop secrets leaking through logs and error payloads ([40ce6cb](https://github.com/postalsys/emailengine/commit/40ce6cbac9b77ea47adf0dc62f9146c5df3842f2))
* keep STARTTLS opportunistic for an IMAP account that opts out of requiring it ([42cac3a](https://github.com/postalsys/emailengine/commit/42cac3ab1a96cf6e0d6d93389dec06e01cdabc4b))
* penalise only timed-out webhook targets, log hapi's internal request errors and run the integration tier against cleartext mocks ([4578cc6](https://github.com/postalsys/emailengine/commit/4578cc674215a09b3d98cc28640007c883eec62a))
* save the webhook and OAuth2 app forms when a list field is not sent ([8157671](https://github.com/postalsys/emailengine/commit/81576712c91ead5374631e16d864bfd6a9856ddc))
* share the helpers the security fixes duplicated and move each rule to where it covers every caller ([b9ba3ec](https://github.com/postalsys/emailengine/commit/b9ba3ecf44599c861741e50b7f3940eaa54a3c56))
* treat an unreachable network as a transient connection failure ([b0b4dd5](https://github.com/postalsys/emailengine/commit/b0b4dd5cb56658a8d48f62392bb83a369db265d0))
* trim the line ends of a text body in linear time when rendering it as html ([d5d30cd](https://github.com/postalsys/emailengine/commit/d5d30cd12bc141c7aeb8d4d2f0f254e550519dd4))

## [2.84.1](https://github.com/postalsys/emailengine/compare/v2.84.0...v2.84.1) (2026-10-15)


### Bug Fixes

* assign accounts again when every IMAP worker restarts after a Redis reconnection ([2200319](https://github.com/postalsys/emailengine/commit/22003191c041f03346031518d3a5a8aec715ba91))

## [2.84.0](https://github.com/postalsys/emailengine/compare/v2.83.2...v2.84.0) (2026-10-15)


### Features

* **admin:** replace bull-board with an in-house queue browser ([4215616](https://github.com/postalsys/emailengine/commit/4215616552c92762212c021ab2c0768884aa487b))
* per-account IDLE restart interval (imap.maxIdleTime) ([25e5cb7](https://github.com/postalsys/emailengine/commit/25e5cb761d39a33304f9219dccad4f9bc0c336a6))


### Bug Fixes

* **admin:** format the queue help panel and keep a leading kebab menu on the page ([ed51305](https://github.com/postalsys/emailengine/commit/ed513050da555d195ba9937a82f216bff053cd9e))
* **admin:** move a queue entry's actions to the page header and explain what the queues keep ([9ace194](https://github.com/postalsys/emailengine/commit/9ace19484818f6f0951bb53bbfb8ea0826a23f40))
* **admin:** post queue entry actions as plain forms ([e335331](https://github.com/postalsys/emailengine/commit/e335331a56c994f08c2e051444378d93e1cefa67))
* **admin:** say which bound decides the failed-entry count on the queue page ([7224cd7](https://github.com/postalsys/emailengine/commit/7224cd742cd3760bca46b4a748eb54bd73020ec8))
* **deps:** update bullmq to 6.3.15 ([b58b632](https://github.com/postalsys/emailengine/commit/b58b63233aa0aedad57c4816ad3d937089161e56))
* **deps:** update imapflow to 2.4.3 and dotenv to 18.0.8 ([c28955b](https://github.com/postalsys/emailengine/commit/c28955bbcedc20748745016fcec397e2603e85c3))
* **deps:** update nodemailer to 10.1.1, imapflow to 2.4.2 and libmime to 5.4.8 ([ff766dd](https://github.com/postalsys/emailengine/commit/ff766dd89ea1de9cdb72673cec14adb7c9bb90ff))
* skip DSN parsing when the message was expunged before it was downloaded ([44113d5](https://github.com/postalsys/emailengine/commit/44113d55fd2f89902536a3ef3074b9fa27a4838b))

## [2.83.2](https://github.com/postalsys/emailengine/compare/v2.83.1...v2.83.2) (2026-10-10)


### Bug Fixes

* close connection and error handling gaps from the TLS/TCP audit ([c858c05](https://github.com/postalsys/emailengine/commit/c858c059eb26be91f485ba0841c306e2fcfae232))
* **deps:** update nodemailer, imapflow, mailparser and smtp-server ([5e9ef89](https://github.com/postalsys/emailengine/commit/5e9ef89e3a2bb2ff56f8a4b2c355470d2adff171))
* **deps:** update smtp-server to 3.19.21 ([c53de63](https://github.com/postalsys/emailengine/commit/c53de63f025281ba64e740895a9076097a15c8ae))
* treat a stalled response body as a transient network failure ([a33a161](https://github.com/postalsys/emailengine/commit/a33a161a71bb795bf8bf8de49d2afd9cac52fe92))

## [2.83.1](https://github.com/postalsys/emailengine/compare/v2.83.0...v2.83.1) (2026-10-08)


### Bug Fixes

* ask a service account app's purpose before its authentication method ([42ac521](https://github.com/postalsys/emailengine/commit/42ac521021fabe8976fd86f13da6e8c6d1707ac3))
* close the attached service account review findings ([d567ad8](https://github.com/postalsys/emailengine/commit/d567ad866f90e0ced6b2b1d8fa722e7a74d6ac25))
* drop the beta label from the export API ([21df0b0](https://github.com/postalsys/emailengine/commit/21df0b0e4ad5bb1ef18ce3eb916fa77e9028075d))
* keep the OAuth2 app routes inside their size budget ([8a72c20](https://github.com/postalsys/emailengine/commit/8a72c20188aad62d7cb32401d98869c1ed96a75a))
* rework the OAuth2 app form around what each app connects with ([a000412](https://github.com/postalsys/emailengine/commit/a000412ecc2c233f9fb4cc50fe8486904692a8ba))

## [2.83.0](https://github.com/postalsys/emailengine/compare/v2.82.2...v2.83.0) (2026-10-08)


### Features

* **oauth2:** authenticate Cloud Pub/Sub apps as the attached Google Cloud service account ([0b3e433](https://github.com/postalsys/emailengine/commit/0b3e43345c905b5f8afa5eea716bd56ec703d60b))


### Bug Fixes

* accept sender and recipient addresses with a local part over 64 octets ([96e813d](https://github.com/postalsys/emailengine/commit/96e813dae325648e954b607276471e87789cf3cd))
* **deps:** update imapflow to 2.3.0 ([a2a0097](https://github.com/postalsys/emailengine/commit/a2a00970ba93a88bdd3da337eb225ec192b569a4))
* **deps:** update imapflow, nodemailer, mailparser, smtp-server and templates ([27b1690](https://github.com/postalsys/emailengine/commit/27b169034c5743303daca354f0b30c1805d8a0e9))
* label the local address strategies by the traffic they cover ([a116220](https://github.com/postalsys/emailengine/commit/a1162205bb3365ac997b5d5830631eb643fbf375))
* route API account HTTP traffic through the account proxy and local address ([a3884e1](https://github.com/postalsys/emailengine/commit/a3884e15e6c7e7cf747f515ebb647785d01007e8))
* **security:** keep the global webhook headers off account-level targets, and close the other findings of the 2026-10-06 review ([8b89a61](https://github.com/postalsys/emailengine/commit/8b89a612b85f0d645d16fde56452719a4dd68f6a))
* show the TLS page's Check reachability and Request buttons as busy while they run ([173b72c](https://github.com/postalsys/emailengine/commit/173b72c5712ff89bc167630334241803b4c1d844))

## [2.82.2](https://github.com/postalsys/emailengine/compare/v2.82.1...v2.82.2) (2026-10-05)


### Bug Fixes

* **outlook:** keep polling an account whose subscription fails but whose mailbox can be read ([a563624](https://github.com/postalsys/emailengine/commit/a563624137b14c66b0c10bf431139656c5da0c7c))

## [2.82.1](https://github.com/postalsys/emailengine/compare/v2.82.0...v2.82.1) (2026-10-05)


### Bug Fixes

* carry the GatewayNotFound code in the 404 response body ([43af659](https://github.com/postalsys/emailengine/commit/43af65915bc6daa77bbf1612860eb40e62ed93ef))
* check every PTR record when filtering scanner opens and clicks ([ebcd78b](https://github.com/postalsys/emailengine/commit/ebcd78b7957c925b5dc454415f7d9706b17d4a21))
* classify a wrapped transport failure as the outage it is ([a8d63a8](https://github.com/postalsys/emailengine/commit/a8d63a841fcdb55faa619656bb43d2008c0ce3e2))
* correct the descriptions and comments that disagreed with the behavior ([dcdc3e9](https://github.com/postalsys/emailengine/commit/dcdc3e9b994ab137afe5769790d8c9cd5a227233))
* declare the token-request fields the error record actually carries ([23fd0e4](https://github.com/postalsys/emailengine/commit/23fd0e4f8ad2de79bb251cc72eefb2736f1a541e))
* **deps:** hold pino at 10.3.x, which 10.4.0 made unbundlable ([4c4e7e3](https://github.com/postalsys/emailengine/commit/4c4e7e32bfde6a079bce796a15b2b85f6374c312))
* **deps:** update @sentry/node-core, pino, eslint and supertest ([9c5b9d5](https://github.com/postalsys/emailengine/commit/9c5b9d51c7a1e8ffd11adecd5181c9b4461bb34c))
* **deps:** update imapflow, mailparser, nodemailer and smtp-server ([ef14661](https://github.com/postalsys/emailengine/commit/ef1466115acc3dc727e1b46b08fd194dd3f90beb))
* **deps:** update imapflow, nodemailer, mailparser and the libbase64 chain ([9c8971e](https://github.com/postalsys/emailengine/commit/9c8971e345cfada10f875ca1086ea010b10ada91))
* describe hasMore the way both backends behave ([8b0bc19](https://github.com/postalsys/emailengine/commit/8b0bc19b32adf8fdb3c5095551ad75417430ba8a))
* document progress.networkRouting where the outbox entry carries it ([593e390](https://github.com/postalsys/emailengine/commit/593e390e38964e8f57359b421a2d2825a50be1cb))
* follow an autodiscovery in-response redirect anonymously ([554068e](https://github.com/postalsys/emailengine/commit/554068e322bc7f2daf67ad1841900c420e9d3da1))
* hold MCP text results to the result cap, newest-first for a log ([d44c648](https://github.com/postalsys/emailengine/commit/d44c64834bf86b36ee0ffe4cdd56da96a8733718))
* let POST /v1/gateway generate the gateway id ([6901349](https://github.com/postalsys/emailengine/commit/6901349bcfb25fe2c3995a1c0d2a8fe54fd10ba7))
* let the CLI issue the mcp-manage scope, with explicit grants ([84565d1](https://github.com/postalsys/emailengine/commit/84565d149d7661390c8c75e8a737fa14a628f238))
* make the export retention and per-message size limits settable ([c6e6930](https://github.com/postalsys/emailengine/commit/c6e6930d6619ae8ceb96a70ac151707db86de7d6))
* move the nextAttempt retry timing into the module that owns the job phase ([24defb8](https://github.com/postalsys/emailengine/commit/24defb839c725f0f6abdee3bd7f08a395f92aa77))
* name the token endpoint when a credential request cannot reach it ([a0748bc](https://github.com/postalsys/emailengine/commit/a0748bc61943f107fdaf18d01cf02e9f1b899c8b))
* offer all five special-use folder overrides on the account form ([d7faa2d](https://github.com/postalsys/emailengine/commit/d7faa2d6a39984fb4ccbf0e41026abcc279aec13))
* offer the Gmail API base scope to a service-account app ([fc23ea2](https://github.com/postalsys/emailengine/commit/fc23ea2a39142c0cb561d687b4d0be862068a6bc))
* **outlook:** recover messages whose Graph notification was silently dropped ([f0ea5c1](https://github.com/postalsys/emailengine/commit/f0ea5c19fd6835d23a6665c1431bc3f0a054dde2))
* perform the autodiscovery steps that name another endpoint ([83a4f6c](https://github.com/postalsys/emailengine/commit/83a4f6cd43ad523062acfed4674a0e8bde194891))
* print the api.proxy default the server actually applies ([c611661](https://github.com/postalsys/emailengine/commit/c6116611b607dd0e7011e3ed93eefaa45e80c4f4))
* read EENGINE_WORKERS_EXPORT, which the Workers page already named ([f397492](https://github.com/postalsys/emailengine/commit/f397492cbfd6a05a55b31ce1c1e0518f6a7e7743))
* read every EENGINE_ variable through the one helper ([b58bfec](https://github.com/postalsys/emailengine/commit/b58bfeccfc18ff39ec841e4e737a4a1299cc499d))
* record a delivery failure the SMTP error table cannot describe ([01d749f](https://github.com/postalsys/emailengine/commit/01d749f7c3d67d54af0a5abbdfab0f52ec69e233))
* report a parked IMAP account as an IMAP account ([0be8f56](https://github.com/postalsys/emailengine/commit/0be8f568719143919c2fa67300969a300050a15c))
* run the Docker Compose command setup-production.sh checked for ([e0e7272](https://github.com/postalsys/emailengine/commit/e0e7272bd481ca5ce6362ee559fdaca04f3730b1))
* say that a Graph subscription failure is what connectError can mean ([a073622](https://github.com/postalsys/emailengine/commit/a0736226cdb4b7ef59bbb6f1b9221035575280f7))
* say what happens to the workers when there is no active license ([0b97e05](https://github.com/postalsys/emailengine/commit/0b97e056bda19904b385b8441c5c72eca74d8392))
* say what makes an OAuth2 app API-based ([d54f8eb](https://github.com/postalsys/emailengine/commit/d54f8eb51ada78844418ee0d09509339f8a2f2ae))
* say when a file-backed secret resolves differently than it used to ([f4712fa](https://github.com/postalsys/emailengine/commit/f4712fa1b58608a4141f0b3e8c9c7231307db477))
* stop a failed quota lookup from failing the account it belongs to ([dd45dac](https://github.com/postalsys/emailengine/commit/dd45dac933dbb11f27eb2ad41b6eba2ca2e4985d))
* stop advertising verify_oauth2_app to an account-bound MCP credential ([441dc3f](https://github.com/postalsys/emailengine/commit/441dc3f00b3290355e49e295795c36b576fe2f04))
* stop the account form wiping the folder overrides it does not show ([fc3d5eb](https://github.com/postalsys/emailengine/commit/fc3d5eb7ccc74ef3d3a2d01416fce0641828ef1a))
* strip skipped scopes on every Microsoft cloud, not just the global one ([d74ab26](https://github.com/postalsys/emailengine/commit/d74ab260347424d9cd3b95954ddd09a18a06d513))
* tighten the MCP account binding, result cap, outbox retry time and CLI scopes ([a54a448](https://github.com/postalsys/emailengine/commit/a54a448294b17eaa84635ffc1ebb6e7f03561b37))
* verify the hd claim for a Workspace-only OAuth2 application ([5fbb322](https://github.com/postalsys/emailengine/commit/5fbb3228d634f65dab654bd9370d54611e2f0981))

## [2.82.0](https://github.com/postalsys/emailengine/compare/v2.81.2...v2.82.0) (2026-10-01)


### Features

* check incoming mail in code before the AI reads it, and pick the model from a list that says what each is for ([cf6f3a6](https://github.com/postalsys/emailengine/commit/cf6f3a6fda2d7c67a7f178b9c10e5014fc497e48))
* deliver the AI summary as the model returned it, and count its usage ([854ef18](https://github.com/postalsys/emailengine/commit/854ef18f1f8969bdcabe34b5a3a99c6ee2fc71e8))
* remove embeddings generation ([f4ddd90](https://github.com/postalsys/emailengine/commit/f4ddd908326bf6489ebbbdbf3421a291043ce8f0))
* remove the Document Store ([56df159](https://github.com/postalsys/emailengine/commit/56df159e4838d7b3052dadb8c30d8ac1e85f4e12))


### Bug Fixes

* assert the literal cap on the continuations sent before the refusal ([1aa24dc](https://github.com/postalsys/emailengine/commit/1aa24dc9d6cbd2a2b8b33b4dc8f5fd328ab435bb))
* close the findings of the 2026-09-28 codebase audit ([2db748f](https://github.com/postalsys/emailengine/commit/2db748fc9879d577d3a9634fd6676149c91c1219))
* count announced literals against the IMAP proxy cap at continuation time ([51b73d2](https://github.com/postalsys/emailengine/commit/51b73d2f498e2d1fcd85861104ad89f65f184879))
* **deps:** update libmime, mailsplit, imapflow, mailparser and email-ai-tools ([943d2f5](https://github.com/postalsys/emailengine/commit/943d2f5891a88ff040fc2b7b3eb590c16cc498c6))
* **deps:** update nodemailer, smtp-server, mailparser, email-content and email-ai-tools ([af7aa9f](https://github.com/postalsys/emailengine/commit/af7aa9f5a46fb20409c9d8a3bd64be63c6593700))
* drop the trusted authentication servers setting from the AI page ([0b01c7e](https://github.com/postalsys/emailengine/commit/0b01c7e04c80e4dc60bf3bcf6b11e3114e9bd9ff))
* **imap:** measure the stale view quiet period from the UIDNEXT the primary knows ([a3044a1](https://github.com/postalsys/emailengine/commit/a3044a1ddbdae50298ebc3f61a909102360548dd))
* **imap:** reconnect a primary connection whose view of the main mailbox stopped moving ([442955c](https://github.com/postalsys/emailengine/commit/442955c41ef2f0fa4898e089056d2ee9fa7a2fdd))
* match the model picker's search term by term and rank the answers ([632754e](https://github.com/postalsys/emailengine/commit/632754e3e2110431caedb6f6ba391a3367b58df9))
* **outlook:** keep draft replies threaded on MS Graph accounts ([1ec3c6a](https://github.com/postalsys/emailengine/commit/1ec3c6a1485ee4fd649060e6fd2f137b01d87975))
* read the browse page session token from its hidden input in the e2e spec ([eea4a58](https://github.com/postalsys/emailengine/commit/eea4a58d5d15779c322fa52b9cc03b14284f2104))
* update ImapFlow to 2.2.1 ([a007b46](https://github.com/postalsys/emailengine/commit/a007b46ab68add12486ad11e6bef84db53777974))
* use only FIPS-approved primitives, so an instance runs on a host whose OpenSSL is in FIPS mode ([5070de0](https://github.com/postalsys/emailengine/commit/5070de07d5ac4c64bfa252766b965e9602407497))

## [2.81.2](https://github.com/postalsys/emailengine/compare/v2.81.1...v2.81.2) (2026-09-27)


### Bug Fixes

* **api:** check isBounce for messages in the Inbox only ([de05eff](https://github.com/postalsys/emailengine/commit/de05eff7d684cd7beeb227a912afa6aa0988b421))
* **api:** decide isBounce at fetch time instead of storing a marker ([2c81311](https://github.com/postalsys/emailengine/commit/2c813117f95757c6cf656ae3f904042c3b458a7a))
* **api:** remove the bounces field and the store behind it ([b67acb9](https://github.com/postalsys/emailengine/commit/b67acb9618754a108e32e4bafbef0b05d4773ade))
* **api:** report isBounce and relatedMessageId in message responses ([b551bfd](https://github.com/postalsys/emailengine/commit/b551bfd7457466e8f51ff77540d0bb4afd59eb21))
* **deps:** update dependencies, hold @sentry/node at 10.x ([6c74381](https://github.com/postalsys/emailengine/commit/6c7438108559fa5eef36a022756515f623ac965f))
* **deps:** update imapflow to 2.0.6 ([07d5ea7](https://github.com/postalsys/emailengine/commit/07d5ea7eb42cdb01fd9a091db043837ecd8e58d3))
* **deps:** update imapflow to 2.1.0, dedupe nodemailer and undici ([13da944](https://github.com/postalsys/emailengine/commit/13da944e7ffee2943a91bfd4a0ade21b60c8f2b1))
* **docker:** bump the node:24-alpine base image digest ([0cb6d23](https://github.com/postalsys/emailengine/commit/0cb6d23a8e975e09bce10158434332b3f1131e89))
* **gmail:** retry new messages that fail on a transient API error ([f7d45f9](https://github.com/postalsys/emailengine/commit/f7d45f9edc1afaaf44b0d145caddb13aef0e76c1))
* **imap:** run the shared arrival checks instead of IMAP wrappers ([26cd53c](https://github.com/postalsys/emailengine/commit/26cd53c771ed8f6abbd740c22ef62319b54401a8))
* **imap:** share the bounce shape check with the API clients ([a0302a2](https://github.com/postalsys/emailengine/commit/a0302a2ff40ab62f8fd5dfc68f26cbc9175d0059))
* **imap:** share the complaint shape check with the API clients ([90a9825](https://github.com/postalsys/emailengine/commit/90a9825044fc024cf5977c5c56ccf5a484973cd4))
* **imap:** share the delivery-report shape check with the API clients ([aa777df](https://github.com/postalsys/emailengine/commit/aa777dfefbe8047f7b7a6df7000fb95b89189a2c))
* keep assigning accounts when an IMAP worker exits mid-assignment ([ed87eee](https://github.com/postalsys/emailengine/commit/ed87eee43ff6eba3b53d6556d7fc33e6ebfca0dc))
* keep throttled IMAP arrivals and harden the deferred change retries ([4830bb4](https://github.com/postalsys/emailengine/commit/4830bb451c5ee166c2ee0e6beef9cc759424341a))
* **outlook:** recover missed Graph notifications durably ([ff0eca6](https://github.com/postalsys/emailengine/commit/ff0eca6dbdfdbda34776b0b5c92b9c07cfbe5d04))
* **outlook:** retry change notifications that fail on a transient Graph error ([9d1301c](https://github.com/postalsys/emailengine/commit/9d1301cff3bd2b505e0d3402c40c2eefaf1c44ed))
* **submit:** warn when the sent copy is skipped for lack of a Sent mailbox ([47fd10b](https://github.com/postalsys/emailengine/commit/47fd10bdef5dc732265b10619122456d574942de))
* **sync:** defer Gmail and Graph changes that fail on a transient error ([b778adf](https://github.com/postalsys/emailengine/commit/b778adfab637ce7b2afc801e7eedd4f31f3a50a9))

## [2.81.1](https://github.com/postalsys/emailengine/compare/v2.81.0...v2.81.1) (2026-09-15)


### Bug Fixes

* update dependencies to latest versions ([cd8b72c](https://github.com/postalsys/emailengine/commit/cd8b72c21aa07f8437aa0aebaccbbb40c7ea9c0a))

## [2.81.0](https://github.com/postalsys/emailengine/compare/v2.80.1...v2.81.0) (2026-09-13)


### Features

* **autodiscovery:** let the API carry credentials and the hosted form skip the settings step ([f78b62e](https://github.com/postalsys/emailengine/commit/f78b62ec910899f7de83fbc972a44858f024b6ac))


### Bug Fixes

* **api:** skip the server settings step by default for minted setup links ([2c43c60](https://github.com/postalsys/emailengine/commit/2c43c6075614e9765160628a49d1e97f0f94f1c6))
* **deps:** move the packages that pin nodemailer onto 10.0.9 and dedupe the tree ([db2abd8](https://github.com/postalsys/emailengine/commit/db2abd80319f9ab61406b1d222e357ffbd9ec8b0))
* **deps:** update bull-board and simplewebauthn ([66ab196](https://github.com/postalsys/emailengine/commit/66ab196f623041a048b32817ad28352e97b3b336))
* **deps:** update joi-messages to 1.1.3 for the Joi 18 validation messages ([c62b34c](https://github.com/postalsys/emailengine/commit/c62b34cc56fd9ca221cdf1e990ac6145c7536236))
* **deps:** update nodemailer to 10.0.8 across the packages that pin it ([6dc08f7](https://github.com/postalsys/emailengine/commit/6dc08f7ae47db4a7f537d8a13c3004aa9983a690))
* **docker:** bump the node:24-alpine base image digest ([7e6808b](https://github.com/postalsys/emailengine/commit/7e6808be64cc099611746492c71fad2b701bdfcf))
* **docker:** health-check the container over 127.0.0.1, not localhost ([31ab205](https://github.com/postalsys/emailengine/commit/31ab2051ca22d2da45c2079f6581babbdebb0659))
* **docker:** pass the commit hash as a build arg instead of reading a branch ref ([c2c03c8](https://github.com/postalsys/emailengine/commit/c2c03c884ce061ad215ae612eaaafef00bf513ba))
* **i18n:** fill the empty plural forms in the certificate count ([d51803d](https://github.com/postalsys/emailengine/commit/d51803d89125f962235d05cac5c2f5a1e80900e2))
* **i18n:** improve translation wording and consistency ([576e692](https://github.com/postalsys/emailengine/commit/576e6924432beef0d0261a578494d703cf04d397))
* **i18n:** translate the remaining hosted form labels and refresh the catalogs ([b04784c](https://github.com/postalsys/emailengine/commit/b04784ce7eed212b324b4e4dd39a9afcafd47da3))
* **sentry:** report the release with its package prefix so Sentry can order versions ([7bda29f](https://github.com/postalsys/emailengine/commit/7bda29fdeb6b59bade892570971c0ca12f892a44))
* **sso:** stop the forced-SSO hand-off flashing the login page before it leaves ([9e64618](https://github.com/postalsys/emailengine/commit/9e646188feaced2ea77342abd4e6de49ad6ed169))
* **test:** fail a stalled test run instead of waiting for the CI job to be killed ([9631512](https://github.com/postalsys/emailengine/commit/9631512af363dd0b33b28f4c2ce4e2f996042b9d))
* **test:** follow the admin copy pass into the two specs it broke ([1524368](https://github.com/postalsys/emailengine/commit/1524368de4b49a176b4338e810503bdca08fac3d))
* **test:** force the test runner to exit so one leaked handle cannot hang a tier ([bbdccdb](https://github.com/postalsys/emailengine/commit/bbdccdb6af747ff96ee70ce688c275886d528d8c))
* **translations:** add Spanish, Italian and Turkish for the public UI ([d2089c3](https://github.com/postalsys/emailengine/commit/d2089c3c6ab0a4b0c49e2d76a4fa62dc642bdd58))
* **translations:** add Swedish for the public UI ([048c086](https://github.com/postalsys/emailengine/commit/048c0869b1645548be61cb77c0149963a8ac21af))
* **ui:** make the admin copy consistent and say what each screen actually does ([d7bb57d](https://github.com/postalsys/emailengine/commit/d7bb57d949c8836c6946d3a9f53d3147e3e89ccb))
* **ui:** make the admin pages read on a phone and stop badges printing over their neighbours ([46e6d49](https://github.com/postalsys/emailengine/commit/46e6d49424a55bb31bbcfe01e759e29484965642))
* **ui:** refine admin form labels and guidance ([eaa7d00](https://github.com/postalsys/emailengine/commit/eaa7d0060f771136c0f248b8e906a628ce98795b))

## [2.80.1](https://github.com/postalsys/emailengine/compare/v2.80.0...v2.80.1) (2026-09-10)


### Bug Fixes

* **accounts:** stop a delete in the startup window from reporting a failure ([b41896b](https://github.com/postalsys/emailengine/commit/b41896b6706a8165b5481db39abff2f4e3299a13))
* **admin:** keep the admin UI working behind an HTML-rewriting CDN ([c2e6596](https://github.com/postalsys/emailengine/commit/c2e659687f909e8eaa416407b0fb0b4e5c19ba09))
* **deps:** update imapflow to 2.0.1 for the Exchange Online IMAP4rev2 advertisement ([a6b1b8f](https://github.com/postalsys/emailengine/commit/a6b1b8f0408a404aca76c8d89e894538eb97f00f))
* **deps:** update imapflow to 2.0.2, bull-board to 9.10.0 and @postalsys/certs to 1.4.1 ([2817f41](https://github.com/postalsys/emailengine/commit/2817f4134437f75e8c1a27049c850d28adc6351c))
* **deps:** update nodemailer to 10.0.3 across the packages that pin it ([a791216](https://github.com/postalsys/emailengine/commit/a7912162425c8d7e5bcd3ae020ca875b9d950c91))
* **imap:** report a login the server could not serve as a connection failure, and announce a repeated failure once ([832d6ab](https://github.com/postalsys/emailengine/commit/832d6ab966e0ad0f490aa3137f8130520d12de13))
* **mcp:** add the mcp-manage surface scope ([4f5043c](https://github.com/postalsys/emailengine/commit/4f5043c0dc118e73fe90cc0851cb110856d6239e))
* **mcp:** expose the instance management tools ([08f35a8](https://github.com/postalsys/emailengine/commit/08f35a8a1433bfbf1c14d4f03051876bd7bd2571))
* **mcp:** keep the connection check out of the Observe level and the service URL out of a settings grant ([e85de25](https://github.com/postalsys/emailengine/commit/e85de254950f6d65e8c342f4f7b371fb96428704))
* **mcp:** keep the TLS mode and mail certificate checking out of a settings grant ([ad6428f](https://github.com/postalsys/emailengine/commit/ad6428ff5c4bdee1421fc1568a6b1810a9598894))
* **mcp:** offer instance management first on the consent prompt, the generator and the token form ([6022a5c](https://github.com/postalsys/emailengine/commit/6022a5cfa3d792d8b3fe0e08bfa3bfa324d7a500))
* **mcp:** read every MCP access decision off one section table ([136c860](https://github.com/postalsys/emailengine/commit/136c860f7586a23c644899526c995ff2533034cd))
* **tls:** let each listener choose the certificate it presents by default ([056ff8f](https://github.com/postalsys/emailengine/commit/056ff8feb4b9cc990b08c8c0484bac0c044a1e28))
* **tokens:** accept a per-section grant list on token permissions ([ca6ff34](https://github.com/postalsys/emailengine/commit/ca6ff34f8a13cab3f65c614ab5df4644b3bdfa09))
* **tokens:** keep a record that names no groups out of the sections the admin split created ([d817416](https://github.com/postalsys/emailengine/commit/d81741690a32c26329f0e993bb1f0ce16414f2dc))
* **tokens:** keep the built-in listeners and the AI endpoint out of a settings grant ([d069dd7](https://github.com/postalsys/emailengine/commit/d069dd7e706f39791e0591e134286cb17e699f66))
* **tokens:** make the management endpoints grantable in their own sections ([4f975bf](https://github.com/postalsys/emailengine/commit/4f975bf72aeb818bcb3b64c98473f7eef92d040b))
* **ui:** rebuild the stylesheet so the MCP configuration page gets its section spacing ([e99bd30](https://github.com/postalsys/emailengine/commit/e99bd30644442ced19bfa82f4139076352db7c17))

## [2.80.0](https://github.com/postalsys/emailengine/compare/v2.79.9...v2.80.0) (2026-09-09)


### Features

* **tls:** manage certificates on their own page, with a real self-signed fallback ([42a1546](https://github.com/postalsys/emailengine/commit/42a154616fdb63b7c3c38de89cffd73110a45526))


### Bug Fixes

* **accounts:** keep the authentication server's status out of API and IMAP proxy answers ([79264b0](https://github.com/postalsys/emailengine/commit/79264b0ce471b0dcbc6764e7b1b51b637d2b49f7))
* **accounts:** stop a credential-service blip from flooding auth webhooks ([51f4f35](https://github.com/postalsys/emailengine/commit/51f4f35c95b6527a9c93ef30eda8b55c629369fc))
* **admin:** let the account page re-authenticate an OAuth2 account again ([56245f7](https://github.com/postalsys/emailengine/commit/56245f7224eaa998143773a6847d83a9cb39b108))
* **admin:** stop forced SSO from silently swallowing admin form submissions ([9653c2d](https://github.com/postalsys/emailengine/commit/9653c2db2c1ed6ef0557396b673b2b8a32c94af0))
* **api:** reload the TLS listeners only when a settings write changed a value ([b2052ac](https://github.com/postalsys/emailengine/commit/b2052acb52cec2063b66af00dab94246edcfffeb))
* **autodiscovery:** keep a usable server entry when a hostless sibling follows it ([3796668](https://github.com/postalsys/emailengine/commit/37966686762ce7435314e8da25d7ba26add42c6f))
* **autodiscovery:** make Exchange autodiscovery work at all ([271d85c](https://github.com/postalsys/emailengine/commit/271d85c76349c5ee7259dd18da9d4a132caee0c1))
* **autodiscovery:** stop a result that names no server from ending a lookup ([e698c3c](https://github.com/postalsys/emailengine/commit/e698c3c2737f464e1d10be2099fb18a8640c7708))
* **deps:** update @bull-board/api and @bull-board/hapi to 9.9.0 ([14720fb](https://github.com/postalsys/emailengine/commit/14720fbd84a58d405119f865715a672f9b319091))
* **deps:** update @postalsys/certs to 1.2.1 ([eb2c958](https://github.com/postalsys/emailengine/commit/eb2c9580e2437a317eeea8742ddf9af5c88434e5))
* **deps:** update @postalsys/certs to 1.3.0 ([08c2d1b](https://github.com/postalsys/emailengine/commit/08c2d1b27ed4aa13bb8130a611dfa73ab164d82b))
* **gmail:** clear a stale watch failure once push is no longer configured ([b5884fe](https://github.com/postalsys/emailengine/commit/b5884fe886260cb6578db91a7425a37be7261f34))
* **gmail:** report no watch for an account whose application has no Pub/Sub app ([7e53a20](https://github.com/postalsys/emailengine/commit/7e53a20c45017e8a6484910507ecfd72c0ef75c6))
* **gmail:** stop a dead Pub/Sub watch from being invisible and self-perpetuating ([206e17d](https://github.com/postalsys/emailengine/commit/206e17da9c74ce10146df51ba40db7dab94aa273))
* **imap:** announce a folder that appeared while the primary was down ([2afd207](https://github.com/postalsys/emailengine/commit/2afd2070d69e6bb3b791a06a8a14b40ea0696641))
* **imap:** announce the deletion of a tracked folder missing from the stored listing ([2ead02f](https://github.com/postalsys/emailengine/commit/2ead02f858ac3472f1e86a2984d6fdaf0163a33f))
* **imap:** answer a malformed message identifier instead of throwing at it ([9be0c9c](https://github.com/postalsys/emailengine/commit/9be0c9ca12a2e7c960b25eb971e405756a766ab6))
* **imap:** collect the connection-closed error and the attachment download ([8d0e589](https://github.com/postalsys/emailengine/commit/8d0e58946b47054aaac626ec72b0a59ad0f0682a))
* **imap:** keep a folder found by a pass that could not register it ([0971a4d](https://github.com/postalsys/emailengine/commit/0971a4dee15c7d10dc31f02b5e01e67bb8192e3d))
* **imap:** match configured folder paths against the spelling the server reports ([328e56a](https://github.com/postalsys/emailengine/commit/328e56a3684530b94b056abbf25d7881417cd470))
* **imap:** restore the first-sync backfill and the return to the main mailbox ([b0b229c](https://github.com/postalsys/emailengine/commit/b0b229c12f41a0a8313462bafc638e22020673f0))
* **imap:** stop a disconnect mid-sync from announcing a message without its images ([fab2c15](https://github.com/postalsys/emailengine/commit/fab2c1560a1782e708967afb8bf916bd5e634574))
* **imap:** stop a read-only folder listing from swallowing the mailboxNew event ([ab76f0d](https://github.com/postalsys/emailengine/commit/ab76f0ddc77bbcc321d1cb207695a2d4e145ecba))
* **imap:** stop the duplicate mailboxDeleted and the dropped inbox counters ([edd0b0c](https://github.com/postalsys/emailengine/commit/edd0b0cf9e7d2073ab7623bcd6e7fe60bf5dc4c1))
* **outlook:** keep retrying a subscription the fast retries gave up on ([9583780](https://github.com/postalsys/emailengine/commit/9583780427310e9acdbdbf8351edfc7d5e97bf3d))
* **outlook:** report an account that can no longer subscribe to changes ([9da07ad](https://github.com/postalsys/emailengine/commit/9da07adc5f9b21aab827f609c6ae1cb98120cdbe))
* **outlook:** stop a subscription recovery from dropping a newer failure ([bd613fe](https://github.com/postalsys/emailengine/commit/bd613fe829bfa0dd51875752d584947ed623956f))
* **outlook:** take a subscription report back when the subscription is healthy, keep it across a login ([9bccba8](https://github.com/postalsys/emailengine/commit/9bccba8537c3da969588a0b720b8f5fa2413b3d5))
* **tls:** let an operator point ACME at a different CA without editing source ([13b382f](https://github.com/postalsys/emailengine/commit/13b382f6e501a3ec34985b3dd3f0c4c542d8716f))
* **tls:** order a first certificate only for a listener that would serve it ([950185f](https://github.com/postalsys/emailengine/commit/950185fbaed09f050020f136d6673f4e4cf83fc8))
* **tls:** read the failed renewal from the certificate library instead of inferring it ([c0e4bfd](https://github.com/postalsys/emailengine/commit/c0e4bfd167b3783dcb9d25db9b83a15208779d53))
* **tls:** redesign the certificates page around what each listener serves ([7dc42ba](https://github.com/postalsys/emailengine/commit/7dc42ba524f91310a36d991d7535e8a0837d6537))
* **tls:** replace the abandoned ACME stack and ask the CA when to renew ([9364eeb](https://github.com/postalsys/emailengine/commit/9364eebb30921675f3b3f95a03de66504e9ef342))
* **tls:** report a failed renewal, converge concurrent self-signed replacement ([b1ac9e3](https://github.com/postalsys/emailengine/commit/b1ac9e3102827036a717de695f5c24697f51c5b3))
* **tls:** report a half-set ACME override, drop the unused listener restart ([fe7771e](https://github.com/postalsys/emailengine/commit/fe7771eb38e2d8cdfb62353d1375d0b52df90eac))
* **tls:** say plainly that the API listener serves HTTP by default ([31e75ae](https://github.com/postalsys/emailengine/commit/31e75ae8f0a124890b6727e733cdaa17ddda5ec4))
* **tls:** serve an encrypted operator key, keep the listener settings on reload ([75d16d9](https://github.com/postalsys/emailengine/commit/75d16d93527606708cf0b19ba89288f54382b4e6))
* **tls:** stop a repeated request from starting a second order, report the listener's own state ([845d4e7](https://github.com/postalsys/emailengine/commit/845d4e7729ff05c8e042607c4639b2c808f88d10))

## [2.79.9](https://github.com/postalsys/emailengine/compare/v2.79.8...v2.79.9) (2026-09-07)


### Bug Fixes

* **admin-ui:** remove the unreferenced static landing page ([eea5024](https://github.com/postalsys/emailengine/commit/eea5024e701d9633d1d19e14fc16f9512b73327f))
* **admin-ui:** render the delivery-test and address-list fragments server-side ([4443c32](https://github.com/postalsys/emailengine/commit/4443c3211c76548ac00041752b22ce52b4e6f479))
* **deps:** collapse the duplicate nodemailer copies onto version 10 ([661a2ed](https://github.com/postalsys/emailengine/commit/661a2ed29325e775ecdbd86861428e1bf26c45a4))
* **deps:** update dependencies ([2f32929](https://github.com/postalsys/emailengine/commit/2f32929fe2624a393516701aad48b41a13b78c8e))
* **deps:** update dependencies and collapse the duplicate nodemailer copies ([09553a3](https://github.com/postalsys/emailengine/commit/09553a35817b3da040eca8fa3795ed5b9dcf470a))
* **deps:** update dependencies and drop the message browser stylesheet exception ([1933e5d](https://github.com/postalsys/emailengine/commit/1933e5d9952fab26fbd3f4a630adfc0ca341717a))
* **deps:** update dependencies, picking up the dispatcher options of certs and email-ai-tools ([28ecf49](https://github.com/postalsys/emailengine/commit/28ecf499362d02bcfb7c7811e12757093e856667))
* **docker:** move the image to Node 24 and drop npm from the runtime layer ([ad190d3](https://github.com/postalsys/emailengine/commit/ad190d34972004216a612d25f32403054bd5639e))
* **proxy:** route every outbound HTTP request through the global proxy ([2ac1fb6](https://github.com/postalsys/emailengine/commit/2ac1fb65bb2db9143747cb160e4c3dc5e8b89086))
* refuse to start below Node 20, the floor package.json declares ([1bf24eb](https://github.com/postalsys/emailengine/commit/1bf24eb5988164236ced87f64a528b12ac9af9f3))
* **security:** require a nonce on stylesheets and tag the machine-facing routes ([cbcd4cb](https://github.com/postalsys/emailengine/commit/cbcd4cb16896aac91bce0c58feb112d809828cd5))
* **security:** send a nonce-based Content-Security-Policy and the remaining security headers ([4f2900e](https://github.com/postalsys/emailengine/commit/4f2900e5de6d6aeac2333d774ea3977793f99e22))
* **security:** vet autodiscovery egress, throttle proxy logins and add response headers ([74856cf](https://github.com/postalsys/emailengine/commit/74856cf64a0231ee7e38bbfb140639e29632aaa9))
* **submit:** drop an outbox entry that does not decode to a message ([e7e6618](https://github.com/postalsys/emailengine/commit/e7e6618ec31032c3d88c2bec3f89ffa70c13970d))

## [2.79.8](https://github.com/postalsys/emailengine/compare/v2.79.7...v2.79.8) (2026-09-02)


### Bug Fixes

* **admin-ui:** keep form input on a failed save and fix the misrouted webhook form ([e01d8a2](https://github.com/postalsys/emailengine/commit/e01d8a2021fde0e0122b5dc98a8f539128c8a4af))
* **api:** keep template formats on update and answer malformed ids with 4xx ([3eb9868](https://github.com/postalsys/emailengine/commit/3eb9868fd5f2639e1ad40a26ec2e7a91e308c2e3))
* **auth:** secure every API worker on the first password and tighten the admin second factor ([0adb3b4](https://github.com/postalsys/emailengine/commit/0adb3b46baf29d7125a81b9ec61a7e091b7826da))
* **config:** stop prepared configuration from surprising operators on restart ([0f4ab9a](https://github.com/postalsys/emailengine/commit/0f4ab9ab78e4fa4e648c9384c6d0a7fc8b80a937))
* **delivery:** treat delay notices as delays and unwrap embedded IPv4 in the egress filter ([37ccc5c](https://github.com/postalsys/emailengine/commit/37ccc5c2ccab1c5ca301fec482d2e09cb2c9b352))
* **deps:** update imapflow to 1.7.8 for the download teardown worker deaths ([18d68b2](https://github.com/postalsys/emailengine/commit/18d68b29893c20a59ccec91526e4e5a420e73c0d))
* **deps:** update nodemailer to 9.1.1 across the dependency tree ([e67641e](https://github.com/postalsys/emailengine/commit/e67641e54c655a4a71b61919ed4098deb908b2b5))
* **email-client:** close the gaps between the IMAP, Gmail and Graph clients ([47f4623](https://github.com/postalsys/emailengine/commit/47f4623ac0ef3f483fbebbb33d935e141f17d4b4))
* **submit:** do not send a message again when a stalled job is re-run ([91c7c00](https://github.com/postalsys/emailengine/commit/91c7c0045d858b987a18a92afd934afdf8b0f3d1))
* **tracking:** route a text-node decoder failure to the rewrite's rejection path ([13e9f9f](https://github.com/postalsys/emailengine/commit/13e9f9fd71a5933677adb428d17c77af3a0ee691))
* **webhooks:** send Basic-auth credentials verbatim and deliver each attempt once ([c6d1242](https://github.com/postalsys/emailengine/commit/c6d1242b737bc215d35284f70493afa064b8cde7))

## [2.79.7](https://github.com/postalsys/emailengine/compare/v2.79.6...v2.79.7) (2026-08-31)


### Bug Fixes

* bind WebAuthn challenges to the ceremony that minted them ([6b2073b](https://github.com/postalsys/emailengine/commit/6b2073b5c8e50ab75a02d2c6a0f54a43d2c295e6))
* **deps:** collapse encoding-japanese to a single copy for the CP932 areas ([8ae2109](https://github.com/postalsys/emailengine/commit/8ae21099dd86a3dd9467dc0ca4ead9880e147e27))
* **deps:** update dependencies and collapse nodemailer to a single copy ([cf814e9](https://github.com/postalsys/emailengine/commit/cf814e9e4c91c4430fce01687ead6bdb38bc3879))
* retry OIDC discovery instead of disabling SSO for the process lifetime ([dbbbf43](https://github.com/postalsys/emailengine/commit/dbbbf432ed6593b7fd5457e8fc6d2f8d03316ea6))
* **tls:** renew certificates before they expire, not a month after ([fa150e8](https://github.com/postalsys/emailengine/commit/fa150e87bbe7aa317847f3d676053ecc99dc69f1))
* **ui:** disable the stored-log download when an account has no logs ([5137b71](https://github.com/postalsys/emailengine/commit/5137b71bbaf9a935b91437a53b7b369237a445a2))
* **ui:** move the passkey list onto a page of its own ([7cb42c4](https://github.com/postalsys/emailengine/commit/7cb42c4dc1a8ece1468f8754f37cd9f763c97130))
* **ui:** show a busy state on the buttons that start slow work ([6c63479](https://github.com/postalsys/emailengine/commit/6c6347946bed0c06f836826de0425b328740bf81))
* **ui:** stop offering to clear stored logs an account does not have ([e02f09a](https://github.com/postalsys/emailengine/commit/e02f09a596b5d0a1f40e37297d86aea7a046b813))

## [2.79.6](https://github.com/postalsys/emailengine/compare/v2.79.5...v2.79.6) (2026-08-27)


### Bug Fixes

* **deps:** update nodemailer to 9.0.6 and refresh dependencies ([85ce711](https://github.com/postalsys/emailengine/commit/85ce7116d766d3c9b81b77b3d39496ca6119c2d2))
* **imap:** recover addresses when the ENVELOPE reports an unusable one ([78d5fbd](https://github.com/postalsys/emailengine/commit/78d5fbd62211d79b4c108622e1ad771b34156d06))
* **reference:** correct three wrong provider claims in the API documentation ([df9fa95](https://github.com/postalsys/emailengine/commit/df9fa95bf542cf086f34d215edd48bb2007e84d6))

## [2.79.5](https://github.com/postalsys/emailengine/compare/v2.79.4...v2.79.5) (2026-08-26)


### Bug Fixes

* **accounts:** bring back the OAuth2 accounts 2.79.3 switched off ([e55520c](https://github.com/postalsys/emailengine/commit/e55520c8a669677a5af3e4ed726ecc0e329ad84a))
* **accounts:** close the gaps in the auth-failure park for OAuth2 accounts ([6a015b6](https://github.com/postalsys/emailengine/commit/6a015b6ba10a1e6a39575fa96539d311c00aa958))

## [2.79.4](https://github.com/postalsys/emailengine/compare/v2.79.3...v2.79.4) (2026-08-25)


### Bug Fixes

* **accounts:** let re-authorization bring back an account the safety net switched off ([b4f04f5](https://github.com/postalsys/emailengine/commit/b4f04f54ce37342c69bbcda65f8b5eb1a331423c))
* **accounts:** report a switched-off account, and stop pretending to reconnect it ([6c19ea2](https://github.com/postalsys/emailengine/commit/6c19ea2cf05ea49d212b8fdbcd12aa9d8a6e36f5))
* **admin:** serve the SBOM download from the admin surface ([96aa63e](https://github.com/postalsys/emailengine/commit/96aa63ee1aaa409d1f279b4fffa89e1e04317484))

## [2.79.3](https://github.com/postalsys/emailengine/compare/v2.79.2...v2.79.3) (2026-08-24)


### Upgrade note

The authentication-failure safety net now applies to OAuth2 accounts. It is
supposed to stop an account retrying after `EENGINE_MAX_IMAP_AUTH_FAILURE_TIME`
of continuous authentication failures (3 days by default), but it was gated on
an IMAP configuration block that OAuth2 accounts do not have, so for Gmail and
Microsoft accounts it never fired and a revoked refresh token was retried
indefinitely.

On an instance that has accumulated such accounts, every one already past the
threshold is disabled on its next failed refresh, so expect a burst of
`authenticationError` webhooks shortly after the restart and a matching drop in
token-endpoint traffic. A disabled account stops connecting and shows in the
admin UI as "Connection failed"; re-authorizing it lifts the flag and reconnects
it, with no manual cleanup. If you would rather stage that, raise
`EENGINE_MAX_IMAP_AUTH_FAILURE_TIME` before upgrading.

### Bug Fixes

* **accounts:** make the auth-failure auto-disable work for OAuth2 accounts ([ad52d95](https://github.com/postalsys/emailengine/commit/ad52d9526142d9c84c024dd1e78926c2055e3ded))
* **imap:** keep a connection-scoped rejection from silently killing an IMAP worker ([481c181](https://github.com/postalsys/emailengine/commit/481c181b7ab6d59e87d2c2a5b653dedb229340d7))
* **logger:** keep the late-handler diagnostic when error tracking is on ([8c5def2](https://github.com/postalsys/emailengine/commit/8c5def28cf53238bd43ae413e809ab64ce89fee6))


### Dependencies

Bundled library updates carrying fixes of their own, which the commit prefixes
above do not surface:

* **imapflow 1.7.2 -> 1.7.6.** Connection errors now name the connection and the
  site that rejected them, the guard against an unobserved teardown rejection is
  structural rather than per-site, and an IDLE-break waiter is no longer reported
  under the command's marker. Also normalizes search dates so an invalid value
  cannot throw or emit NaN.
* **mailparser 3.9.15 -> 3.9.16.** Bounds linkify-it scanning of untrusted text
  bodies, and handles stream-flush errors.
* **ioredfour 1.4.2 -> 1.4.3.** Moves to ioredis 6, which removes a second copy
  of ioredis from the dependency tree.
* **@postalsys/certs 1.0.18, @postalsys/email-ai-tools 1.13.19,
  @postalsys/email-text-tools 2.4.14, @bull-board 9.4.0**, plus html-to-text and
  joi deduplication across the tree.

## [2.79.2](https://github.com/postalsys/emailengine/compare/v2.79.1...v2.79.2) (2026-08-22)


### Bug Fixes

* **api:** confine browse-page session tokens and gate the SBOM ([7f3fc6e](https://github.com/postalsys/emailengine/commit/7f3fc6e464a6161286e1fa3ccd3cc933db7cf874))
* **api:** end browse-page session tokens when every session is logged out ([4040773](https://github.com/postalsys/emailengine/commit/40407733c79c4d65a223cc594b925015e201862a))
* **attachments:** collect cid references in one pass instead of scanning the HTML per attachment ([9dd6b0c](https://github.com/postalsys/emailengine/commit/9dd6b0c17ab6db174ef6cc6777fdee506e57bc3d))
* **deps:** refresh dependencies ([6e11a55](https://github.com/postalsys/emailengine/commit/6e11a55cd66e2609efb524e3494ad2ee5bcf0a11))
* **gmail:** stop a killer history entry from looping forever and apply the text size limit on API accounts ([cb6ca8a](https://github.com/postalsys/emailengine/commit/cb6ca8aab406cefbba3fbb9c973c0de30036fc1f))
* **imap:** recover addresses when the ENVELOPE reports none ([1e83178](https://github.com/postalsys/emailengine/commit/1e83178de8ba3f00250eb5fc90d0d869d294c3ec))
* **mcp:** advertise only the tools a credential can actually call ([abeb137](https://github.com/postalsys/emailengine/commit/abeb13749fbd103f4d9ef1cf438c13f789780300))
* **mcp:** carry the required cache hints on modern-era results ([6dd70b9](https://github.com/postalsys/emailengine/commit/6dd70b99d6158d9e0dabc3c9ea3dc3750c4fbf8a))
* **mcp:** close the defects a deep review found in the MCP surface ([c3fc7ba](https://github.com/postalsys/emailengine/commit/c3fc7ba2dc8b8f8d4eea379ddbdcc788fbf1a9c6))
* **mcp:** make connecting an agent a one-step operation ([914dff5](https://github.com/postalsys/emailengine/commit/914dff58d423b8e84a29332e74cf023cfbbabfa8))
* **mcp:** make token restrictions work over MCP and tighten the OAuth edges ([b1f1dc0](https://github.com/postalsys/emailengine/commit/b1f1dc09902a2a68924fd5cec3dbeed070cd871f))
* **mcp:** narrow the agent tool schemas, and let webSafeHtml skip inlined images ([e381af0](https://github.com/postalsys/emailengine/commit/e381af01e4494532396879651025193ccd0ab969))
* **mcp:** offer three access levels when connecting an agent, and make its tokens findable ([15e7bda](https://github.com/postalsys/emailengine/commit/15e7bda7a012096785ca2c87f6b580e2eaab8dac))
* **mcp:** position MCP support as a labeled beta ([a19a612](https://github.com/postalsys/emailengine/commit/a19a6123c5a4f794325ac96d8bade18d473a68fe))
* **mcp:** return web-safe bodies and infer the bound account ([923bb25](https://github.com/postalsys/emailengine/commit/923bb25d02471fd9e98a8dc7a2008d794682990f))
* **mcp:** serve the Model Context Protocol at /mcp as an opt-in beta ([1907015](https://github.com/postalsys/emailengine/commit/190701506978df65d410c3652f09e48bb723dfa0))
* **mcp:** show the tool count wherever an mcp token is minted ([a85d8f6](https://github.com/postalsys/emailengine/commit/a85d8f67f043a01bebdc969401244d95fbbd116c))
* **mcp:** tell agents how to reply to and forward a message ([a3f17ad](https://github.com/postalsys/emailengine/commit/a3f17adb0ee5ce276347f5cb883bb984e6eeb0a2))
* **mcp:** update the consent integration test for the access-level radio ([f4b6b18](https://github.com/postalsys/emailengine/commit/f4b6b1877aa1073c3b3b5cbd9144f7c3fe13d6e1))
* **submit:** stop a reply borrowing recipients it should not have ([1032605](https://github.com/postalsys/emailengine/commit/10326056db2df7839463789215757c36bf45c34d))
* **ui:** count the MCP tools a bound token actually receives ([5bbdee3](https://github.com/postalsys/emailengine/commit/5bbdee3beb425887d1cc52846252034bf673da80))
* **ui:** explain the OAuth connector form on the MCP config page ([b7db99a](https://github.com/postalsys/emailengine/commit/b7db99a03a2b466c7b43b0e324441ad851ece6d1))
* **ui:** give MCP tokens their own access-level editor on the token form ([308a217](https://github.com/postalsys/emailengine/commit/308a2178e994e656ea88674b1dc0b6372723f51a))
* **ui:** make the MCP pages vendor-neutral and the consent wording plain ([f0f0e8e](https://github.com/postalsys/emailengine/commit/f0f0e8e5c5a49c2add8688eb746b42e1b51a9e4f))
* **ui:** nest the MCP OAuth switch under the endpoint switch ([bb619b4](https://github.com/postalsys/emailengine/commit/bb619b4e3329b576a7ccae1787687e3f78922191))
* **ui:** pick an account in the send-test dialog too ([6dcdbb5](https://github.com/postalsys/emailengine/commit/6dcdbb54918dbfcfc3ff78304d80f45fa64436a4))
* **ui:** pick an account instead of typing its id ([11be805](https://github.com/postalsys/emailengine/commit/11be8057cd8415ed083349ed40f74c390e1ece3a))
* **ui:** render the MCP client consent page as an authorization prompt ([4626123](https://github.com/postalsys/emailengine/commit/4626123fc72936ea79d6319010b9f181e6ed06b0))
* **ui:** separate the collapsible cards on the MCP config page ([691f0d4](https://github.com/postalsys/emailengine/commit/691f0d46eec36927fc128c2f72e785401413b4d7))
* **ui:** show each app's client id in the OAuth2 apps listing ([0cc36e0](https://github.com/postalsys/emailengine/commit/0cc36e0ee7e067ed54df6c04c3c16e048585d02e))
* **ui:** split the MCP connect tab into connection-method sub-tabs ([ec632bd](https://github.com/postalsys/emailengine/commit/ec632bd75bc9cbe02403dac98099f47e0b6aa50e))
* **ui:** split the MCP page into Settings and Connect an agent tabs ([301c7d0](https://github.com/postalsys/emailengine/commit/301c7d0ed5d0108c46732752018860290bc27093))
* **ui:** stack the agent generator fields in one column ([9a1ab8e](https://github.com/postalsys/emailengine/commit/9a1ab8ec7f890be7707966bc72e1aec4d7dcdf29))
* **windows:** set CompanyName and ship a multi-size icon in the exe ([33b7842](https://github.com/postalsys/emailengine/commit/33b784211b5d630ae4b716662edc2b5008c75752))

## [2.79.1](https://github.com/postalsys/emailengine/compare/v2.79.0...v2.79.1) (2026-08-19)


### Bug Fixes

* **admin:** flag webhook routes that can never deliver on the account page ([416f612](https://github.com/postalsys/emailengine/commit/416f612b616380371f825d673c0b80ad0f975924))
* **admin:** percent-encode an account or gateway ID interpolated into a link ([522d267](https://github.com/postalsys/emailengine/commit/522d2673eeb33c2f9cc85e7faf78550b99afe361))
* **admin:** percent-encode every ID a redirect interpolates ([d21c2ab](https://github.com/postalsys/emailengine/commit/d21c2ab5d5892fb94e85a2962a2a252fc865a03d))
* **admin:** probe a listing's accounts in one round trip ([a9a4c8a](https://github.com/postalsys/emailengine/commit/a9a4c8aeeb30b16b09f22e62847bb93671e8e46d))
* **admin:** stop reporting a suppression-list read failure as a missing list ([bd414a9](https://github.com/postalsys/emailengine/commit/bd414a94e7ff51f3c6cd68241ff3b94c8996ed2d))
* **downloads:** end a cross-thread transfer when the peer closes the channel ([8875e79](https://github.com/postalsys/emailengine/commit/8875e799b7d2d365822f3666160450e137130673))
* **downloads:** notice a consumer that closed the channel before the transfer began ([ce295e6](https://github.com/postalsys/emailengine/commit/ce295e6060c556a0223bbc7bce11078513cbd0ae))
* **downloads:** stop an aborted attachment download from killing the IMAP worker ([f937993](https://github.com/postalsys/emailengine/commit/f937993b47c518683da3137eebcc7188c8bd9f3e))
* **gmail:** keep prototype-shaped header names from breaking message formatting ([a494f13](https://github.com/postalsys/emailengine/commit/a494f1308f04fd24dc1ce9bceb27a46ca326fa71))
* **headers:** drop a __proto__ field name when parsing a header block ([fae64fd](https://github.com/postalsys/emailengine/commit/fae64fd5754f8236b51c26f6095df5c81f299a90))
* **headers:** drop a constructor field name too, and guard the bounced-message map ([b5fcf32](https://github.com/postalsys/emailengine/commit/b5fcf32003d99254e8288ad2c7d330d14d138637))
* **headers:** drop a prototype-shaped field name the camelCase step re-creates ([77a3beb](https://github.com/postalsys/emailengine/commit/77a3bebaff9ca61de2ebff875cd50cd9648533c6))
* **imap:** keep a prototype-shaped content subtype from breaking a text fetch ([d90e013](https://github.com/postalsys/emailengine/commit/d90e0131f236a085bf10537f567b267de0a25481))
* **imap:** release the mailbox lock when a download resolves without a stream ([8513432](https://github.com/postalsys/emailengine/commit/8513432f9968061eb01fef8e90654904ebdce3cf))
* **imap:** return the connection to its mailbox after a download or text fetch ([33db6a2](https://github.com/postalsys/emailengine/commit/33db6a20ed64112d9f5c446f89abb82fb9f33101))
* **imap:** return the connection to its mailbox after deleting one ([0cac841](https://github.com/postalsys/emailengine/commit/0cac8418a296b0bea41c646bcaa539b2862eed69))
* **imap:** return the connection to its mailbox after renaming one ([6014093](https://github.com/postalsys/emailengine/commit/601409377c19f7f16eb9d8d60d88b5b906ecf1b1))
* **imap:** stop a secondary connection's task from re-selecting the primary mailbox ([d12a046](https://github.com/postalsys/emailengine/commit/d12a046eaa5d9ef584bc8c88778fcfedc3e3d533))
* **metrics:** derive the Prometheus queue gauges from BullMQ itself ([7968678](https://github.com/postalsys/emailengine/commit/796867886a2d8ba9ad0e8fee8e9d53dea1af5b3d))
* **oauth2:** harden the legacy app migration and restore the auth-failure alert ([50710be](https://github.com/postalsys/emailengine/commit/50710bebe5b4c108313add39beabe74e6c0dd0f8))
* **reference:** leave the deprecated token aliases out of the published document ([1ff4697](https://github.com/postalsys/emailengine/commit/1ff46975d47f130289d2cb2702d11cedbf16a6b6))
* **reports:** drop every prototype-shaped name a camelCased report can carry ([77abf0e](https://github.com/postalsys/emailengine/commit/77abf0ee7b3266de92885e66ae48824598dc822f))
* **settings:** refuse masked credential values posted back to the settings API ([7e51155](https://github.com/postalsys/emailengine/commit/7e51155641b72f2622d0d6f7c31d94e2b01ef9fa))
* **settings:** seed the trial Sentry default atomically ([1e276f8](https://github.com/postalsys/emailengine/commit/1e276f8ef0dac49a6c4fe3470fff572f57cfab94))
* **startup:** name the prepared-settings keys that get ignored ([9e23ceb](https://github.com/postalsys/emailengine/commit/9e23ceb9d20dff5f7c64690f71f307bf427bac59))
* **tokens:** bind an access token to an account from the create form ([6f4fc93](https://github.com/postalsys/emailengine/commit/6f4fc936ef254710b7bc99582776c6d1700d7195))
* **tokens:** keep the audit log page size default inside its own range ([c688756](https://github.com/postalsys/emailengine/commit/c6887564e0ef20e9e5c2b4ec4a5560d3eec3fc8d))
* **tokens:** raise the audit log retention cap and bound the account it stores ([6c8039a](https://github.com/postalsys/emailengine/commit/6c8039a1fb2bc5325a8b815a79b51d4f318a059f))
* **tokens:** register the pre-2.79 token endpoints as deprecated aliases ([5cb2887](https://github.com/postalsys/emailengine/commit/5cb2887c6c6c94e7b3dd9686f5223ae6b7dafb29))
* **tokens:** revoke an account's access tokens when the account is deleted ([61c9a17](https://github.com/postalsys/emailengine/commit/61c9a178c8a55b4f869fc8d204755519f48a3e48))
* **tokens:** show account-bound tokens on the Access Tokens page ([716ca0d](https://github.com/postalsys/emailengine/commit/716ca0dc5a56a9d853c5064f4c059fbefd8b0551))
* **tokens:** stop a whitespace-only search from reading every record ([eb1f398](https://github.com/postalsys/emailengine/commit/eb1f398f5a99c613e4fe30d5e91a93cd80399603))
* **webhooks:** log the reason a delivery is skipped ([c34df7d](https://github.com/postalsys/emailengine/commit/c34df7d0fbe1724e2bea8baa1d66ce3e7a3e3f40))

## [2.79.0](https://github.com/postalsys/emailengine/compare/v2.78.0...v2.79.0) (2026-08-18)


### Features

* **lists:** add suppression list management to the admin UI ([d684030](https://github.com/postalsys/emailengine/commit/d6840305a3dc0940f248c12e650e068aed866e28))
* **lists:** link suppression entries to the subscription management page ([b4e1d49](https://github.com/postalsys/emailengine/commit/b4e1d49ff105d95f24462b8ceb0f80b453378cc9))
* **oauth2:** migrate legacy settings-based OAuth2 apps into the app registry ([4aeb7f5](https://github.com/postalsys/emailengine/commit/4aeb7f5bee45d0ec32ab17d72252bf8d13b57018))
* **reference:** confirm irreversible Try it requests before running them ([546c32e](https://github.com/postalsys/emailengine/commit/546c32e352a70061ae188c59f54b78933d2bde20))
* **reference:** edit Try it request bodies in a JSON editor ([dbd38e8](https://github.com/postalsys/emailengine/commit/dbd38e857f16a1ce28c86a32a9105b0e5cb36ca6))
* **reference:** make large schemas readable in the API reference ([9874821](https://github.com/postalsys/emailengine/commit/9874821288f543d531af757366eced663b738705))
* **reference:** show an example value and usage guidance for every field ([c974f19](https://github.com/postalsys/emailengine/commit/c974f19e393c6d7519c3599b772a58a898f7c4ce))
* **reference:** warn in Try it only where running the request has a consequence ([4f53d02](https://github.com/postalsys/emailengine/commit/4f53d02d068f88707419aaffecee6618b2f0bd71))
* **sentry:** enable error reporting by default for trial licenses ([9c918bc](https://github.com/postalsys/emailengine/commit/9c918bcb9cbb45113c1006db649a6fbf871c6c81))
* **tokens:** granular access token permissions ([#633](https://github.com/postalsys/emailengine/issues/633)) ([f30bf0a](https://github.com/postalsys/emailengine/commit/f30bf0a838958f64a057afe8f44767a0b3de306a))
* **webhooks:** show the effective webhook routing on the account page ([0cdbbff](https://github.com/postalsys/emailengine/commit/0cdbbffacfc19ed7af2ef200061edd7e06930b26))


### Bug Fixes

* **deps:** move to ioredis 6 ([da4904a](https://github.com/postalsys/emailengine/commit/da4904aba141f7fffeef2200a726254994ae3f9b))
* **deps:** override deepmerge-ts to clear GHSA-ggr8-5vv4-36mx ([#635](https://github.com/postalsys/emailengine/issues/635)) ([6d68432](https://github.com/postalsys/emailengine/commit/6d6843217ee5246e150e66307e2c2bae94fbc89b))
* **deps:** refresh dependencies and dedupe node-html-parser ([5502c04](https://github.com/postalsys/emailengine/commit/5502c0467da52eb2d285c1a057818d6c0eb7694e))
* **logging:** standardize log levels and keep credentials out of error logs ([a229bdc](https://github.com/postalsys/emailengine/commit/a229bdca3b8662338db889568fa132503c5e89c9))
* **queues:** move to BullMQ 6 and fix outbox paging ([eba0761](https://github.com/postalsys/emailengine/commit/eba0761f162c2561bab81460b481743e42ab4608))
* **reference:** count the minted token's expiry down while the page is open ([356dfd0](https://github.com/postalsys/emailengine/commit/356dfd0ac9178bcd2ad007f351c2ded3af0936ce))
* **ui:** share the confirm dialog helper and stop the reference page scrolling sideways ([994ddec](https://github.com/postalsys/emailengine/commit/994ddec7d42c91c1a7ea5167cfe5ee6df689b4d2))
* **ui:** stop partial blocks from losing content wrapped in a bare condition ([0887172](https://github.com/postalsys/emailengine/commit/0887172c4fe18d23c8a3bd9f9d26249fc7551a9a))

## [2.78.0](https://github.com/postalsys/emailengine/compare/v2.77.0...v2.78.0) (2026-08-12)


### Features

* **accounts:** pin an account to an expected email identity ([a64bb60](https://github.com/postalsys/emailengine/commit/a64bb6009163bed0835cb3f8342e5d0ec20549b3)), closes [#626](https://github.com/postalsys/emailengine/issues/626)
* **admin-ui:** keep the access-token banner in view and make the reference nav usable on a phone ([a4bb55f](https://github.com/postalsys/emailengine/commit/a4bb55f7a416a74c65b50a0b69879b5b21915711))
* **admin:** mark the operation being read in the API reference sidebar ([700eab7](https://github.com/postalsys/emailengine/commit/700eab7716bec0362b73bf5e8f498be971071e7e))


### Bug Fixes

* **accounts:** let a wrong-account setup be retried instead of bouncing it back ([4cd6ac4](https://github.com/postalsys/emailengine/commit/4cd6ac4d0b935244accc55b1f9abb41cf906a2dc))
* **accounts:** remove the messages an account had queued when it is deleted ([ba6897f](https://github.com/postalsys/emailengine/commit/ba6897f4a5966a1a0dcddd7c514a3804e31591c4))
* **auth:** replace unmaintained speakeasy and base32.js with in-house implementations ([9abaaaa](https://github.com/postalsys/emailengine/commit/9abaaaa4cfd1869788238db80860bbbb77694ed3))
* **bounces:** read every block of a delivery-status body ([a99878e](https://github.com/postalsys/emailengine/commit/a99878eaf2970b36a7cc0ac50a725292405c6ab3))
* **bounces:** report every delivery-status field and describe one recipient ([71300c3](https://github.com/postalsys/emailengine/commit/71300c3fcf72065764857b1e90f43626b5e258e7))
* **deps:** replace deprecated msgpack5 with @msgpack/msgpack behind a compatibility wrapper ([9c40ebc](https://github.com/postalsys/emailengine/commit/9c40ebcc5b61993dad3f6979caab8cb8632b6ad0))
* **deps:** replace stagnant xml2js with fast-xml-parser in IMAP settings autodetection ([bfd6ec5](https://github.com/postalsys/emailengine/commit/bfd6ec5e7f0925fd3b0fb16a2a7490aa2cb14c27))
* **deps:** update dependencies (libmime 5.4.2, nodemailer 9.0.5, imapflow 1.6.6) ([abd8034](https://github.com/postalsys/emailengine/commit/abd8034d1e365c5e523a361a0379649fa9c6c29c))
* **deps:** update email-text-tools and email-ai-tools to pull in patched dompurify (GHSA-55q2-fjhq-7xh7) ([148130f](https://github.com/postalsys/emailengine/commit/148130ff55680287fcd3902b5b5ff0ba9f4881de))
* **deps:** update imapflow to 1.7.0, certs to 1.0.17, templates to 2.0.2 ([cafae8c](https://github.com/postalsys/emailengine/commit/cafae8ca7b2429547bc60cf2932077af24bfa356))
* **deps:** update our own packages so the tree carries one copy of each ([4a6e79f](https://github.com/postalsys/emailengine/commit/4a6e79fcaf2d11a35870e557c4a8e6756d05b4b4))
* **oauth2:** fall back to stored credentials when useAuthServer is set but no auth server is configured ([cd460b0](https://github.com/postalsys/emailengine/commit/cd460b056673c5b148760ba25b670c4e75f1f344))
* **webhooks:** bind the egress check to the address actually connected to ([#631](https://github.com/postalsys/emailengine/issues/631)) ([2d68b37](https://github.com/postalsys/emailengine/commit/2d68b37a1d186c7f9894e4b1425c1c52870c7cb5))


### Performance Improvements

* **accounts:** unlink the account keys instead of deleting them inline ([ec11210](https://github.com/postalsys/emailengine/commit/ec11210a750021c1ccbf2df3637816974c0f995c))

## [2.77.0](https://github.com/postalsys/emailengine/compare/v2.76.0...v2.77.0) (2026-08-03)


### Features

* **admin:** make the API reference searchable by field name and linkable per property ([65acf52](https://github.com/postalsys/emailengine/commit/65acf52a79d0002d7cd7cec7e2466f17dea06f13))
* **admin:** retire the bundled swagger-ui page ([34eb957](https://github.com/postalsys/emailengine/commit/34eb9579b19211b678283d2af62fee7c876ba6f0))
* **admin:** server-rendered API reference at /admin/reference ([2ae59f9](https://github.com/postalsys/emailengine/commit/2ae59f9377f0f651324e9fbed65970ffaf72c3f5))
* **api:** document success responses, enum values and per-operation behavior ([bbe36e6](https://github.com/postalsys/emailengine/commit/bbe36e6d0a2c9fb36fc1fb00fdd5f1d7b5d3cc0d))
* **api:** generate the OpenAPI document without hapi-swagger ([4a87b29](https://github.com/postalsys/emailengine/commit/4a87b2953d136cbc1f9e44786c7dab2d3ce1cc34))


### Bug Fixes

* **api:** declare the success response for streaming and binary endpoints ([633362e](https://github.com/postalsys/emailengine/commit/633362e14924ee57709d18405794577285cf287f))
* **assignment:** do not 500 when an account is created before the first worker is ready ([7c8e5df](https://github.com/postalsys/emailengine/commit/7c8e5dfaf8e06458b124b5c740a1ad917ff76f94))
* **deps:** update dependencies (@postalsys/ee-client 1.7.0) ([9c440b2](https://github.com/postalsys/emailengine/commit/9c440b2c4e94f975267a0562022bdebc86524c9f))
* **encrypt:** rotate every stored secret, not just the ones the tool remembered ([35a2cc0](https://github.com/postalsys/emailengine/commit/35a2cc0886c718945f94989799aeef7cda1db8f3))
* **imapproxy:** keep an error sink on the upstream proxy connection ([653259d](https://github.com/postalsys/emailengine/commit/653259d7e5a9558489eccea1ead8c50856274dd2))
* **oauth2:** honor useAuthServer on the IMAP and SMTP paths ([0c5c43d](https://github.com/postalsys/emailengine/commit/0c5c43da4b4190bba4e41ecbfa4c24b2e8627397))
* **openapi:** do not shadow require() in the schema converter ([a63bf90](https://github.com/postalsys/emailengine/commit/a63bf90435eef459513e78f7ed549607923d428a))
* **tokens:** reap expired tokens from the listing, not only on use ([2564831](https://github.com/postalsys/emailengine/commit/2564831d1b533b26a0c07dabd981a01a36c21e08))

## [2.76.0](https://github.com/postalsys/emailengine/compare/v2.75.0...v2.76.0) (2026-07-29)


### Features

* add an API endpoint for sending stored drafts ([16e759a](https://github.com/postalsys/emailengine/commit/16e759aab429160d312827618841222c7704057d))
* add EENGINE_UPDATE_CHECK_DISABLED to opt out of the GitHub update check ([e92bfe6](https://github.com/postalsys/emailengine/commit/e92bfe6e9b01ae9abe1cc782b51d39aac94b2341))


### Bug Fixes

* **deps:** update dependencies (imapflow 1.6.3) ([7dc423c](https://github.com/postalsys/emailengine/commit/7dc423cafe45206c36b8293f1a57f47f56594dfe))
* **deps:** update dependencies (imapflow 1.6.5) ([6a350e1](https://github.com/postalsys/emailengine/commit/6a350e1ab7e8b96ae089d0768c2a9300e0a405e0))
* **imap:** stop re-listing the folders on every connection setup ([6d79eb3](https://github.com/postalsys/emailengine/commit/6d79eb3f67a3d2bb826f43483c4e51d03ea98d8a))

## [2.75.0](https://github.com/postalsys/emailengine/compare/v2.74.2...v2.75.0) (2026-07-28)


### Features

* **web-safe-html:** fold quoted thread history into a collapse marker ([25d45bf](https://github.com/postalsys/emailengine/commit/25d45bf5b8dcc64443272f4b85178ee2c497d79c))


### Bug Fixes

* **account:** serialize account updates so a refreshed token is not lost ([e577825](https://github.com/postalsys/emailengine/commit/e5778255710b1be912e6b259073ec963c2da03a2))
* **api:** match IPv4-mapped peer addresses against the address allowlists ([5acff06](https://github.com/postalsys/emailengine/commit/5acff061b31af6db49ffe9d856a5017bdfcaf4e7))
* **api:** trust X-Forwarded-For only from declared proxies ([6e93ea7](https://github.com/postalsys/emailengine/commit/6e93ea714cd75aa876f713345d675a5416b36aeb))
* **api:** warn about a spoofable admin allowlist when the proxy list is empty ([4309abe](https://github.com/postalsys/emailengine/commit/4309abe2d45652699f76b4adc31ff37e79802a53))
* **deps:** bump imapflow to 1.6.1 to restore IMAP account verification ([c2a5437](https://github.com/postalsys/emailengine/commit/c2a543779b29c369d35bfbbc175810fc1d96f02c))
* **deps:** update @postalsys/email-ai-tools to 1.13.15 ([89ec145](https://github.com/postalsys/emailengine/commit/89ec145a8f43a29405cf154825601dd8ba10fae6))
* **deps:** update dependencies ([@bull-board](https://github.com/bull-board) 8.3.2) ([a5644f3](https://github.com/postalsys/emailengine/commit/a5644f34e56128451c642d2034ddf7db0d1cc7a8))
* **logging:** stop logging decrypted setting values and lower Redis reconnect noise ([5c62ac4](https://github.com/postalsys/emailengine/commit/5c62ac486112688e8a964c66a43eb609abe7c8da))
* **oauth:** pin external account token_url to Google STS ([27ade81](https://github.com/postalsys/emailengine/commit/27ade8183cd31b503077ebefd5724f2f0620947d))
* **queue:** retain failed queue entries instead of deleting them on arrival ([e83af35](https://github.com/postalsys/emailengine/commit/e83af359aafc49d584cd0c234e089e9dceb83f3b))
* **server:** drain workers on shutdown and back off crash-looping respawns ([29b3b5d](https://github.com/postalsys/emailengine/commit/29b3b5d0d7b76793ea2852c9a37a8c622217a6ea))
* **webhooks:** filter webhook egress and stop following redirects ([e44bed5](https://github.com/postalsys/emailengine/commit/e44bed549848d8eb2b04bb991aa2c6cee0bb47c2))
* **webhooks:** report the refused redirect status and probe through the delivery path ([9f7c666](https://github.com/postalsys/emailengine/commit/9f7c666f5e2a0bfae069a0c43c33a75d04922747))
* **webhooks:** stop retrying an endpoint that answers with a redirect ([bbb6055](https://github.com/postalsys/emailengine/commit/bbb605560d31bb494495b46a57cd233a78024d99))

## [2.74.2](https://github.com/postalsys/emailengine/compare/v2.74.1...v2.74.2) (2026-07-26)


### Bug Fixes

* **api:** bring /v1/changes under the route-table guardrail ([d685ad8](https://github.com/postalsys/emailengine/commit/d685ad849fd46d0c15837278b9d30a7f195400a2))
* **auth:** normalize the rate-limit window and reject a negative cost ([4c58678](https://github.com/postalsys/emailengine/commit/4c586783b350c38e9dd016f334b00c3d7c29cfd4))
* **export:** correct the concurrency limits and the active-set ownership ([690934a](https://github.com/postalsys/emailengine/commit/690934a0ecf8cbaa5374f0d44ae6881f708ff914))
* **imap:** keep an error sink on abandoned IMAP connections ([a9ef9e3](https://github.com/postalsys/emailengine/commit/a9ef9e3fe380cd3752a1121a0741559fbd8229b7))
* **imap:** report account log write failures instead of crashing the worker ([e881e65](https://github.com/postalsys/emailengine/commit/e881e6593ffa0f4ace027e9287124b3bde3a3edb))
* **imap:** stop wiping the folder listing on an unusable LIST response ([f6229bb](https://github.com/postalsys/emailengine/commit/f6229bb72a8a6cd415a3c738740b9dc64dfbfb9d))
* **imap:** tolerate a FETCH response that omits FLAGS ([b78b314](https://github.com/postalsys/emailengine/commit/b78b314396ea6eec7e23d707044cf46d1f51899c))
* **smtp:** handle MIME parse errors and enforce the message size limit ([e70eb7d](https://github.com/postalsys/emailengine/commit/e70eb7df40245118752cf276cb70090647573216))
* **smtp:** reject an unparseable message permanently instead of with a 450 ([ef77542](https://github.com/postalsys/emailengine/commit/ef775420a15d94c6a46d6eefe6d37413b5330e6c))
* **ui:** flag recently restarted workers on the internals page ([435a932](https://github.com/postalsys/emailengine/commit/435a93233ca56c61c42f17d80fb2d4d39fb88381))

## [2.74.1](https://github.com/postalsys/emailengine/compare/v2.74.0...v2.74.1) (2026-07-24)


### Bug Fixes

* **deps:** update dependencies (@postalsys/email-ai-tools 1.13.14) ([027f065](https://github.com/postalsys/emailengine/commit/027f0654a1a5d844dd02a22d1f594927e4c4e258))
* **ui:** document Azure OpenAI endpoints and refresh the fallback AI model list ([defef18](https://github.com/postalsys/emailengine/commit/defef1832165069d6657ebdd9a6f0c261631105a))
* **ui:** group the workers page by kind with pool health and descriptions ([8ae65a9](https://github.com/postalsys/emailengine/commit/8ae65a9e5942c2b24b76b2e815d56725567a3d59))
* **ui:** show the workers page Accounts column only for email workers ([d0fb2ef](https://github.com/postalsys/emailengine/commit/d0fb2efbb7fccb64469f2333e88d2a6768104bdf))
* **ui:** warn that Document Store will be removed on 2026-10-01 ([1415af6](https://github.com/postalsys/emailengine/commit/1415af687e24d86846482c292065916c24a9dfae))

## [2.74.0](https://github.com/postalsys/emailengine/compare/v2.73.1...v2.74.0) (2026-07-23)


### Features

* **imap:** add a per-account IMAP4rev2 opt-out and account-level TLS certificate override ([59764fd](https://github.com/postalsys/emailengine/commit/59764fd16f5c895b2c3e714fc769482830a19a36))
* **ui:** add the account-level invalid-certificate override to the SMTP settings as well ([7d1b9e4](https://github.com/postalsys/emailengine/commit/7d1b9e44e91e9a251743e8b61413b4ef91a177b3))


### Bug Fixes

* **accounts:** back out the OAuth2 auth-failure park ([bc431bd](https://github.com/postalsys/emailengine/commit/bc431bd3ede97d06f58788c66b7dfa8958380c49))
* **accounts:** make the auth-failure auto-disable work for OAuth2 accounts ([77f78b4](https://github.com/postalsys/emailengine/commit/77f78b4bd852c1662fee9657d84625ccdc58f143))
* **api:** require an admin session for the Bull Board queue browser ([392723e](https://github.com/postalsys/emailengine/commit/392723e746a83dc8fc7a96fd4c719114667f8b56))
* **api:** revert the Bull Board admin-session requirement ([14590b8](https://github.com/postalsys/emailengine/commit/14590b86e1557f3b6284401fbd4e1c06a9a72d01))
* **ci:** give the Docker builds a cache backend and smoke test by digest ([4554d90](https://github.com/postalsys/emailengine/commit/4554d90b5bf38f649b8c27c65a9c26cf39951e0d))
* **ci:** smoke-test the image before publishing and harden the allowlist test ([c285fcb](https://github.com/postalsys/emailengine/commit/c285fcbbd258846537447cd730342423e6b2eaf7))
* **deps:** update dependencies ([3370f0a](https://github.com/postalsys/emailengine/commit/3370f0aa3afeb3b07bb5627602a314ec6aaf89fa))
* **deps:** update dependencies ([e1256b2](https://github.com/postalsys/emailengine/commit/e1256b296f83be3fe161f38af5087d231c8fa3bf))
* **deps:** update dependencies (imapflow 1.5.0) ([8cc45ac](https://github.com/postalsys/emailengine/commit/8cc45acacb8572d5cf9a187a34d6d284b57d4b99))
* **docker:** ship the root-level CLI modules in the image ([a63cb4e](https://github.com/postalsys/emailengine/commit/a63cb4e17b3fac9b8e003914b3472f1da20dd6ec))
* **gitignore:** cover every local env file, not just the exact name ([16124d5](https://github.com/postalsys/emailengine/commit/16124d5e83cb9ead3a0c8520db7fcb4e5eefedaa))
* **imap:** park phantom folders and throttle short-lived-connection reconnects ([da97da3](https://github.com/postalsys/emailengine/commit/da97da31eddcb327672daf28938efec11b5e55f7))
* **imap:** store the connection error response as text, not as a parsed object ([3cf8d2e](https://github.com/postalsys/emailengine/commit/3cf8d2e016ce0e8ce623468689ef6f21a90cd6f1))
* **oauth:** drop the transient token-refresh carve-out, keep the stale-token fix ([63c2d8c](https://github.com/postalsys/emailengine/commit/63c2d8c261a71158ea5670ddc7e080c690240265))
* **oauth:** make the transient token-failure and delivery-retry fixes actually fire ([5049fea](https://github.com/postalsys/emailengine/commit/5049fea5f1724d4e7ae2fa6f2b58a642af4f7f6b))
* **oauth:** report transient token failures instead of stalling on them ([10b3480](https://github.com/postalsys/emailengine/commit/10b348082016f047eda641602bfe370d1195e222))
* **oauth:** stop reporting a rate-limited token endpoint as bad credentials ([de27fca](https://github.com/postalsys/emailengine/commit/de27fca5ed0c42cabb95553a00323dc82fc422bc))
* **setup:** create production secret files owner-only ([52f0527](https://github.com/postalsys/emailengine/commit/52f052741558e9b3a5478fe2f0ecc5fb0a1679f9))
* **submit:** retry transient 4xx SMTP rejections and gate token minting on the request principal ([1688c86](https://github.com/postalsys/emailengine/commit/1688c86522d9e79715569e6735353c333d7e527c))
* **submit:** stop discarding queued mail on non-SMTP 5xx errors ([f80f475](https://github.com/postalsys/emailengine/commit/f80f4754c76e230db529031c0549caf26468d891))
* **test:** provision scope-test tokens as a trusted local caller ([20ca781](https://github.com/postalsys/emailengine/commit/20ca7817f3679797bb07e17d00e9b4cd5d6d7c4b))
* **tokens:** refuse to mint an access token before an admin password is set ([ff3dd47](https://github.com/postalsys/emailengine/commit/ff3dd47b06ebac2d7f861fe66e26549db193a9f8))


### Performance Improvements

* **docker:** cache the dependency install and smoke test the CLI in the image ([e275733](https://github.com/postalsys/emailengine/commit/e275733dacc85ba72ea3465013242785c2d7adcf))


### Reverts

* back out the OAuth2 token-failure rework, keep the delivery and token fixes ([496ac3d](https://github.com/postalsys/emailengine/commit/496ac3d9c8737fecaf5ccf21bf98d1bd51e7af5c))

## [2.73.1](https://github.com/postalsys/emailengine/compare/v2.73.0...v2.73.1) (2026-07-21)


### Bug Fixes

* **imap:** stop the OAuth token renewal reconnect loop that pinned the CPU ([eff5727](https://github.com/postalsys/emailengine/commit/eff5727f4a328326609856861465f524e381689c))
* restore the scan CLI command and stop packing secrets into the tarball ([edddb4e](https://github.com/postalsys/emailengine/commit/edddb4e70e96a7267880e295f0d9448b16ed214e))

## [2.73.0](https://github.com/postalsys/emailengine/compare/v2.72.4...v2.73.0) (2026-07-20)


### Features

* add generic OIDC SSO for admin login ([71854d4](https://github.com/postalsys/emailengine/commit/71854d402dceff8cbf15e6ee9c059d9079ebd065))
* add group-based authorization for OIDC SSO ([c988506](https://github.com/postalsys/emailengine/commit/c988506f0aa860273b3128e7bc89d2274b57b6cb))
* add OIDC_FORCED (SSO-only login) and OIDC_LOGOUT (RP-initiated logout) ([1751ddb](https://github.com/postalsys/emailengine/commit/1751ddb576f50f67ad2d8afb5bcee4db6e06b4c2))
* make OIDC post-logout redirect optional (OIDC_POST_LOGOUT_REDIRECT_URI) ([ae9169d](https://github.com/postalsys/emailengine/commit/ae9169d3f358c19370baf851479814e081625d90))
* rebuild the open source license listing ([ebe5e90](https://github.com/postalsys/emailengine/commit/ebe5e90d8b2e5fc76386566ed9eaf02d8fd059b0))
* Tailwind v4 + FlyonUI admin UI theme ([d648da1](https://github.com/postalsys/emailengine/commit/d648da1ebffdaedd237437ff728eb90cdd6b54dd))
* **theme:** centralize the ACE editor fullscreen toggle ([bf9a6db](https://github.com/postalsys/emailengine/commit/bf9a6db8e7850c17a58feeabd2a0b45859e6d918))
* **theme:** centralize the native datalist autocomplete builder ([7b737b1](https://github.com/postalsys/emailengine/commit/7b737b116883b217ceaa1a49377e697b9de5333a))
* **theme:** convert auth and public layouts to Tailwind/FlyonUI ([568de9e](https://github.com/postalsys/emailengine/commit/568de9e5d58a83b06e270d78272d58f0a4c8de98))
* **theme:** convert config core pages to Tailwind/FlyonUI ([93f7c06](https://github.com/postalsys/emailengine/commit/93f7c06e7e28440dd037e9f32cfc7961f7bf099b))
* **theme:** convert Document Store pages to Tailwind/FlyonUI ([5b2b687](https://github.com/postalsys/emailengine/commit/5b2b6879107981ae46cdef2257ba89cbfd102dc2))
* **theme:** convert internals pages to Tailwind/FlyonUI ([06a670e](https://github.com/postalsys/emailengine/commit/06a670ed95d4ded7f5a303ee59891ed61b7b2981))
* **theme:** convert OAuth2 config pages to Tailwind/FlyonUI ([a787584](https://github.com/postalsys/emailengine/commit/a7875841b9c090a84ed9c7842887980e0aad5df6))
* **theme:** convert shared partials, replace bootstrap-autocomplete with datalists ([eb3fdf1](https://github.com/postalsys/emailengine/commit/eb3fdf13fc40f75aa9f529e7239e789f2b97232d))
* **theme:** convert the accounts pages to FlyonUI ([f54f5bc](https://github.com/postalsys/emailengine/commit/f54f5bcf4d2a9a4a5c39bf2a30f41fd9fd5a688d))
* **theme:** convert the admin shell to Tailwind v4 + FlyonUI ([d9ab031](https://github.com/postalsys/emailengine/commit/d9ab0318056876519edddfc51d472521cd07ee35))
* **theme:** convert the dashboard page to FlyonUI ([c4a719c](https://github.com/postalsys/emailengine/commit/c4a719c00f28ed134652d803f0f5b924445df0dd))
* **theme:** convert the gateways pages to FlyonUI ([6b176fa](https://github.com/postalsys/emailengine/commit/6b176fa8eb23890106b7e24eba32ff28ca520f54))
* **theme:** convert the tokens and templates pages to FlyonUI ([a650568](https://github.com/postalsys/emailengine/commit/a6505687bcd0dd17e00902a5bf8058d2494e97ab))
* **theme:** convert webhooks pages to Tailwind/FlyonUI ([77b4438](https://github.com/postalsys/emailengine/commit/77b4438d1957d72ac40883dedd060cf44a4cd6f3))
* **theme:** follow the admin theme in the ACE editors ([51bc909](https://github.com/postalsys/emailengine/commit/51bc9094eed78737d2abf085d4931b7eac570ef5))
* **theme:** move the TLS certificate labels to FlyonUI tooltips ([eabc578](https://github.com/postalsys/emailengine/commit/eabc578d4fd2b83b0ef951c35d76e51f3bcf9add))
* **theme:** rebuild the public pages as framework-free HTML/CSS/JS ([f3a34c0](https://github.com/postalsys/emailengine/commit/f3a34c0907d96cd8b393b25903fdb7be53a44ff3))
* **theme:** replace ClipboardJS with a central copy-to-clipboard handler ([216334d](https://github.com/postalsys/emailengine/commit/216334da310f1a076773219394f0a5c7952e3ee2))
* **theme:** restyle the stat cards to the FlyonUI dashboard idiom ([e53dd27](https://github.com/postalsys/emailengine/commit/e53dd27e1590554be4822d7ce08c2e4409c72b14))
* **theme:** retire the Bootstrap legacy clusters and dead assets ([836e36f](https://github.com/postalsys/emailengine/commit/836e36f74ee290beda1fe81d9ebddf96029ced05))
* **theme:** retire the bootstrap-compat shim and jQuery ([7669c5c](https://github.com/postalsys/emailengine/commit/7669c5c6f89e48c1ddb5c8f2da415c0c3ea18386))
* **theme:** sync the embedded message browser with the admin theme ([858fbcd](https://github.com/postalsys/emailengine/commit/858fbcdaf121c51e5a605f45c639f6cec85d175c))
* **theme:** use HSTogglePassword for the secret reveal buttons ([2ea2c11](https://github.com/postalsys/emailengine/commit/2ea2c1107a46c2619fb35277f24ef2f9ec0e3a25))
* **ui:** add search to the remaining paged admin list views ([22ff78f](https://github.com/postalsys/emailengine/commit/22ff78fe54f98be3a06334f2cc9481a6597ccf86))
* **ui:** align the Workers page with the list-view conventions ([8bb421b](https://github.com/postalsys/emailengine/commit/8bb421bf2b19e101a77301990963315b61ff71e0))
* **ui:** apply the account-view toolbar treatment to all detail views ([a6d36f0](https://github.com/postalsys/emailengine/commit/a6d36f067ad7f803ec7f3999a98a1349eac8478d))
* **ui:** reorganize the account view around actions, status and density ([097329e](https://github.com/postalsys/emailengine/commit/097329e9dcf688b5986c3a96b36f9cb49ea557db))
* **ui:** reorganize the admin menu, split settings pages, and redesign the dashboard ([4ec4118](https://github.com/postalsys/emailengine/commit/4ec411852f3971b8c1e6cb1e03ea98074eaeb649))
* **ui:** standardize admin list views with row actions and copyable ids ([722244f](https://github.com/postalsys/emailengine/commit/722244f16b08931e66ddeb929d29ec01dd44f0d3))
* **ui:** unify list-view info sections with a page-header subtitle ([925d5fa](https://github.com/postalsys/emailengine/commit/925d5fa80085d325c03c2c374302427ab02b8fc2))
* **ui:** use the row-actions kebab on the Workers table ([bdbb6d9](https://github.com/postalsys/emailengine/commit/bdbb6d90b04005c18a1e7fb3595934da24f96eb1))


### Bug Fixes

* bump dependencies and refresh generated artifacts ([4de7381](https://github.com/postalsys/emailengine/commit/4de7381d994058371adfd3e665c98c46d46431e8))
* bump ee-client/sentry-node/bullmq and refresh generated artifacts ([b365690](https://github.com/postalsys/emailengine/commit/b365690a49e1d526b691c9c38ad1f8f6cfa6418a))
* bump sentry-node/bullmq/nanoid/eslint and refresh generated artifacts ([d9c26df](https://github.com/postalsys/emailengine/commit/d9c26df99a04f2ab0c6465e4bd2f311ea3ebc0dd))
* cap webhook delivery attempts with a wall-clock timeout ([ca263d7](https://github.com/postalsys/emailengine/commit/ca263d7523c625c6b0f1b8f6dda172b6ee962d7c))
* **deps:** update dependencies ([3961788](https://github.com/postalsys/emailengine/commit/396178803b45ad4d4d428ec637de747bd14756d1))
* keep dashboard stats counters for the intended retention period ([db175f7](https://github.com/postalsys/emailengine/commit/db175f7161315d95b51e79c5183541995a595e72))
* mint a session sid on every admin login path ([e166fbf](https://github.com/postalsys/emailengine/commit/e166fbf5e5398a8f7bf6b6d1b08025908b374d89))
* point documentation links to the learn.emailengine.app docs site ([f947b27](https://github.com/postalsys/emailengine/commit/f947b2770d55c6d8a26f1944416ed449b561af32))
* **sso:** reject unverified OIDC emails in the admin allow-list ([34ff519](https://github.com/postalsys/emailengine/commit/34ff51997bc75e74787542c59ccca24e7db4e24c))
* **sso:** treat any present email_verified value as a strict boolean ([89821cc](https://github.com/postalsys/emailengine/commit/89821cc809d6fc1160062115b6c56be1f44a4939))
* **theme:** align the SSO setup buttons on the account security page ([aee2d34](https://github.com/postalsys/emailengine/commit/aee2d34d753f8b86c824fff1f9d7ace4e339b171))
* **theme:** apply the post-merge release review findings ([d36ce1b](https://github.com/postalsys/emailengine/commit/d36ce1b8309f8be6fd5b3923147c9a3e105e2bbf))
* **theme:** apply the whole-branch review findings ([965e652](https://github.com/postalsys/emailengine/commit/965e652351f46778341c37af87bfa8f4509158fc))
* **theme:** cap tooltip width so long texts wrap ([a805b3b](https://github.com/postalsys/emailengine/commit/a805b3b2729630c02f5a7863fe0d899e0517eb38))
* **theme:** gate TLS certificate provisioning on a usable service domain ([ef22689](https://github.com/postalsys/emailengine/commit/ef226897493fa700c3dd6a56afee4e14ada48559))
* **theme:** indicate the selected tab in the admin UI tab strips ([2aa6d22](https://github.com/postalsys/emailengine/commit/2aa6d223a231b7f3ed6318ccd48092e798884376))
* **theme:** load the ACE language-tools extension where pages expect it ([d3d1592](https://github.com/postalsys/emailengine/commit/d3d1592cf704aa0624deef6df25f8fa9ead6904b))
* **theme:** render the API reference as a light island ([ddf696c](https://github.com/postalsys/emailengine/commit/ddf696caecc38ddbef9d52579b4cbea329658856))
* **theme:** repair the ACE editor toolbar chrome ([4f492f1](https://github.com/postalsys/emailengine/commit/4f492f116e2416f21b58b82f9543dc8fad2e63cb))
* **theme:** tooltip stacking, empty-bubble gating and badge rounding ([bdfea13](https://github.com/postalsys/emailengine/commit/bdfea138db55c1f20eba2d9106dcadd3e8a2ad5a))
* **theme:** use a real list for the gateway usage notes ([b860c28](https://github.com/postalsys/emailengine/commit/b860c2894432e4c36e5adec253a98b24ba37d10c))
* **theme:** use standard FlyonUI rounding on the auth pages ([96b7028](https://github.com/postalsys/emailengine/commit/96b7028fd5fa7efbcc682021eddeaebfce30ca4e))
* **ui:** add a visible exit for the ACE editor fullscreen mode ([0378d82](https://github.com/postalsys/emailengine/commit/0378d82bdb4f624a422d6ba81b5f8c2b2f4ad39f))
* **ui:** admin UX round: search clear, secret copy, modal Cancel ([ff6def0](https://github.com/postalsys/emailengine/commit/ff6def00f89e271357ce8c3d553d53685d82bccd))
* **ui:** clarify the gateways help panel and add a docs link ([7f8a669](https://github.com/postalsys/emailengine/commit/7f8a669178a00e8b0a8ed1811f77c77f4898c226))
* **ui:** keep submitted values when a settings form fails validation ([f01bdef](https://github.com/postalsys/emailengine/commit/f01bdef5c92606e79ebaa6d7a68e278a0920def8))
* **ui:** left-align tooltip bubble text ([cc52213](https://github.com/postalsys/emailengine/commit/cc52213bbbcdf529dccd1a0f2b498f050bf18931))
* **ui:** link the dashboard Needs attention card to a real errors filter ([50763c5](https://github.com/postalsys/emailengine/commit/50763c5d64d037dcf9cb7a8729a92c03db7077e4))
* **ui:** make admin UI links visibly distinct from body text ([e9a4827](https://github.com/postalsys/emailengine/commit/e9a4827df4525c3b0fd4021700ddae1039f26003))
* **ui:** open the account toolbar dropdowns downward, not clipped ([cd18e5b](https://github.com/postalsys/emailengine/commit/cd18e5b904bd4934cb45cad3885902e9bb86505a))
* **ui:** restore the accounts list row-actions kebab ([b9b7134](https://github.com/postalsys/emailengine/commit/b9b7134e5e1cbae119a0a790f14895090993b7f9))
* **ui:** stop the row-actions kebab wrapper from trapping its open menu ([d86324d](https://github.com/postalsys/emailengine/commit/d86324d518b5ccc5a44118fff6104641c74ba92e))
* **ui:** the account-sync workers are not IMAP-only ([e99c05a](https://github.com/postalsys/emailengine/commit/e99c05a4577affb82e45140ccc772cefbd57d627))
* **ui:** use an inline docs link, not a button, in the templates help panel ([34c5dcc](https://github.com/postalsys/emailengine/commit/34c5dcc9a3152368d2811ff7888928a533c1368e))
* wire RPC channel into worker Account instances so OAuth re-auth reconnect does not crash ([7372bf5](https://github.com/postalsys/emailengine/commit/7372bf52e9cde06059691d42fd74b904a68235dc))

## [2.72.4](https://github.com/postalsys/emailengine/compare/v2.72.3...v2.72.4) (2026-07-11)


### Bug Fixes

* bump imapflow/bullmq/bull-board/sentry-node/eerawlog/prettier ([8f7b6bf](https://github.com/postalsys/emailengine/commit/8f7b6bf21eae70b1f3c8e0856a6c0f0a0d641317))
* clear the connecting flag if loading account data fails during reconnect ([8d82167](https://github.com/postalsys/emailengine/commit/8d8216730f809eebdc8a0762e38f93f0084de038))
* clear the pending changes debounce when closing a subconnection ([a286f89](https://github.com/postalsys/emailengine/commit/a286f89e721336b64a9c16737cf30d161f52fe22))
* disable subconnection when the monitored mailbox no longer exists ([e1895d6](https://github.com/postalsys/emailengine/commit/e1895d64b5fd17912f582406c7c352b9176364c6))
* do not report connectError when pause() interrupts a connection attempt ([4d38e4f](https://github.com/postalsys/emailengine/commit/4d38e4f047be16f4f5a16a0274c5240346c2b50f))
* drop the reconnect timer handle when closing an IMAP connection ([9f46c77](https://github.com/postalsys/emailengine/commit/9f46c77afef8217a8b6b69e736cb0cd38b27429b))
* ignore \NonExistent folders in mailbox listing ([7ec96cf](https://github.com/postalsys/emailengine/commit/7ec96cfaaf5425c16479151e66ef3285c854b49a))
* prevent overlapping and revived subconnection reconnect cycles ([5754c07](https://github.com/postalsys/emailengine/commit/5754c074f0f8c89222008e4c1d331b66891b3c16))
* process refreshed folder listings so new folders emit mailboxNew ([247c325](https://github.com/postalsys/emailengine/commit/247c325cc71f1842cc8083c7fd025792217c77d8))
* reconcile disabled and active subconnections in setupSubConnections ([85ebb54](https://github.com/postalsys/emailengine/commit/85ebb54bae8d4d7321a7362bb20e570a149fe892))
* refresh folder listing when a listed mailbox is missing on SELECT ([1e54d32](https://github.com/postalsys/emailengine/commit/1e54d32c1c74cb1f6d3d085a75d5b5ecc1cf5ff2))
* require an exact path match in the missing-mailbox verification LIST ([54e23c4](https://github.com/postalsys/emailengine/commit/54e23c4f6f13d3d834348df4bf15cf11206dc58b))
* reset IMAP reconnection backoff only after a successful sync ([7138dab](https://github.com/postalsys/emailengine/commit/7138dabab866483818440478d3584a46dfc8de12))
* reset subconnection backoff only after the monitored mailbox is opened ([f2bf297](https://github.com/postalsys/emailengine/commit/f2bf297883c38f4d1f61197ae75bdd7ae3976a53))
* resolve the mailbox sync promise when a concurrent operation already selected the mailbox ([7327dcc](https://github.com/postalsys/emailengine/commit/7327dcc9479a991881d3ddafdd0f36cc69e3411d))
* resolve the mailbox sync promise when opening fails before the sync starts ([c2268af](https://github.com/postalsys/emailengine/commit/c2268af90bea13d5b804c0a84945801cd9d74e45))
* retry transient account data load failures during reconnect ([7f18d4b](https://github.com/postalsys/emailengine/commit/7f18d4b16ccdfcfde77eb433530636b8657a354a))
* revive missing-folder subconnections when the folder is re-created ([254fce4](https://github.com/postalsys/emailengine/commit/254fce4f0eca59bc52ed4a8235f581b8107b97a7))
* scope the re-entrant open latch to the connection that emitted the event ([627b6ee](https://github.com/postalsys/emailengine/commit/627b6eeaf9ed493f6a4d81adcbe5b766eba54682))
* skip mailboxes that can not be selected during account sync ([eaf09c1](https://github.com/postalsys/emailengine/commit/eaf09c1700eca77e27fada20371bad193e0665c8))
* skip re-entrant mailbox open events while onOpen is already running ([6d06b09](https://github.com/postalsys/emailengine/commit/6d06b09c0c573a2f8ca554ba85c75d6b7be87002))
* stop opening IMAP connections for accounts paused while connecting ([128aef3](https://github.com/postalsys/emailengine/commit/128aef3cf2b7f1485a2e3d291436e88183255c0e))
* untrack bailed subconnection clients and harden the revival trigger ([086a585](https://github.com/postalsys/emailengine/commit/086a585541d3c6d751ebfbfc34f8f15397d51407))
* untrack the IMAP client when connect() bails for a paused account ([cface66](https://github.com/postalsys/emailengine/commit/cface665f16d7ad00f7b657e07f3c3f77c3401ef))
* update connection tracking when replacing a previous IMAP client ([8e143c2](https://github.com/postalsys/emailengine/commit/8e143c281d03d3d226e65eaae32eab96b1db0671))

## [2.72.3](https://github.com/postalsys/emailengine/compare/v2.72.2...v2.72.3) (2026-07-06)


### Bug Fixes

* bump imapflow to 1.4.4 (dedupe nodemailer/iconv-lite) ([5acc8cd](https://github.com/postalsys/emailengine/commit/5acc8cd99f9179fabb8d8486cf23b0558e4514bf))
* bump imapflow/mailparser/mailsplit/email-ai-tools (collapse iconv-lite) ([51dcffb](https://github.com/postalsys/emailengine/commit/51dcffb3ff0f22f9b9634d078e58b35aaf7a0312))
* bump libmime/mailparser/smtp-server/pubface (uniform nodemailer) ([eee89bb](https://github.com/postalsys/emailengine/commit/eee89bb716655519c72fb922849272c1058cbc9a))
* constant-time MS Graph clientState check and escape unsubscribe email ([3def225](https://github.com/postalsys/emailengine/commit/3def225ab1d598dec4f0b44443ff842295736039))
* escape Redis glob metacharacters in account-scoped SCAN patterns ([603d9db](https://github.com/postalsys/emailengine/commit/603d9dbce9c4e21b390e10dc7499f2cc5989c875))
* escape untrusted email fields in message browser to prevent stored XSS ([1159cc1](https://github.com/postalsys/emailengine/commit/1159cc193a98eb972454a5ae61ec01d7df77f06a))
* gate hosted auth form with a single-use nonce and probe cap, harden serviceSecret ([7ea4ff7](https://github.com/postalsys/emailengine/commit/7ea4ff7e6ca4d9239201f556b24ebd9cf8ab8250))
* harden hosted authentication form (SSRF gate, fail-closed HMAC, XSS) ([4267df7](https://github.com/postalsys/emailengine/commit/4267df7fd0252aa84ff1d257846126a8f943bf1a))
* HTML-escape json Handlebars helper to prevent stored XSS in error logs ([af2c153](https://github.com/postalsys/emailengine/commit/af2c153eb4d7de06b2730da6fdeb17bbe868472b))
* override grunt's transitive js-yaml to 3.15.0 (GHSA-h67p-54hq-rp68) ([024a923](https://github.com/postalsys/emailengine/commit/024a923de3ff2a880e79c7ddbf34bbc058fcbea3))
* stop logging the MS Graph access token on HTTP 401 ([f2f0300](https://github.com/postalsys/emailengine/commit/f2f03008cbcbaba8b7c2ff9c043ede7930c5c4ef))
* update dependencies (@postalsys/ee-client 1.3.2, nodemailer 9.0.3, bullmq 5.79.2, @sentry/node 10.63.0, [@bull-board](https://github.com/bull-board) 8.0.2) ([b954f67](https://github.com/postalsys/emailengine/commit/b954f67e1250d8a0029d355a5a8c6fc9d7f00e8e))
* update dependencies (email-text-tools 2.4.10, email-ai-tools 1.13.10) ([73df05c](https://github.com/postalsys/emailengine/commit/73df05c02db79fc47623ee41e27a315952c289b1))
* use constant-time comparison for secret and MAC checks ([453caf3](https://github.com/postalsys/emailengine/commit/453caf3ac01e58248a3a7019aa4ec3c2179b3abc))
* verify HMAC signature on the human-facing unsubscribe routes ([e30be83](https://github.com/postalsys/emailengine/commit/e30be836a71bc7e96baee19e5b019da5b0de40fa))

## [2.72.2](https://github.com/postalsys/emailengine/compare/v2.72.1...v2.72.2) (2026-06-26)


### Bug Fixes

* reconnect error-state accounts after OAuth re-auth via create() ([77cee1e](https://github.com/postalsys/emailengine/commit/77cee1eb1916fbd6582cfcf931023d53f6cc8abf))
* resume sync after OAuth re-auth and enable Run sync for Gmail/Outlook ([f3bef82](https://github.com/postalsys/emailengine/commit/f3bef823ee90cd6fcf90b95fadcb6f2730657441))
* update dependencies (libmime 5.4.0, mailparser 3.9.12, imapflow 1.4.3, email-ai-tools 1.13.9) ([8c999d8](https://github.com/postalsys/emailengine/commit/8c999d8c5e6b550c6d3a28fd4ec118c48d095901))

## [2.72.1](https://github.com/postalsys/emailengine/compare/v2.72.0...v2.72.1) (2026-06-19)


### Bug Fixes

* log expected API client errors (4xx) at warn instead of error ([c51e347](https://github.com/postalsys/emailengine/commit/c51e3476e346f321af845905a89141bf07a83421))

## [2.72.0](https://github.com/postalsys/emailengine/compare/v2.71.0...v2.72.0) (2026-06-18)


### Features

* adopt pre-existing Gmail Pub/Sub resources with ownership tracking ([fe43fad](https://github.com/postalsys/emailengine/commit/fe43fadad624025a56139382428256eb810f9e08))

## [2.71.0](https://github.com/postalsys/emailengine/compare/v2.70.0...v2.71.0) (2026-06-15)


### Features

* add anonymized feature beacon to license validation ([954d92a](https://github.com/postalsys/emailengine/commit/954d92a9d8e7c5fff6f1b8c711dfd228f556387a))
* disable deprecated Document Store by default behind a feature gate ([8790f75](https://github.com/postalsys/emailengine/commit/8790f7538ba2ee8d6ec73d1f3bbc221c2f54f0fe))


### Bug Fixes

* defer export worker job consumption until startup recovery completes ([a21b0a5](https://github.com/postalsys/emailengine/commit/a21b0a50fdb98d13a2227a020069129d23fe225b))
* fail export when a folder cannot be indexed ([36c9c9d](https://github.com/postalsys/emailengine/commit/36c9c9d536540cd5a61b16b69af5e8e84c194ee6))
* filter transient fetch failures from Sentry and retry DNS errors ([883b9b4](https://github.com/postalsys/emailengine/commit/883b9b487e3580c5b1240d28cd519d190c402b47))
* retry transient errors in API-account batch export path ([6cba7c7](https://github.com/postalsys/emailengine/commit/6cba7c72658a037f68867cf2464f7d3420a79507))
* translate OAuth scope error page across 6 languages ([4ae1919](https://github.com/postalsys/emailengine/commit/4ae19199fe628f8a4f7177d53db1f05167077e3e))
* upgrade joi to 17.13.4 and @postalsys/certs to 1.0.15 (GHSA-q7cg-457f-vx79) ([6ec77e5](https://github.com/postalsys/emailengine/commit/6ec77e50b288b14550cd09b724f5aab59d17ced4))

## [2.70.0](https://github.com/postalsys/emailengine/compare/v2.69.0...v2.70.0) (2026-06-11)


### Features

* allow enabling Sentry error reporting from the admin UI ([a4076a4](https://github.com/postalsys/emailengine/commit/a4076a4fa6658ccc998f9bfe35dddf015cd12b09))
* replace Bugsnag with self-hosted Sentry for error tracking ([62de831](https://github.com/postalsys/emailengine/commit/62de831a2911da9b649fe693547ba09d70e2e481))
* tag Sentry error reports with instance id and license key ([2e9683f](https://github.com/postalsys/emailengine/commit/2e9683f27d54ff8fa7ba3f6f4453866fd135f173))


### Bug Fixes

* align API response schemas with actual responses and fix uncovered API bugs ([abacbf6](https://github.com/postalsys/emailengine/commit/abacbf66f048a77d00d180a831a97594380d8ed9))
* align remaining API response schemas with actual responses ([06136ab](https://github.com/postalsys/emailengine/commit/06136abd20a97c45b25aac7f93653387eb55928a))
* assign unassigned accounts after license activation ([5677977](https://github.com/postalsys/emailengine/commit/56779778eba27f2d1604ff06f17e5736a5ddee61))
* do not crash at startup when a feature flag env variable is set to a falsy value ([98ad979](https://github.com/postalsys/emailengine/commit/98ad97988e752fad9e2ae11eff63f35ffcf84976))
* report correct nextAttempt time for queued messages ([d5ebdfb](https://github.com/postalsys/emailengine/commit/d5ebdfb029b3ed331a8239ace7426f4f0704ae2e))
* resolve code review findings in Gmail bulk ops, exports, webhooks, and schemas ([f0ddb46](https://github.com/postalsys/emailengine/commit/f0ddb4631fb924ddb93e0a99d0e20bc9f0cc8ee2))

## [2.69.0](https://github.com/postalsys/emailengine/compare/v2.68.1...v2.69.0) (2026-06-09)


### Features

* add label/category filtering to message search ([c171c4e](https://github.com/postalsys/emailengine/commit/c171c4e1efe582f7e532b69108110a1c48aa3ede))
* detect unsafe Redis eviction config in dashboard warnings ([712d5d6](https://github.com/postalsys/emailengine/commit/712d5d69b99cc45c6f3e123a084ef054236e0110))
* rebuild lost IMAP sync state without replaying messageNew ([9fe391e](https://github.com/postalsys/emailengine/commit/9fe391e9d6350485aded780709305d698a4c65fb))
* surface token hash for identification in API, UI, and logs ([8e2a5a9](https://github.com/postalsys/emailengine/commit/8e2a5a9f2bb5194e92575c34c0006a8c4e21888d))


### Bug Fixes

* avoid 500 on GET /admin/totp without a partial-auth session ([b6f2394](https://github.com/postalsys/emailengine/commit/b6f2394182379d94a05f95c84f5ce04ae6f87a05))
* bound inbound line length in the IMAP proxy parser ([9fb8a5e](https://github.com/postalsys/emailengine/commit/9fb8a5e301564dee46b48ca32a5b84e4832d96e8))
* close leaks and a worker crash found in the connection hardening review ([e97950e](https://github.com/postalsys/emailengine/commit/e97950e7e907ac5b5549302b8865c5d2bfb0d6e2))
* count undecodable export queue entries as skipped ([72e2498](https://github.com/postalsys/emailengine/commit/72e2498390f17ad24d5f7b1577540674d7e1fe09))
* distinguish SO_REUSEPORT fallback cause in logs and admin UI ([99ad9f3](https://github.com/postalsys/emailengine/commit/99ad9f3359eab5bafc4726535584874d4823f7bd))
* drain webhook response body on every delivery path ([2cc3e7a](https://github.com/postalsys/emailengine/commit/2cc3e7aef114b5b913dea5c363278e1a883d5a48))
* extract gettext strings from the decomposed ui-routes modules ([227e60f](https://github.com/postalsys/emailengine/commit/227e60ff4f354c5d0f55534877c8ab6fbdd92c7d))
* guard cross-thread download streams against early producer errors ([191ec62](https://github.com/postalsys/emailengine/commit/191ec6204887c3abe78da7a9944e3165b19c0b87))
* guard IMAP notification handlers against malformed events ([0248953](https://github.com/postalsys/emailengine/commit/0248953a5dcccba5d46704bf7113a70fb5ac3150))
* guard webhook notifications in BullMQ failure handlers ([e90048e](https://github.com/postalsys/emailengine/commit/e90048e7b7bd92916219602f92305342234df4a3))
* harden IMAP proxy STARTTLS against command injection ([3661ddd](https://github.com/postalsys/emailengine/commit/3661dddbf216b29ec8f074d3f6422dd4db5d9e7b))
* harden inter-thread IPC (worker-death call rejection, webhook guards, stream cleanup) ([0111a8e](https://github.com/postalsys/emailengine/commit/0111a8e2bf139c3412cc37e5e933fd5316cee8fc))
* harden message export against data loss and corruption ([540d867](https://github.com/postalsys/emailengine/commit/540d8678ec25f62e8123fc78fa929f4e4713b5d4))
* harden multiple-API-worker startup and centralize proxy-agent reload ([7f2db9e](https://github.com/postalsys/emailengine/commit/7f2db9e557d960aa1b7523b7d8678598683c2f29))
* list Outlook folders with slashes in the name ([dd35e7b](https://github.com/postalsys/emailengine/commit/dd35e7b262a47f9395811d75c4bcc1d9ab4c6ec0))
* only reseed lost IMAP sync state when no stored state exists ([78e0141](https://github.com/postalsys/emailengine/commit/78e0141e9f3478d2a2a1206c805258c6807a45d8))
* prevent IMAP worker crash on download stream errors ([d9d5396](https://github.com/postalsys/emailengine/commit/d9d539632cc245a8e2a14585fc7918186bee00b6))
* prevent post-BYE command dispatch in IMAP proxy teardown ([d51e92d](https://github.com/postalsys/emailengine/commit/d51e92d298e9373a6dc5c2eb0919885e161b45c7))
* re-arm a generous idle timeout for proxied IMAP connections ([627c6d4](https://github.com/postalsys/emailengine/commit/627c6d472e50f6fc3e958e4774226557a526018d))
* reject in-flight worker calls when a worker thread terminates ([08e7b01](https://github.com/postalsys/emailengine/commit/08e7b0128a4b8e9f9e5a96fefe49110bd032bd2c))
* release cross-thread download streams on abort and error ([6514249](https://github.com/postalsys/emailengine/commit/65142499d095bbcb5f0bb49755a2e24f6e52fa62))
* release MessagePort streams when message/attachment downloads fail ([787f4f5](https://github.com/postalsys/emailengine/commit/787f4f5ef6364ec1389c15269c8f7f8eaaa2142a))
* return 422 for unsupported label search and surface Outlook categories ([d981359](https://github.com/postalsys/emailengine/commit/d981359b78b61d2c8a03e4e35086a4c9674ce53a))
* return the append destination folder from uploadMessage ([96aed6b](https://github.com/postalsys/emailengine/commit/96aed6b1144e1d3ee9da79b3a1fb03606245f83c))
* send correctly typed SMTP and IMAP proxy state change notifications ([3fbd27f](https://github.com/postalsys/emailengine/commit/3fbd27fc08bb74f9738a3fc95d4177fa4978c263))
* tear down subconnections when deleting an IMAP account ([bd81a33](https://github.com/postalsys/emailengine/commit/bd81a33caf9400cbee2781a9180f1a901c1d6e48))

## [2.68.1](https://github.com/postalsys/emailengine/compare/v2.68.0...v2.68.1) (2026-06-01)


### Bug Fixes

* harden mergeObjects and tighten CodeQL scanning ([d35025d](https://github.com/postalsys/emailengine/commit/d35025daabf8fe7b3f5200b0000f52c3a012f4eb))
* prevent IMAP proxy worker crashes and connection leaks ([#596](https://github.com/postalsys/emailengine/issues/596)) ([4453330](https://github.com/postalsys/emailengine/commit/4453330ad38fb3e64692add1357d48227e1956e0))
* stop referencing prepared password string in error log ([50cdb89](https://github.com/postalsys/emailengine/commit/50cdb8998e27f33f700f267cb39ddba39e7d32d0))

## [2.68.0](https://github.com/postalsys/emailengine/compare/v2.67.3...v2.68.0) (2026-05-26)


### Features

* accept threadId on the submit reference object ([b1b3dc7](https://github.com/postalsys/emailengine/commit/b1b3dc73ec5870a7a8ab9f0844055822ad046d2a))
* add direct account registration for email service account apps ([6602b2e](https://github.com/postalsys/emailengine/commit/6602b2ee3f851bcfec00b34e70756007763f5490))
* add OAuth2 app "Verify setup" diagnostic ([cba9f58](https://github.com/postalsys/emailengine/commit/cba9f58bc58a434c6156cd2e55fee655336a4cf4))
* add Workload Identity Federation for Gmail service accounts ([1879c5a](https://github.com/postalsys/emailengine/commit/1879c5aaf30ccff1879e74d28b0c76e25b3d77ae))
* lock Gmail auth method display after app creation ([6ba16c2](https://github.com/postalsys/emailengine/commit/6ba16c2fbca571d500b21be776dbf5eb76fcf8a1))
* revoke upstream OAuth2 grant on account delete via ?revoke=true ([2a8c8fa](https://github.com/postalsys/emailengine/commit/2a8c8faf7f63acfab31998fb067289d4c6bd2f09))
* revoke upstream OAuth2 grant on account delete via ?revoke=true ([15bc43a](https://github.com/postalsys/emailengine/commit/15bc43ae0f8dbf70021a1e13de55c80ec7271a15))
* use tabs for Gmail auth method and lock it after creation ([6c74521](https://github.com/postalsys/emailengine/commit/6c7452138c257ecf0667aa9b44d1fa91186e2302))


### Bug Fixes

* clearer error when loading wrong file into WIF config field ([40686d4](https://github.com/postalsys/emailengine/commit/40686d409229347193c1e153e9e47f98b5de86dc))
* flag WIF support in the gmailService form intro ([61fab27](https://github.com/postalsys/emailengine/commit/61fab2720aa2f289a944ae99629bc47ada8e9e09))
* force-exit external-account-signer test to unblock CI ([f4a1e4e](https://github.com/postalsys/emailengine/commit/f4a1e4e50ac890d7771e38181a9488837c67757a))
* let npm run gettext parse object spread and drop non-ASCII from template ([195ce60](https://github.com/postalsys/emailengine/commit/195ce601db50f394164ca05e2efb6de4b784a77a))
* mask externalAccount in OAuth2 app API responses ([fac18bf](https://github.com/postalsys/emailengine/commit/fac18bfdc11d5d252e0d93980aad7c90d92b246f))
* pkg config options must be a string array ([6c4702d](https://github.com/postalsys/emailengine/commit/6c4702dbc85171a2987b8cfb6e5a3dc3d656a99d))
* prefer refresh token and skip gmailService when revoking on delete ([e0dbea8](https://github.com/postalsys/emailengine/commit/e0dbea8a4cd4804bf64d50523c8a1152c2119e26))
* relax cross-folder assertion in Graph API parentFolderId test ([770279d](https://github.com/postalsys/emailengine/commit/770279ded669efdc5d6a2c33d05290daf91251ea))
* right-align the service account Add account button ([c6f77b9](https://github.com/postalsys/emailengine/commit/c6f77b9777fb1cb9b1449662d05d4887e36a6ad8))

## [2.67.3](https://github.com/postalsys/emailengine/compare/v2.67.2...v2.67.3) (2026-04-21)


### Bug Fixes

* use template literals for translated strings in showErrorPopup ([b56fd1f](https://github.com/postalsys/emailengine/commit/b56fd1fa7612b4cf2b7e99cbd78d7447b89c03c6))

## [2.67.2](https://github.com/postalsys/emailengine/compare/v2.67.1...v2.67.2) (2026-04-21)


### Bug Fixes

* restore IMAP XOAUTH2 path for gmailService accounts ([d2ebe9b](https://github.com/postalsys/emailengine/commit/d2ebe9b3c19cd0bcaaf0fa17d40148f79dd7cd2b))

## [2.67.1](https://github.com/postalsys/emailengine/compare/v2.67.0...v2.67.1) (2026-04-17)


### Bug Fixes

* detect IMAP drift that landed during an in-progress sync ([8fece8a](https://github.com/postalsys/emailengine/commit/8fece8ad6f3acb5e7391da7a9740279099f62177))
* improve translation quality across 6 languages ([d7d338e](https://github.com/postalsys/emailengine/commit/d7d338e761152909d4c2ca4732fafb60529413ab))
* pin undici to 7.25.0 for Node 20 compatibility ([3fa80db](https://github.com/postalsys/emailengine/commit/3fa80db4d64d6fe089fa3a1a0e700a188aeb74f7))

## [2.67.0](https://github.com/postalsys/emailengine/compare/v2.66.0...v2.67.0) (2026-03-31)


### Features

* handle MS Graph 'missed' lifecycle event for Outlook notification recovery ([d55f48c](https://github.com/postalsys/emailengine/commit/d55f48c9a183f9e0108801563b1085c176dbeb06))
* show human-readable missing scopes on OAuth scope error page ([4ee2365](https://github.com/postalsys/emailengine/commit/4ee2365449e3cbece6f4a83d540ae63c18464535))


### Bug Fixes

* add IMAP fetch retry timeout and harden passkey registration ([3a1b61b](https://github.com/postalsys/emailengine/commit/3a1b61b00e916c308cae5e7493a2207164d9d45f))
* close command client proactively after subconnection setup ([02d3687](https://github.com/postalsys/emailengine/commit/02d36874d8533beabe5ad0fba978851b3791cbb5))
* correct translation errors and remove EmailEngine branding from OAuth scope error ([9284ddd](https://github.com/postalsys/emailengine/commit/9284ddd1e28e40fd24abeea7296636b21c4b3878))
* use STATUS instead of NOOP as keepalive for 163.com IMAP ([3b3516f](https://github.com/postalsys/emailengine/commit/3b3516feb14e64bab5ac586378237f2160cdf010))

## [2.66.0](https://github.com/postalsys/emailengine/compare/v2.65.0...v2.66.0) (2026-03-29)


### Features

* add audit logging for admin authentication events ([0ea15d4](https://github.com/postalsys/emailengine/commit/0ea15d444ed589cd872b11190d07f7751f5cf54b))
* add passkey (WebAuthn) authentication for admin login ([a39b362](https://github.com/postalsys/emailengine/commit/a39b362152597bcc864307cd7c46cdc78a3808e6))
* always use persistent sessions and support remember-me for passkey login ([6a6fc74](https://github.com/postalsys/emailengine/commit/6a6fc74748f92372e135e88478a9fa0f83cf690f))
* show curl example for service account OAuth2 apps ([4ab5eda](https://github.com/postalsys/emailengine/commit/4ab5edabf64373e8b2dd4bb0ea658847d40ba904))


### Bug Fixes

* broken Handlebars script tag, Okta session fall-through, login rate limiting, and passkey schema validation ([01e5721](https://github.com/postalsys/emailengine/commit/01e5721ee02ad66ce9c30b58c406988b1cfd1ae3))
* clear passkey credentials on CLI password reset and document remember-me behavior ([35f7f00](https://github.com/postalsys/emailengine/commit/35f7f00970b7e7f3a514d2ea0d97fce5320f6e1b))
* do not prefill login username field ([59835a8](https://github.com/postalsys/emailengine/commit/59835a84f3e2a01c6461f29ecb80763dc4a42fe2))
* harden passkey auth, IMAP sync error handling, and login form UX ([c16b983](https://github.com/postalsys/emailengine/commit/c16b98312f35d87fd8b21974a7eb7eca6459cc3b))
* harden passkey authentication with validation, rate limits, and audit logging ([75dd289](https://github.com/postalsys/emailengine/commit/75dd289940e7345fa56246c90ff6bc8d01694e6c))
* login page divider logic, select() log level, and missing trailing newlines ([97ff93e](https://github.com/postalsys/emailengine/commit/97ff93e2cc6c865a0f597a42a124e0abb140e34a))
* normalize copy across login and security pages ([60e132a](https://github.com/postalsys/emailengine/commit/60e132a9e4e8f96fc621b4b454f95896fb4d48c1))
* normalize sign-in/sign-out copy to sentence case ([1ccfb16](https://github.com/postalsys/emailengine/commit/1ccfb167a674d887af0ac2db8df3ff434f23e5bb))
* per-IP passkey rate limiting and credential ownership check ([2455cbe](https://github.com/postalsys/emailengine/commit/2455cbe9d6af5d6eff8ae81ecc335b6820bfc904))
* prevent message event loss during IMAP sync under heavy load ([ceb139b](https://github.com/postalsys/emailengine/commit/ceb139b825eaf7fc06bf1c88b9bcc89824abbcdb))
* prevent open redirects via next parameter and require password for passkey registration ([0e7f52a](https://github.com/postalsys/emailengine/commit/0e7f52ada9687234682027ecb93e81515fcb9dbb))
* prevent unhandled promise rejections during mailbox sync ([e6174de](https://github.com/postalsys/emailengine/commit/e6174defbf1c94f54ac7cbcb45eaa9e5c547926e))
* reject OAuth2 grants with missing Google granular consent scopes ([3f277d1](https://github.com/postalsys/emailengine/commit/3f277d1428e4a861752eb18b5d74279afefd1efa))
* remove password hash from error logs and update passkey description copy ([d28dd16](https://github.com/postalsys/emailengine/commit/d28dd16e61fc84d0800546c4f33d4535f52e2a22))
* remove unnecessary min-height from login form ([f16940d](https://github.com/postalsys/emailengine/commit/f16940d9957df114ce0ff4240107a82619a58705))
* resolve OAuth2 provider for delegated Outlook accounts ([f35c816](https://github.com/postalsys/emailengine/commit/f35c816e3149eeaa568d86c06fa6783c649c54c5))
* update client-side Handlebars to 4.7.9 and harden passkey input validation ([882891c](https://github.com/postalsys/emailengine/commit/882891c36ed3704d96ccf227e682e152f5395036))
* upgrade handlebars to 4.7.9 to resolve prototype pollution vulnerability ([452f5f5](https://github.com/postalsys/emailengine/commit/452f5f54f4007e4b765e18861ce01cde312cc83c))


### Performance Improvements

* optimize mailbox listing for accounts with many folders ([a39e5f7](https://github.com/postalsys/emailengine/commit/a39e5f7b02156fc73ab44d1ca4f6e977e4290312))

## [2.65.0](https://github.com/postalsys/emailengine/compare/v2.64.0...v2.65.0) (2026-03-23)


### Features

* add Outlook Service (client_credentials) provider for app-only Microsoft 365 access ([#587](https://github.com/postalsys/emailengine/issues/587)) ([5f906cd](https://github.com/postalsys/emailengine/commit/5f906cd540564afe2dc2024b4e17c2d5d9483ed2))


### Bug Fixes

* fix export TTL expiration, cancellation cleanup, and expose truncated field ([019c05c](https://github.com/postalsys/emailengine/commit/019c05c941842ae28668711e8f5c2e8a85d3b84b))
* include failed jobs in /v1/outbox response ([b393676](https://github.com/postalsys/emailengine/commit/b393676f2f877046d27b06d518a03dd256d5b7d9))
* switch pkg targets from node22 to node24 to fix Windows builds ([12522a7](https://github.com/postalsys/emailengine/commit/12522a7b92d72684af49cd70c1c6d4bcafe1d4af))

## [2.64.0](https://github.com/postalsys/emailengine/compare/v2.63.4...v2.64.0) (2026-03-16)


### Features

* add configurable Gmail Pub/Sub subscription TTL setting ([ca33e7f](https://github.com/postalsys/emailengine/commit/ca33e7f9101b3375d7e0001cdbe1d7a41a9442d3))
* add Gmail Subscriptions tab to OAuth config page ([3bd30bf](https://github.com/postalsys/emailengine/commit/3bd30bf0bbc26600eae40d42e95ef7976257e4f2))


### Bug Fixes

* add .catch() to fire-and-forget setMeta and track error fingerprints ([672a03e](https://github.com/postalsys/emailengine/commit/672a03e2524bcaa26c4d3c908fa828f4e636999b))
* add lock to del() to prevent race with ensurePubsub, fix pubSubApp cleanup ([27f2bdd](https://github.com/postalsys/emailengine/commit/27f2bdd4a9e3d7e913e7f4bed96084a278bb6312))
* always notify webhook workers when Pub/Sub app config changes ([e9f276a](https://github.com/postalsys/emailengine/commit/e9f276ab528ad384bcbf5c370a0d0cb22e084cc5))
* auto-recover expired Gmail Pub/Sub subscriptions and expose status via API ([7961ceb](https://github.com/postalsys/emailengine/commit/7961ceb8ce81688e5c3bb435a6c33ed3882afd7b))
* avoid redundant Redis call and concurrent backfill races in Pub/Sub setup ([05b02af](https://github.com/postalsys/emailengine/commit/05b02afc1c14de1b8fa4e272d26da2056280731a))
* broaden Pub/Sub notification condition in oauth-routes.js ([cbe1380](https://github.com/postalsys/emailengine/commit/cbe13800ab9460c41f5dcdcd4d7ae50f8e5e75e3))
* clean up Pub/Sub Redis keys on deletion, refresh stale instances, and localize UI labels ([3b35fa1](https://github.com/postalsys/emailengine/commit/3b35fa19a6a8024a60d2ed21e9fcd69fda349481))
* clear stale pubSubFlag after restart and consolidate backfill push ([f67961f](https://github.com/postalsys/emailengine/commit/f67961fbc590aa586ef40b65c2189b5dab4d89c0))
* correct pubSubApp property name in del() and add cleanup tests ([016ae0a](https://github.com/postalsys/emailengine/commit/016ae0a98bc52eeee2bd1ec4f4d0ed58e92c507d))
* correct typo in Pub/Sub schema version log message ([2cc8e08](https://github.com/postalsys/emailengine/commit/2cc8e085463ed550e341b027e592b5351784182e))
* eliminate redundant Redis ops in Pub/Sub pull loop and backfill ([c8ebe39](https://github.com/postalsys/emailengine/commit/c8ebe393744eee46c3d19b5be413badd8ab315d6))
* fix lifecycle event races, lock TTL, and stale clearExisting in MS Graph subscriptions ([3f3cbac](https://github.com/postalsys/emailengine/commit/3f3cbac843c4c221644492855d7c1beb41cd1da0))
* fix missing renewal retry, clock-skew gap, and incomplete pipeline error check ([8a8b5b6](https://github.com/postalsys/emailengine/commit/8a8b5b68feb3edd7c984707a85ddb6d146739020))
* fix off-by-one retry cap and simplify MS Graph subscription code ([aa9afbc](https://github.com/postalsys/emailengine/commit/aa9afbc5aea20d1bf775e59dbfd82842c4f8b701))
* fix Pub/Sub deletion race, add 429 handling, batch ACKs, and lock ensurePubsub ([744c354](https://github.com/postalsys/emailengine/commit/744c354a062f63eedcec8de1a324a5d13519b9a7))
* fix retry boundary, lock races, and dropped lifecycle events in MS Graph subscriptions ([d62741d](https://github.com/postalsys/emailengine/commit/d62741d2a2aafc47d831482b71ff24fa4c9d1883))
* fix silent 401/403 error suppression, floating promise, and recovery loop in Pub/Sub ([406211c](https://github.com/postalsys/emailengine/commit/406211cbd62f7d3f1b811fbec81767f319219c63))
* fix stale subscription state blocking recovery and retry count persisting across reconnects ([60b77d5](https://github.com/postalsys/emailengine/commit/60b77d5d7574abf728c5e1f015c0cecddd5d9fdd))
* fix subscription loss on subscriptionRemoved, lifecycle webhook timeout, and retry gaps ([62988ab](https://github.com/postalsys/emailengine/commit/62988ab3b690ed98583fa01557a9c4145427e3ae))
* guard fire-and-forget setMeta calls and add Pub/Sub graceful shutdown ([45f7b64](https://github.com/postalsys/emailengine/commit/45f7b64d7692b220ff14ec0e1c0e9deea84731de))
* guard releaseLock against undefined, add 429 handling to Pub/Sub deletion ([d67ebe1](https://github.com/postalsys/emailengine/commit/d67ebe138ca9663796eacc5a1c6b5b73e721e6c4))
* handle TimeoutError from AbortSignal.timeout in Pub/Sub pull loop ([c0e3036](https://github.com/postalsys/emailengine/commit/c0e303641e4eb9f6cdca3c584861052b2bd91148))
* harden MS Graph subscription lifecycle, locking, cleanup, and error recovery ([8210056](https://github.com/postalsys/emailengine/commit/8210056f7e7b00977fb5487323ff1b8f9f4b7a99))
* harden Pub/Sub deletion, IAM policy, and worker timeout cleanup ([0be7c3e](https://github.com/postalsys/emailengine/commit/0be7c3eb04f3381306284e1e3790f7c3cc28cb5a))
* harden Pub/Sub pull loop resilience and fix projectId typo ([8124328](https://github.com/postalsys/emailengine/commit/81243287f339b5fe40cddd0e1d127514d2e11f4a))
* harden Pub/Sub pull loop, message ACK, list pairing, and shutdown cleanup ([9e9775f](https://github.com/postalsys/emailengine/commit/9e9775f6df97af42bdb8b799c2345a4564f8a77a))
* harden Pub/Sub pull loop, worker coordination, and OAuth app lifecycle ([529b705](https://github.com/postalsys/emailengine/commit/529b7055dd4aeb0b1d80fabff3f139cf23f00252))
* harden Pub/Sub shutdown, loop scheduling, and abort lifecycle ([71b3ab4](https://github.com/postalsys/emailengine/commit/71b3ab4625fa3304ae7a4413a3b0a64276948d7f))
* harden Pub/Sub shutdown, transient error handling, and input validation ([cfc6e0b](https://github.com/postalsys/emailengine/commit/cfc6e0bb73902600b6eecc6bc955af85f06d9b0f))
* localize error page strings using translation helper ([609ebb9](https://github.com/postalsys/emailengine/commit/609ebb94d1e662ac661f7efe22f6608d7823fb85))
* move pubsub status from unauthenticated /health to GET /v1/pubsub/status ([f6597ad](https://github.com/postalsys/emailengine/commit/f6597addff4de1c23fbd88964702bc2425f14d0c))
* prevent oscillating recovery loop for Pub/Sub apps missing googleProjectId ([8bdbc39](https://github.com/postalsys/emailengine/commit/8bdbc39c790b7097b02459b558328c18584585a2))
* reduce Pub/Sub recovery log noise and respect backoff delay ([63cd78f](https://github.com/postalsys/emailengine/commit/63cd78fcfd0c12934e488f6936109653371f0899))
* remove dead circuit breaker code from IMAP and webhooks workers ([da9295b](https://github.com/postalsys/emailengine/commit/da9295b951d20a5817116195689dd3c964b3d996))
* remove Pub/Sub circuit breaker, fix 401/403 recovery handling ([b7017f3](https://github.com/postalsys/emailengine/commit/b7017f34478dbb3bcedfb9a1e098a8a45cb0f83d))
* reorder OAuth app deletion to prevent pull-loop gap, add startLoop tests ([129f96c](https://github.com/postalsys/emailengine/commit/129f96c99ff9ff2552fa1c1962b1e0a652b8837e))
* replace custom Redis locks with ioredfour in Outlook subscription code ([019eaa1](https://github.com/postalsys/emailengine/commit/019eaa1f26be504d127cb6c8a05dfe50d8a47b71))
* resolve lint errors, fix TTL null guard, and extract Pub/Sub constants ([4949431](https://github.com/postalsys/emailengine/commit/4949431c8e05f06c5aafc3dfe93876ea8a2875b9))
* resolve livelock, timeout, and state corruption in MS Graph subscription lifecycle ([745334e](https://github.com/postalsys/emailengine/commit/745334e8c55fcf4b0b3fc6adef2b37f6cf9aea61))
* retry transient errors during Pub/Sub resource deletion and log dropped messages ([b9d9de5](https://github.com/postalsys/emailengine/commit/b9d9de56a50b37e0163ea4e9a954d65bc305004c))
* show OAuth apps with failed Pub/Sub setup in subscriptions list ([14124cd](https://github.com/postalsys/emailengine/commit/14124cd29baf107f1f82dff48695bc51cae4fd97))
* stop Pub/Sub instances on OAuth2 app deletion and harden lifecycle ([bc0ff75](https://github.com/postalsys/emailengine/commit/bc0ff758cea8d8713485e3a28e81b16ee56d1dc7))
* surface TTL reconciliation failures to operators via ttlWarning meta flag ([6e5d5c5](https://github.com/postalsys/emailengine/commit/6e5d5c5a97fb9aaff2662f3fe2f90c8226359b4a))
* update imapflow to 1.2.15 to fix unhandled rejection crashes ([494a3f8](https://github.com/postalsys/emailengine/commit/494a3f8cd9e71bc1fc1683bea2fc92474cb33206))

## [2.63.4](https://github.com/postalsys/emailengine/compare/v2.63.3...v2.63.4) (2026-03-09)


### Bug Fixes

* guard null imapClient dereferences during async operations ([671bcee](https://github.com/postalsys/emailengine/commit/671bcee4e81c7c0d6421617c3e25ec6906cb1abb))
* prevent null dereference crash in getImapConnection during connection drops ([6a356fd](https://github.com/postalsys/emailengine/commit/6a356fd20e1412a070c26c093108c4ea2a722a5c))
* throw instead of silent return in select() null guard, revert redundant optional chaining ([cb7db50](https://github.com/postalsys/emailengine/commit/cb7db5024e0b00f8a773328dd5e0009067bed0b6))
* update tests for getCurrentListing null guard changes ([a644f9c](https://github.com/postalsys/emailengine/commit/a644f9c1c3f3e4cbce388e43bfa319f11f4a469c))

## [2.63.3](https://github.com/postalsys/emailengine/compare/v2.63.2...v2.63.3) (2026-03-05)


### Bug Fixes

* handle undici HeadersTimeoutError as transient in Pub/Sub and OAuth2 paths ([8b3b698](https://github.com/postalsys/emailengine/commit/8b3b69880ab09119df4ca377d085db261eae2763))
* prevent IMAP worker crash on ImapFlow unhandled rejection during IDLE recovery ([86ebb02](https://github.com/postalsys/emailengine/commit/86ebb02c321ffa758966af1957509c10e20a35fc))
* prevent transient network errors during OAuth2 token refresh from being misclassified as auth failures ([38fa212](https://github.com/postalsys/emailengine/commit/38fa212092847b727ac1d02541103c032a983dc7))
* retry transient network errors in Gmail and Outlook API request functions ([08ea0da](https://github.com/postalsys/emailengine/commit/08ea0daecaec73c58a91ac07df5d0f0ffc083a2f))
* treat DNS errors as transient in Google Pub/Sub polling loop ([ec33673](https://github.com/postalsys/emailengine/commit/ec33673b47242fd7156b4641c9c4924a33eaf9e5))

## [2.63.2](https://github.com/postalsys/emailengine/compare/v2.63.1...v2.63.2) (2026-03-03)


### Bug Fixes

* harden static file route with path confinement and pkg-only guard ([19cd5f6](https://github.com/postalsys/emailengine/commit/19cd5f632baa7fb37f5d639f234c5374b371ab93))
* prevent EISDIR crash on static subdirectory requests in pkg ([4d5ef81](https://github.com/postalsys/emailengine/commit/4d5ef81679e4fd7f5e8a55a260f2c29f99938ba4))
* prevent infinite loop and add retry backoff in account assignment ([f8b9e53](https://github.com/postalsys/emailengine/commit/f8b9e533a821d1c34a869270fa489437ac80da93))

## [2.63.1](https://github.com/postalsys/emailengine/compare/v2.63.0...v2.63.1) (2026-02-26)


### Bug Fixes

* handle non-numeric error codes from Microsoft Graph in OAuth callback ([#580](https://github.com/postalsys/emailengine/issues/580)) ([89fd9f7](https://github.com/postalsys/emailengine/commit/89fd9f74db0cb32d4980b57b6c623e5d98b426a8))
* prevent EISDIR crash on /static directory requests ([5b9c2db](https://github.com/postalsys/emailengine/commit/5b9c2db2d3e8f46c55ef0dc7343b7fb730e52414))
* remove dead redirectToSlash option from static directory handler ([f90339a](https://github.com/postalsys/emailengine/commit/f90339a663913f47a6d1878225633a4f7cb4ac7e))
* validate fallback status codes in resolveOAuthErrorStatus ([d2b49e3](https://github.com/postalsys/emailengine/commit/d2b49e3ad0c78c17a8aee6f1679fa3597d85ca4b))

## [2.63.0](https://github.com/postalsys/emailengine/compare/v2.62.2...v2.63.0) (2026-02-19)


### Features

* flag nested message/rfc822 attachments with encodedInMessage property ([7e51024](https://github.com/postalsys/emailengine/commit/7e51024c690235e36cbbf8297939f0a41002b05e))


### Bug Fixes

* prevent permanently lost accounts after worker crashes ([3deabb5](https://github.com/postalsys/emailengine/commit/3deabb55b195601bf0c14d248257cc8a4aac76d2))

## [2.62.2](https://github.com/postalsys/emailengine/compare/v2.62.1...v2.62.2) (2026-02-07)


### Bug Fixes

* include ESM [@csstools](https://github.com/csstools) packages as pkg assets ([df9f6d2](https://github.com/postalsys/emailengine/commit/df9f6d286b0fc2819edf0bf2f179dc0d6d2ce0d5))
* pin subdependency to avoid installing unsupported version ([045b8ce](https://github.com/postalsys/emailengine/commit/045b8ce1a28c9cf9eecb26723589c5dcb4a28c21))

## [2.62.1](https://github.com/postalsys/emailengine/compare/v2.62.0...v2.62.1) (2026-02-07)


### Bug Fixes

* replace BigInt literal with constructor for gettext parser compatibility ([119ba69](https://github.com/postalsys/emailengine/commit/119ba6919768ff6d22161e6c7884b8020fab37f5))
* replace spread syntax with Object.assign in tools.js for gettext parser compatibility ([02ecc60](https://github.com/postalsys/emailengine/commit/02ecc60071c2a798eb6aae32ee6cdfe5a43933b2))
* resolve ESLint 10 lint errors ([7d397f6](https://github.com/postalsys/emailengine/commit/7d397f6d87c87c4a8bb456a52c9db264c7c14243))
* resolve HTTP proxy feature issues ([750619d](https://github.com/postalsys/emailengine/commit/750619d0145b60706dedec1d39ae94f9a2457ab7))

## [2.62.0](https://github.com/postalsys/emailengine/compare/v2.61.5...v2.62.0) (2026-02-06)


### Features

* add AES-256-GCM encryption at rest for export files ([4f67269](https://github.com/postalsys/emailengine/commit/4f6726915bd40087c0f447a7f2cb36943e8a849a))
* add configurable batch sizes for Gmail/Outlook exports ([a4d178c](https://github.com/postalsys/emailengine/commit/a4d178ceee195825d7f05a263897a873c361b296))
* add export beta notice and status indicator in UI ([271bd18](https://github.com/postalsys/emailengine/commit/271bd1899241903c50f582827e0f08306c79cb1d))
* add export reliability improvements and resume capability ([9f78644](https://github.com/postalsys/emailengine/commit/9f78644cc1801bf64725bbde47c0910aab69769b))
* add export UI to admin account page ([cf3ce49](https://github.com/postalsys/emailengine/commit/cf3ce4979b6a4547081c2bea534a7327ebe73009))
* add global concurrent export limit and performance optimizations ([20a1272](https://github.com/postalsys/emailengine/commit/20a1272ca20ee9961c5163a0c5d8c5452cb6b556))
* add include attachments option to export UI ([2b8d2c6](https://github.com/postalsys/emailengine/commit/2b8d2c6cd60eb72556a1f1a4db03abf0cdc14e6f))
* add parallel message fetching for Gmail/Outlook export ([12de963](https://github.com/postalsys/emailengine/commit/12de963abe8f6922a8840e8291e57a5dcf03e584))
* display export expiration date in UI ([5e1e633](https://github.com/postalsys/emailengine/commit/5e1e6334e13b3b1ff012bfd76b933548c6cb6d83))
* expose outlookSubscription in account info API ([0d97b51](https://github.com/postalsys/emailengine/commit/0d97b51bd60458ad7a8cdd9170aa50605fd1c127))


### Bug Fixes

* accept base64-encoded nonces for backward compatibility ([2c46822](https://github.com/postalsys/emailengine/commit/2c46822a46ce1b2dc632f9a20f5831eabad3b623))
* add BullMQ stalled job configuration to prevent queue hangs ([23a74c3](https://github.com/postalsys/emailengine/commit/23a74c359e131baafd12dcf08d213eac0d96840f))
* add labels to remaining Joi schemas for stable OpenAPI names ([4e7e064](https://github.com/postalsys/emailengine/commit/4e7e064063f9e882ec94ada9d0dd1aad6567c675))
* add null guards to prevent unhandled exceptions ([9f48f64](https://github.com/postalsys/emailengine/commit/9f48f64b4ded00afa819d06d85be469ef4ea3ab6))
* address 14 bugs found since v2.61.5 ([839ce55](https://github.com/postalsys/emailengine/commit/839ce55502d28a23f86868012a51bd0077b31f65))
* address 5 release blockers for export and account APIs ([762c201](https://github.com/postalsys/emailengine/commit/762c20112e9b4de705f037659702eca18b750092))
* address 6 critical/high bugs and make export limits opt-in ([eb14c69](https://github.com/postalsys/emailengine/commit/eb14c69db2fad7c6fe8fd140de24c41f26922f48))
* address critical, high, and medium export feature issues ([576345a](https://github.com/postalsys/emailengine/commit/576345ad82d30193a13eea1ea130bf711cfae483))
* address must-fix and should-fix issues for release ([6def6ef](https://github.com/postalsys/emailengine/commit/6def6efc809e204fc39bd1bf6181a477fae0481f))
* address verified warnings from release review ([bb08f54](https://github.com/postalsys/emailengine/commit/bb08f54c2aba248e4204b704a6730c8bdf1eeb0e))
* downgrade transient connection/timeout error logs to warn level ([9064529](https://github.com/postalsys/emailengine/commit/9064529a0d21cd6198386c73d9abca3447f6dc31))
* downgrade transient PubSub poll errors from error to warn ([d9f2e2f](https://github.com/postalsys/emailengine/commit/d9f2e2f6300b7e99a9ae57c6466fe147614bb891))
* enrich OAuth token error messages for BullMQ job visibility ([29da53f](https://github.com/postalsys/emailengine/commit/29da53ff38c12e59b54468f5be3579c758a651c0))
* force Swagger UI to light mode only ([4c26d12](https://github.com/postalsys/emailengine/commit/4c26d12437feaacd26da88a6fb3e85a7ca2ee238))
* guard against null job in export worker BullMQ failed handler ([4cb1532](https://github.com/postalsys/emailengine/commit/4cb15324b913b7a8fbcbf4f5714c26e3c06226b3))
* handle missing attachments in ARF detection ([fe08f6a](https://github.com/postalsys/emailengine/commit/fe08f6a8c3120a01e04860c5770f78e925678797))
* handle missing attachments in Outlook message conversion ([46cf25a](https://github.com/postalsys/emailengine/commit/46cf25adefa9ca615f05381e257ee13a6c3e49b9))
* handle non-iterable messageInfo.attachments in mailbox sync ([3187571](https://github.com/postalsys/emailengine/commit/31875714e0ceb8e8711c910f6c561e1b1fe81a50))
* handle notificationBaseUrl without trailing slash in prepareUrl ([1048818](https://github.com/postalsys/emailengine/commit/1048818fe1b1a193a8d5f1b99a37285b54bd9317))
* handle uncaught EPIPE in ResponseStream for SSE endpoints ([ca7af4a](https://github.com/postalsys/emailengine/commit/ca7af4ad7a4fa6ccc02dcaee79f06d33bd38e8b8))
* harden OAuth token request body serialization and error handling ([296c4e9](https://github.com/postalsys/emailengine/commit/296c4e99fd00928fa0682f2c735c2d81c1a74bcf))
* improve BullMQ efficiency with jitter, retention, and cleanup ([fb48fd8](https://github.com/postalsys/emailengine/commit/fb48fd84065fe44a4bf5054ced45f4bffc9c8153))
* improve packUid robustness with fallback and validation ([4b4253e](https://github.com/postalsys/emailengine/commit/4b4253e3fd025070b42c3d012071dd6376191692))
* improve submit resilience during worker restarts and add batch endpoint ([f559c38](https://github.com/postalsys/emailengine/commit/f559c3818bb727b137f5a2b8b32b0efee48a093d))
* leverage Nodemailer error codes for better retry logic and UI messages ([0f3068a](https://github.com/postalsys/emailengine/commit/0f3068abc4b63d87a9f93ba927f8be07a5737f0c))
* preserve threadId for large Gmail threaded replies via multipart upload ([b04c2ca](https://github.com/postalsys/emailengine/commit/b04c2cac6bc7a6dfe347a800b57ed0bd1a21291a))
* prevent ArrayBuffer detachment and IMAP null reference errors ([3b97372](https://github.com/postalsys/emailengine/commit/3b9737234b6f71ae9c1adbf4018134cc6bb4a070))
* prevent concurrent export race condition with atomic Redis operation ([dbc14f6](https://github.com/postalsys/emailengine/commit/dbc14f683ef8509003699a12ff60ec26001522fa))
* prevent sync state corruption from invalid uidNext values ([533f026](https://github.com/postalsys/emailengine/commit/533f026933fbbefb8b6998e412dc8cf3693c2b9b))
* prevent sync state corruption from invalid uidValidity values ([976fdb7](https://github.com/postalsys/emailengine/commit/976fdb7a1a74127c6c738b331f2c5aa8b7daddb4))
* prevent UTF-8 data corruption in OAuth request Buffer handling ([14361fd](https://github.com/postalsys/emailengine/commit/14361fdc4c7c04ad2ca5934eb4d418abf1c66289))
* reject invalid nonce format instead of silently regenerating ([422ea5c](https://github.com/postalsys/emailengine/commit/422ea5c3dc56f4cf1679a1783d4c108d1486f455))
* remove BullMQ job when marking interrupted exports as failed ([ad587a7](https://github.com/postalsys/emailengine/commit/ad587a7e0e536f2cb1647f420daa338e24d24233))
* replace blocking scryptSync with async scrypt in DecryptStream ([c9c6ede](https://github.com/postalsys/emailengine/commit/c9c6edefb11bf7908e5fd64118ff4211f5f6bd4e))
* resolve 11 bugs in export functionality ([f5d2621](https://github.com/postalsys/emailengine/commit/f5d2621bbaa2cf3b1dab06c67a7e2d5bf29075ed))
* resolve Gmail label IDs to human-readable names ([02c306f](https://github.com/postalsys/emailengine/commit/02c306f10f29d8941f242f9283684621fefcd5c3))
* resolve OpenAPI spec validation errors for token restrictions ([a9cffe1](https://github.com/postalsys/emailengine/commit/a9cffe150843fb7f8b4f7f5d01afc69ef451bac2))
* restore retry for empty Buffer payloads and fix large threaded Gmail replies ([107c164](https://github.com/postalsys/emailengine/commit/107c16475a2278a9428903d7280f481cf62a64ec))
* return WorkerNotAvailable immediately and remove batch submit endpoint ([aed5c45](https://github.com/postalsys/emailengine/commit/aed5c45aeec37a42b6c7113a3e45cb7153ae67bb))
* revert jQuery to 3.7.1 and harden export resilience ([43f2a74](https://github.com/postalsys/emailengine/commit/43f2a74587fc8915dbb6dce6497f60a8159f6140))
* send Buffer for Outlook sendMail base64 payload to avoid JSON quoting ([e89a924](https://github.com/postalsys/emailengine/commit/e89a924343bf8ba3ea1fd7e75bc09aa53c2177b2))
* share Lock instance across Account objects to prevent Redis connection leak ([56f421b](https://github.com/postalsys/emailengine/commit/56f421b866a12187937cfa935764878f14f0ab1b))
* stabilize Swagger model names for SDK generation ([8078830](https://github.com/postalsys/emailengine/commit/80788305f23eee9d021b4c72dce21961493ca093))
* tighten export route validation and apply default export limits ([f45d83f](https://github.com/postalsys/emailengine/commit/f45d83f1d27ab05984f1a0213174025f5f79d71e))
* update test expectations for email-text-tools 2.3.5+ behavior ([1e28abf](https://github.com/postalsys/emailengine/commit/1e28abf77282ac4c550f9834f61064ae8fde7de9))
* update test expectations for email-text-tools 2.4.x ([6333fa3](https://github.com/postalsys/emailengine/commit/6333fa3308b1b822a5c364ad5cb25c1c211edeca))
* use consistent index source in batch submit success and failure paths ([3a73704](https://github.com/postalsys/emailengine/commit/3a737047c1f1e4fda6bd7c4b6822ca31ebe27fd2))
* validate nonce format before using data.n from cached URLs ([d825303](https://github.com/postalsys/emailengine/commit/d82530395e93e88f5841156a53fe41d476eec9da))


### Performance Improvements

* use MS Graph batch API for Outlook message export ([f031f77](https://github.com/postalsys/emailengine/commit/f031f770278a14aeb2fd5a589e31bb5621b0c410))


### Reverts

* remove Swagger UI light mode forcing ([9c9bd25](https://github.com/postalsys/emailengine/commit/9c9bd25e4488828e3112e671df12d1c551957dac))

## [2.61.5](https://github.com/postalsys/emailengine/compare/v2.61.4...v2.61.5) (2026-01-15)


### Bug Fixes

* use base64url encoding for OAuth state nonce in /v1/authentication/form ([1f2cecf](https://github.com/postalsys/emailengine/commit/1f2cecf9efbee8a12c3a0d27c9879bfbbf7dfa39))
* use base64url encoding for OAuth state nonce in /v1/authentication/form ([dead38c](https://github.com/postalsys/emailengine/commit/dead38c348f1c0204f2bfba09997090cb86c348b))
* use base64url encoding for OAuth state nonce in remaining locations ([961b710](https://github.com/postalsys/emailengine/commit/961b710357d836782c9bbce329178aa96e08ee20))

## [2.61.4](https://github.com/postalsys/emailengine/compare/v2.61.3...v2.61.4) (2026-01-14)


### Bug Fixes

* handle delegation errors in loadAccountData, isApiClient, and UI listing ([c306618](https://github.com/postalsys/emailengine/commit/c306618a37428bbf088ed1289bf832e778f14b9c))
* show Failed status for accounts with IMAP disabled due to auth errors ([e6b687d](https://github.com/postalsys/emailengine/commit/e6b687d458cfd080795f7176f862109e2c299fff))

## [2.61.3](https://github.com/postalsys/emailengine/compare/v2.61.2...v2.61.3) (2026-01-14)


### Bug Fixes

* prevent 500 error when listing accounts with invalid delegation config ([8651bcc](https://github.com/postalsys/emailengine/commit/8651bcc3c18cd54ee5309b3392915773c355e6c4))
* update gettext script to include refactored UI route files ([5b2e4a5](https://github.com/postalsys/emailengine/commit/5b2e4a55771f192fb14d030b5e5d08ba860c90ab))

## [2.61.2](https://github.com/postalsys/emailengine/compare/v2.61.1...v2.61.2) (2026-01-12)


### Bug Fixes

* add error logging for MS Graph subscription creation failures ([ba928e4](https://github.com/postalsys/emailengine/commit/ba928e495acb7fcc8c18e6cf34c917a2f4ad3337))
* add forced exit to prevent test timeout in CI ([aeb7261](https://github.com/postalsys/emailengine/commit/aeb726169b26e7263acb55041112f5a97a818b8a))
* handle empty or invalid JSON responses from OAuth APIs ([57d8886](https://github.com/postalsys/emailengine/commit/57d8886a0d29b20df4b575bac8210f6ed97f7fa3))

## [2.61.1](https://github.com/postalsys/emailengine/compare/v2.61.0...v2.61.1) (2025-12-28)


### Bug Fixes

* Memory leak fixes for IMAP client and webhooks worker ([b749f96](https://github.com/postalsys/emailengine/commit/b749f964f7e8de6828d23b8c3c5a3ca11e15898a))

## [2.61.0](https://github.com/postalsys/emailengine/compare/v2.60.1...v2.61.0) (2025-12-22)


### Features

* Add check-bounce CLI command for analyzing bounce emails ([ae3a85d](https://github.com/postalsys/emailengine/commit/ae3a85dd5acdf9c893196284487e536ac3d6d9ec))
* Add Exim-style bounce detection for diagnostic messages ([b82e588](https://github.com/postalsys/emailengine/commit/b82e588d3e699f3c757c6a01f3fb9933c94bbb4c))
* Improve ARF complaint detection and add comprehensive tests ([5533552](https://github.com/postalsys/emailengine/commit/55335526a19c6948675d126d1dbb14db353253a0))
* Improve autoreply detection and add comprehensive tests ([1cf179f](https://github.com/postalsys/emailengine/commit/1cf179f8289eb05e8add420fe02d6410f61718cc))
* Improve bounce detection coverage for non-standard formats ([5393872](https://github.com/postalsys/emailengine/commit/53938724c699b32177ece83c3d88be9a5432c067))
* Improve bounce detection for legacy formats ([90a0289](https://github.com/postalsys/emailengine/commit/90a0289f7999e23149e14ff6ea5d703de056d5b0))
* Replace static help.txt with dynamic CLI help system ([4cd5fb0](https://github.com/postalsys/emailengine/commit/4cd5fb059c2bf7436c4262a7daee1e85f535c322))


### Bug Fixes

* Detect "Out of the Office" autoreply subject pattern ([7191c50](https://github.com/postalsys/emailengine/commit/7191c50ae62930a66bf6598cb55f94130e022cf9))
* Harden bounce detection against edge cases and ReDoS attacks ([d6c72c2](https://github.com/postalsys/emailengine/commit/d6c72c29d4c2bc1a20025204cc0cf20f803b04a6))

## [2.60.1](https://github.com/postalsys/emailengine/compare/v2.60.0...v2.60.1) (2025-12-17)


### Bug Fixes

* Enable NPM package publishing ([051f4d6](https://github.com/postalsys/emailengine/commit/051f4d638ccea94f22d08924e300fa8672b51d9d))
* Exclude browser-only deps from pkg bundle ([994dd41](https://github.com/postalsys/emailengine/commit/994dd4169c5324d411feed804f277de119854916))
* Wrap async close handler await calls in try-catch to prevent unhandled rejections ([c6df321](https://github.com/postalsys/emailengine/commit/c6df321c7a580c1cd10d2e1eac5681aa49e4c87a))

## [2.60.0](https://github.com/postalsys/emailengine/compare/v2.59.2...v2.60.0) (2025-12-15)


### Features

* Add bounce message classification using ML model ([e337ceb](https://github.com/postalsys/emailengine/commit/e337cebfb813192c385687c510c9e189d3eb0854))


### Bug Fixes

* Reduce production node_modules size by removing unused static-only deps ([af9d584](https://github.com/postalsys/emailengine/commit/af9d584d4ad806e8a0b9eb7e59e6d5c8c8ff8878))

## [2.59.2](https://github.com/postalsys/emailengine/compare/v2.59.1...v2.59.2) (2025-12-11)


### Bug Fixes

* Bumped dependencies to get rid of security warnings ([54b13c4](https://github.com/postalsys/emailengine/commit/54b13c4c4a42c7af886c63a97b6cdbb4dc8696b1))

## [2.59.1](https://github.com/postalsys/emailengine/compare/v2.59.0...v2.59.1) (2025-12-10)


### Bug Fixes

* Correct API schema documentation and descriptions ([8a51465](https://github.com/postalsys/emailengine/commit/8a514650c8422b666244164aa71fe1d7b6f0ec2b))
* Improve auth-server example with proper error handling and documentation ([cef5b47](https://github.com/postalsys/emailengine/commit/cef5b47378bdb18a1ff136fd29e8c63dd566cb86))
* Increase openAiPrompt max size from 6KB to 1MB ([29d673d](https://github.com/postalsys/emailengine/commit/29d673d6bf35f78c3ef53ec1b690c49deecd889c))

## [2.59.0](https://github.com/postalsys/emailengine/compare/v2.58.2...v2.59.0) (2025-12-08)


### Features

* Add dedicated page to view accounts assigned to IMAP worker threads ([6d7e69e](https://github.com/postalsys/emailengine/commit/6d7e69e35230a3a11076d65174ef1ed7e0ecc144))
* Add MS Graph webhook subscription state metrics ([3e3ad18](https://github.com/postalsys/emailengine/commit/3e3ad184d013770d6defbe71f21072969fe105be))
* Add OAuth2 API metrics for MS Graph and Gmail backends ([9a8182c](https://github.com/postalsys/emailengine/commit/9a8182cf82c1493e472573b97dded8660feaff7f))
* Add OAuth2 token refresh metrics to all refresh paths ([4c23c90](https://github.com/postalsys/emailengine/commit/4c23c903edf916367ffc3bcd1b1abe97cf783bc6))
* Add Prometheus metrics and Grafana dashboard ([e3d4088](https://github.com/postalsys/emailengine/commit/e3d4088751ab0d04ea86425bbcea02ca49afbc90))


### Bug Fixes

* Correct CPU usage chart unit from seconds to dimensionless ([88765bc](https://github.com/postalsys/emailengine/commit/88765bc137a6dedafdaee8c6677b5e4e8ef2eec6))
* Correct y-positions of Redis panels in Grafana dashboard ([12fdeff](https://github.com/postalsys/emailengine/commit/12fdeff1c4f837e7c37ebdb6c5647b01fb49c467))
* Fix OAuth2 token refresh metrics not being recorded ([a6bf696](https://github.com/postalsys/emailengine/commit/a6bf6964e5b412bde5b44630eb20a3af59d2e700))
* Rename IMAP worker to Email worker in thread display ([95b39da](https://github.com/postalsys/emailengine/commit/95b39da07c7ee28ac0539f6599546bc49af8e0ac))

## [2.58.2](https://github.com/postalsys/emailengine/compare/v2.58.1...v2.58.2) (2025-11-24)


### Bug Fixes

* Add EENGINE_DISABLE_SETUP_WARNINGS environment variable ([933a4f7](https://github.com/postalsys/emailengine/commit/933a4f7c8935f1aeadab5b65c6454460e6e191d5))
* Add environment variable support and deprecate unused OAuth2 fields ([a63fa8b](https://github.com/postalsys/emailengine/commit/a63fa8b93073b325422d7ed4ea034e4d53ad2b2b))
* **AI:** Add GPT-5 support with updated token limits ([f99947a](https://github.com/postalsys/emailengine/commit/f99947a34ff25ad0224c1b8e828d7cf104fd26a5))
* Improve OAuth token refresh error handling and state management ([5be242b](https://github.com/postalsys/emailengine/commit/5be242bd5392ff08f83d7709ad4f82f8f218e05d))
* **LLM integration:** Add configurable max tokens setting for OpenAI API ([a746388](https://github.com/postalsys/emailengine/commit/a746388c0b69746f21f6ac95e49d7797bb8f9722))

## [2.58.1](https://github.com/postalsys/emailengine/compare/v2.58.0...v2.58.1) (2025-11-14)


### Bug Fixes

* Add EENGINE_ENABLE_OAUTH_TOKENS_API environment variable support ([be74bf9](https://github.com/postalsys/emailengine/commit/be74bf9b92ea20b9f0cbb7cf336036e4c2e5cf7b))
* **outlook:** Request specific body content type from MS Graph API ([9428852](https://github.com/postalsys/emailengine/commit/9428852c6f79721c9422698de25edc8ba9cfec8d))
* **smtp-interface:** Add configurable SMTP message size limit ([c3692b9](https://github.com/postalsys/emailengine/commit/c3692b929fded1f48f1054da1777a19378908b0f))

## [2.58.0](https://github.com/postalsys/emailengine/compare/v2.57.3...v2.58.0) (2025-10-27)


### Features

* **outlook:** Add MS Graph API category support via labels API ([7de3586](https://github.com/postalsys/emailengine/commit/7de35863d4922ebd4fde4a2e448649a29bfc00b3))
* **outlook:** Add optional structured format for MS Graph sendMail ([5062e84](https://github.com/postalsys/emailengine/commit/5062e845fe29f16cdb7cce23b767657e1b283dfb))


### Bug Fixes

* **gmail:** Exclude OpenID scopes from service account authentication ([faf7821](https://github.com/postalsys/emailengine/commit/faf7821ddac184ba481c9acc9f0a38d2baaf834c))
* **outlook:** Improve delegated user handling and add clarifying comments ([cef7d25](https://github.com/postalsys/emailengine/commit/cef7d25fe1726e029181566622e156309c800f8a))
* **outlook:** Preserve calendar invite functionality when sending via Graph API ([92bd7f8](https://github.com/postalsys/emailengine/commit/92bd7f89c93e5998da400986fe698aff9c4d7fc0))
* **outlook:** Use structured message format for Graph API sendMail to respect from field ([c1bf874](https://github.com/postalsys/emailengine/commit/c1bf8745fc0ceb0013428065a1dcb932781ae3de))

## [2.57.3](https://github.com/postalsys/emailengine/compare/v2.57.2...v2.57.3) (2025-10-23)


### Bug Fixes

* **attachments:** Bumped Nodemailer for fix issue with large data-uri images in emails ([64a498c](https://github.com/postalsys/emailengine/commit/64a498cccc8123958761c99e33164849378f2d07))

## [2.57.2](https://github.com/postalsys/emailengine/compare/v2.57.1...v2.57.2) (2025-10-23)


### Bug Fixes

* **attachments:** Bumped Nodemailer for fix issue with large data-uri images in emails ([44cd002](https://github.com/postalsys/emailengine/commit/44cd002933635435626739e395bfdf8ba9679be2))

## [2.57.1](https://github.com/postalsys/emailengine/compare/v2.57.0...v2.57.1) (2025-10-20)


### Bug Fixes

* Add retry logic for transient errors when fetching referenced messages ([9312f4b](https://github.com/postalsys/emailengine/commit/9312f4bcc95b2423e4bd98e3eeef1230aa02fcb9))
* Correct OpenAPI response schema and add Docker CLI support ([38d39d6](https://github.com/postalsys/emailengine/commit/38d39d615d7e268261f4d8b49a7e79a943d9c553))
* Ensure mailbox ID persistence during flush ([bb26992](https://github.com/postalsys/emailengine/commit/bb26992f110e640fa0f98f64dd714a20ac35c085))

## [2.57.0](https://github.com/postalsys/emailengine/compare/v2.56.0...v2.57.0) (2025-10-09)


### Features

* Add support for Gmail send-only accounts ([#554](https://github.com/postalsys/emailengine/issues/554)) ([47fb593](https://github.com/postalsys/emailengine/commit/47fb593cfe390f066bd99ff84257abb036782d64))
* Add support for Outlook send-only accounts ([6b63ee4](https://github.com/postalsys/emailengine/commit/6b63ee4dff1feff087ab65e6233317cae8a4aad7))

## [2.56.0](https://github.com/postalsys/emailengine/compare/v2.55.8...v2.56.0) (2025-10-05)


### Features

* **api:** Add mailbox subscription management to modify endpoint ([4578c8a](https://github.com/postalsys/emailengine/commit/4578c8a89f56725ec02a3d9e2418c141acea4db1))

## [2.55.8](https://github.com/postalsys/emailengine/compare/v2.55.7...v2.55.8) (2025-09-29)


### Bug Fixes

* Fixed build ([ac5d3b4](https://github.com/postalsys/emailengine/commit/ac5d3b4b700752e42acd0b7028bfdf622eac1f0a))

## [2.55.7](https://github.com/postalsys/emailengine/compare/v2.55.6...v2.55.7) (2025-09-29)


### Bug Fixes

* Bumped email-text-tools to fix webSafe processing ([ae6f2f1](https://github.com/postalsys/emailengine/commit/ae6f2f149ab675faaa9de5490809400b5c24996d))

## [2.55.6](https://github.com/postalsys/emailengine/compare/v2.55.5...v2.55.6) (2025-09-26)


### Bug Fixes

* race condition in runFullSync and add diagnostic logging ([#549](https://github.com/postalsys/emailengine/issues/549)) ([cdb3fe1](https://github.com/postalsys/emailengine/commit/cdb3fe18b2494cc02f1e50e98ffddf0003329dd2))

## [2.55.5](https://github.com/postalsys/emailengine/compare/v2.55.4...v2.55.5) (2025-09-19)


### Bug Fixes

* **outlook:** Fix MS Graph webhook subscription expiration issues ([1153313](https://github.com/postalsys/emailengine/commit/1153313868fae506cee9c13805628fddf6101e17))

## [2.55.4](https://github.com/postalsys/emailengine/compare/v2.55.3...v2.55.4) (2025-09-14)


### Bug Fixes

* Replace v8.getHeapStatistics with process.memoryUsage to prevent SEGV errors ([918dba7](https://github.com/postalsys/emailengine/commit/918dba7682a6e50f6aec8c91fe1e35a3f0eb2928))
* Simplify memory display in internals page ([8dc284b](https://github.com/postalsys/emailengine/commit/8dc284b90360f747dd0c7d98115b5352544a028b))
* Update internals page to handle new memory usage format ([cf0de82](https://github.com/postalsys/emailengine/commit/cf0de827b17b13e9234d347f5f6686de29bfb7d2))

## [2.55.3](https://github.com/postalsys/emailengine/compare/v2.55.2...v2.55.3) (2025-09-11)


### Bug Fixes

* Remove CPU metrics collection to prevent potential native code issues ([350afc2](https://github.com/postalsys/emailengine/commit/350afc2a74e2935f74ad0b00110cd6e67eafc5b0))
* **webhooks:** Show more informational messages when webhooks fail ([0712f0a](https://github.com/postalsys/emailengine/commit/0712f0a0d547b61ba95be34346523ee8fe32210f))

## [2.55.2](https://github.com/postalsys/emailengine/compare/v2.55.1...v2.55.2) (2025-09-03)


### Bug Fixes

* **oauth:** Update Redis hash mapping when OAuth email changes ([82c1d89](https://github.com/postalsys/emailengine/commit/82c1d89dcf81edc198bcdf3dcc266506cb534da2))
* **webhooks:** Explicitly set Content-Length to prevent undici mismatch errors ([40cb42d](https://github.com/postalsys/emailengine/commit/40cb42dfefdbc55eb2eca5c61c15565de5e85d8e))

## [2.55.1](https://github.com/postalsys/emailengine/compare/v2.55.0...v2.55.1) (2025-08-29)


### Bug Fixes

* **memory:** Add LRU-based cleanup for SMTP connection pools ([fba58e8](https://github.com/postalsys/emailengine/commit/fba58e8069d74a0738cebab478188eee31749678))
* **metrics:** Implement background metrics collection to prevent CPU spikes ([b0a200a](https://github.com/postalsys/emailengine/commit/b0a200a8e491bddcf1a3896e12253523036ad339))
* **redis:** Add recovery mechanism for disconnected accounts after Redis reconnection ([ac9737a](https://github.com/postalsys/emailengine/commit/ac9737a98bdb50220278e809de408582f789cf05))
* **redis:** Improve Redis reconnection handling for IMAP workers ([de7327e](https://github.com/postalsys/emailengine/commit/de7327e08ca676607433890060f045bbc851a3a7))

## [2.55.0](https://github.com/postalsys/emailengine/compare/v2.54.5...v2.55.0) (2025-08-28)


### Features

* **health:** Add worker health monitoring with heartbeat system ([34724e8](https://github.com/postalsys/emailengine/commit/34724e876a021d6de30bffff54856bb9a2c6ef76))
* **internals:** Add CPU monitoring for worker threads ([8aa9be5](https://github.com/postalsys/emailengine/commit/8aa9be5ab7a09c7d12745d2ddc3632da868d0bcb))
* **resilience:** Add circuit breaker pattern for worker communication ([79ea27a](https://github.com/postalsys/emailengine/commit/79ea27aed0ae7c5c856746809d43f53bacf3ed2b))


### Bug Fixes

* **flush:** Allow flushing non-connected accounts ([07eebc5](https://github.com/postalsys/emailengine/commit/07eebc55ba2d4341d92fb7a1d9078449750b2a7c))
* **imap:** Fix uneven IMAP worker thread distribution ([339f0e0](https://github.com/postalsys/emailengine/commit/339f0e0b8f7a382a42c29460526a9ddfac91a0fe))
* **imap:** Prevent 100% CPU usage from reconnection loops ([4d1bf7d](https://github.com/postalsys/emailengine/commit/4d1bf7da53d299f0b203eb09b4ec790848c6cf09))
* **internals:** Handle unresponsive workers gracefully in admin internals page ([2a2d94b](https://github.com/postalsys/emailengine/commit/2a2d94b916e32b7a5f8a2741dbd8fbb265b98605))
* **lint:** Remove unused HEARTBEAT_INTERVAL constant and add npm lint script ([19209ab](https://github.com/postalsys/emailengine/commit/19209ab254bfa1262fa5e34f994db51ebca61f5a))
* **lua:** Fix bugs and add documentation to Redis Lua scripts ([1c4889f](https://github.com/postalsys/emailengine/commit/1c4889f9e055e3c9b16b11513583abc494c92a15))

## [2.54.5](https://github.com/postalsys/emailengine/compare/v2.54.4...v2.54.5) (2025-08-26)


### Bug Fixes

* Bumped ImapFlow to decrease load on CPU ([227894d](https://github.com/postalsys/emailengine/commit/227894dbbc68f6b7d5cf5322d1010678940107c1))
* **env:** Added EENGINE_DISABLE_MESSAGE_BROWSER, fixed EENGINE_ADMIN_ACCESS_ADDRESSES regression bug ([4d922ff](https://github.com/postalsys/emailengine/commit/4d922ff9c7eb7ca6839657430adc3df7013a7204))
* Fixed checking nil against a number ([eee7294](https://github.com/postalsys/emailengine/commit/eee7294d1e4cd328ba1cff8aeb704d86a6fd767f))

## [2.54.4](https://github.com/postalsys/emailengine/compare/v2.54.3...v2.54.4) (2025-08-14)


### Bug Fixes

* **imap:** Fixed subconnection error handling ([5367c77](https://github.com/postalsys/emailengine/commit/5367c77f88690a3636049e0690d2f674e1528a30))
* **install:** Fixed Redis password generation for the install script ([bf5853e](https://github.com/postalsys/emailengine/commit/bf5853e0c394a98d3bad079293dd5e73206d5183))

## [2.54.3](https://github.com/postalsys/emailengine/compare/v2.54.2...v2.54.3) (2025-08-13)


### Bug Fixes

* Bumped ImapFlow module for improved IMAP handling stability ([5f7ce73](https://github.com/postalsys/emailengine/commit/5f7ce73eb270f3f92fdd17398842ad003c628612))

## [2.54.2](https://github.com/postalsys/emailengine/compare/v2.54.1...v2.54.2) (2025-08-05)


### Bug Fixes

* dark mode support for message browser ([59d3c31](https://github.com/postalsys/emailengine/commit/59d3c31d58ea46d31b9908188b599c2169da87f7))
* **delegated:** Fixed mailbox listing for delegated OAuth2 accounts ([9fc74fd](https://github.com/postalsys/emailengine/commit/9fc74fd41e00a92eb121a85efa134947497de608))
* limit session token usage for the message browser ([41ead92](https://github.com/postalsys/emailengine/commit/41ead924917930f828f996b43c6a16a73c8c7bb9))
* message browser uses theme based confirm instead of sync javascript confirm ([9409d2c](https://github.com/postalsys/emailengine/commit/9409d2c7e4a93fd9ab16876baf52294968511840))
* **verify:** Slightly faster account data verification ([3e27d5e](https://github.com/postalsys/emailengine/commit/3e27d5e75f4a59e97aca7a3eff8a041c3d540935))

## [2.54.1](https://github.com/postalsys/emailengine/compare/v2.54.0...v2.54.1) (2025-08-03)


### Bug Fixes

* **oauth2:** Fixed issues with OAuth2 periodic renewals (subscriptions etc) ([046bd55](https://github.com/postalsys/emailengine/commit/046bd5585f24d8184a4cca7484afbb3fda93fbf4))

## [2.54.0](https://github.com/postalsys/emailengine/compare/v2.53.3...v2.54.0) (2025-08-01)


### Features

* **ui:** Added message browser to account view ([a1e27d8](https://github.com/postalsys/emailengine/commit/a1e27d8004631d62849ba7f08451eec0cc731cca))


### Bug Fixes

* move from OAS v2 to OAS v3 ([49e7018](https://github.com/postalsys/emailengine/commit/49e7018d8003397bce7383c7aac6b39c1ff1e3d0))
* normalize OAuth2 subscription keys ([a400e73](https://github.com/postalsys/emailengine/commit/a400e7397d509ef6bba1a47d7dd8535b019862c4))
* Show the token description on the delete token confirmation modal ([495af4f](https://github.com/postalsys/emailengine/commit/495af4fb860e705b983674a5e8d708a09ef9de20))

## [2.53.3](https://github.com/postalsys/emailengine/compare/v2.53.2...v2.53.3) (2025-07-17)


### Bug Fixes

* **delegated-oauth:** Handle delegated MS Graph account properly if created using delegated=true ([4cece01](https://github.com/postalsys/emailengine/commit/4cece016eac3033aae14422a31444c93c8375423))
* **MS-Graph:** Fixed IMAP and SMTP hosts for Government Cloud accounts ([e78a9cb](https://github.com/postalsys/emailengine/commit/e78a9cb6c480c740c2c3abb9b50a8c7c7f6e7ee7))
* **no-active-handler:** Fixed response code 200 for No Active Handler response ([067a37b](https://github.com/postalsys/emailengine/commit/067a37b4326d4ab0f4d2ae188220a0716921c0f0))
* **search:** Prefer WITHIN extension and YOUNGER/OLDER for SINCE/BEFORE searches ([34d5889](https://github.com/postalsys/emailengine/commit/34d5889b84812537ca592089f58abde5d4005223))

## [2.53.2](https://github.com/postalsys/emailengine/compare/v2.53.1...v2.53.2) (2025-07-09)


### Bug Fixes

* **language:** Added language selection with ?locale=et query argument ([b911ec3](https://github.com/postalsys/emailengine/commit/b911ec31e93c75be281d7f79f18b9dcbab2ba1cb))
* **no active handler:** Return 503 error, not 200 ([d1e0702](https://github.com/postalsys/emailengine/commit/d1e070292df2000005cca2f000094fc21e5d43df))
* **smtp:** Improved Message-ID rewriting detection for AWS SES ([fbe7ff3](https://github.com/postalsys/emailengine/commit/fbe7ff3b99b4142cc263d15dcea47733f343a2ce))
* Special envelope handling for LarkSuite accounts ([f448d39](https://github.com/postalsys/emailengine/commit/f448d39ecb958f926c05a28d7ad3ca110f16c17a))

## [2.53.1](https://github.com/postalsys/emailengine/compare/v2.53.0...v2.53.1) (2025-07-04)


### Bug Fixes

* **multi-operations:** Added new search term 'emailIds', if set it will use the predefined email IDs instead of executing the search ([aac3aab](https://github.com/postalsys/emailengine/commit/aac3aab65e1eea3b51ea302b5634f3e2b1a30063))
* removed dotenv debug log line ([9c5fc1b](https://github.com/postalsys/emailengine/commit/9c5fc1b4b3cb1c38c7604eec75f5427bf0f8482b))
* **webhooks:** Include a HMAC signature in webhook headers ([7516188](https://github.com/postalsys/emailengine/commit/75161881c9100c2d5a2bec22790aa3311a2de87f))

## [2.53.0](https://github.com/postalsys/emailengine/compare/v2.52.6...v2.53.0) (2025-06-30)


### Features

* Use persistent SMTP connections instead of logging separately for every email sent by the same account ([866e24f](https://github.com/postalsys/emailengine/commit/866e24fd06760ab92752629b259577fcf620b781))


### Bug Fixes

* Bumped deps to fix formwat=flowed parsing issue ([efffe4e](https://github.com/postalsys/emailengine/commit/efffe4e7be778667a1119343e71e86817e1dc71e))

## [2.52.6](https://github.com/postalsys/emailengine/compare/v2.52.5...v2.52.6) (2025-06-23)


### Bug Fixes

* Reverted ICOn handling for windows app ([7abba87](https://github.com/postalsys/emailengine/commit/7abba87b749ed36ccd663dabfc26fa7a2d2b320d))
* **submit:** Added configuration ENV option EENGINE_SUBMIT_DELAY / --submitDelay=duration argument to allow rate limiting message sending (this is global, not account specific) ([531caad](https://github.com/postalsys/emailengine/commit/531caadb00d8b7d8710668509845d9452c9c924d))
* **translations:** Allow changing active language with ?lang=lang_code query argument ([1f2a0e6](https://github.com/postalsys/emailengine/commit/1f2a0e6070a9dfa5989e6055648fb1d0f4d8c095))

## [2.52.5](https://github.com/postalsys/emailengine/compare/v2.52.4...v2.52.5) (2025-05-20)


### Bug Fixes

* **virtual-list:** Fixed authentication requirement for the public re-subscribe page ([956fdfa](https://github.com/postalsys/emailengine/commit/956fdfaaa0946004939e9774a42306b50b51d7aa))

## [2.52.4](https://github.com/postalsys/emailengine/compare/v2.52.3...v2.52.4) (2025-05-13)


### Bug Fixes

* **encryption:** Cache keys in memory to avoid using scrypt every time a secret is accessed ([cbfcde5](https://github.com/postalsys/emailengine/commit/cbfcde507cbb920ac888e0c23f13437c0b4017f4))
* **message/rfc822:** Fixed message/rfc822 attachment handling when sending emails ([af2bf30](https://github.com/postalsys/emailengine/commit/af2bf308a7634c01c065f06c75503597b6c42690))
* **UI:** prevent trying to format a non-existing timestamp value ([d97bb92](https://github.com/postalsys/emailengine/commit/d97bb923de611c5bd45b0ef7df1ddbbec0b184b1))
* **webhooks:** Include envelope property in messageSent for Gmail API and MS Graph API submissions ([6b1a3fa](https://github.com/postalsys/emailengine/commit/6b1a3fa98b6370af5ba006ee486d400737fd9845))

## [2.52.3](https://github.com/postalsys/emailengine/compare/v2.52.2...v2.52.3) (2025-05-01)


### Bug Fixes

* **gmail-api:** Fixed special use label handling when updating messages ([9e06ed7](https://github.com/postalsys/emailengine/commit/9e06ed79c3c1e4db0995df64f84c587e02645a7e))

## [2.52.2](https://github.com/postalsys/emailengine/compare/v2.52.1...v2.52.2) (2025-04-30)


### Bug Fixes

* Allow adding shared MS accounts directly via the /v1/accounts endpoint ([c77e61e](https://github.com/postalsys/emailengine/commit/c77e61ea16d67c84b1a7b1b0d49f60f577a73839))
* Dutch translations ([#526](https://github.com/postalsys/emailengine/issues/526)) ([ebbd783](https://github.com/postalsys/emailengine/commit/ebbd783d5787f056b1d25a22f15932b18dd6deff))
* **schema:** Updated settings schema descriptions. Added imapClient... setting keys to configure RFC2971 IMAP ID extension ([bc38322](https://github.com/postalsys/emailengine/commit/bc383225a522c4c7b1912f260f9a902a6e4be4b1))

## [2.52.1](https://github.com/postalsys/emailengine/compare/v2.52.0...v2.52.1) (2025-04-18)


### Bug Fixes

* **messageBounce:** Check messages in the Junk folder as well for bounces ([0def3e3](https://github.com/postalsys/emailengine/commit/0def3e3635376118ea9379369f018b52f0f8d66e))
* **workmail:** better detection of bounce emails with AWS WorkMail ([1a8e750](https://github.com/postalsys/emailengine/commit/1a8e7503447f1a6db4b67fa9771374274c9f2e3b))

## [2.52.0](https://github.com/postalsys/emailengine/compare/v2.51.3...v2.52.0) (2025-04-10)


### Features

* **sending:** Support 'Idempotency-Key' header for /submit message requests and 'X-EE-Idempotency-Key' SMTP header to avoid sending duplicate emails ([1423135](https://github.com/postalsys/emailengine/commit/1423135b7049449bfb4be68cc03baa7f1b6a1a62))


### Bug Fixes

* **gmail-api:** Show a failure message if OAuth2 configured scopes are insufficient ([f72b5f3](https://github.com/postalsys/emailengine/commit/f72b5f3f72d03f1750d36f5adffa525d1b90c1d9))
* **markAsSeen:** fix markAsSeen option for Gmail API and MS Graph API ([7e2dcdc](https://github.com/postalsys/emailengine/commit/7e2dcdcbd4a9726855f5ec216fac0d4212ca2e5f))
* **ms-graph-api:** Fix fetching message/rfc822 attachments ([c55bcbd](https://github.com/postalsys/emailengine/commit/c55bcbdcd1dc88c2ed3b4442fb8c074e31c9256c))

## [2.51.3](https://github.com/postalsys/emailengine/compare/v2.51.2...v2.51.3) (2025-03-26)


### Bug Fixes

* **gmail-watch:** Allow setting subscription name for Gmail PubSub ([529f698](https://github.com/postalsys/emailengine/commit/529f698837a90f4f813832026fcafcc1e62762e9))
* **gmail-watch:** Log and show information watch renewal failures ([7a59ce9](https://github.com/postalsys/emailengine/commit/7a59ce9a97a2e9d5c44e20598a1f3d2c7a1f3ae8))
* **websafe:** Process web safe HTML before injecting base64 attachments to speed the process up ([b04d0fe](https://github.com/postalsys/emailengine/commit/b04d0fed1852677a6787438d1d0f73f2d9cc4f4d))

## [2.51.2](https://github.com/postalsys/emailengine/compare/v2.51.1...v2.51.2) (2025-03-25)


### Bug Fixes

* **google-oauth:** Allow to specify the PubSub Topic Name instead of using the autogenerated value ([41f362b](https://github.com/postalsys/emailengine/commit/41f362b96aa250591e190a565a24683b313fc93e))
* **imap-proxy:** Fixed regression bug in IMAP proxy interface ([612d9f9](https://github.com/postalsys/emailengine/commit/612d9f963402a952bfaee41eeda09acd6e6225aa))

## [2.51.1](https://github.com/postalsys/emailengine/compare/v2.51.0...v2.51.1) (2025-03-17)


### Bug Fixes

* **connection-counter:** Only decrease connection counter if a connection was actually removed ([d402888](https://github.com/postalsys/emailengine/commit/d4028884ad4261eaf0c09faedab8bb395a92abde))

## [2.51.0](https://github.com/postalsys/emailengine/compare/v2.50.10...v2.51.0) (2025-03-07)


### Features

* Attachments in new message webhooks ([#514](https://github.com/postalsys/emailengine/issues/514)) ([81d0d8f](https://github.com/postalsys/emailengine/commit/81d0d8f48a7bcc5a9ac1a9c5b00e7556fad2edb0))


### Bug Fixes

* schema updates for message update ([4d293a1](https://github.com/postalsys/emailengine/commit/4d293a1954b9d7968c95a758175882a640292328))
* **webhook-routing:** Do not throw 500 when viewing a failing webhook routing page ([a8acde2](https://github.com/postalsys/emailengine/commit/a8acde26cedda4831b0996805adc7bcacc4c807e))

## [2.50.10](https://github.com/postalsys/emailengine/compare/v2.50.9...v2.50.10) (2025-02-24)


### Bug Fixes

* maintenance release ([bed7e16](https://github.com/postalsys/emailengine/commit/bed7e16ff3377fcca6e5a47fc69a987aed511514))

## [2.50.9](https://github.com/postalsys/emailengine/compare/v2.50.8...v2.50.9) (2025-02-23)


### Bug Fixes

* **docker:** reverted docker release action ([c205aae](https://github.com/postalsys/emailengine/commit/c205aae5953a63e2fab1cf52e534468d3dedddeb))

## [2.50.8](https://github.com/postalsys/emailengine/compare/v2.50.7...v2.50.8) (2025-02-22)


### Bug Fixes

* **inline-html:** Fixed reply and forward inline emails if only text was set ([2efaa77](https://github.com/postalsys/emailengine/commit/2efaa77c122b099a2607e045c10cb6ab05900e78))

## [2.50.7](https://github.com/postalsys/emailengine/compare/v2.50.6...v2.50.7) (2025-02-11)


### Bug Fixes

* **api:** Added new method to list Gmail signatures for an account ([c7e379a](https://github.com/postalsys/emailengine/commit/c7e379aad46843419dad0ce2fd30f269a241c484))
* **notificationBaseUrl:** Allow using a path component in the base URL ([d2af058](https://github.com/postalsys/emailengine/commit/d2af058cc987636481093466e4ffe7574782533b))
* **submit:** Added new message reference action 'reply-all' ([b0bd69f](https://github.com/postalsys/emailengine/commit/b0bd69f8ac5abc9b63110cc8eaf63f2ba41b8b64))

## [2.50.6](https://github.com/postalsys/emailengine/compare/v2.50.5...v2.50.6) (2025-02-10)


### Bug Fixes

* **dockerfile:** Unpin Node version ([4feb420](https://github.com/postalsys/emailengine/commit/4feb420009a7af613343690007d787063e20e1a0))
* **docker:** Pin Node version in Dockerfile ([decb751](https://github.com/postalsys/emailengine/commit/decb7510ef9e9b107277c8d687ab8e3af94b3975))
* **docker:** Publish tags to Github Registry as well ([24db762](https://github.com/postalsys/emailengine/commit/24db762b72a3bf45679e4c0263c35a24f9bb261f))

## [2.50.5](https://github.com/postalsys/emailengine/compare/v2.50.4...v2.50.5) (2025-02-04)


### Bug Fixes

* **api:** Improved message-move API endpoint for Gmail API accounts. There is now a new payload option 'source' that specifies the folder the message is moved from ([861bc23](https://github.com/postalsys/emailengine/commit/861bc2369229346815863859dfe2d5281748e865))
* **gmail-api:** clear label cache after modifying labels ([ca60f89](https://github.com/postalsys/emailengine/commit/ca60f89e8eddc736da5fd4fab33029fc4947c3fc))
* **oauth:** Return 'id' not 'message' for message upload requests against Gmail API and MS Graph API ([d1bd122](https://github.com/postalsys/emailengine/commit/d1bd1226f6297224efed6775bc8d72b656b8faa0))
* **worker-close:** If worker dies then do not try to update accounts statuses to prevent race conditions ([d532365](https://github.com/postalsys/emailengine/commit/d532365b321efef63d3c68965631b61381533c45))

## [2.50.4](https://github.com/postalsys/emailengine/compare/v2.50.3...v2.50.4) (2025-01-29)


### Bug Fixes

* **deps:** Bumped ImapFlow to improve handling of unstable IMAP connections ([3dfa5fa](https://github.com/postalsys/emailengine/commit/3dfa5fa7f0dfcb99f3319dd4bbbb1d4cdb14c5b6))
* **ms-graph:** Added new setting notificationBaseUrl to set a different webhook URLs for MS Graph notificationUrl and lifecycleNotificationUrl than serviceUrl ([0963041](https://github.com/postalsys/emailengine/commit/09630414cd80b37cb9c223b3acd140dffac64d12))
* **translations:** Added Polish translations; Merge pull request [#497](https://github.com/postalsys/emailengine/issues/497) from jakubmieszczanin/master ([b0b29e5](https://github.com/postalsys/emailengine/commit/b0b29e5e716724d2e143afd7120c0677bfbe6fec))

## [2.50.3](https://github.com/postalsys/emailengine/compare/v2.50.2...v2.50.3) (2025-01-26)


### Bug Fixes

* **redis:** Tolerate Redis reconnections better ([5d3627c](https://github.com/postalsys/emailengine/commit/5d3627c62662428e3a9e9316f54ff4cd8062fcce))

## [2.50.2](https://github.com/postalsys/emailengine/compare/v2.50.1...v2.50.2) (2025-01-23)


### Bug Fixes

* **filename:** Fixed filename handling for message responses from servers without parameter continuation support ([1463506](https://github.com/postalsys/emailengine/commit/14635065b2d5a9c12190aa3f5b2a5177948f0d01))
* **oauth-smtp:** Fixed authentication username for shared outlook SMTP accounts ([c4ca913](https://github.com/postalsys/emailengine/commit/c4ca913f14321cc8c852158c8d9cdecf0eb58061))

## [2.50.1](https://github.com/postalsys/emailengine/compare/v2.50.0...v2.50.1) (2025-01-19)


### Bug Fixes

* **web:** Fixed preview function for public website templates in the admin UI ([6f3567b](https://github.com/postalsys/emailengine/commit/6f3567be5abd796f3397014a37021809a6645112))

## [2.50.0](https://github.com/postalsys/emailengine/compare/v2.49.7...v2.50.0) (2025-01-13)


### Features

* **oauth2-apps:** Added search field to the OAuth2 application listing page to search OAuth2 applications ([69144fe](https://github.com/postalsys/emailengine/commit/69144fe01fdfba3d5448419a7ef46abba5c1aa4c))


### Bug Fixes

* **ms-graph-api:** Fixed plaintext content handling when retrieving emails from MS Graph API ([0166a0a](https://github.com/postalsys/emailengine/commit/0166a0a8121feab6900da49d2d544899f2f23fd7))

## [2.49.7](https://github.com/postalsys/emailengine/compare/v2.49.6...v2.49.7) (2025-01-09)


### Bug Fixes

* **imap-auth:** Bumped ImapFlow dependency to fix issue with AUTHENTICATE LOGIN on some IMAP servers ([c1a5fba](https://github.com/postalsys/emailengine/commit/c1a5fbaedd7c1d3ade881ee48db8cc9e238a042b))

## [2.49.6](https://github.com/postalsys/emailengine/compare/v2.49.5...v2.49.6) (2025-01-08)


### Bug Fixes

* **deps:** Bumped ImapFlow to handle invalid BODYSTRUCTURE from BlueMind ([1174a29](https://github.com/postalsys/emailengine/commit/1174a29aea60f5f2fc24c35eb565f0e2e1633e86))
* **http-requests:** Use undici RetryAgent for HTTP request network errors and 429 rate limiting, removed custom 429 handler ([bafcd1c](https://github.com/postalsys/emailengine/commit/bafcd1c1551a2c00809b07d31e2ba67b1c9d19df))
* **message-upload:** Fix message upload if uploading to a child folder of Inbox using MS Graph API ([2c14b5e](https://github.com/postalsys/emailengine/commit/2c14b5eb80ff1fe60e03504bd6550e06698210ee))
* **ms-graph-api:** Upload message as a JSON structure instead of EML with MS Graph API in order to set meta info like flags ([c7fde6f](https://github.com/postalsys/emailengine/commit/c7fde6fedb127773cfbf4cff1937cad1a91148cd))
* **ui:** Replaced 2024 with 2025 in static HTML pages ([99e805b](https://github.com/postalsys/emailengine/commit/99e805b5ce1e373b60bbaa2b9f0fa138f8f8d27b))

## [2.49.5](https://github.com/postalsys/emailengine/compare/v2.49.4...v2.49.5) (2024-12-30)


### Bug Fixes

* **Auth-server:** Ensure correct oauth2 username and history ID for accounts added with auth server ([aa68c0d](https://github.com/postalsys/emailengine/commit/aa68c0d7519565d0ce7915a4397148199fc664d2))
* **oauth-flow:** Fixed page title on the redirect page after OAuth2 code has been received ([b2c0c5a](https://github.com/postalsys/emailengine/commit/b2c0c5a28da3550eeb8754b5efec18254b6d8ff5))
* **templates:** Allow setting brand name to replace 'EmailEngine' in the HTML title ([bf85c06](https://github.com/postalsys/emailengine/commit/bf85c06aaf92d2f3d54dbfde5771a2df3a71b9b9))

## [2.49.4](https://github.com/postalsys/emailengine/compare/v2.49.3...v2.49.4) (2024-12-13)


### Bug Fixes

* **cors:** Removed custom OPTIONS preflight handler in favor of default Hapi CORS handler ([6427728](https://github.com/postalsys/emailengine/commit/6427728bcc56249bb4acb4adcc817bd9c2221f2f))
* **oauth2:** Fixed field encryption for OAuth2 apps ([a0c3eaa](https://github.com/postalsys/emailengine/commit/a0c3eaacc117257e3b1303f161650c0b16ff051f))

## [2.49.3](https://github.com/postalsys/emailengine/compare/v2.49.2...v2.49.3) (2024-12-09)


### Bug Fixes

* **gmail-api:** Fixed attachment forwarding when using Gmail API ([6aef655](https://github.com/postalsys/emailengine/commit/6aef65556d501a3df7dde845ae9470bf575ebb56))
* **gmail-api:** Fixed threading for replied messages when using Gmail API ([2b4d5bb](https://github.com/postalsys/emailengine/commit/2b4d5bbbebf66ecf44a4dcefa789e7813b043d1e))

## [2.49.2](https://github.com/postalsys/emailengine/compare/v2.49.1...v2.49.2) (2024-12-03)


### Bug Fixes

* **deps:** Downgraded elasticsearch dependency to avoid including ESM dependencies ([78d6aed](https://github.com/postalsys/emailengine/commit/78d6aed2a0baba61fd381785d1cc63e9b1654871))

## [2.49.1](https://github.com/postalsys/emailengine/compare/v2.49.0...v2.49.1) (2024-12-03)


### Bug Fixes

* **delivery-test:** Fixed gateway usage with delivery tests ([ec94223](https://github.com/postalsys/emailengine/commit/ec9422397fe392f815c8c3c0f8337f4a5cef55cd))
* **deps:** Bumped email-text-tools to fix failing preProcessHtml and webSafeHtml ([4de02ae](https://github.com/postalsys/emailengine/commit/4de02aeb98a1f481cabcc309f6b58bfa5820affe))
* Prevent throwing an exception if serviceUrl is not set ([e947a0b](https://github.com/postalsys/emailengine/commit/e947a0bf6f15cacbd2426dd81df03f9acba6a340))

## [2.49.0](https://github.com/postalsys/emailengine/compare/v2.48.7...v2.49.0) (2024-11-10)


### Features

* **delegated-accounts:** Allow using credentials from another existing account for a shared MS365 mailbox account ([fc17b02](https://github.com/postalsys/emailengine/commit/fc17b029c06c4053342fd10834b221828af1e387))
* **delegated-accounts:** Allow using delegated MS Graph API accounts; pull request [#475](https://github.com/postalsys/emailengine/issues/475) from postalsys/shared-ms-api ([f0627e9](https://github.com/postalsys/emailengine/commit/f0627e9cf382c72acfe0e2134dd8fb1e0e5a1239))


### Bug Fixes

* **gateway:** Fixed gateway based sending for API accounts ([86c2c02](https://github.com/postalsys/emailengine/commit/86c2c02cc8f73d7967dd9fd37c3fb0fee9abefba))

## [2.48.7](https://github.com/postalsys/emailengine/compare/v2.48.6...v2.48.7) (2024-11-07)


### Bug Fixes

* **gateway:** Fixed gateway testing ([6c29c87](https://github.com/postalsys/emailengine/commit/6c29c870bf065bc846b7244516489e9943779247))
* **imap-auth:** Always use username and password as string, not atom for LOGIN command ([1064d1f](https://github.com/postalsys/emailengine/commit/1064d1fdb0040ca812ecca151b129dd34c4ab081))
* **imap-auth:** Prefer AUTH=LOGIN and AUTH=PLAIN to LOGIN for better compatibility of special characters ([7e09d2d](https://github.com/postalsys/emailengine/commit/7e09d2de20c328394057f90c89e8af2ccdcc4339))

## [2.48.6](https://github.com/postalsys/emailengine/compare/v2.48.5...v2.48.6) (2024-11-01)


### Bug Fixes

* **admin:** Fixed pagination URL for oauth2 listing ([4140e34](https://github.com/postalsys/emailengine/commit/4140e3458d640e5f1ecdb4a270363be3e506dd00))
* **outlook-api:** Falls back to username as account email if failed to retrieve account email address ([57f3d82](https://github.com/postalsys/emailengine/commit/57f3d827ce68f33971ffb53dfc02421885d6b960))
* **stats:** Correctly detect account state for Gmail/MS Graph API accounts ([a5af1de](https://github.com/postalsys/emailengine/commit/a5af1de3e9145570756fc081c686d6c329914a7b))

## [2.48.5](https://github.com/postalsys/emailengine/compare/v2.48.4...v2.48.5) (2024-10-31)


### Bug Fixes

* **hosted-authentication:** If a user tries to add an hotmail/outlook account with a password, show a warning about MS disabling password based auth ([dd0407e](https://github.com/postalsys/emailengine/commit/dd0407e858bbbdd7244259733ee5d37de6296901))
* **outlook-api:** Detect if message is from Inbox when processing messageNew webhook ([2a72aa0](https://github.com/postalsys/emailengine/commit/2a72aa098340f4cbd12b08a71a858960ffb52ece))
* **outlook-api:** If mail property is not provided in user profile, then use userPrincipalName instead ([2e2224c](https://github.com/postalsys/emailengine/commit/2e2224cb8ded44286af9148ebe8a75234ae422db))
* **redis:** Do not use Redis connectionName to avoid calling CLIENT command ([aafc732](https://github.com/postalsys/emailengine/commit/aafc7328992baa6ce26292a9f67007b3989fd0b0))

## [2.48.4](https://github.com/postalsys/emailengine/compare/v2.48.3...v2.48.4) (2024-10-25)


### Bug Fixes

* **account-state:** Only swiths to disconnected if the account was previously connected ([4f56fe3](https://github.com/postalsys/emailengine/commit/4f56fe365af98b338b51710b9911abf8021e0afe))
* **outlook-api:** Fixed missing redis object ([c248e49](https://github.com/postalsys/emailengine/commit/c248e49443b5bdbf85f36707a32965a264f8d8b4))

## [2.48.3](https://github.com/postalsys/emailengine/compare/v2.48.2...v2.48.3) (2024-10-25)


### Bug Fixes

* **change-events:** Trigger a 'disconnected' event when an account is deleted and the connection is closed ([bf56440](https://github.com/postalsys/emailengine/commit/bf56440d429b19ef1960a8b4527502a43bcc89a1))
* **oauth-api:** Do not try to convert null to string when making an OAuth2 API request ([5231327](https://github.com/postalsys/emailengine/commit/523132714a91c2b625095ea62bb1ec2d6e2c5ba8))
* **outlook-api:** Ensure seemsLikeNew value for new message webhooks ([16e12c0](https://github.com/postalsys/emailengine/commit/16e12c000e57b993344fb329f037cb46a9f7b2b1))
* **outlook-search:** Allow using $search instead of $filter by setting the useOutlookSearch query argument ([3a0d75e](https://github.com/postalsys/emailengine/commit/3a0d75e45043b0a5beb32e6465ebbf7cc2676c85))
* **redis:** Do not set connection name to prevent calling CLIENT.SETNAME command ([166a947](https://github.com/postalsys/emailengine/commit/166a94708301a758be7b479f6f42b25df8d1faa5))

## [2.48.2](https://github.com/postalsys/emailengine/compare/v2.48.1...v2.48.2) (2024-10-23)


### Bug Fixes

* **metrics:** Ensure that unassigned accounts are included in the 'disconnectedä state count ([d502425](https://github.com/postalsys/emailengine/commit/d5024256f3f715a0b9ad849d911684cb059ad742))
* **metrics:** Include thread counts in Prometheus output ([04e978e](https://github.com/postalsys/emailengine/commit/04e978e9ef8962cef05619dea508a4b8e9a4c191))
* **oauth2:** Allow to specify to show only Google Workspace accounts on OAuth2 login screen ([a3b2412](https://github.com/postalsys/emailengine/commit/a3b2412342a79b2f012c328bae8839e36a6a07d4))
* **submit:** Added additional and optional reference field 'messageId'. If set then this value is validated against the Message-ID header of the referenced email ([8d76345](https://github.com/postalsys/emailengine/commit/8d76345fa51827cb81e1849ffbfee3f1cecdb2e3))

## [2.48.1](https://github.com/postalsys/emailengine/compare/v2.48.0...v2.48.1) (2024-10-18)


### Bug Fixes

* **certs:** Show a proper error response for failed ACME validation requests ([71dfeba](https://github.com/postalsys/emailengine/commit/71dfeba07c9fd22c2b26003e6f4f44b1062ddbfc))
* **oauth-api:** Use a default cloud value for outlook OAuth2 apps if AzureCloud is not specified ([1affc1d](https://github.com/postalsys/emailengine/commit/1affc1d8dd29ca96d18cd91af810c6abd7820058))
* **oauth2:** Double check if OAuth2 account is actually already used before throwing AccountAlreadyExists error ([3f967a9](https://github.com/postalsys/emailengine/commit/3f967a93e6ade6d0f25429521cd551eb6f48de53))

## [2.48.0](https://github.com/postalsys/emailengine/compare/v2.47.0...v2.48.0) (2024-10-14)


### Features

* **imap:** Added new IMAP indexing option: 'fast' ([1d6df05](https://github.com/postalsys/emailengine/commit/1d6df05e5a95b45eabda368bee8f93471fc21377))


### Bug Fixes

* **outlook:** Fixed Outlook OAuth2 connection ([920aa20](https://github.com/postalsys/emailengine/commit/920aa20fc2847cc419592a181d127a7c796df940))

## [2.47.0](https://github.com/postalsys/emailengine/compare/v2.46.5...v2.47.0) (2024-10-07)


### Features

* **bullmq:** Replaced Bull Arena with Bull Board ([e6762b9](https://github.com/postalsys/emailengine/commit/e6762b9c4c23a8fbb63f19bd10dd6c8676b94f43))


### Bug Fixes

* **oauth:** Added 'useAuthServer' support for API based email accounts ([04c2aa9](https://github.com/postalsys/emailengine/commit/04c2aa905de8793f6150f69cc47e0ac26bf1e9d1))
* **swagger:** Use embedded Swagger UI instead of Iframe ([ce9fd6a](https://github.com/postalsys/emailengine/commit/ce9fd6a02685f76eed060b9eef2551a91874e732))
* **templates:** Allow to inject HTML code to the &lt;head&gt; tag of the public pages like authentication form or 404 error page ([bd97a7c](https://github.com/postalsys/emailengine/commit/bd97a7c06430407a2e6be9aea33136eec1e6626b))

## [2.46.5](https://github.com/postalsys/emailengine/compare/v2.46.4...v2.46.5) (2024-09-25)

### Bug Fixes

-   **release:** Use node v20 for prepackaged binaries ([ed2a161](https://github.com/postalsys/emailengine/commit/ed2a16165c6b7b57171d3d638ee5894831910687))

## [2.46.4](https://github.com/postalsys/emailengine/compare/v2.46.3...v2.46.4) (2024-09-23)

### Bug Fixes

-   **search:** Fixed resolving special use paths like \All ([3fb0c9c](https://github.com/postalsys/emailengine/commit/3fb0c9c34a864558172ba2660259432af8ed9260))
-   **security:** Generate Fluid-Attacks SAST Scan Results ([5780708](https://github.com/postalsys/emailengine/commit/5780708fc6c94240c9d34b8aa685348153e0fbf7))
-   **security:** Replaced node-gettext with @postalsys/gettext ([a13378a](https://github.com/postalsys/emailengine/commit/a13378a32bfdaed8afb9eb0dba045669e9004f45))

## [2.46.3](https://github.com/postalsys/emailengine/compare/v2.46.2...v2.46.3) (2024-09-10)

### Bug Fixes

-   **security:** Allow limiting IP addresses that are allowed to access /admin paths ([7b64009](https://github.com/postalsys/emailengine/commit/7b6400963eb6ce781074e39c63a2e3281f3b916d))

## [2.46.2](https://github.com/postalsys/emailengine/compare/v2.46.1...v2.46.2) (2024-09-07)

### Bug Fixes

-   **oauth2-api:** Set default value for Outlook OAuth2 cloud property when creating a new OAuth2 app via API ([d4e1993](https://github.com/postalsys/emailengine/commit/d4e199382c5759762afd2ffa832acbf9ea1a0318))
-   Upgraded dependencies ([abb9edf](https://github.com/postalsys/emailengine/commit/abb9edf05c79e7fdc3a5149b901e46d3bac3fd2f))

## [2.46.1](https://github.com/postalsys/emailengine/compare/v2.46.0...v2.46.1) (2024-09-04)

### Bug Fixes

-   **click-open-tracking:** Allow to configure clicks and opens tracking separately with trackOpens and trackClicks options ([1cc55bc](https://github.com/postalsys/emailengine/commit/1cc55bcfa7bf9f83b459d3690e510854bb2157d7))

## [2.46.0](https://github.com/postalsys/emailengine/compare/v2.45.1...v2.46.0) (2024-08-29)

### Features

-   **azure:** Added support for different Azure cloud environments ([#440](https://github.com/postalsys/emailengine/issues/440)) ([93a7010](https://github.com/postalsys/emailengine/commit/93a7010223558036d2b2d09c7008e888a48cc071))

### Bug Fixes

-   **autoconf-validation:** If autoconfig does not respond with full settings, do not auto-attempt configuration check ([cdc5765](https://github.com/postalsys/emailengine/commit/cdc57650479941e230fc99d53709cfdc0ed7ebb1))
-   **autoconfig:** Added configuration information for ATT email accounts ([729de83](https://github.com/postalsys/emailengine/commit/729de83e0e2bb9728ca33d01eff2345d8795938e))
-   **imap:** Disable IMAP syncing if authentication fails too many times ([def4404](https://github.com/postalsys/emailengine/commit/def4404e62ce76838f9e6dc37c1cbefc2f5cf8d0))
-   **link-tracking:** Fixed unsubscribe links when click tracking is enabled ([34cdc38](https://github.com/postalsys/emailengine/commit/34cdc38ae801c7b04264c900c8fb2b35970f398c))

## [2.45.1](https://github.com/postalsys/emailengine/compare/v2.45.0...v2.45.1) (2024-08-23)

### Bug Fixes

-   Fixed a bug with invalid logger object ([e44de90](https://github.com/postalsys/emailengine/commit/e44de9041a041caa16499d83806543fbd2af8d0c))

## [2.45.0](https://github.com/postalsys/emailengine/compare/v2.44.1...v2.45.0) (2024-08-22)

### Features

-   Require minimally Node v18 (previously v16) ([dc8282e](https://github.com/postalsys/emailengine/commit/dc8282e09033d0554301c9c824e8cb74c79bdb19))
-   **templates:** Removed MJML support ([b976e53](https://github.com/postalsys/emailengine/commit/b976e53ff2e9eeb6591b16ac983e87f85ff70c76))

### Bug Fixes

-   **deps:** Bumped dependencies to fix web safe HTML ([7b20aff](https://github.com/postalsys/emailengine/commit/7b20affbeaa41377ac22accbbc39f2dddfc10961))
-   Use no-referrer policy for all \_blank links ([eef5757](https://github.com/postalsys/emailengine/commit/eef5757579667e9950aefce11d4cd5e68e1c2421))

## [2.44.1](https://github.com/postalsys/emailengine/compare/v2.44.0...v2.44.1) (2024-08-15)

### Bug Fixes

-   **oauth2:** Fixed Gmail API OAuth2 schema ([205f34e](https://github.com/postalsys/emailengine/commit/205f34e1c89eaf003d027aa0664023af0029c53e))

## [2.44.0](https://github.com/postalsys/emailengine/compare/v2.43.3...v2.44.0) (2024-08-15)

### Features

-   **ms-graph-api:** MS Graph API support ([#431](https://github.com/postalsys/emailengine/issues/431)) ([5e10dd3](https://github.com/postalsys/emailengine/commit/5e10dd3528c8c5ca6898f2ed0800f0d168fb8b33))

### Bug Fixes

-   **app-password:** Add T-Online to providers needing an app password ([#430](https://github.com/postalsys/emailengine/issues/430)) ([823939b](https://github.com/postalsys/emailengine/commit/823939b1d5e6934876537597ea52b52b4f12ab59))
-   **oauth-tokens:** Fix renewal check for access tokens ([f687aa1](https://github.com/postalsys/emailengine/commit/f687aa11752a2981a1237cc84cca1d26f24d1f49))
-   **outlook-oauth:** Show 'supported account types' as a selectable list instead of a text field input ([fe62e5b](https://github.com/postalsys/emailengine/commit/fe62e5b293307d42c6e8e1c200911d4eff4e26de))

## [2.43.3](https://github.com/postalsys/emailengine/compare/v2.43.2...v2.43.3) (2024-08-01)

### Bug Fixes

-   **cors:** Added missing OPTIONS handler for CORS ([205480d](https://github.com/postalsys/emailengine/commit/205480d4c150f35aa14edaa918b7635774eface3))

## [2.43.2](https://github.com/postalsys/emailengine/compare/v2.43.1...v2.43.2) (2024-07-29)

### Bug Fixes

-   **reconnect:** Allow reconnecting paused accounts ([b8e212f](https://github.com/postalsys/emailengine/commit/b8e212f512ad007d3fa3c2678d8dfdbf8155c0ca))

## [2.43.1](https://github.com/postalsys/emailengine/compare/v2.43.0...v2.43.1) (2024-07-21)

### Bug Fixes

-   **api-docs:** Updated information about total/pages/nextPageCursor ([cd12547](https://github.com/postalsys/emailengine/commit/cd12547096da14b2407156745bb86326134db177))
-   **cli:** Added command 'export' to retrieve raw account data with credentials ([9932801](https://github.com/postalsys/emailengine/commit/99328017918cf978ceadc4cc87f64e9b924d4ee6))
-   **gmail-api:** Fixed webhook notifications for authenticationSuccess and authenticationError ([2c3d63a](https://github.com/postalsys/emailengine/commit/2c3d63a5f62ee3fdfe3245c1e5128e908a679e82))
-   **gmail-api:** Log API requests to user log ([f00f864](https://github.com/postalsys/emailengine/commit/f00f86439af8484c7d55aa3b0e386e09f209dce0))
-   **oauth2:** Fixed broken extra scopes handling ([9185359](https://github.com/postalsys/emailengine/commit/91853599c238c79a326886107e8f62b23dd26973))

## [2.43.0](https://github.com/postalsys/emailengine/compare/v2.42.0...v2.43.0) (2024-07-08)

### Features

-   **gmail-api:** Gmail API Support ([#421](https://github.com/postalsys/emailengine/issues/421)) ([91b3cad](https://github.com/postalsys/emailengine/commit/91b3cad4537e8b5e2c2b9faad54f87c5d6997d15))

### Bug Fixes

-   **api:** Added support for paging cursors ([d3f7685](https://github.com/postalsys/emailengine/commit/d3f76857a1d139aa15646fe96dd0ef5d8a791fbe))
-   **api:** Do not allow to proxy connections for accounts with API scopes ([9498fa9](https://github.com/postalsys/emailengine/commit/9498fa9efbf0c6f341239e77514de9903e6195ee))
-   Fix exception when Document Store is disabled but there are embeddings stored ([6d18a48](https://github.com/postalsys/emailengine/commit/6d18a48e146a2aceb7fcf94dad21ce6959188bc4))
-   **font-loading:** Use a locally cached font instead of loading from Google FOnts ([4e53929](https://github.com/postalsys/emailengine/commit/4e539296d4f8bac3d4772fdcf1941611d1289846))
-   **model-labels:** Model label improvements to have named models instead ([dc75dbc](https://github.com/postalsys/emailengine/commit/dc75dbc9693d48d7693df71961443607640f55fb))
-   **paging:** Fixed paging links for OAuth2 apps ([d698082](https://github.com/postalsys/emailengine/commit/d6980826a8136d9f8ae612c4be98a8665619accd))
-   **templates:** Allow running template API requests with account tokens ([dd2da5b](https://github.com/postalsys/emailengine/commit/dd2da5bceecca53b579c12fb83c97dbf59f77c55))

## [2.42.0](https://github.com/postalsys/emailengine/compare/v2.41.4...v2.42.0) (2024-05-30)

### Features

-   **gmail-api:** Alpha version of Gmail API support ([f7fd60a](https://github.com/postalsys/emailengine/commit/f7fd60ac3f27f5bdc18c9cc16242dbc1d3a65a93))

### Bug Fixes

-   **ts:** Fixed API schema to pass TypeScript SDK generation ([29493ac](https://github.com/postalsys/emailengine/commit/29493ac88e31b79b771e8e43fc8de758b607977f))

## [2.41.4](https://github.com/postalsys/emailengine/compare/v2.41.3...v2.41.4) (2024-05-15)

### Bug Fixes

-   **env:** Fixed EENGINE_MAX_PAYLOAD_TIMEOUT handling ([feaa0d2](https://github.com/postalsys/emailengine/commit/feaa0d261e4d0de06665600b78af58ed110a89dc))

## [2.41.3](https://github.com/postalsys/emailengine/compare/v2.41.2...v2.41.3) (2024-05-08)

### Bug Fixes

-   **empty-listing:** Treat empty LIST or LSUB response as an error condition ([53e3bc9](https://github.com/postalsys/emailengine/commit/53e3bc926952e7d50ad489b8f779eb49c82afc43))
-   **imapflow:** Bumped ImapFlow to prevent IDLE deadlocks ([869db0a](https://github.com/postalsys/emailengine/commit/869db0ae05a7e10f95e23830eb8e96d4c9ff82af))
-   **lua:** Fixed lua script to calculate total number of matching accounts for a query ([a4284c5](https://github.com/postalsys/emailengine/commit/a4284c53cfc7b157454938fb2cd43c34fa4c25ea))
-   **render:** Updated Render deployment blueprint ([031a457](https://github.com/postalsys/emailengine/commit/031a457f030c938b66c4d95354994548d8ae856f))

## [2.41.2](https://github.com/postalsys/emailengine/compare/v2.41.1...v2.41.2) (2024-04-19)

### Bug Fixes

-   **sync:** send webhooks for old messages during first sync ([5d05986](https://github.com/postalsys/emailengine/commit/5d05986ad2363d8a1a13aea2c965bfc8a11f5b8c))

## [2.41.1](https://github.com/postalsys/emailengine/compare/v2.41.0...v2.41.1) (2024-04-12)

### Bug Fixes

-   **deps:** Bumped dependencies to clean up dependency tree (forgot before previous release) ([6d8ab9a](https://github.com/postalsys/emailengine/commit/6d8ab9af30b69072949d95e5bf5346194743e315))

## [2.41.0](https://github.com/postalsys/emailengine/compare/v2.40.9...v2.41.0) (2024-04-11)

### Features

-   **custom-account-headers:** Allows setting account specific custom webhook headers ([f4c4c8b](https://github.com/postalsys/emailengine/commit/f4c4c8b943d6287dcb537c7781307466de8b73f9))

### Bug Fixes

-   **account-form:** Added support for 'path' in the authentication form ([198ba41](https://github.com/postalsys/emailengine/commit/198ba4162435882b52c7498d3df0ba83b8a4ce4f))
-   **accountPath:** Use an array by default as the path type ([3faa977](https://github.com/postalsys/emailengine/commit/3faa977168070c7e9dcbc3af7794118e0ef7842b))
-   **web-ui:** Do not clear up IMAP settings when enabling/disabling IMAP in the web UI ([037091b](https://github.com/postalsys/emailengine/commit/037091b2731b65dab386eec9cc7474aa2fddd97f))

## [2.40.9](https://github.com/postalsys/emailengine/compare/v2.40.8...v2.40.9) (2024-04-03)

### Bug Fixes

-   **oauth2:** Show access token validity period on account details page ([6cee85f](https://github.com/postalsys/emailengine/commit/6cee85fb6bc87cb647e3fe7fe4379b42a2feb2fe))
-   **oauth2:** Show OAuth2 error on account page if token renewal failed due to invalid grant ([70f7bc8](https://github.com/postalsys/emailengine/commit/70f7bc8c35d17da38d8cb654564411b8940c7ea0))
-   **ui-tweak:** Automatically reconnect an account if log settings are updated via UI ([4d4be15](https://github.com/postalsys/emailengine/commit/4d4be15e8d8562cc05af4ae8a19c308a20218dc4))

## [2.40.8](https://github.com/postalsys/emailengine/compare/v2.40.7...v2.40.8) (2024-03-24)

### Bug Fixes

-   **reconnect:** Force close previous connection if reconnect was requested ([ec0baf1](https://github.com/postalsys/emailengine/commit/ec0baf101f4219891b087f33c8b12cdabb04656c))
-   **smtp:** Do not override From: header in an email from SMTP interface ([69f6c32](https://github.com/postalsys/emailengine/commit/69f6c325278e79e8950e5c4e7efb299e06b0cbd0))

## [2.40.7](https://github.com/postalsys/emailengine/compare/v2.40.6...v2.40.7) (2024-03-20)

### Bug Fixes

-   **gmail-smtp:** Fix failing SMTP connections for Gmail ([c3dd63a](https://github.com/postalsys/emailengine/commit/c3dd63a9df27798dac899932cec309d0b867beeb))

## [2.40.6](https://github.com/postalsys/emailengine/compare/v2.40.5...v2.40.6) (2024-03-20)

### Bug Fixes

-   **account-listing:** Show accounts as initializing if account has not yet been processed after startup ([0e70898](https://github.com/postalsys/emailengine/commit/0e7089899513bfe9c0557a2f6eb24a1ebab8bfe0))
-   **connection:** Do not wait for subconnections when setting up the connection ([d8daff8](https://github.com/postalsys/emailengine/commit/d8daff8f1d7e00eeee71aa0b84276f24371e9456))
-   **oauth2-error:** If OAuth2 app is failing then show an indication about it on the account page ([dd44cd5](https://github.com/postalsys/emailengine/commit/dd44cd5e30ec66cf5340df2c355946f3ebd4b19a))

## [2.40.5](https://github.com/postalsys/emailengine/compare/v2.40.4...v2.40.5) (2024-03-16)

### Bug Fixes

-   **reconnection:** Tweaked reconnection logic on errors ([95067c5](https://github.com/postalsys/emailengine/commit/95067c51cd64d91e1ef86073a8a042982fac24b9))

## [2.40.4](https://github.com/postalsys/emailengine/compare/v2.40.3...v2.40.4) (2024-03-14)

### Bug Fixes

-   **connections:** Added additional logging to detect broken reconnections ([bfe6229](https://github.com/postalsys/emailengine/commit/bfe6229cb135528021e1495640eae2595dd13bd2))

## [2.40.3](https://github.com/postalsys/emailengine/compare/v2.40.2...v2.40.3) (2024-03-08)

### Bug Fixes

-   **fetch:** allow to configure max fetch batch size with an ENV value ([de45851](https://github.com/postalsys/emailengine/commit/de45851c0a629d245a5dd1f7873283e9fd0d7cf3))
-   **fetch:** Allow to set the fetch batch size limit with a cli argument ([f5daf91](https://github.com/postalsys/emailengine/commit/f5daf91e8d46687e40f8844d6cdf68f2fe85e8f6))
-   **fetch:** If fetch fails while syncing, then set a warning flag and try again ([ffcb559](https://github.com/postalsys/emailengine/commit/ffcb559eed622a8d34a92cb1920690190687aca3))
-   **fetch:** use batches when fetching message entries for indexing ([1e83e64](https://github.com/postalsys/emailengine/commit/1e83e644ded8cd9d4a229ce0d1ac46679f8b0250))

## [2.40.2](https://github.com/postalsys/emailengine/compare/v2.40.1...v2.40.2) (2024-03-04)

### Bug Fixes

-   **mime:** Use custom MIME boundary pattern for generated emails ([0e2a110](https://github.com/postalsys/emailengine/commit/0e2a110c6c9731486238428cb053606e889a49e7))
-   **webhooks:** include network routing information in messageSent, messageDeliveryError and messageFailed webhooks ([16bd82d](https://github.com/postalsys/emailengine/commit/16bd82d81d2643f4e721e05f1b943c191619874c))

## [2.40.1](https://github.com/postalsys/emailengine/compare/v2.40.0...v2.40.1) (2024-02-26)

### Bug Fixes

-   **network:** Fixed failing network scan for detecting local IP addresses ([048358d](https://github.com/postalsys/emailengine/commit/048358da34da2d6835c5872d08e5058fd2e138d1))

## [2.40.0](https://github.com/postalsys/emailengine/compare/v2.39.11...v2.40.0) (2024-02-23)

### Features

-   **connections:** If EmailEngine is syncing an account then use a secondary IMAP connection to serve API requests ([965b63c](https://github.com/postalsys/emailengine/commit/965b63c4747c93dd2151749002a0fa91f9996ea4))
-   **path:** Account path argument can take either a path string, or an array of strings to monitor multiple folders instead of just one ([a7c6abc](https://github.com/postalsys/emailengine/commit/a7c6abc146a8631a1b63d62180274b1a372cf598))
-   **submit:** Allow to set proxy url and local address when submitting emails for delivery ([af1d253](https://github.com/postalsys/emailengine/commit/af1d253dc2c194d7af12aa15b711a4fbeb246fe4))

### Bug Fixes

-   **config:** Properly parse time values from EENGINE_MAX_PAYLOAD_TIMEOUT config option ([c3f5ac7](https://github.com/postalsys/emailengine/commit/c3f5ac79e45f7c79281105ef993f2e37a9f1ce53))

## [2.39.11](https://github.com/postalsys/emailengine/compare/v2.39.10...v2.39.11) (2024-02-18)

### Bug Fixes

-   **llm:** LLM processing did not work ([28973d4](https://github.com/postalsys/emailengine/commit/28973d40080e710fb439ed84ff55503c418a3786))

## [2.39.10](https://github.com/postalsys/emailengine/compare/v2.39.9...v2.39.10) (2024-02-12)

### Bug Fixes

-   **message-upload:** improvements regarding empty From header ([45df0fd](https://github.com/postalsys/emailengine/commit/45df0fd830c0dd3690bf367fe344572826c6d96e))

## [2.39.9](https://github.com/postalsys/emailengine/compare/v2.39.8...v2.39.9) (2024-02-03)

### Bug Fixes

-   **build:** fixed broken build ([ae43242](https://github.com/postalsys/emailengine/commit/ae43242ebdc8ee95750cf6c91c7aaebc4ac1ca55))

## [2.39.8](https://github.com/postalsys/emailengine/compare/v2.39.7...v2.39.8) (2024-02-02)

### Bug Fixes

-   **deps:** bumped deps to clear vulnerability notifications ([fbe71ff](https://github.com/postalsys/emailengine/commit/fbe71ffc73338beaced229310afc3f6530547c06))
-   **deps:** bumped imapflow ([c79d160](https://github.com/postalsys/emailengine/commit/c79d1608663133615e518dc1408545648b5a9f06))
-   **document-store:** Added deprecation notice ([1ed38d8](https://github.com/postalsys/emailengine/commit/1ed38d8b22ee57f4e32006df427fadcc60acacaf))
-   **outh2-apps:** Allow to clear display title and description ([f04b115](https://github.com/postalsys/emailengine/commit/f04b115c6b1af8e251b9f20d8bf1547b980c144b))
-   **submit-timeout:** Allow to configure HTTP POST timeout for submit and message upload API endpoints (previous default 10s) ([89f0f01](https://github.com/postalsys/emailengine/commit/89f0f013fe3c0d0028e7832d3d54a62d363251b3))
-   **translations:** Added Japanese translation file for gettext (hosted authentication form) ([4bc743a](https://github.com/postalsys/emailengine/commit/4bc743a5000818fb806793f959495850fc16e2f2))
-   **translations:** Moved all field validation error translations into a separate project (joi-messages) ([5cb0c61](https://github.com/postalsys/emailengine/commit/5cb0c6136f997752d29b155c0bbfc2b6913b0d84))

## [2.39.7](https://github.com/postalsys/emailengine/compare/v2.39.6...v2.39.7) (2024-01-15)

### Bug Fixes

-   **cookies:** do not validate cookies to prevent 'invalid cookie value' error for 3rd party cookies ([a869640](https://github.com/postalsys/emailengine/commit/a8696406c50bfc39495148f3d11679342001fff3))
-   **submit:** allow empty string as address name ([4d6b276](https://github.com/postalsys/emailengine/commit/4d6b276eebe8a603dbc0a2d6f2de86708d08bb14))
-   **webhooks:** fixed text.html field for messageNew if notifyWebSafeHtml is true ([47e64a8](https://github.com/postalsys/emailengine/commit/47e64a8ef0bd4e7a2f6c75b563b7cfffe175379c))

## [2.39.6](https://github.com/postalsys/emailengine/compare/v2.39.5...v2.39.6) (2024-01-03)

### Bug Fixes

-   **redis-locks:** Bumped ioredfour to fix issue with Redis servers where WITH is disabled ([b53007a](https://github.com/postalsys/emailengine/commit/b53007a450a5cc39389edcfaa9601a3f57232ad1))

## [2.39.5](https://github.com/postalsys/emailengine/compare/v2.39.4...v2.39.5) (2024-01-03)

### Bug Fixes

-   **api:** Added quota information to account info response ([6341400](https://github.com/postalsys/emailengine/commit/63414007a1437e0b642e6402d92bd0f00c898232))
-   **api:** enforce numbers as integers in the validation schema ([84298c8](https://github.com/postalsys/emailengine/commit/84298c8a060c9ff6200060a78056e5536aeb8c66))
-   **documentstore:** prevent throwing an error when fetching an empty email ([c3dc0b6](https://github.com/postalsys/emailengine/commit/c3dc0b6bc43b8dee2c2936d228315985155a1797))
-   **settings:** Ensure setting service url and timezone if not set ([27faad9](https://github.com/postalsys/emailengine/commit/27faad98ce7861f8fc6b03ade906d357f79eb697))

## [2.39.4](https://github.com/postalsys/emailengine/compare/v2.39.3...v2.39.4) (2023-12-15)

### Bug Fixes

-   **redis:** Show a warning on the dashboard if Amazon ElastiCache is used as the database ([814e724](https://github.com/postalsys/emailengine/commit/814e724a0b8613c2a53366507033547d9fba9b8f))
-   **redis:** Show warning when using Redis Cluster ([17b599e](https://github.com/postalsys/emailengine/commit/17b599eafcb3beed5a539abf868ef499e848e9db))

## [2.39.3](https://github.com/postalsys/emailengine/compare/v2.39.2...v2.39.3) (2023-12-12)

### Bug Fixes

-   **llm:** Do not try to process an email without message contents ([9e4cbdc](https://github.com/postalsys/emailengine/commit/9e4cbdc692f4b666345442460d15c1250f2b7095))
-   **oauth2-outlook:** Enforce account selection when authenticating OAuth2 connections for MS365 ([1c6b56a](https://github.com/postalsys/emailengine/commit/1c6b56a67f0820e78098abfb526f7d71e0023021))
-   **redis:** Fixed Redis stats collections when using Upstash Redis ([9730123](https://github.com/postalsys/emailengine/commit/97301239aa1db2c4cd04b3dcac2cdf6b69598681))

## [2.39.2](https://github.com/postalsys/emailengine/compare/v2.39.1...v2.39.2) (2023-11-29)

### Bug Fixes

-   **llm:** Allow to load available models from the OpenAI models API endpoint ([00fffda](https://github.com/postalsys/emailengine/commit/00fffda98b6728cff23c46b529d94dbed09d2ae3))
-   **metrics:** added Redis Latency metric ([aba2dab](https://github.com/postalsys/emailengine/commit/aba2dab0001d6036fa503910315ee08f04a64f50))
-   **redis-latency:** show latency for Redis commands in the dashboard ([65fa362](https://github.com/postalsys/emailengine/commit/65fa362c4253c9ba22aac894bc6e0b68a81a727a))

## [2.39.1](https://github.com/postalsys/emailengine/compare/v2.39.0...v2.39.1) (2023-11-24)

### Bug Fixes

-   **error-messages:** Form validation errors did not show limit number properly ([d939955](https://github.com/postalsys/emailengine/commit/d9399550236b483b024f611577426d56fbc400aa))
-   **imap:** Allow to define IMAP TCP socket timeout with the EENGINE_IMAP_SOCKET_TIMEOUT env value ([4d29d20](https://github.com/postalsys/emailengine/commit/4d29d20b363b6fee04fa0a35f395a9084ca7cf6c))
-   **smtp-verify:** Fixed accessToken usage for verifying SMTP account settings ([0cd38f2](https://github.com/postalsys/emailengine/commit/0cd38f26f1bbf1521a8b5fd7e861ce97e88bdc16))

## [2.39.0](https://github.com/postalsys/emailengine/compare/v2.38.1...v2.39.0) (2023-11-06)

### Features

-   **api:** Allow to override EENGINE_TIMEOUT value for a single API request ([9a3aec3](https://github.com/postalsys/emailengine/commit/9a3aec3f50c2a6bc277021053704493cfdb6a983))
-   **tls:** Allow to set TLS settings for API server ([67f5aa3](https://github.com/postalsys/emailengine/commit/67f5aa3c63f9a54356976d7ab8332fb1e401c7bc))

### Bug Fixes

-   **authentication-form:** Prevent re-using the same authentication form url ([b13d9b9](https://github.com/postalsys/emailengine/commit/b13d9b9851c30bcde52ec96d604700791d99dc95))
-   **cors:** Do not override default CORS headers ([e5a2f50](https://github.com/postalsys/emailengine/commit/e5a2f50547dd00fb2659ca8aa02e5f8a5f5cfdea))
-   **file-ui:** Do not use a 'file' input element, instead use a button that triggers file select dialog to select files ([14a9fe3](https://github.com/postalsys/emailengine/commit/14a9fe30d482678d5912b36a48986754bd232eac))
-   **ui:** small tweaks ([8cb6034](https://github.com/postalsys/emailengine/commit/8cb60346068f1015d67a155ddb0e7b5145803310))

## [2.38.1](https://github.com/postalsys/emailengine/compare/v2.38.0...v2.38.1) (2023-10-27)

### Bug Fixes

-   **docker:** fixed docker autobuild ([ae0f3ab](https://github.com/postalsys/emailengine/commit/ae0f3abb384034208d967a4c1a6680ec243d1126))

## [2.38.0](https://github.com/postalsys/emailengine/compare/v2.37.7...v2.38.0) (2023-10-26)

### Features

-   **oauth:** Allow to disable base OAuth2 scopes like SMTP.Send ([ef89d83](https://github.com/postalsys/emailengine/commit/ef89d83643b9a7c6d03aba04e75afcbcf0b611e9))
-   **openai:** Allow to set custom models using the API (not in UI) ([858f48b](https://github.com/postalsys/emailengine/commit/858f48b8a69c850e8d491fc6d585243ae1c183ac))
-   **openai:** Allow to specify custom API url for OpenAI API requests ([047647d](https://github.com/postalsys/emailengine/commit/047647df95c17f5cfbc11647eedd560e3659931e))
-   **tls:** Allow to ignore IMAP/SMTP TLS certificate errors by default using the ignoreMailCertErrors setting ([cba8ffe](https://github.com/postalsys/emailengine/commit/cba8ffeca489321e3c9736039a325c8acfb05de2))

### Bug Fixes

-   **special-use-flags:** Added support for user-specified Archive special use tag ([a107f23](https://github.com/postalsys/emailengine/commit/a107f233d9f25800c08dd3e371b7cd6c95fe1a1b))
-   **throttling:** Retry throttled FETCH commands a few times before giving up ([c3d259a](https://github.com/postalsys/emailengine/commit/c3d259a0bc94cd3b84ffd6e77b77d1bc098ff64c))

## [2.37.7](https://github.com/postalsys/emailengine/compare/v2.37.6...v2.37.7) (2023-10-20)

### Bug Fixes

-   **chat:** use topic instead of question for the filtering embedding ([3acebc3](https://github.com/postalsys/emailengine/commit/3acebc37dd5e5c0d25dab386354f1ec1bf78d244))
-   **initialization:** Start all IMAP worker threads before assigning accounts ([9b4c3fc](https://github.com/postalsys/emailengine/commit/9b4c3fc48b00a3bcfeade592cc36b8144038dad8))
-   **stats:** added missing counters for messageNew/messageDeleted ([3f9f4cd](https://github.com/postalsys/emailengine/commit/3f9f4cda6aa1896f7c30b786ab7909ea274fcb69))

## [2.37.6](https://github.com/postalsys/emailengine/compare/v2.37.5...v2.37.6) (2023-10-17)

### Bug Fixes

-   **about:** Added a dedicated page for license and legal information ([077b38f](https://github.com/postalsys/emailengine/commit/077b38f4edfe711109fab809327adcaa55204b40))
-   **accountCounters:** added counters object that contains cumulative counter of all account specific triggered events ([67613a3](https://github.com/postalsys/emailengine/commit/67613a3bb5e69dc06304a6a5441b997e52e7b5f1))
-   **documentstore:** do not report missing email as an error ([58130c7](https://github.com/postalsys/emailengine/commit/58130c786b21fcb75ce48e557c5b8f19edbb7581))
-   **license:** added a section to the license about source code usage ([a923d3b](https://github.com/postalsys/emailengine/commit/a923d3bba28bf3831aa79face17c75ad65ace002))

## [2.37.5](https://github.com/postalsys/emailengine/compare/v2.37.4...v2.37.5) (2023-10-11)

### Bug Fixes

-   **chat:** Fixed chat feature support for older Redis versions ([86538ba](https://github.com/postalsys/emailengine/commit/86538baff7037598788e38b68495f4d3958d52bc))
-   **default_conf:** Ensure default config values for notifyText, notifyTextSize, and enableApiProxy ([b7b4d9c](https://github.com/postalsys/emailengine/commit/b7b4d9c150ffabd533e5015b2e4aee4f26160b30))
-   **license:** allow selecting license key from a file instead of copying ([d813e35](https://github.com/postalsys/emailengine/commit/d813e356a20879c7e9c69db9f8e21e5648be2a6d))

## [2.37.4](https://github.com/postalsys/emailengine/compare/v2.37.3...v2.37.4) (2023-10-05)

### Bug Fixes

-   **docker:** fixed docker tags, added missing v prefix to version tags ([481bf5c](https://github.com/postalsys/emailengine/commit/481bf5c6e80b6cb48a32f460dd65ee887bc79847))

## [2.37.3](https://github.com/postalsys/emailengine/compare/v2.37.2...v2.37.3) (2023-10-05)

### Bug Fixes

-   **docker:** fixed docker tagged release process ([f23cde0](https://github.com/postalsys/emailengine/commit/f23cde0e851fc3e43893383d65929dc3f03b2991))

## [2.37.2](https://github.com/postalsys/emailengine/compare/v2.37.1...v2.37.2) (2023-10-03)

### Bug Fixes

-   **chat:** Bumped dependency to better parse output from OpenAI API ([0250da8](https://github.com/postalsys/emailengine/commit/0250da8c37b1ced730dc9e42a611e1d6bdc0a582))

## [2.37.1](https://github.com/postalsys/emailengine/compare/v2.37.0...v2.37.1) (2023-10-02)

### Bug Fixes

-   **chat:** Added 'try it' button to 'chat with emails' config page ([0f23c39](https://github.com/postalsys/emailengine/commit/0f23c390887b6d554b2ed90a437c30f2c6530aac))
-   **chat:** Improved 'chat with emails' response quality by sorting and filtering embeddings vectors ([de429d6](https://github.com/postalsys/emailengine/commit/de429d6f8f1cffdbce0e48dce4f716cdf83f93bf))

## [2.37.0](https://github.com/postalsys/emailengine/compare/v2.36.1...v2.37.0) (2023-09-29)

### Features

-   **secrets:** removed deprecated vault support ([8ab9d60](https://github.com/postalsys/emailengine/commit/8ab9d60df58b5d258dcf459a1928f285b02eea62))

### Bug Fixes

-   **chat:** Use separate settings page for 'chat with emails' feature ([c66e3ba](https://github.com/postalsys/emailengine/commit/c66e3ba8234390ccc5cf800cee29f8e4ab0b56d2))
-   **deploy:** Build packages with Node 20 ([a394cf2](https://github.com/postalsys/emailengine/commit/a394cf2d487ba95a1906b964a630d524cf57f16c))
-   **package-lock:** Do not delete package lock. Use 'npm ci' to install dependencies ([752be23](https://github.com/postalsys/emailengine/commit/752be230bf510c68c1551e0f852b47a7d1f1dedb))

## [2.36.1](https://github.com/postalsys/emailengine/compare/v2.36.0...v2.36.1) (2023-09-20)

### Bug Fixes

-   **deploy:** keep package-lock.json ([ec311e3](https://github.com/postalsys/emailengine/commit/ec311e34834266d6a1db382dc044a13828a1eca4))

## [2.36.0](https://github.com/postalsys/emailengine/compare/v2.35.0...v2.36.0) (2023-09-20)

### Features

-   **ai:** Allow using embeddings generation without prompting ([b59e702](https://github.com/postalsys/emailengine/commit/b59e702b31a869e810178518b9549871b7988b19))

### Bug Fixes

-   **ai:** Added support for gpt-3.5-turbo-instruct ([bf75c5a](https://github.com/postalsys/emailengine/commit/bf75c5ab4077ffe5e0b4a92e009d4ee6500c50b8))
-   **ai:** Do not store generated embeddings in the document store ([9638480](https://github.com/postalsys/emailengine/commit/9638480662581ed09bf7fa0ebecbb64461224413))
-   **deploy:** Added tests runner ([b382569](https://github.com/postalsys/emailengine/commit/b382569604b74f312ab7fadafdcba65d76f0c1ec))
-   **deploy:** Automated release management ([8e2bd88](https://github.com/postalsys/emailengine/commit/8e2bd88d305a8502102986528b346c96f35f4c06))
