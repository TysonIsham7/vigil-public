# Threat scan, 24 December 2026

This note records what changed after the 23 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added. No scanner change was made. No advisory file was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `www.openssl-library.org`, `curl.se`, `blog.google`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-12-24-leads.md`. This note does not repeat that identifier table.

The 16 December scan notes stay on open pull request 70. The 21 December scan notes stay on open pull request 79. The 22 December scan notes stay on open pull request 80. The 23 December scan notes stay on open pull request 81. They are not on main. December Node, PHP, nginx, Go, and curl checks are already on main. They were not copied again.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## CISA catalog

The Known Exploited Vulnerabilities catalog is `2026.12.23`, released `2026-12-23T17:48:01.4745Z`, count 1867. HTTP last-modified is Wed, 23 Dec 2026 17:48:04 GMT. The 23 December scan still saw catalog `2026.12.22`, count 1863. Four entries have `dateAdded` 2026-12-23. Ransomware use is Unknown for each. All four are due 2026-12-26. Catalog notes name hosts that were not opened. No doctor check was added. Vigil cannot see these products from a page or a certificate.

`https://www.cisa.gov/news-events/alerts` returned HTTP 403. `https://www.cisa.gov/news-events/cybersecurity-advisories` returned HTTP 403. This note does not describe those indexes.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

- CVE-2026-125615. Six Apart Movable Type. OS command injection. Forensic triage Yes. NVD status Analyzed, with a CPE. The NVD description also names PowerCMS and names no fixed release.
- CVE-2026-144980. Six Apart Movable Type. Observable discrepancy. Forensic triage No. NVD status Analyzed, with a CPE. The description names no fixed release.
- CVE-2026-156441. Quantum CatDV Server. Missing authentication for a critical function. Forensic triage Yes. NVD status Analyzed, with a CPE. The NVD description says before 10.8.1.
- CVE-2026-156442. Quantum CatDV Server. SQL command neutralization. Forensic triage Yes. NVD status Analyzed, with a CPE. The NVD description says before 10.8.1.

`dueDate` 2026-12-24 has arrived for CVE-2026-0342 (Palo Alto Networks PAN-OS). `dueDate` 2026-12-25 is CVE-2026-138442 (ServiceNow AI Platform) and CVE-2026-145459 (Apple iOS and iPadOS). Those three were already recorded. Vigil cannot see those products from a page or a certificate. No doctor check was added.

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2026-12-24T08:00:03.2918563`. HTTP last-modified is Thu, 24 Dec 2026 13:00:16 GMT. The newest `lastModified` in the file is `2026-12-24T12:20:16.263`. 1037 records were modified after the 23 December cutoff `2026-12-23T12:18:21.040`.

No configuration in the file names a new PHP, CPython, Node.js, nginx, OpenSSL, curl, Go toolchain, Linux kernel, WordPress core, or Brotli floor.

One record modified after that cutoff uses the Linux kernel resolved-commit template: CVE-2026-145930. Status is Received. It has no CPE. It names no released kernel line. That identifier was already recorded from oss-security. No kernel floor was invented. No doctor check was added.

WordPress plugin records are not WordPress core. PHP-named application records are not the PHP runtime. Node.js package records are not the Node.js runtime. CVE-2026-158892 names a Presenton nginx alias, not nginx. CVE-2026-158807 names Outline, not the Node.js runtime. The Go, Node, nginx, PHP, Python, and curl floors were not moved from this feed.

The window identifiers that already have NVD records are in the leads note. CVE-2026-136512 is on the NVD yearly feed and is not in this recent feed.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Chrome

The Chrome releases HTML stayed on `chromereleases.googleblog.com`. HTTP 200. Last-modified is Wed, 23 Dec 2026 22:00:22 GMT. The 23 December scan saw Wed, 23 Dec 2026 07:45:18 GMT. No post on the index is dated 22, 23, or 24 December. The newest post is still Monday, 21 December 2026, Dev Channel Update for ChromeOS / ChromeOS Flex, OS version 16921.7.0, browser version 161.0.8219.10. That post was already recorded. It names no CVE id. Vigil does not read the browser version. No doctor check was added. Hosts linked from the post were not opened.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## Node.js 27 alpha

`https://nodejs.org/dist/index.json` last-modified is Wed, 23 Dec 2026 15:31:15 GMT. The 23 December scan still saw Thu, 17 Dec 2026 17:25:30 GMT. The new item is v27.0.0-alpha.0.5.0, dated 2026-12-23, with `security` false. v26.15.1 remains the 2026-12-17 release. v22.24.0 and v24.24.0 remain the 2026-12-07 security releases. The vulnerability index still lists the 17 December JSON.parse post as the newest item. Node 27 is not compared. The Node floors on main were not moved.

Source: [Node dist index](https://nodejs.org/dist/index.json)

## 24 December oss-security

The 24 December index has 11 messages. No doctor check was added. No remote probe was added. Hosts named in the messages were not opened. Reproduction steps and workarounds were not copied.

- GHSA-cgw2-vc9c-p4g9. rsyslog TLS OpenSSL driver. The message says fixed in 8.2612.22 daily stable, and that versions up to and including 8.2612.21 are affected. It names no CVE id. `vigil doctor` does not read rsyslog. The OpenSSL library floors were not moved.
- rsyslog, four advisories published 23 December 2026. The messages name GHSA-35qq-c6rv-vjmp, GHSA-4r6j-94jf-j2j3, GHSA-mmhq-m3r7-g5fm, and GHSA-w4vm-9m2m-m27j. Each says fixed in 8.2612.23 daily stable. They name no CVE id.
- CVE-2026-158426. Dist::AutomationPolicy before 0.2.3. The message says upgrade to 0.2.3.
- Lemonldap-NG-Common: CVE-2026-156973 and CVE-2026-156983. The message says upgrade to 2.16.11, 2.21.7, or 2.24.0.
- Lemonldap-NG-Portal, 14 CVE ids: CVE-2026-129497, CVE-2026-129498, CVE-2026-129499, CVE-2026-135672, CVE-2026-135680, CVE-2026-156971, CVE-2026-156972, CVE-2026-156974, CVE-2026-156975, CVE-2026-156976, CVE-2026-156977, CVE-2026-156978, CVE-2026-156981, and CVE-2026-156982. Upgrade lines on that message are 2.16.11, 2.21.7, or 2.24.0, except one issue that names 2.21.7 or 2.24.0.
- BenchProctor 2026.12.23. The message names no CVE id.
- CVE-2026-149924. HTTP::Promise before 0.8.0. The message says upgrade to 0.8.0.
- CVE-2026-130487. JSON::YY before 0.07. The message says upgrade to 0.07.
- CVE-2026-158693. URI::Template from 0.14_01 before 0.25. The message says upgrade to 0.25.
- JSON-Schema-Validate before 0.9.3: CVE-2026-149376, CVE-2026-149377, CVE-2026-149378, CVE-2026-149379, and CVE-2026-149380. CVE-2026-149377 is from 0.9.2 before 0.9.3. The message says upgrade to 0.9.3.
- Apache Artemis 2.58.0. The message says 17 CVEs are fixed in 2.58.0: CVE-2026-107367, CVE-2026-110722, CVE-2026-111599, CVE-2026-115500, CVE-2026-118033, CVE-2026-119698, CVE-2026-119815, CVE-2026-120748, CVE-2026-120750, CVE-2026-120751, CVE-2026-125305, CVE-2026-126038, CVE-2026-93392, CVE-2026-96397, CVE-2026-96811, CVE-2026-97153, and CVE-2026-97684.

None of these products is a page, a certificate, or a toolchain `vigil doctor` already reads. Perl modules are not CPython. The Python floors were not moved.

Source: [oss-security, 24 December 2026](https://www.openwall.com/lists/oss-security/2026/12/24/)

## 23 December oss-security, messages added after the last scan

The 23 December index now has 11 messages. The 23 December scan recorded 5. No doctor check was added. No remote probe was added. Hosts named in the messages were not opened. Workarounds were not copied.

- Message 6 is a reply on CVE-2026-145930. It names no stable kernel line. No kernel floor was invented.
- Message 7 is a reply on the Emacs issues already recorded. It names no shipped Emacs release.
- Messages 8 and 9 are replies on the intarweb CVE request. They name no new fixed release.
- CVE-2026-151663. librelp 2.0.0. The message also names GHSA-cw63-pvgg-6rvr. It says fixed in librelp 2.0.1, and that librelp 2.0.0 only is affected. The OpenSSL mention is the TLS listener path, not a new OpenSSL library floor.
- CVE-2026-146782. Apache Beam ElasticsearchIO from 0.5.0 before 2.79.0. The message says upgrade `org.apache.beam:beam-sdks-java-io-elasticsearch` to 2.79.0.

None of these products is a page, a certificate, or a toolchain `vigil doctor` already reads.

Source: [oss-security, 23 December 2026](https://www.openwall.com/lists/oss-security/2026/12/23/)

The 22 December index still has 32 messages. The 21 December index still has 1 message.

## Left unchanged

php.net's archive last-modified is still Thu, 17 Dec 2026 14:00:00 GMT. The changelog last-modified is still Thu, 17 Dec 2026 14:40:02 GMT. The newest changelog versions are still 8.6.1 and 8.5.14. PHP 8.5.15 and 8.6.2 are absent. The PHP floors on main were not moved.

go.dev still lists go1.27.5 and go1.26.12. go1.27.6 and go1.26.13 are absent. The Go floors on main were not moved. The 10 November floors stay 1.27.4 and 1.26.11.

nginx.org's security page last-modified is still Tue, 15 Dec 2026 13:14:10 GMT. `https://nginx.org/en/CHANGES` and `https://nginx.org/en/CHANGES-1.30` last-modified are still 15 December 2026. Both changes files still open with nginx 1.31.11 and 1.30.9, dated 09 Dec 2026. 1.31.12 and 1.30.10 are absent. The nginx floors on main were not moved. The 14 October floors stay 1.31.7 and 1.30.6.

curl's `vuln.json` last-modified is still Wed, 09 Dec 2026 07:45:06 GMT. The newest `published` value is still 2026-12-09. The curl floors were not moved.

The OpenSSL vulnerabilities index last-modified is still Tue, 22 Dec 2026 14:45:30 GMT. The first rows are still CVE-2026-120664, CVE-2026-121481, and CVE-2026-95690. `https://openssl-library.org/source/` last-modified is still Tue, 01 Dec 2026 15:07:35 GMT. It still lists openssl-4.1.1, openssl-4.0.4, and openssl-3.5.10. openssl-4.1.2, openssl-4.0.5, and openssl-3.5.11 are absent. Those scheduled versions are not treated as shipped. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

The Python blog last-modified is still Tue, 15 Dec 2026 18:17:53 GMT. The newest dated post on the index is still 15 December 2026. python.org still lists 3.15.3, 3.14.11, 3.13.18, 3.12.16, and 3.11.18. The Python floors were not moved. `python --version` is not compared with 3.16.0.

The emSign ECC Root CA - G3 block was not changed. The Chrome post still says that root removal is expected to be released for all devices Tuesday morning, October 27, 2026 PDT, and does not say that release has shipped. The same post still says certificates that validate to emSign Root CA - G1 and whose earliest signed certificate timestamp is after November 16, 2026 11:59:59 PM UTC will no longer be trusted by default in Chrome 153 and higher. Certificates with an earlier timestamp are unaffected. That is not a removal of the whole root. No G1 block was added. Vigil cannot see a signed certificate timestamp.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
