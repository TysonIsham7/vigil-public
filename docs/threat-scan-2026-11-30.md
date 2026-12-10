# Threat scan, 30 November 2026

This note records what changed after the 29 November scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `www.openssl-library.org`, `curl.se`, `blog.google`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-11-30-leads.md`. This note does not repeat that identifier table.

No scanner change on this day. No intel bump. `TOOLCHAIN_NGINX_2026_11_23` stays on draft pull request 43 and was not copied. `TOOLCHAIN_NGINX_2026_11_18` and the CVE-2026-115560 comparison stay on draft pull request 38 and were not copied. `TOOLCHAIN_NODE_2026_11_11` stays on draft pull request 30 and was not copied.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## CISA catalog

The Known Exploited Vulnerabilities catalog is still `2026.11.27`, released 2026-11-27T18:03:12.5733Z, count 1808. HTTP last-modified is still Fri, 27 Nov 2026 18:03:12 GMT. No `dateAdded` is after 2026-11-27. `https://www.cisa.gov/news-events/alerts` and `https://www.cisa.gov/news-events/cybersecurity-advisories` both returned HTTP 403, so this note does not describe those indexes.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2026-11-30T08:00:02.4054509`. HTTP last-modified is Mon, 30 Nov 2026 13:00:06 GMT. The newest `lastModified` in the file is `2026-11-30T12:18:05.663`. The oldest `lastModified` in the file is `2026-11-22T10:16:39.647`.

No configuration modified after `2026-11-29T12:17:07.910` names a CPE for PHP, CPython, Node.js, nginx, OpenSSL, curl, the Go toolchain, the Linux kernel, WordPress, or Brotli.

Ten Linux kernel records were modified `2026-11-30T08:18:01.827` through `2026-11-30T08:18:03.057`. Status is Received. None has a CPE. Each description says the vulnerability has been resolved and names no released kernel version. CVE-2026-99812 through CVE-2026-99819 name ntfs3. CVE-2026-99820 names ocfs2. CVE-2026-99821 names ceph. No kernel floor was added. A site scan must not probe a remote kernel.

Seven descriptions modified after the 29 November cutoff contain the word WordPress. None has a CPE. None is WordPress core. No plugin list was added.

- CVE-2026-124802. Received. Dilemma Lite through 1.1.1.
- CVE-2026-112231, CVE-2026-112232, CVE-2026-112233, CVE-2026-112234, and CVE-2026-112235. Received. Popup Builder through 4.4.6.
- CVE-2026-123654. Received. Themify Base through 1.2.4.

Three descriptions contain the word PHP and are not the PHP runtime. None has a CPE. The PHP floors were not moved.

- CVE-2026-138275. Deferred. itsourcecode Sales and Inventory Management System 1.0.
- CVE-2026-138395 and CVE-2026-138396. Deferred. easy-php-cms. The descriptions name commit ids and no dotted release. No floor was invented.

Two descriptions contain the word OpenSSL and are not the OpenSSL library. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

- CVE-2026-124303. Received. Net::Server::Proto::SSLEAY through 2.018. This is one of the 18 Net-Server identifiers in the 30 November oss-security section. The message names no fixed release.
- CVE-2026-127150. Received. CODESYS CmpOpenSSL. The description names no version and no fixed release.

None of the 50 lead-window identifiers is in this feed.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Chrome releases

The Chrome releases page stayed on `chromereleases.googleblog.com`. HTTP 200. Last-modified is now Mon, 30 Nov 2026 08:20:50 GMT. It was Sat, 28 Nov 2026 23:12:42 GMT on the 29 November scan. No post on the index is dated 28, 29, or 30 November 2026. The dates on the index are still Friday, November 27, 2026, Tuesday, November 24, 2026, and Monday, November 23, 2026. Vigil does not read the browser version. No doctor check was added.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## 30 November oss-security

The 30 November index has 18 messages. None of these products is a page, a certificate, or a toolchain `vigil doctor` already reads. No doctor check was added. No remote probe was added. Hosts named only in the messages were not opened. Patch instructions in those messages were not copied.

- Net-Server through 2.018. Eighteen identifiers: CVE-2026-124290 through CVE-2026-124306, and CVE-2026-135843. CVE-2026-124303 is the NVD record above. The message names no fixed release. No floor was invented.
- CVE-2026-120362. Email::Address::XS before 1.06. The message says 1.06 fixes it.
- CVE-2026-120359. FindBin::libs 4.1.0 before 5.4.0. The message says upgrade to FindBin-libs 5.4.0.
- CVE-2026-120361. FindBin::Bin 4.0.1 before 5.4.0. The message says upgrade to FindBin-libs 5.4.0.
- Apache OpenMeetings, 18 identifiers, fixed in 9.2.0: CVE-2026-107933, CVE-2026-112162, CVE-2026-115625, CVE-2026-115626, CVE-2026-134747, CVE-2026-135119, CVE-2026-79096, CVE-2026-80232, CVE-2026-80257, CVE-2026-80334, CVE-2026-81037, CVE-2026-86459, CVE-2026-86549, CVE-2026-87728, CVE-2026-88468, CVE-2026-89194, CVE-2026-92089, and CVE-2026-92840. Affected lines on that note are 3.3.0 before 9.2.0, and the Docker image 5.1.0 before 9.2.0.
- Apache Struts. The messages name these upgrades. No 2.x fixed release was invented where the message does not name one.
  - CVE-2026-133636. 6.0.0 through 6.12.0 and 7.0.0 through 7.4.0. Upgrade to 6.13.0 or 7.5.0.
  - CVE-2026-133637. 2.5.0 through 2.5.33, 6.0.0 through 6.12.0, and 7.0.0 through 7.4.0. Upgrade to 6.13.0 or 7.5.0.
  - CVE-2026-133638. 2.1.2 through 2.3.37, 2.5.0 through 2.5.33, 6.0.0 through 6.12.0, and 7.0.0 through 7.4.0. Upgrade to 6.13.0 or 7.5.0.
  - CVE-2026-133639. 2.2.1 through 2.3.37, 2.5.0 through 2.5.33, 6.0.0 through 6.12.0, and 7.0.0 through 7.4.0. Upgrade to 6.13.0 or 7.5.0.
  - CVE-2026-133640. Incomplete fix for CVE-2026-104712. 2.5.12 through 2.5.33, 6.0.0 through 6.12.0, and 7.0.0 through 7.4.0. Upgrade to 6.13.0 or 7.5.0.
  - CVE-2026-133641. 2.5.12 through 2.5.33, 6.0.0 through 6.12.0, and 7.0.0 through 7.4.0. Upgrade to 6.13.0 or 7.5.0.
  - CVE-2026-133642. 2.1.2 through 2.3.37, 2.5.0 through 2.5.33, 6.0.0 through 6.12.0, and 7.0.0 through 7.4.0. Upgrade to 6.13.0 or 7.5.0.
  - CVE-2026-133643. 2.1.8 through 2.3.37, 2.5.0 through 2.5.33, 6.0.0 through 6.12.0, and 7.0.0 through 7.4.0. Upgrade to 6.13.0 or 7.5.0.
  - CVE-2026-133644. 6.2.0 through 6.13.0 and 7.0.0 through 7.4.0. The message says upgrade to 7.5.0, and that the 6.x line does not carry the fix. The workaround sentence was not copied.
  - CVE-2026-133649. Apache Struts 6.9.0. The message says upgrade to 6.10.0.
- Apache JSPWiki through 2.12.4. The message says 2.12.5 fixes the 22 identifiers: CVE-2026-122121, CVE-2026-125949, CVE-2026-71501, CVE-2026-71902, CVE-2026-71903, CVE-2026-78089, CVE-2026-78090, CVE-2026-78091, CVE-2026-78092, CVE-2026-78093, CVE-2026-78094, CVE-2026-78095, CVE-2026-78096, CVE-2026-78098, CVE-2026-78099, CVE-2026-78102, CVE-2026-78105, CVE-2026-78108, CVE-2026-78110, CVE-2026-78111, CVE-2026-78114, and CVE-2026-82359.
- CVE-2026-103873. Apache Camel camel-spring-ws 4.0.0 before 4.18.6 and 4.19.0 before 4.22.2. The message says upgrade to 4.18.6, 4.22.2, or 4.23.0. The workaround sentence was not copied.
- CVE-2026-105966. Apache Camel camel-undertow, same ranges. Upgrade to 4.18.6, 4.22.2, or 4.23.0.
- CVE-2026-105968. Apache Camel camel-netty-http, same ranges. Upgrade to 4.18.6, 4.22.2, or 4.23.0.

Source: [oss-security, 30 November 2026](https://www.openwall.com/lists/oss-security/2026/11/30/)

## 29 November oss-security, messages added after the last scan

The 29 November index had no messages on the 29 November scan. It now has 7. No doctor check was added. No remote probe was added. Hosts named only in the messages were not opened.

- CVE-2026-126628. Apache Unomi 2.0.0 before 3.1.0, and 4.0.0-rc1 before 4.0.0. The message says upgrade to 3.1.0 or 4.0.0. It says only deployments with GraphQL enabled are affected, and that GraphQL is disabled by default.
- CVE-2026-126634. Apache Unomi 1.5.2 before 3.1.0, and 4.0.0-rc1 before 4.0.0. The message says upgrade to 3.1.0 or 4.0.0.
- CVE-2026-90625. Apache OpenOffice through 4.1.16. The message says 4.1.17 fixes it.
- CVE-2026-90638. Apache OpenOffice through 4.1.16. The message says 4.1.17 fixes it.
- CVE-2026-130488. PAGI::FastAPI 1.0.0 before 1.4.0. The message says upgrade to PAGI-FastAPI 1.4.0.
- CVE-2026-138257. HTTP::Message::Signature before 0.0.4. The message says upgrade to HTTP-Message-Signature 0.0.4.
- CVE-2026-138258. HTTP::Message::Signature before 0.1.1. The message says upgrade to 0.1.1.
- CVE-2026-138259. HTTP::Message::Signature 0.1.0 before 0.1.1. The message says upgrade to 0.1.1.
- CVE-2026-40558. Net::FTP before 3.17. The same message names perl 5.7.3 through 5.45.5. That is the Perl distribution, not CPython. The upgrade it names is libnet 3.17. The Python floors were not moved.

Source: [oss-security, 29 November 2026](https://www.openwall.com/lists/oss-security/2026/11/29/)

The 28 November index still has 2 messages. Both were already recorded. The Vim note and CVE-2026-99362 were not copied again.

## Left unchanged

`https://nginx.org/en/security_advisories.html` last-modified is still Wed, 25 Nov 2026 22:44:42 GMT. The top advisory is still CVE-2026-132779. Not vulnerable is still 1.31.10+ and 1.30.8+. Vulnerable is still 1.21.4-1.31.9. `https://nginx.org/en/CHANGES` last-modified is still Wed, 25 Nov 2026 22:44:36 GMT and still starts with nginx 1.31.10. 1.31.11 is absent. The nginx floors were not moved.

`https://www.php.net/archive/2026.php` last-modified is still Thu, 26 Nov 2026 10:13:24 GMT. The newest item is still the phpday 2027 call for papers. 8.5.14 is absent. The PHP floors were not moved. PHP 8.6.0 is still not a comparison target for older lines.

`https://nodejs.org/dist/index.json` last-modified is still Thu, 26 Nov 2026 08:44:21 GMT. The first row is still v27.0.0-alpha.0.2.0, dated 2026-11-25, and `security` is false. v22.23.5, v24.22.3, and v26.13.1 are still the security rows. The November security page still contains CVE-2026-106071 and does not contain CVE-2026-123873. It still does not contain 22.23.6, 24.22.4, or 26.13.2. The Node floors were not moved.

`https://go.dev/doc/devel/release` still lists go1.27.4 and go1.26.11, both released 2026-11-10. go1.27.5 and go1.26.12 are absent. The Go floors were not moved. The eMudhra floors were not moved.

The Python blog last-modified is still Sat, 28 Nov 2026 16:36:12 GMT. The newest post is still the 16 November 2026 Transifex note. It is not a security release. python.org still lists 3.15.2, 3.14.10, 3.13.18, 3.12.16, and 3.11.18. 3.14.11, 3.13.19, 3.12.17, and 3.11.19 are absent. The Python floors were not moved.

curl's security page last-modified is still Tue, 10 Nov 2026 09:05:07 GMT. The first row is still CVE-2026-107929. The curl floors were not moved.

The OpenSSL vulnerabilities index last-modified is still Tue, 24 Nov 2026 10:07:26 GMT. The first advisory is still CVE-2026-84785, published 24 November 2026. CVE-2026-121481 is still absent from that page. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

The emSign ECC Root CA - G3 block was not changed. The Google post still says that root removal is expected Tuesday morning, October 27, 2026 PDT, and does not say that release has shipped.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
