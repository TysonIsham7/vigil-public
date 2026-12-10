# Threat scan, 29 November 2026

This note records what changed after the 28 November scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `www.openssl-library.org`, `curl.se`, `blog.google`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-11-29-leads.md`. This note does not repeat that identifier table.

No scanner change on this day. No intel bump. `TOOLCHAIN_NGINX_2026_11_23` stays on draft pull request 43 and was not copied. `TOOLCHAIN_NGINX_2026_11_18` and the CVE-2026-115560 comparison stay on draft pull request 38 and were not copied. `TOOLCHAIN_NODE_2026_11_11` stays on draft pull request 30 and was not copied.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## CISA catalog

The Known Exploited Vulnerabilities catalog is still `2026.11.27`, released 2026-11-27T18:03:12.5733Z, count 1808. HTTP last-modified is still Fri, 27 Nov 2026 18:03:12 GMT. No `dateAdded` is after 2026-11-27. `https://www.cisa.gov/news-events/alerts` and `https://www.cisa.gov/news-events/cybersecurity-advisories` both returned HTTP 403, so this note does not describe those indexes.

One identifier in today's lead window, CVE-2021-41773, is already in this catalog. It was added 2021-11-03, due 2021-11-17, and that due date has passed. The catalog names Apache HTTP Server and path traversal. Ransomware use is Known. It is not in the NVD recent feed. Vigil cannot see Apache HTTP Server from a page or a certificate. No doctor check was added. The catalog notes point at `nvd.nist.gov`. The recent feed does not contain this id.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2026-11-29T08:00:00.780742`. HTTP last-modified is Sun, 29 Nov 2026 13:00:05 GMT. The newest `lastModified` in the file is `2026-11-29T12:17:07.910`. The oldest `lastModified` in the file is `2026-11-21T06:16:36.417`.

No configuration modified after `2026-11-28T12:17:42.177` names a CPE for PHP, CPython, Node.js, nginx, OpenSSL, curl, the Go toolchain, the Linux kernel, WordPress, or Brotli.

Two descriptions modified after that cutoff contain the words Node.js. CVE-2026-137058 is cron-parser before 5.10.1. CVE-2026-137089 is merge-deep-composed before 0.1.6. Both are Received, with no CPE. The Node.js words describe a process those libraries run in. They are not the Node.js runtime. The Node floors were not moved.

Two descriptions modified after that cutoff contain the word WordPress. CVE-2026-126988 is the Database for Contact Form 7, WPforms, Elementor forms plugin through 1.5.6. CVE-2026-138113 is metadist synaplan up to 5.6.6 and names a WordPress-compatibility endpoint. Both are Deferred, with no CPE. Neither is WordPress core. No plugin list was added.

CVE-2026-99362 is still not in this recent feed. Nine of the eighteen unverified identifiers from the 28 November leads note are now in this feed. None has a CPE. None is the PHP runtime, CPython, Node.js, nginx, OpenSSL, curl, the Go toolchain, the Linux kernel, WordPress core, or Brotli.

- CVE-2026-138053. Deferred. itsourcecode Event Management System 1.0. The 28 November `php` token was not a PHP confirmation.
- CVE-2026-138052. Deferred. OpenAirInterface oai-cn5g-amf up to 2.2.2. The description names no fixed release.
- CVE-2026-138051. Deferred. OpenAirInterface oai-cn5g-upf up to 2.2.2. The description names no fixed release.
- CVE-2026-138050. Deferred. OpenAirInterface oai-cn5g-udr up to 2.2.2. The description names no fixed release.
- CVE-2026-138049. Deferred. OpenAirInterface oai-cn5g-nrf up to 2.2.1. The description names no fixed release.
- CVE-2026-138255. Deferred. ELADMIN through 2.7. The description names no fixed release.
- CVE-2026-138256. Received. Apprise before 1.12.0.
- CVE-2026-138047. Deferred. Dcat-Admin 2.2.2-beta. The description names no fixed release.
- CVE-2026-138039. Deferred. Open5GS up to 2.8.0. The description names no fixed release.

Nine identifiers from that unverified section stay absent: CVE-2026-99489, CVE-2026-43720, CVE-2026-99490, CVE-2025-58447, CVE-2026-54386, CVE-2026-23794, CVE-2026-27797, CVE-2026-49360, and CVE-2026-75597. CVE-2026-99489 and CVE-2026-99490 were the `linux` and `kernel` tokens on 28 November. They are still not a Linux kernel confirmation.

These also stay absent: CVE-2026-78252, CVE-2026-12664, CVE-2026-105777, CVE-2026-87719, CVE-2026-88765, CVE-2026-112326, CVE-2023-40129, CVE-2020-9402, CVE-2026-25242, CVE-2026-32767, CVE-2026-86987, CVE-2026-123324, CVE-2026-15723, CVE-2026-112212, and CVE-2026-104286.

Nineteen identifiers in today's lead window are in this feed. None has a CPE. None is the runtime list. The table is in `docs/threat-scan-2026-11-29-leads.md`.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Chrome releases

The Chrome releases page stayed on `chromereleases.googleblog.com`. HTTP 200. Last-modified is now Sat, 28 Nov 2026 23:12:42 GMT. It was Fri, 27 Nov 2026 23:25:33 GMT on the 28 November scan. No post on the index is dated 28 or 29 November 2026. The dates on the index are still Friday, November 27, 2026, Tuesday, November 24, 2026, and Monday, November 23, 2026. Vigil does not read the browser version. No doctor check was added.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## 29 November oss-security

The 29 November index has no messages. The page says there are no messages for this day.

Source: [oss-security, 29 November 2026](https://www.openwall.com/lists/oss-security/2026/11/29/)

## 28 November oss-security, messages added after the last scan

The 28 November index now has 2 messages. Message 1 was already recorded. No doctor check was added. Hosts named only in the new message were not opened.

CVE-2026-99362 was already recorded on 26 November. It is still not in the NVD recent feed. Message 2 says the fix is in Linux 6.12.117, 6.18.61, 7.3.2, and 7.4-rc1. It names NFSv4.1 and NFSv4.2. It does not name unaffected versions on 5.10, 5.15, 6.1, 6.6, or 7.0. 7.4-rc1 is not a stable floor. No kernel floor was added. The message names `opensec.in`, `security-tracker.debian.org`, and `github.com`. Those hosts were not opened.

Source: [oss-security, 28 November 2026](https://www.openwall.com/lists/oss-security/2026/11/28/2)

The 27 November index still has 12 messages.

## Left unchanged

`https://nginx.org/en/security_advisories.html` last-modified is still Wed, 25 Nov 2026 22:44:42 GMT. The top advisory is still CVE-2026-132779. Not vulnerable is still 1.31.10+ and 1.30.8+. Vulnerable is still 1.21.4-1.31.9. `https://nginx.org/en/CHANGES` last-modified is still Wed, 25 Nov 2026 22:44:36 GMT and still starts with nginx 1.31.10. 1.31.11 is absent. The nginx floors were not moved.

`https://www.php.net/archive/2026.php` last-modified is still Thu, 26 Nov 2026 10:13:24 GMT. The newest item is still the phpday 2027 call for papers. 8.5.14 is absent. The PHP floors were not moved. PHP 8.6.0 is still not a comparison target for older lines.

`https://nodejs.org/dist/index.json` last-modified is still Thu, 26 Nov 2026 08:44:21 GMT. The first row is still v27.0.0-alpha.0.2.0, dated 2026-11-25, and `security` is false. v22.23.5, v24.22.3, and v26.13.1 are still the security rows. The November security page still contains CVE-2026-106071 and does not contain CVE-2026-123873. It still does not contain 22.23.6, 24.22.4, or 26.13.2. The Node floors were not moved.

`https://go.dev/doc/devel/release` still lists go1.27.4 and go1.26.11, both released 2026-11-10. go1.27.5 and go1.26.12 are absent. The Go floors were not moved. The eMudhra floors were not moved.

The Python blog last-modified is now Sat, 28 Nov 2026 16:36:12 GMT. It was Sat, 28 Nov 2026 13:54:20 GMT on the 28 November scan. The newest post is still the 16 November 2026 Transifex note. It is not a security release. python.org still lists 3.15.2, 3.14.10, 3.13.18, 3.12.16, and 3.11.18. 3.14.11, 3.13.19, 3.12.17, and 3.11.19 are absent. The Python floors were not moved.

curl's security page last-modified is still Tue, 10 Nov 2026 09:05:07 GMT. The first row is still CVE-2026-107929. The curl floors were not moved.

The OpenSSL vulnerabilities index last-modified is still Tue, 24 Nov 2026 10:07:26 GMT. The first advisory is still CVE-2026-84785, published 24 November 2026. CVE-2026-121481 is still absent from that page. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

The emSign ECC Root CA - G3 block was not changed. The Google post still says that root removal is expected Tuesday morning, October 27, 2026 PDT, and does not say that release has shipped.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
