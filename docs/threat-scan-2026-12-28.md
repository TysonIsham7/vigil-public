# Threat scan, 28 December 2026

This note records what changed after the 27 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added. No scanner change was made. No advisory file was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `openssl-library.org`, `curl.se`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-12-28-leads.md`. This note does not repeat that identifier table.

The 16 December scan notes stay on open pull request 70. The 21 December scan notes stay on open pull request 79. The 22 December scan notes stay on open pull request 80. The 23 December scan notes stay on open pull request 81. The 24 December scan notes stay on open pull request 82. The 25 December scan notes stay on open pull request 83. The 27 December scan notes stay on open pull request 85. They are not on main. The 26 December notes are on main. December Node, PHP, nginx, Go, and curl checks are already on main. They were not copied again.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## CISA catalog

The Known Exploited Vulnerabilities catalog is still `2026.12.23`, released `2026-12-23T17:48:01.4745Z`, count 1867. HTTP last-modified is still Wed, 23 Dec 2026 17:48:04 GMT. No entry has `dateAdded` after 2026-12-23.

No catalog entry has `dueDate` 2026-12-27, 2026-12-28, or 2026-12-29. The due date 2026-12-26 for CVE-2026-125615, CVE-2026-144980, CVE-2026-156441, and CVE-2026-156442 has passed. Those four were already recorded. Vigil cannot see those products from a page or a certificate. No doctor check was added. The catalog notes name hosts that were not opened.

CVE-2025-20281 is already in the catalog. It is Cisco Identity Services Engine, added 2025-07-28, due 2025-08-18, ransomware use Unknown. It is not a new catalog addition. Vigil cannot see Cisco ISE from a page or a certificate. No doctor check was added.

`https://www.cisa.gov/news-events/alerts` returned HTTP 403. `https://www.cisa.gov/news-events/cybersecurity-advisories` returned HTTP 403. This note does not describe those indexes.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2026-12-28T08:00:01.4520101`. HTTP last-modified is Mon, 28 Dec 2026 13:00:06 GMT. The newest `lastModified` in the file is `2026-12-28T12:20:07.097`. 475 records were modified after the 27 December cutoff `2026-12-27T12:19:14.287`.

No configuration in the file names a new PHP, CPython, Node.js, nginx, OpenSSL, curl, Go toolchain, Linux kernel, WordPress core, or Brotli floor. No record modified after that cutoff uses the Linux kernel resolved-commit template.

WordPress plugin records are not WordPress core. PHP-named application records are not the PHP runtime. Node.js package records are not the Node.js runtime. Python package records are not CPython. CVE-2026-160693 names Geode Server, not nginx. CVE-2026-160697 names LeedRSS Leed, not the PHP runtime. The Go, Node, nginx, PHP, Python, and curl floors were not moved from this feed.

The window identifiers that already have NVD records are in the leads note.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Chrome

The Chrome releases HTML stayed on `chromereleases.googleblog.com`. HTTP 200. Last-modified is Mon, 28 Dec 2026 06:52:04 GMT. The 27 December scan saw Sat, 26 Dec 2026 20:34:47 GMT. No post on the index is dated 22, 23, 24, 25, 26, 27, or 28 December. The newest post is still Monday, 21 December 2026, Dev Channel Update for ChromeOS / ChromeOS Flex, OS version 16921.7.0, browser version 161.0.8219.10. That post was already recorded. It names no CVE id. Vigil does not read the browser version. No doctor check was added. Hosts linked from the post were not opened.

The Chrome index HTML on this run did not contain the string emSign.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## 28 December oss-security

The 28 December index has 5 messages. No doctor check was added. No remote probe was added. Hosts named in the messages were not opened. Reproduction steps and the BPF program text were not copied.

- CVE-2026-159183. SQL::Abstract from 1.69 before 2.000004. The message says upgrade to SQL-Abstract 2.000004 or later. NVD status is Received, with no CPE. SQL::Abstract is a Perl distribution, not CPython. The Python floors were not moved.
- CVE-2026-157519. Linux kernel perf tracepoint filters. The message says the issue is fixed in 6.12.123, 6.18.69, 7.3.10, and 7.4. NVD status is Received, with no CPE. The NVD description names no released kernel line. No kernel floor was invented from the message. `vigil doctor` already compares `uname` for CVE-2026-46300 and PwnEscape. No new kernel check was added. The message also discusses `perf_event_paranoid` on Rocky Linux 10 and a BPF LSM program. Those settings were not copied.
- Apache Airflow providers. The message names 11 CVEs fixed in provider packages: CVE-2026-137445, CVE-2026-137658, CVE-2026-146869, CVE-2026-146871, CVE-2026-146883, CVE-2026-146884, CVE-2026-146890, CVE-2026-149383, CVE-2026-149384, CVE-2026-149385, and CVE-2026-149386. Fixed provider releases on that message are keycloak 0.15.0 and 0.14.0, celery 4.1.0, clickhousedb 2.0.0, ydb 2.6.2, apache-kafka 3.2.0, teradata 3.7.3, samba 4.15.0, microsoft-azure 15.6.0, and snowflake 6.22.1. Airflow is not a page, a certificate, or a toolchain `vigil doctor` already reads. The ClickHouse provider is not ClickHouse Server. The ClickHouse advisory was not changed.
- GHSA-8g48-c54p-7hm7. librelp TLS name authentication. The message says the issue is fixed in librelp 2.0.2. Affected releases on that message are 1.1.2 to 2.0.1 with GnuTLS, and 1.4.0 to 2.0.1 with OpenSSL. The message also names CVE-2026-146718 for the same flaw in rsyslog. NVD lists CVE-2026-146718 as Awaiting Analysis, with no CPE. librelp is not the OpenSSL library. The OpenSSL floors were not moved.
- OpenSSH 10.7. The announcement names no CVE id. It says the release contains bug fixes, including some with security impact. `vigil doctor` does not read sshd. No doctor check was added. No remote probe was added.

None of these products is a page, a certificate, or a toolchain `vigil doctor` already reads, except the Linux kernel note above.

Source: [oss-security, 28 December 2026](https://www.openwall.com/lists/oss-security/2026/12/28/)

## 27 December oss-security, messages added after the last scan

The 27 December index now has 2 messages. The 27 December scan recorded 1. No doctor check was added. Hosts named in the messages were not opened.

- Message 1 is still a reply on the anacron thread. It names no CVE id and no new fixed release.
- Message 2. Vim patches 9.2.1606 through 9.2.1611. The message names CVE-2026-160590, CVE-2026-160589, CVE-2026-160591, CVE-2026-160592, CVE-2026-160593, and CVE-2026-160641, and GHSA-7xr8-23mp-36rv, GHSA-jph8-cmhh-37fc, GHSA-f7c2-f595-5frh, GHSA-jjw7-3x6c-rj82, GHSA-fp5m-83jm-j4j8, and GHSA-5q3g-mrj2-w34q. NVD status for each CVE is Received, with no CPE. The NVD descriptions say the fixes are prior to 9.2.1606, 9.2.1607, 9.2.1608, 9.2.1609, 9.2.1610, and 9.2.1611. Vim is not a page, a certificate, or a toolchain `vigil doctor` already reads.

Source: [oss-security, 27 December 2026](https://www.openwall.com/lists/oss-security/2026/12/27/)

The 26 December index still has 16 messages. The 25 December index still has 10. The 24 December index still has 26. The 23 December index still has 11. The 22 December index still has 32. The 21 December index still has 1.

## Left unchanged

php.net's archive last-modified is still Thu, 17 Dec 2026 14:00:00 GMT. The changelog last-modified is still Thu, 17 Dec 2026 14:40:02 GMT. The releases JSON still lists PHP 8.6.1, dated 17 Dec 2026. PHP 8.5.15 and 8.6.2 are absent. The PHP floors on main were not moved.

`https://nodejs.org/dist/index.json` last-modified is still Wed, 23 Dec 2026 15:31:15 GMT. v27.0.0-alpha.0.5.0 remains the 2026-12-23 release, with `security` false. v26.15.1 remains the 2026-12-17 release. The vulnerability index still lists the 17 December JSON.parse post as the newest item. Node 27 is not compared. The Node floors on main were not moved.

go.dev still lists go1.27.5 and go1.26.12. go1.27.6 and go1.26.13 are absent. The Go floors on main were not moved. The 10 November floors stay 1.27.4 and 1.26.11.

nginx.org's security page last-modified is Mon, 28 Dec 2026 11:52:54 GMT. The 27 December scan saw Tue, 15 Dec 2026 13:14:10 GMT. `https://nginx.org/en/CHANGES` last-modified is Mon, 28 Dec 2026 11:52:47 GMT. `https://nginx.org/en/CHANGES-1.30` last-modified is Mon, 28 Dec 2026 11:52:48 GMT. Both changes files still open with nginx 1.31.11 and 1.30.9, dated 09 Dec 2026. 1.31.12 and 1.30.10 are absent. The first advisories are still the six from 9 December, not vulnerable in 1.31.11+ and 1.30.9+. The nginx floors on main were not moved. The 14 October floors stay 1.31.7 and 1.30.6.

curl's `vuln.json` last-modified is still Sat, 26 Dec 2026 22:47:13 GMT. The newest `published` value is still 2026-12-09. The curl floors were not moved.

The OpenSSL vulnerabilities index last-modified is still Tue, 22 Dec 2026 14:45:30 GMT. The first rows are still CVE-2026-120664, CVE-2026-121481, and CVE-2026-95690. `https://openssl-library.org/source/` last-modified is still Tue, 01 Dec 2026 15:07:35 GMT. It still lists openssl-4.1.1, openssl-4.0.4, and openssl-3.5.10. openssl-4.1.2, openssl-4.0.5, and openssl-3.5.11 are absent. Those scheduled versions are not treated as shipped. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

The Python blog last-modified is still Sun, 27 Dec 2026 14:59:41 GMT. The newest dated post is still 27 December 2026, Modernising speed.python.org. That post is not a CPython release. The newest release post is still Python 3.16.0 alpha 3, 15 December 2026. python.org still lists 3.15.3, 3.14.11, 3.13.18, 3.12.16, and 3.11.18. The Python floors were not moved. `python --version` is not compared with 3.16.0.

The emSign ECC Root CA - G3 block was not changed. This run did not re-read the Chrome root-program post. The Chrome index HTML did not contain the string emSign. No G1 block was added.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
