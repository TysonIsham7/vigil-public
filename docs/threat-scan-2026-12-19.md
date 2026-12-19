# Threat scan, 19 December 2026

This note records what changed after the 18 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added. No scanner change was made. No advisory file was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `www.openssl-library.org`, `curl.se`, `blog.google`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-12-19-leads.md`. This note does not repeat that identifier table.

`TOOLCHAIN_NODE_2026_12_17` stays on pull request 72. `PHP_2026_12_17` stays on draft pull request 71. `TOOLCHAIN_NGINX_2026_12_09` stays on draft pull request 63. `TOOLCHAIN_GO_2026_12_08`, `TOOLCHAIN_NODE_2026_12_09`, and `TOOLCHAIN_CURL_2026_12_09` stay on draft pull request 62. They were not copied.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## CISA catalog

The Known Exploited Vulnerabilities catalog is `2026.12.18`, released `2026-12-18T19:46:51.5617Z`, count 1861. HTTP last-modified is Fri, 18 Dec 2026 19:46:52 GMT. The 18 December scan recorded count 1853. Ten entries have `dateAdded` 2026-12-18. Ransomware use is Unknown for each. Catalog notes name hosts that were not opened. No doctor check was added. Vigil cannot see these products from a page or a certificate.

The alerts index at `https://www.cisa.gov/news-events/alerts` returned HTTP 404. The cybersecurity advisories index returned HTTP 200. The new row is the 18 December alert. That alert names the same ten CVE ids.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json), [CISA alert, 18 December 2026](https://www.cisa.gov/news-events/alerts/2026/12/18/cisa-adds-10-known-exploited-vulnerabilities-catalog)

Forensic triage Yes, due 2026-12-21:

- CVE-2026-155117. Mitel MiCollab.
- CVE-2026-155112. Mitel MiCollab.
- CVE-2026-155111. Mitel MiCollab.
- CVE-2026-146888. Mitel MiCollab.
- CVE-2026-146868. Mitel MiCollab and MiVoice.
- CVE-2026-146859. Mitel MiCollab.
- CVE-2026-146857. Mitel MiCollab.

Forensic triage No:

- CVE-2026-146879. Mitel MiCollab. Due 2026-12-21.
- CVE-2026-152079. Acronis Backup. Due 2027-01-01.
- CVE-2026-152070. Acronis Backup. Due 2027-01-01.

Each of those ten is in the NVD recent feed, with no CPE. The Mitel descriptions say MiCollab through 10.3 (10.3.0.18). The Acronis descriptions say the Backup plugin for cPanel and WHM before build 1.9.3.1039.

`dueDate` 2026-12-19 has arrived for the eighteen catalog entries added on 16 December. Those identifiers were already recorded. Vigil cannot see those products from a page or a certificate. `dueDate` 2026-12-20 is still ahead for CVE-2026-151754, CVE-2026-154269, and CVE-2026-133146.

## Chrome

The Chrome releases HTML stayed on `chromereleases.googleblog.com`. HTTP 200. Last-modified is Sat, 19 Dec 2026 01:12:41 GMT. Vigil does not read the browser version. No doctor check was added.

Chrome Dev for desktop, Friday, 18 December 2026, is 162.0.8222.0. The post names no CVE id.

The stable ChromeOS and ChromeOS Flex note the same day is OS version 16868.42.0, browser version 158.0.8127.138. The post names 34 CVE ids. Thirteen of them were already recorded on the 17 December desktop notes. The twenty-one that were not already recorded are CVE-2026-153148, CVE-2026-153097, CVE-2026-153178, CVE-2026-153275, CVE-2026-153132, CVE-2026-153176, CVE-2026-153329, CVE-2026-153288, CVE-2026-153238, CVE-2026-153219, CVE-2026-153250, CVE-2026-153151, CVE-2026-153236, CVE-2026-153292, CVE-2026-153150, CVE-2026-153137, CVE-2026-153167, CVE-2026-147984, CVE-2026-153189, CVE-2026-153212, and CVE-2026-153294.

The 17 December desktop stable, Android, and extended-stable notes are unchanged. The 18 December Android Dev note is unchanged.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2026-12-19T08:00:55.7045763`. HTTP last-modified is Sat, 19 Dec 2026 13:15:08 GMT. The newest `lastModified` in the file is `2026-12-19T06:41:38.533`.

No configuration in the file names a new PHP, CPython, nginx, OpenSSL, curl, Go toolchain, Linux kernel, WordPress core, or Brotli floor. No record modified after `2026-12-18T12:18:49.377` is a Linux kernel record. Records that mention PHP, Python, Node.js, nginx, OpenSSL, curl, or WordPress are other products. CVE-2026-155725 names Starlette's multipart parser and CPython's punycode codec. That is not a CPython security release. The Python floors were not moved. WordPress plugin records were not copied into a plugin list. CVE-2026-143945 is still the Node.js 26 record. Its status is now Awaiting Analysis. The floor stays the nodejs.org post on pull request 72.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## 19 December oss-security

The 19 December index has 3 messages. No doctor check was added. No remote probe was added. Hosts named in the messages were not opened. The proof-of-concept text in the Go reply was not copied.

- CVE-2026-140125. Apache Pinot 1.4.0 through 1.5.1. The message says upgrade to 1.6.0. The 17 December Pinot note named 1.6.1 for a different set of identifiers.
- CVE-2026-92292. Net::SSLeay::Handle before 2.00. The message says upgrade to Net-SSLeay 2.00 or later. `vigil doctor` does not read a Perl distribution.
- A reply on the Go `crypto/tls` ECH thread. It names no new CVE id and no Go release. go.dev still lists go1.27.5 and go1.26.12. The Go floors were not moved.

Source: [oss-security, 19 December 2026](https://www.openwall.com/lists/oss-security/2026/12/19/)

## 18 December oss-security, messages added after the last scan

The 18 December index now has 9 messages. The first was already recorded. No doctor check was added. No remote probe was added. Hosts named in the messages were not opened. Workarounds in those messages were not copied.

- CVE-2026-148715. Apache Camel Karavan 4.14.2 before 4.22.3. The message says upgrade to 4.22.3.
- WebKitGTK and WPE WebKit WSA-2026-0008. CVE-2026-112697 and CVE-2026-135055 affect versions before 2.54.3. CVE-2026-112702, CVE-2026-113949, CVE-2026-132500, CVE-2026-146739, and CVE-2026-154236 affect versions before 2.54.4. CVE-2026-135055 was already recorded. Vigil does not read the WebKit version.
- Vim patches 9.2.1540 through 9.2.1545. CVE-2026-154491, CVE-2026-155334, CVE-2026-155335, CVE-2026-155336, CVE-2026-155337, and CVE-2026-155333. The message also names GHSA-hrrc-wp6p-3mc7, GHSA-2x85-p3fc-4wmv, GHSA-f3v7-jmv2-27hx, GHSA-p5j4-cw3q-3rm2, GHSA-32ch-fj3c-5m5h, and GHSA-vm8h-xq7x-9f6x.
- CVE-2026-111799. Apache Druid 37.0.0 through 38.0.0. The message says upgrade to 39.0.0 or later.
- MediaTek mt_wifi. The message names no CVE id and no Vigil floor.
- Go `crypto/tls` ECH. The message names CVE-2025-61730 and CVE-2026-42505. Neither is in the NVD recent feed. go.dev lists no release after 1.27.5 and 1.26.12. No Go floor was invented.
- krb5-1.22.5. The forwarded note names CVE-2026-155441 and says a kadmind fix in 1.22.4 created a regression. The message says upgrade to 1.22.5.
- Prosody 13.0.9. The forwarded note names no CVE id.

Source: [oss-security, 18 December 2026](https://www.openwall.com/lists/oss-security/2026/12/18/)

The 17 December index still has 13 messages. The 16 December index still has 17. The 15 December index still has 51. The 14 December index still has 21. The 13 December index still has 6. The 12 December index still has 6. The 11 December index still has 40. The 10 December index still has 11.

## Left unchanged

php.net's archive last-modified is still Thu, 17 Dec 2026 14:00:00 GMT. The changelog last-modified is still Thu, 17 Dec 2026 14:40:02 GMT. The newest changelog versions are still 8.6.1 and 8.5.14. The PHP floors on main were not moved.

`https://nodejs.org/dist/index.json` last-modified is still Thu, 17 Dec 2026 17:25:30 GMT. v26.15.1 and v27.0.0-alpha.0.4.0 are still the 2026-12-17 releases. The vulnerability index still lists the 17 December JSON.parse post as the newest item. The Node floors on main were not moved.

go.dev still lists go1.27.5 and go1.26.12, both released 2026-12-08. go1.27.6 and go1.26.13 are absent. The Go floors on main stay 1.27.4 and 1.26.11.

nginx.org's security page last-modified is still Tue, 15 Dec 2026 13:14:10 GMT. The current fixes are still 1.31.11 and 1.30.9. 1.31.12 and 1.30.10 are absent. The nginx floors on main stay 1.31.7 and 1.30.6.

curl's `vuln.json` last-modified is still Wed, 09 Dec 2026 07:45:06 GMT. The newest `published` value is still 2026-12-09. The curl floors were not moved.

The OpenSSL vulnerabilities index last-modified is still Tue, 01 Dec 2026 16:37:25 GMT. The newest advisory on that page is still CVE-2026-120665, published 1 December 2026. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

The Python blog last-modified is still Tue, 15 Dec 2026 18:17:53 GMT. The newest post is still Python 3.16.0 alpha 3. python.org still lists 3.15.3, 3.14.11, 3.13.18, 3.12.16, and 3.11.18. The Python floors were not moved. `python --version` is not compared with 3.16.0.

The emSign ECC Root CA - G3 block was not changed. The Chrome post still says that root removal is expected Tuesday morning, October 27, 2026 PDT, and does not say that release has shipped. The G1 note is an SCT cutoff, not a removal of the whole root. No G1 block was added.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
