# Threat scan, 25 December 2026

This note records what changed after the 24 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added. No scanner change was made. No advisory file was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `www.openssl-library.org`, `curl.se`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-12-25-leads.md`. This note does not repeat that identifier table.

The 16 December scan notes stay on open pull request 70. The 21 December scan notes stay on open pull request 79. The 22 December scan notes stay on open pull request 80. The 23 December scan notes stay on open pull request 81. The 24 December scan notes stay on open pull request 82. They are not on main. December Node, PHP, nginx, Go, and curl checks are already on main. They were not copied again.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## CISA catalog

The Known Exploited Vulnerabilities catalog is still `2026.12.23`, released `2026-12-23T17:48:01.4745Z`, count 1867. HTTP last-modified is still Wed, 23 Dec 2026 17:48:04 GMT. No entry has `dateAdded` after 2026-12-23.

`dueDate` 2026-12-25 has arrived for CVE-2026-138442 (ServiceNow AI Platform) and CVE-2026-145459 (Apple iOS and iPadOS). `dueDate` 2026-12-26 is CVE-2026-125615 and CVE-2026-144980 (Six Apart Movable Type) and CVE-2026-156441 and CVE-2026-156442 (Quantum CatDV). Those six were already recorded. Vigil cannot see those products from a page or a certificate. No doctor check was added. The catalog notes name hosts that were not opened.

`https://www.cisa.gov/news-events/alerts` returned HTTP 403. `https://www.cisa.gov/news-events/cybersecurity-advisories` returned HTTP 403. This note does not describe those indexes.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2026-12-25T08:00:01.3193828`. HTTP last-modified is Fri, 25 Dec 2026 13:00:09 GMT. The newest `lastModified` in the file is `2026-12-25T12:19:40.897`. 509 records were modified after the 24 December cutoff `2026-12-24T12:20:16.263`.

No configuration in the file names a new PHP, CPython, Node.js, nginx, OpenSSL, curl, Go toolchain, Linux kernel, WordPress core, or Brotli floor. No record modified after that cutoff uses the Linux kernel resolved-commit template.

WordPress plugin records are not WordPress core. PHP-named application records are not the PHP runtime. Node.js package records are not the Node.js runtime. CVE-2022-51037 names node-fetch, not the Node.js runtime. CVE-2023-54429 names http-proxy, not the Node.js runtime. CVE-2026-159626 names HAProxy, not nginx. The Go, Node, nginx, PHP, Python, and curl floors were not moved from this feed.

The window identifiers that already have NVD records are in the leads note.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Chrome

The Chrome releases HTML stayed on `chromereleases.googleblog.com`. HTTP 200. Last-modified is Thu, 24 Dec 2026 21:47:56 GMT. The 24 December scan saw Wed, 23 Dec 2026 22:00:22 GMT. No post on the index is dated 22, 23, 24, or 25 December. The newest post is still Monday, 21 December 2026, Dev Channel Update for ChromeOS / ChromeOS Flex, OS version 16921.7.0, browser version 161.0.8219.10. That post was already recorded. It names no CVE id. Vigil does not read the browser version. No doctor check was added. Hosts linked from the post were not opened.

The dedicated emSign Chrome post fetch redirected off `chromereleases.googleblog.com` and was discarded. The Chrome index HTML on this run did not contain the string emSign.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## 25 December oss-security

The 25 December index has 4 messages. All four are replies on the anacron thread. No doctor check was added. No remote probe was added. Hosts named in the messages were not opened. Reproduction steps were not copied.

- Message 1 says Ubuntu Resolute 26.04 LTS and older are not affected, that an upload to the development series is done, and that a backport for 26.10 is being prepared. It names no CVE id.
- Messages 4, 5, and 6 discuss the report. They name no CVE id and no new fixed release.

Source: [oss-security, 25 December 2026](https://www.openwall.com/lists/oss-security/2026/12/25/)

## 24 December oss-security, messages added after the last scan

The 24 December index now has 15 messages. The 24 December scan recorded 11. The numbered messages on the index are 2, 4, 5, 10, 11, 12, 13, 16, 19, 20, 21, 22, 24, 25, and 26. Messages 2, 4, 5, 10, and 11 were already recorded. No doctor check was added. No remote probe was added. Hosts named in the messages were not opened. Reproduction steps and workarounds were not copied.

- Message 12 reports a backdoor in anacron. The message says Debian package versions 2.3-46 through 2.3-53 are affected. It names no CVE id and no upstream fixed release. The reproduction steps in that message were not copied.
- Message 13 is a reply on the Emacs issues already recorded. It names no shipped Emacs release.
- CVE-2026-159123. Apache Commons Lang before 3.21.0. The message says upgrade to 3.21.0 or later. That identifier was an unverified lead on 24 December and is now in the NVD yearly feed, status Received, with no CPE.
- Net-Netmask for Perl, 13 CVE ids: CVE-2021-4483, CVE-2026-157853, CVE-2026-157854, CVE-2026-157855, CVE-2026-157856, CVE-2026-158683, CVE-2026-158684, CVE-2026-158685, CVE-2026-158686, CVE-2026-158687, CVE-2026-158688, CVE-2026-158689, and CVE-2026-158691. Affected lines on that message are before 2.0000, before 3.000, from 1.9104 before 3.000, or from 2.0001 before 3.000, depending on the issue. The message says upgrade to Net-Netmask 3.000 or later. `vigil doctor` does not read a Perl distribution.
- Message 20 says Debian reverted the introduced anacron code and released the version. It does not name that version number. No anacron floor was invented.
- Messages 21, 22, 24, 25, and 26 are replies on the anacron thread. They name no CVE id.

None of these products is a page, a certificate, or a toolchain `vigil doctor` already reads. Perl modules are not CPython. The Python floors were not moved. anacron is not a toolchain `vigil doctor` already reads.

Source: [oss-security, 24 December 2026](https://www.openwall.com/lists/oss-security/2026/12/24/)

The 23 December index still has 11 messages. The 22 December index still has 32. The 21 December index still has 1.

## Left unchanged

php.net's archive last-modified is still Thu, 17 Dec 2026 14:00:00 GMT. The changelog last-modified is still Thu, 17 Dec 2026 14:40:02 GMT. The releases JSON still lists PHP 8.6.1, dated 17 Dec 2026. PHP 8.5.15 and 8.6.2 are absent. The PHP floors on main were not moved.

`https://nodejs.org/dist/index.json` last-modified is still Wed, 23 Dec 2026 15:31:15 GMT. v27.0.0-alpha.0.5.0 remains the 2026-12-23 release, with `security` false. v26.15.1 remains the 2026-12-17 release. The vulnerability index still lists the 17 December JSON.parse post as the newest item. Node 27 is not compared. The Node floors on main were not moved.

go.dev still lists go1.27.5 and go1.26.12. go1.27.6 and go1.26.13 are absent. The Go floors on main were not moved. The 10 November floors stay 1.27.4 and 1.26.11.

nginx.org's security page last-modified is still Tue, 15 Dec 2026 13:14:10 GMT. `https://nginx.org/en/CHANGES` and `https://nginx.org/en/CHANGES-1.30` last-modified are still 15 December 2026. Both changes files still open with nginx 1.31.11 and 1.30.9, dated 09 Dec 2026. 1.31.12 and 1.30.10 are absent. The nginx floors on main were not moved. The 14 October floors stay 1.31.7 and 1.30.6.

curl's `vuln.json` last-modified is still Wed, 09 Dec 2026 07:45:06 GMT. The newest `published` value is still 2026-12-09. The curl floors were not moved.

The OpenSSL vulnerabilities index last-modified is still Tue, 22 Dec 2026 14:45:30 GMT. The first rows are still CVE-2026-120664, CVE-2026-121481, and CVE-2026-95690. `https://openssl-library.org/source/` last-modified is still Tue, 01 Dec 2026 15:07:35 GMT. It still lists openssl-4.1.1, openssl-4.0.4, and openssl-3.5.10. openssl-4.1.2, openssl-4.0.5, and openssl-3.5.11 are absent. Those scheduled versions are not treated as shipped. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

The Python blog last-modified is still Tue, 15 Dec 2026 18:17:53 GMT. The newest dated post on the index is still Python 3.16.0 alpha 3, 15 December 2026. python.org still lists 3.15.3, 3.14.11, 3.13.18, 3.12.16, and 3.11.18. The Python floors were not moved. `python --version` is not compared with 3.16.0.

The emSign ECC Root CA - G3 block was not changed. This run did not re-read the Chrome root-program post, because that fetch left `chromereleases.googleblog.com`. No G1 block was added.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
