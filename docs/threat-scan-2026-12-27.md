# Threat scan, 27 December 2026

This note records what changed after the 26 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added. No scanner change was made. No advisory file was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `openssl-library.org`, `curl.se`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-12-27-leads.md`. This note does not repeat that identifier table.

The 16 December scan notes stay on open pull request 70. The 21 December scan notes stay on open pull request 79. The 22 December scan notes stay on open pull request 80. The 23 December scan notes stay on open pull request 81. The 24 December scan notes stay on open pull request 82. The 25 December scan notes stay on open pull request 83. The 26 December scan notes stay on open pull request 84. They are not on main. December Node, PHP, nginx, Go, and curl checks are already on main. They were not copied again.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## CISA catalog

The Known Exploited Vulnerabilities catalog is still `2026.12.23`, released `2026-12-23T17:48:01.4745Z`, count 1867. HTTP last-modified is still Wed, 23 Dec 2026 17:48:04 GMT. No entry has `dateAdded` after 2026-12-23.

No catalog entry has `dueDate` 2026-12-27 or 2026-12-28. The due date 2026-12-26 for CVE-2026-125615, CVE-2026-144980, CVE-2026-156441, and CVE-2026-156442 has passed. Those four were already recorded. Vigil cannot see those products from a page or a certificate. No doctor check was added. The catalog notes name hosts that were not opened.

`https://www.cisa.gov/news-events/alerts` returned HTTP 403. `https://www.cisa.gov/news-events/cybersecurity-advisories` returned HTTP 403. This note does not describe those indexes.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2026-12-27T08:00:01.0136389`. HTTP last-modified is Sun, 27 Dec 2026 13:00:06 GMT. The newest `lastModified` in the file is `2026-12-27T12:19:14.287`. 274 records were modified after the 26 December cutoff `2026-12-26T12:18:31.300`.

No configuration in the file names a new PHP, CPython, Node.js, nginx, OpenSSL, curl, Go toolchain, Linux kernel, WordPress core, or Brotli floor. No record modified after that cutoff uses the Linux kernel resolved-commit template.

WordPress plugin records are not WordPress core. PHP-named application records are not the PHP runtime. Node.js package records are not the Node.js runtime. Python package records are not CPython. CVE-2026-160168 names nodejs-koa-blog, not the Node.js runtime. CVE-2026-159651 names anacron, not a toolchain `vigil doctor` already reads. The Go, Node, nginx, PHP, Python, and curl floors were not moved from this feed.

The window identifiers that already have NVD records are in the leads note.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Chrome

The Chrome releases HTML stayed on `chromereleases.googleblog.com`. HTTP 200. Last-modified is Sat, 26 Dec 2026 20:34:47 GMT. The 26 December scan saw Fri, 25 Dec 2026 21:53:28 GMT. No post on the index is dated 22, 23, 24, 25, 26, or 27 December. The newest post is still Monday, 21 December 2026, Dev Channel Update for ChromeOS / ChromeOS Flex, OS version 16921.7.0, browser version 161.0.8219.10. That post was already recorded. It names no CVE id. Vigil does not read the browser version. No doctor check was added. Hosts linked from the post were not opened.

The Chrome index HTML on this run did not contain the string emSign.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## 27 December oss-security

The 27 December index has 1 message. It is a reply on the anacron thread. It names no CVE id and no new fixed release. No doctor check was added. Hosts named in the message were not opened.

Source: [oss-security, 27 December 2026](https://www.openwall.com/lists/oss-security/2026/12/27/)

## 26 December oss-security, messages added after the last scan

The 26 December index now has 16 messages. The 26 December scan recorded none. No doctor check was added. No remote probe was added. Hosts named in the messages were not opened. Reproduction steps were not copied.

- Messages 1, 2, 3, and 13 are replies on the anacron thread. They name no CVE id and no new fixed release.
- Message 4 is a reply on that thread. It names CVE-2026-159651 and an Ubuntu notice. The Ubuntu host was not opened. NVD lists CVE-2026-159651 as Received, with no CPE. The description names anacron 2.3-46 through 2.3-53, including 2.3 before 2.3-50ubuntu1.1 in Ubuntu 26.10. It names no upstream fixed release. No anacron floor was invented. anacron is not a toolchain `vigil doctor` already reads.
- CVE-2026-160301. Catalyst::Plugin::CSRFToken from 1.001 before 1.100. The message says upgrade to 1.100. That identifier is in the NVD recent feed, status Received, with no CPE.
- MIME-Lite before 3.039: CVE-2026-118506, CVE-2026-118507, CVE-2026-118508, and CVE-2026-118509. The message says upgrade to 3.039. Those identifiers are in the NVD recent feed, status Received, with no CPE.
- Apache MINA SSHD. The messages say upgrade to 2.21.0 or 3.0.0-M8. CVE-2026-113878 affects 0.6.0 before 2.21.0 and 3.0.0-M1 before 3.0.0-M8. CVE-2026-120321 affects 1.0.0 before 2.21.0 and 3.0.0-M1 before 3.0.0-M8. CVE-2026-124322 affects 2.5.0 before 2.21.0 and 3.0.0-M1 before 3.0.0-M8. CVE-2026-133125, CVE-2026-145781, and CVE-2026-147699 affect versions before 2.21.0 and 3.0.0-M1 before 3.0.0-M8. Those six identifiers are absent from the NVD CVE API on this run.
- MooX-Cmd: CVE-2026-160349 before 1.002, and CVE-2026-160350 before 0.009. Those identifiers are in the NVD recent feed, status Received, with no CPE.
- Email-MIME-ContentType before 1.029: CVE-2026-120614 from 1.023 before 1.029, and CVE-2026-120617 before 1.029. Those identifiers are in the NVD recent feed, status Received, with no CPE.
- Email-MIME before 1.955: CVE-2026-120363, CVE-2026-120603, CVE-2026-120604, CVE-2026-120605, CVE-2026-120606, CVE-2026-120607, CVE-2026-120608, CVE-2026-120609, CVE-2026-120610, CVE-2026-120615, and CVE-2026-120616. The message says upgrade to 1.955 or later. Those eleven identifiers are in the NVD recent feed, status Received, with no CPE. The same message also names CVE-2026-120362, Email::Address::XS before 1.06, and CVE-2024-4140, Email-MIME before 1.954. CVE-2026-120362 is on the NVD CVE API, status Awaiting Analysis, with no CPE. CVE-2024-4140 is on that API, status Analyzed, with a CPE.

None of these products is a page, a certificate, or a toolchain `vigil doctor` already reads. Perl modules are not CPython. The Python floors were not moved. Apache MINA SSHD is not nginx.

Source: [oss-security, 26 December 2026](https://www.openwall.com/lists/oss-security/2026/12/26/)

The 25 December index still has 10 messages. The 24 December index still has 26. The 23 December index still has 11. The 22 December index still has 32. The 21 December index still has 1.

## Left unchanged

The php.net changelog last-modified is still Thu, 17 Dec 2026 14:40:02 GMT. The releases JSON still lists PHP 8.6.1, dated 17 Dec 2026. PHP 8.5.15 and 8.6.2 are absent. The PHP floors on main were not moved.

`https://nodejs.org/dist/index.json` last-modified is still Wed, 23 Dec 2026 15:31:15 GMT. v27.0.0-alpha.0.5.0 remains the 2026-12-23 release, with `security` false. v26.15.1 remains the 2026-12-17 release. The vulnerability index still lists the 17 December JSON.parse post as the newest item. Node 27 is not compared. The Node floors on main were not moved.

go.dev still lists go1.27.5 and go1.26.12. go1.27.6 and go1.26.13 are absent. The Go floors on main were not moved. The 10 November floors stay 1.27.4 and 1.26.11.

nginx.org's security page last-modified is still Tue, 15 Dec 2026 13:14:10 GMT. `https://nginx.org/en/CHANGES` and `https://nginx.org/en/CHANGES-1.30` last-modified are still 15 December 2026. Both changes files still open with nginx 1.31.11 and 1.30.9, dated 09 Dec 2026. 1.31.12 and 1.30.10 are absent. The nginx floors on main were not moved. The 14 October floors stay 1.31.7 and 1.30.6.

curl's `vuln.json` last-modified is Sat, 26 Dec 2026 22:47:13 GMT. The 26 December scan saw Wed, 09 Dec 2026 07:45:06 GMT. The newest `published` value is still 2026-12-09. No advisory was modified after 2026-12-09. The curl floors were not moved.

The OpenSSL vulnerabilities index last-modified is still Tue, 22 Dec 2026 14:45:30 GMT. The first rows are still CVE-2026-120664, CVE-2026-121481, and CVE-2026-95690. `https://openssl-library.org/source/` last-modified is still Tue, 01 Dec 2026 15:07:35 GMT. It still lists openssl-4.1.1, openssl-4.0.4, and openssl-3.5.10. openssl-4.1.2, openssl-4.0.5, and openssl-3.5.11 are absent. Those scheduled versions are not treated as shipped. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

The Python blog last-modified is Sun, 27 Dec 2026 14:59:41 GMT. The newest dated post is 27 December 2026, Modernising speed.python.org. That post is not a CPython release. The newest release post is still Python 3.16.0 alpha 3, 15 December 2026. python.org still lists 3.15.3, 3.14.11, 3.13.18, 3.12.16, and 3.11.18. The Python floors were not moved. `python --version` is not compared with 3.16.0.

The emSign ECC Root CA - G3 block was not changed. This run did not re-read the Chrome root-program post. The Chrome index HTML did not contain the string emSign. No G1 block was added.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
