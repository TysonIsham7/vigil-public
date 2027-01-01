# Threat scan, 1 January 2027

This note records what changed after the 31 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added. No scanner change was made. No advisory file was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `openssl-library.org`, `curl.se`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2027-01-01-leads.md`. This note does not repeat that identifier table.

The 16 December scan notes stay on open pull request 70. The 22 December scan notes stay on open pull request 80. The 23 December scan notes stay on open pull request 81. The 24 December scan notes stay on open pull request 82. The 28 December scan notes stay on open pull request 86. The 29 December scan notes stay on open pull request 87. The 30 December scan notes stay on open pull request 88. The 31 December scan notes stay on open pull request 89. They are not on main. The 21, 25, 26, and 27 December notes are on main. December Node, PHP, nginx, Go, and curl checks are already on main. They were not copied again.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## CISA catalog

The Known Exploited Vulnerabilities catalog is still `2026.12.31`. The file date is now `2026-12-31T16:00:17.7836Z`, count 1883. HTTP last-modified is Thu, 31 Dec 2026 16:00:17 GMT. The 31 December scan saw released `2026-12-31T14:44:20.9052Z`, count 1882.

One entry has `dateAdded` 2026-12-31. Ransomware use is Unknown. Vigil cannot see that product from a page or a certificate. No doctor check was added. The catalog notes name hosts that were not opened.

- CVE-2026-160777. Halo Service Solutions HaloPSA. Authentication bypass using an alternate path or channel. Due 2027-01-03. Forensic triage Yes. NVD status is Analyzed, with a CPE. The CPE matches are HaloPSA before 2.250.115, and 2.251.0 before 2.264.9.

`dueDate` 2027-01-01 has arrived for CVE-2026-161211 (Validator Nu.Validator), CVE-2026-52728 (pluginsGLPI GenericObject), CVE-2020-15175 (GLPI), CVE-2026-149358 (CAREL boss Supervisors), and CVE-2026-152070 and CVE-2026-152079 (Acronis Backup). Those six were already recorded. Vigil cannot see those products from a page or a certificate. No doctor check was added.

`dueDate` 2027-01-02 is still ahead for the Trellix HX Console, VMware vCenter, and PaperCut entries added on 30 December.

`https://www.cisa.gov/news-events/alerts` returned HTTP 403. `https://www.cisa.gov/news-events/cybersecurity-advisories` returned HTTP 403. This note does not describe those indexes.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2027-01-01T08:00:01.2219451`. HTTP last-modified is Fri, 01 Jan 2027 13:00:10 GMT. The newest `lastModified` in the file is `2027-01-01T12:19:17.843`. 516 records were modified after the 31 December cutoff `2026-12-31T12:19:55.527`.

No configuration in the file names a new PHP, CPython, Node.js, nginx, OpenSSL, curl, Go toolchain, Linux kernel, WordPress core, or Brotli floor. No record modified after that cutoff uses the Linux kernel resolved-commit template.

WordPress plugin records are not WordPress core. PHP-named application records are not the PHP runtime. Node.js package records are not the Node.js runtime. Python package records are not CPython. HAProxy is not nginx. nginx-stream-upsync-module is not nginx. `@green-tea/core` on Node.js is not the Node.js runtime. The Go, Node, nginx, PHP, Python, and curl floors were not moved from this feed.

The window identifiers that already have NVD records are in the leads note.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Chrome

The Chrome releases HTML stayed on `chromereleases.googleblog.com`. HTTP 200. Last-modified is Fri, 01 Jan 2027 08:43:35 GMT. The 31 December scan saw Wed, 30 Dec 2026 21:27:08 GMT. No post on the index is dated 31 December 2026 or 1 January 2027. The newest post is still Wednesday, 30 December 2026, Dev Channel Update for ChromeOS / ChromeOS Flex, OS version 16921.18.0, browser version 161.0.8219.21. That post was already recorded. It names no CVE id. Vigil does not read the browser version. No doctor check was added. Hosts linked from the post were not opened.

The Chrome index HTML on this run did not contain the string emSign.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## 1 January oss-security

The 1 January index has 2 messages. No doctor check was added. No remote probe was added. Hosts named in the messages were not opened.

- Message 1 names the Northstar browser and social-engineering pressure on Linux distribution packaging. It names no CVE id and no fixed release. The message says it has not seen a backdoor. Northstar is not a page, a certificate, or a toolchain `vigil doctor` already reads. The linked hosts were not opened.
- Message 2 is a reply on the US Government cryptographic-algorithm thread. It names no CVE id.

Source: [oss-security, 1 January 2027](https://www.openwall.com/lists/oss-security/2027/01/01/)

## 31 December oss-security, messages added after the last scan

The 31 December index now has 17 messages. The 31 December scan recorded 5. No doctor check was added. No remote probe was added. Hosts named in the messages were not opened. Reproduction steps, workaround text, and the attached Qt patch were not copied.

- Messages 6 and 7 are the US Government cryptographic-algorithm thread. They name no CVE id. The hosts named in those messages were not opened.
- Message 8 uses `NotCVE-2026-0022` for oFono 1.22 through 2.19. That is not a CVE id. The message says no fixed version is currently verified. No oFono floor was invented.
- Message 9 is JSON::PP before 4.19. Those seven CVE ids were already recorded.
- Messages 10 and 11 are Time::Local CVE-2026-162488 before 1.37. That identifier was already recorded. The reply also names Perl through 5.45.6. Perl is not CPython. The Python floors were not moved.
- Message 12 is Data::Dig CVE-2026-162426 before 1.001. That identifier was already recorded.
- Message 13 is libnet. It names CVE-2026-93469, CVE-2026-140091, CVE-2026-160808, CVE-2026-160809, CVE-2026-160810, and CVE-2026-161207. Those six were unverified leads on 31 December and now have NVD records. The leads note records that change.
- Message 14 is Cpanel::JSON::XS, 23 CVEs. The named upgrade lines are 4.82, 4.81, 4.83, 4.84, 4.44, and 3.0223, depending on the issue. There is not one floor for all 23. The identifiers are CVE-2026-130881, CVE-2026-130882, CVE-2026-130883, CVE-2026-131931, CVE-2026-131932, CVE-2026-131933, CVE-2026-131934, CVE-2026-131936, CVE-2026-131937, CVE-2026-134876, CVE-2026-134877, CVE-2026-134878, CVE-2026-134879, CVE-2026-163595, CVE-2026-163596, CVE-2026-163597, CVE-2026-163598, CVE-2026-163599, CVE-2026-163600, CVE-2026-163601, CVE-2026-163602, CVE-2026-163621, and CVE-2026-163622. Twenty-three of those identifiers are in the NVD recent feed. Cpanel::JSON::XS is not a toolchain `vigil doctor` already reads.
- Message 15 is WeeChat 4.10.7. It names WSA ids and no CVE id. The host in that message was not opened.
- Message 16 is gst123 0.1.3 through 0.5.0. The message says 0.5.1 and 1.0.0 fix it, and names GHSA-cvjc-6qw2-8pxr. It names no CVE id. The GitHub hosts were not opened.
- Message 17 is Qt 5.9 to 6.12.1. The message says there is no CVE number yet and names no fixed release. No Qt floor was invented. The attached patch was not copied.

None of these products is a page, a certificate, or a toolchain `vigil doctor` already reads. Perl modules are not CPython.

Source: [oss-security, 31 December 2026](https://www.openwall.com/lists/oss-security/2026/12/31/)

The 30 December index still has 18 messages. The 29 December index still has 13. The 28 December index still has 23. The 27 December index still has 2. The 26 December index still has 16. The 25 December index still has 10. The 24 December index still has 26. The 23 December index still has 11. The 22 December index still has 32. The 21 December index still has 1.

## Left unchanged

The php.net changelog last-modified is still Thu, 17 Dec 2026 14:40:02 GMT. The releases JSON still lists PHP 8.2.37, 8.3.38, 8.4.29, 8.5.14, and 8.6.1, dated 17 Dec 2026. PHP 8.5.15 and 8.6.2 are absent. The PHP floors on main were not moved.

`https://nodejs.org/dist/index.json` last-modified is still Wed, 30 Dec 2026 13:57:42 GMT. v27.0.0-alpha.0.6.0 remains the 2026-12-29 release, with `security` false. v26.15.1 remains the 2026-12-17 release. v22.24.0 and v24.24.0 remain the 2026-12-07 releases. The vulnerability index still lists the 17 December JSON.parse post as the newest item. Node 27 is not compared. The Node floors on main were not moved.

go.dev still lists go1.27.5 and go1.26.12. go1.27.6 and go1.26.13 are absent. The Go floors on main were not moved. The 10 November floors stay 1.27.4 and 1.26.11.

nginx.org's security page last-modified is still Tue, 29 Dec 2026 17:38:08 GMT. `https://nginx.org/en/CHANGES` last-modified is still Tue, 29 Dec 2026 17:38:08 GMT. `https://nginx.org/en/CHANGES-1.30` last-modified is still Tue, 29 Dec 2026 17:38:03 GMT. Both changes files still open with nginx 1.31.11 and 1.30.9, dated 09 Dec 2026. 1.31.12 and 1.30.10 are absent. The nginx floors on main were not moved. The 14 October floors stay 1.31.7 and 1.30.6.

curl's `vuln.json` last-modified is still Tue, 29 Dec 2026 10:05:09 GMT. The newest `published` value is still 2026-12-09. The curl floors were not moved.

The OpenSSL vulnerabilities index last-modified is still Tue, 29 Dec 2026 17:31:15 GMT. The first rows are still CVE-2026-136763, CVE-2026-107495, CVE-2026-133887, and CVE-2026-72896. `https://openssl-library.org/source/` last-modified is still Tue, 01 Dec 2026 15:07:35 GMT. It still lists openssl-4.1.1, openssl-4.0.4, and openssl-3.5.10. openssl-4.1.2, openssl-4.0.5, and openssl-3.5.11 are absent. Those scheduled versions are not treated as shipped. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

The Python blog last-modified is still Sun, 27 Dec 2026 14:59:41 GMT. The newest dated post on the index is still 27 December 2026. That post is not a CPython release. The newest release post is still Python 3.16.0 alpha 3, 15 December 2026. python.org still lists 3.15.3, 3.14.11, 3.13.18, 3.12.16, and 3.11.18. The Python floors were not moved. `python --version` is not compared with 3.16.0.

The emSign ECC Root CA - G3 block was not changed. This run did not re-read the Chrome root-program post. The Chrome index HTML did not contain the string emSign. No G1 block was added.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
