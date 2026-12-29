# Threat scan, 29 December 2026

This note records what changed after the 28 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added. No scanner change was made. No advisory file was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `openssl-library.org`, `curl.se`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-12-29-leads.md`. This note does not repeat that identifier table.

The 16 December scan notes stay on open pull request 70. The 21 December scan notes stay on open pull request 79. The 22 December scan notes stay on open pull request 80. The 23 December scan notes stay on open pull request 81. The 24 December scan notes stay on open pull request 82. The 25 December scan notes stay on open pull request 83. The 27 December scan notes stay on open pull request 85. The 28 December scan notes stay on open pull request 86. They are not on main. The 26 December notes are on main. December Node, PHP, nginx, Go, and curl checks are already on main. They were not copied again.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## CISA catalog

The Known Exploited Vulnerabilities catalog is `2026.12.28`, released `2026-12-28T18:50:03.3861Z`, count 1870. HTTP last-modified is Mon, 28 Dec 2026 18:50:03 GMT. The 28 December scan saw catalog `2026.12.23`, count 1867.

Three entries have `dateAdded` 2026-12-28. Each is due 2026-12-31. Ransomware use is Unknown. Vigil cannot see those products from a page or a certificate. No doctor check was added. The catalog notes name hosts that were not opened.

- CVE-2026-152654. SonicWall SMA1000 Appliances. Authentication bypass. Forensic triage Yes. NVD status is Undergoing Analysis, with a CPE. The CPE match is SMA 1000 firmware 12.4.0 before 12.4.3-03670.
- CVE-2026-139968. Six Apart Movable Type. Code injection. Forensic triage Yes. NVD status is Undergoing Analysis, with a CPE. The NVD description names no fixed release.
- CVE-2026-155261. Rocket Software Rocket Terminal Emulator. Missing authentication. Forensic triage No. NVD status is Undergoing Analysis, with a CPE. The CPE match is RTE Web 10.1.0 before 10.3.1.5.

No catalog entry has `dueDate` 2026-12-29. `dueDate` 2026-12-30 is still ahead for CVE-2024-3157, CVE-2025-54249, CVE-2025-4123, and CVE-2024-25608. Those four were already in the catalog.

`https://www.cisa.gov/news-events/alerts` returned HTTP 403. `https://www.cisa.gov/news-events/cybersecurity-advisories` returned HTTP 403. This note does not describe those indexes.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2026-12-29T08:00:01.2373288`. HTTP last-modified is Tue, 29 Dec 2026 13:00:06 GMT. The newest `lastModified` in the file is `2026-12-29T12:19:34.153`. 1771 records were modified after the 28 December cutoff `2026-12-28T12:20:07.097`.

No configuration in the file names a new PHP, CPython, Node.js, nginx, OpenSSL, curl, Go toolchain, WordPress core, or Brotli floor.

178 records modified after that cutoff use the Linux kernel resolved-commit template. CVE-2026-157519 was already recorded on 28 December. The other records in that set name no released kernel line that this scan used as a floor. No kernel floor was invented. `vigil doctor` already compares `uname` for CVE-2026-46300 and PwnEscape. No new kernel check was added. A site scan must not probe a remote kernel.

WordPress plugin records are not WordPress core. PHP-named application records are not the PHP runtime. Node.js package records are not the Node.js runtime. Python package records are not CPython. CVE-2026-160086 names authentik, not nginx. The Go, Node, nginx, PHP, Python, and curl floors were not moved from this feed.

The window identifiers that already have NVD records are in the leads note.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Chrome

The Chrome releases HTML stayed on `chromereleases.googleblog.com`. HTTP 200. Last-modified is Mon, 28 Dec 2026 19:30:09 GMT. The 28 December scan saw Mon, 28 Dec 2026 06:52:04 GMT. No post on the index is dated 22, 23, 24, 25, 26, 27, 28, or 29 December. The newest post is still Monday, 21 December 2026, Dev Channel Update for ChromeOS / ChromeOS Flex. That post was already recorded. It names no CVE id. Vigil does not read the browser version. No doctor check was added. Hosts linked from the post were not opened.

The Chrome index HTML on this run did not contain the string emSign.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## 29 December oss-security

The 29 December index has 3 messages. No doctor check was added. No remote probe was added. Hosts named in the messages were not opened. Reproduction steps were not copied.

- Mojolicious for Perl. The message names 12 CVEs: CVE-2026-110271, CVE-2026-110274, CVE-2026-110276, CVE-2026-110277, CVE-2026-136273, CVE-2026-146559, CVE-2026-146560, CVE-2026-146562, CVE-2026-146563, CVE-2026-146564, CVE-2026-160284, and CVE-2026-160285. Affected lines on that message end before 9.50, 9.51, 9.53, 9.54, or 9.55, depending on the CVE. Mojolicious is a Perl distribution, not CPython. The Python floors were not moved.
- CVE-2026-160917. Net::SAML2 from 0.86 before 0.91. NVD status is Received, with no CPE. Net::SAML2 is a Perl distribution. The Python floors were not moved.
- Template-Toolkit before 3.107. The message names 43 CVEs. Template-Toolkit before 3.107 was already recorded on 18 December. `vigil doctor` does not read a Perl distribution.

None of these products is a page, a certificate, or a toolchain `vigil doctor` already reads.

Source: [oss-security, 29 December 2026](https://www.openwall.com/lists/oss-security/2026/12/29/)

## 28 December oss-security, messages added after the last scan

The 28 December index now has 23 messages. The 28 December scan recorded 5. No doctor check was added. No remote probe was added. Hosts named in the messages were not opened. Reproduction steps were not copied.

- Messages 6 through 18 name Apache Calcite Avatica CVE-2026-141098, Apache Perl CVE-2026-151086, CVE-2026-154396, CVE-2026-154397, and CVE-2026-154398, Apache HttpClient CVE-2026-135460 and CVE-2026-135461, Apache HttpComponents Core CVE-2026-137904, and Apache Karaf CVE-2026-135274, CVE-2026-139910, CVE-2026-146959, CVE-2026-146961, and CVE-2026-149701. Several of those identifiers were already in the 28 December leads note. Apache Perl is not the PHP runtime. Apache Karaf is not Next.js.
- Message 19. Exim 4.100.4. The forwarded announcement names no CVE id. It names GCVE-25-2026-12-93-1 and says the issue is resolved in Exim 4.100.4. The mitigation line on that message was not copied. Exim is not a toolchain `vigil doctor` already reads.
- Message 20. Apache ActiveMQ, 17 CVEs, including CVE-2026-149118. Affected lines on that message are before 5.19.13, and 6.0.0 before 6.4.1, for the KahaDB record quoted there. ActiveMQ is not a page, a certificate, or a toolchain `vigil doctor` already reads.
- Message 21. Apache Answer, 16 CVEs. The first record on that message says upgrade to 2.0.4. Apache Answer through 2.0.3 was already in the 28 December leads note.
- Message 22. Xen XSA-553, CVE-2026-161219. The message says Xen from 4.11 onwards is vulnerable, and that 4.10 and earlier are not. It names patches for xen-unstable through Xen 4.18.x and for Xen 4.17.x. It names no single released Xen version as a floor for every line. The NVD CVE API returned no record for CVE-2026-161219 on this run. Xen is not the Linux kernel check. No kernel floor was invented. The mitigation paragraph was not copied.
- Message 23. rsync 3.5.3 and 3.2.9. The message names CVE-2026-155834 and CVE-2026-155835. Affected lines on that message are 3.1.0 to 3.2.8 and 3.3.0 to 3.5.2. NVD status for both CVEs is Received, with no CPE. The NVD descriptions say 3.1.0 before 3.2.9 and 3.3.0 before 3.5.3. rsync is not a toolchain `vigil doctor` already reads.

None of these products is a page, a certificate, or a toolchain `vigil doctor` already reads.

Source: [oss-security, 28 December 2026](https://www.openwall.com/lists/oss-security/2026/12/28/)

The 27 December index still has 2 messages. The 26 December index still has 16. The 25 December index still has 10. The 24 December index still has 26. The 23 December index still has 11. The 22 December index still has 32. The 21 December index still has 1.

## Left unchanged

php.net's changelog last-modified is still Thu, 17 Dec 2026 14:40:02 GMT. The releases JSON still lists PHP 8.6.1, dated 17 Dec 2026. PHP 8.5.15 and 8.6.2 are absent. The PHP floors on main were not moved.

`https://nodejs.org/dist/index.json` last-modified is still Wed, 23 Dec 2026 15:31:15 GMT. v27.0.0-alpha.0.5.0 remains the 2026-12-23 release, with `security` false. v26.15.1 remains the 2026-12-17 release. The vulnerability index still lists the JSON.parse post. Node 27 is not compared. The Node floors on main were not moved.

go.dev still lists go1.27.5 and go1.26.12. go1.27.6 and go1.26.13 are absent. The Go floors on main were not moved. The 10 November floors stay 1.27.4 and 1.26.11.

nginx.org's security page last-modified is still Mon, 28 Dec 2026 11:52:54 GMT. `https://nginx.org/en/CHANGES` last-modified is still Mon, 28 Dec 2026 11:52:47 GMT. `https://nginx.org/en/CHANGES-1.30` last-modified is still Mon, 28 Dec 2026 11:52:48 GMT. Both changes files still open with nginx 1.31.11 and 1.30.9, dated 09 Dec 2026. 1.31.12 and 1.30.10 are absent. The nginx floors on main were not moved. The 14 October floors stay 1.31.7 and 1.30.6.

curl's `vuln.json` last-modified is Tue, 29 Dec 2026 10:05:09 GMT. The 28 December scan saw Sat, 26 Dec 2026 22:47:13 GMT. The newest `published` value is still 2026-12-09. No record has `modified` after 2026-12-26. The curl floors were not moved.

The OpenSSL vulnerabilities index last-modified is still Tue, 22 Dec 2026 14:45:30 GMT. The first rows are still CVE-2026-120664, CVE-2026-121481, and CVE-2026-95690. `https://openssl-library.org/source/` last-modified is still Tue, 01 Dec 2026 15:07:35 GMT. It still lists openssl-4.1.1, openssl-4.0.4, and openssl-3.5.10. openssl-4.1.2, openssl-4.0.5, and openssl-3.5.11 are absent. Those scheduled versions are not treated as shipped. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

The Python blog last-modified is Sun, 27 Dec 2026 14:59:38 GMT. The 28 December scan saw Sun, 27 Dec 2026 14:59:41 GMT. The newest dated post is still 27 December 2026, Modernising speed.python.org. That post is not a CPython release. The newest release post is still Python 3.16.0 alpha 3, 15 December 2026. python.org still lists 3.15.3, 3.14.11, 3.13.18, 3.12.16, and 3.11.18. The Python floors were not moved. `python --version` is not compared with 3.16.0.

The emSign ECC Root CA - G3 block was not changed. This run did not re-read the Chrome root-program post. The Chrome index HTML did not contain the string emSign. No G1 block was added.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
