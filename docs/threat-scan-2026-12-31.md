# Threat scan, 31 December 2026

This note records what changed after the 30 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added. No scanner change was made. No advisory file was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `openssl-library.org`, `curl.se`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-12-31-leads.md`. This note does not repeat that identifier table.

The 16 December scan notes stay on open pull request 70. The 21 December scan notes stay on open pull request 79. The 22 December scan notes stay on open pull request 80. The 23 December scan notes stay on open pull request 81. The 24 December scan notes stay on open pull request 82. The 25 December scan notes stay on open pull request 83. The 27 December scan notes stay on open pull request 85. The 28 December scan notes stay on open pull request 86. The 29 December scan notes stay on open pull request 87. The 30 December scan notes stay on open pull request 88. They are not on main. The 26 December notes are on main. December Node, PHP, nginx, Go, and curl checks are already on main. They were not copied again.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## CISA catalog

The Known Exploited Vulnerabilities catalog is `2026.12.31`, released `2026-12-31T14:44:20.9052Z`, count 1882. HTTP last-modified is Thu, 31 Dec 2026 14:44:21 GMT. The 30 December scan saw catalog `2026.12.29`, count 1874.

Eight entries have `dateAdded` 2026-12-30. Ransomware use is Unknown for each. Vigil cannot see those products from a page or a certificate. No doctor check was added. The catalog notes name hosts that were not opened.

- CVE-2026-107105. Trellix HX Console. Authentication bypass using an alternate path or channel. Due 2027-01-02. Forensic triage No. NVD status is Analyzed, with a CPE. The CPE match is Trellix Endpoint Security HX Server through 10.0.5.
- CVE-2026-149566. Broadcom VMware vCenter. OS command injection. Due 2027-01-02. Forensic triage Yes. NVD status is Analyzed, with a CPE. The CPE matches include vCenter Server 8.0, 9.0 before 9.0.2.0400, and 9.1 before 9.1.2.0100.
- CVE-2026-13403. Trellix HX Console. Server-side request forgery. Due 2027-01-02. Forensic triage Yes. NVD status is Analyzed, with a CPE. The CPE match is Trellix Endpoint Security HX Server through 10.0.5.
- CVE-2026-107101. Trellix HX Console. Authentication bypass by spoofing. Due 2027-01-02. Forensic triage No. NVD status is Analyzed, with a CPE. The CPE match is Trellix Endpoint Security HX Server through 10.0.5.
- CVE-2026-94182. PaperCut NG/MF. Weak authentication. Due 2027-01-02. Forensic triage Yes. NVD status is Analyzed, with a CPE. The CPE matches are PaperCut MF and PaperCut NG before 25.0.14, and 26.0.2 before 26.0.7.
- CVE-2026-160616. PaperCut NG/MF. Insufficient granularity of access control. Due 2027-01-13. Forensic triage No. NVD status is Analyzed, with a CPE. The CPE matches are PaperCut MF and PaperCut NG before 25.0.15, and 26.0.2 before 26.0.8.
- CVE-2026-160618. PaperCut MF. External control of file name or path. Due 2027-01-13. Forensic triage No. NVD status is Analyzed, with a CPE. The CPE matches are PaperCut MF and PaperCut NG before 25.0.15, and 26.0.2 before 26.0.8.
- CVE-2026-160619. PaperCut MF. Deserialization of untrusted data. Due 2027-01-02. Forensic triage Yes. NVD status is Analyzed, with a CPE. The CPE matches are PaperCut MF and PaperCut NG before 25.0.15, and 26.0.2 before 26.0.8.

`dueDate` 2026-12-31 has arrived for CVE-2026-152654 (SonicWall SMA1000), CVE-2026-139968 (Six Apart Movable Type), and CVE-2026-155261 (Rocket Terminal Emulator). Those three were already recorded. Vigil cannot see those products from a page or a certificate. No doctor check was added.

`dueDate` 2027-01-01 is still ahead for CVE-2020-15175, CVE-2026-149358, CVE-2026-161211, and CVE-2026-52728, and for the two Acronis Backup entries added on 18 December.

`https://www.cisa.gov/news-events/alerts` returned HTTP 403. `https://www.cisa.gov/news-events/cybersecurity-advisories` returned HTTP 403. This note does not describe those indexes.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2026-12-31T08:00:02.1878286`. HTTP last-modified is Thu, 31 Dec 2026 13:00:06 GMT. The newest `lastModified` in the file is `2026-12-31T12:19:55.527`. 918 records were modified after the 30 December cutoff `2026-12-30T12:19:38.420`.

No configuration in the file names a new PHP, CPython, Node.js, nginx, OpenSSL, curl, Go toolchain, WordPress core, or Brotli floor.

79 records modified after that cutoff use the Linux kernel resolved-commit template. Those records name no released kernel line that this scan used as a floor. No kernel floor was invented. `vigil doctor` already compares `uname` for CVE-2026-46300 and PwnEscape. No new kernel check was added. A site scan must not probe a remote kernel.

WordPress plugin records are not WordPress core. PHP-named application records are not the PHP runtime. Node.js package records are not the Node.js runtime. Python package records are not CPython. node-forge, node-tar, and ws are not the Node.js runtime. Nginx UI and MikoPBX records that mention nginx are not nginx. OpenSSL library records already recorded on 30 December are not a new shipped release. The Go, Node, nginx, PHP, Python, and curl floors were not moved from this feed.

The window identifiers that already have NVD records are in the leads note.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Chrome

The Chrome releases HTML stayed on `chromereleases.googleblog.com`. HTTP 200. Last-modified is Wed, 30 Dec 2026 21:27:08 GMT. The 30 December scan saw Tue, 29 Dec 2026 18:38:43 GMT.

The newest post on the index is Wednesday, 30 December 2026, Dev Channel Update for ChromeOS / ChromeOS Flex. The index body names OS version 16921.18.0 and browser version 161.0.8219.21. That post names no CVE id. Vigil does not read the browser version. No doctor check was added. Hosts linked from the post were not opened.

The next post on the index is still Tuesday, 29 December 2026. No doctor check was added from the older posts on that index.

The Chrome index HTML on this run did not contain the string emSign.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## 31 December oss-security

The 31 December index has 5 messages. No doctor check was added. No remote probe was added. Hosts named in the messages were not opened. Patch text and reproduction steps were not copied.

- Messages 1 and 4 are replies on the GNU C Library thread. They name CVE-2026-136270. That identifier was already recorded. The replies name no new released glibc version. `vigil doctor` does not read glibc.
- Messages 2 and 5 are replies on the CVE-2026-99288 and CVE-2026-157840 kernel threads. They name no new released kernel line. The attached patch text was not copied. No kernel floor was invented.
- Message 3. lz4 1.12.0. The message says security fixes are in that release and that CVE ids for versions through 1.11.1 will be published later. It names no CVE id. No lz4 floor was invented.

None of these products is a page, a certificate, or a toolchain `vigil doctor` already reads.

Source: [oss-security, 31 December 2026](https://www.openwall.com/lists/oss-security/2026/12/31/)

## 30 December oss-security, messages added after the last scan

The 30 December index now has 18 messages. The 30 December scan recorded 5. No doctor check was added. No remote probe was added. Hosts named in the messages were not opened. Workaround rules and reproduction steps were not copied.

- Messages 6 through 10, 17, and 18 are replies on the GNU C Library thread. They name CVE-2026-136270. That identifier was already recorded. They name no new released glibc version.
- CVE-2026-160795. SOPE before 5.12.15, the application server framework used by SOGo. NVD status is Received, with no CPE. The mailing-list message says the issue was used in attacks and names no SOGo release that contains the fix. The request-filter workaround on that message was not copied. SOGo is not a page, a certificate, or a toolchain `vigil doctor` already reads.
- CVE-2026-141983. CordysCRM through 1.9.7. That identifier was already recorded. The message names no fixed release.
- Modoboa before 2.12.0. The message names CVE-2026-56780 and says 2.12.0 is the fixed version. CVE-2026-56780 is the earlier Modoboa issue, NVD Deferred, before 2.9.0.
- Nightingale through 9.3.0. The message names CVE-2026-58167 and says one dashboard route remains unauthenticated on main. No Nightingale floor was invented past the named 9.3.0 line.
- rustypaste through 0.18.1. The message names CVE-2026-90774 and says 0.18.2 is the fixed version.
- CVE-2026-126372. Vvveb through 1.0.8.6. The message says 1.0.9.0 is the fixed version. It also names CVE-2026-41934 and GHSA-7h6v-ww3f-24pp.

None of these products is a page, a certificate, or a toolchain `vigil doctor` already reads.

Source: [oss-security, 30 December 2026](https://www.openwall.com/lists/oss-security/2026/12/30/)

The 29 December index still has 13 messages. The 28 December index still has 23. The 27 December index still has 2. The 26 December index still has 16. The 25 December index still has 10. The 24 December index still has 26. The 23 December index still has 11. The 22 December index still has 32. The 21 December index still has 1.

## Left unchanged

php.net's changelog last-modified is still Thu, 17 Dec 2026 14:40:02 GMT. The releases JSON still lists PHP 8.2.37, 8.3.38, 8.4.29, 8.5.14, and 8.6.1, dated 17 Dec 2026. PHP 8.5.15 and 8.6.2 are absent. The PHP floors on main were not moved.

`https://nodejs.org/dist/index.json` last-modified is still Wed, 30 Dec 2026 13:57:42 GMT. v27.0.0-alpha.0.6.0 remains the 2026-12-29 release, with `security` false. v26.15.1 remains the 2026-12-17 release. v22.24.0 and v24.24.0 remain the 2026-12-07 releases. The vulnerability index still lists the 9 December post as the newest item. Node 27 is not compared. The Node floors on main were not moved.

go.dev still lists go1.27.5 and go1.26.12. go1.27.6 and go1.26.13 are absent. The Go floors on main were not moved. The 10 November floors stay 1.27.4 and 1.26.11.

nginx.org's security page last-modified is still Tue, 29 Dec 2026 17:38:08 GMT. `https://nginx.org/en/CHANGES` last-modified is still Tue, 29 Dec 2026 17:38:08 GMT. `https://nginx.org/en/CHANGES-1.30` last-modified is still Tue, 29 Dec 2026 17:38:03 GMT. Both changes files still open with nginx 1.31.11 and 1.30.9, dated 09 Dec 2026. 1.31.12 and 1.30.10 are absent. The nginx floors on main were not moved. The 14 October floors stay 1.31.7 and 1.30.6.

curl's `vuln.json` last-modified is still Tue, 29 Dec 2026 10:05:09 GMT. The newest `published` value is still 2026-12-09. The curl floors were not moved.

The OpenSSL vulnerabilities index last-modified is still Tue, 29 Dec 2026 17:31:15 GMT. The first rows are still CVE-2026-136763, CVE-2026-107495, CVE-2026-133887, and CVE-2026-72896. `https://openssl-library.org/source/` last-modified is still Tue, 01 Dec 2026 15:07:35 GMT. It still lists openssl-4.1.1, openssl-4.0.4, and openssl-3.5.10. openssl-4.1.2, openssl-4.0.5, and openssl-3.5.11 are absent. Those scheduled versions are not treated as shipped. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

The Python blog last-modified is still Sun, 27 Dec 2026 14:59:41 GMT. The newest dated post on the index is still 27 December 2026. That post is not a CPython release. The newest release post is still Python 3.16.0 alpha 3, 15 December 2026. python.org still lists 3.15.3, 3.14.11, 3.13.18, 3.12.16, and 3.11.18. The Python floors were not moved. `python --version` is not compared with 3.16.0.

The emSign ECC Root CA - G3 block was not changed. This run did not re-read the Chrome root-program post. The Chrome index HTML did not contain the string emSign. No G1 block was added.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
