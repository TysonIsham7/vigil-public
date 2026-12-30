# Threat scan, 30 December 2026

This note records what changed after the 29 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added. No scanner change was made. No advisory file was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `openssl-library.org`, `curl.se`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-12-30-leads.md`. This note does not repeat that identifier table.

The 16 December scan notes stay on open pull request 70. The 21 December scan notes stay on open pull request 79. The 22 December scan notes stay on open pull request 80. The 23 December scan notes stay on open pull request 81. The 24 December scan notes stay on open pull request 82. The 25 December scan notes stay on open pull request 83. The 27 December scan notes stay on open pull request 85. The 28 December scan notes stay on open pull request 86. The 29 December scan notes stay on open pull request 87. They are not on main. The 26 December notes are on main. December Node, PHP, nginx, Go, and curl checks are already on main. They were not copied again.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## CISA catalog

The Known Exploited Vulnerabilities catalog is `2026.12.29`, released `2026-12-29T17:48:43.0698Z`, count 1874. HTTP last-modified is Tue, 29 Dec 2026 17:48:43 GMT. The 29 December scan saw catalog `2026.12.28`, count 1870.

Four entries have `dateAdded` 2026-12-29. Each is due 2027-01-01. Forensic triage is Yes. Ransomware use is Unknown. Vigil cannot see those products from a page or a certificate. No doctor check was added. The catalog notes name hosts that were not opened.

- CVE-2020-15175. GLPI. Files or directories accessible to external parties. NVD status is Analyzed, with a CPE. The NVD description names GLPI before 9.5.2.
- CVE-2026-149358. CAREL boss Supervisors. Use of weak credentials. The NVD CVE API returned no record on this run.
- CVE-2026-161211. Validator Nu.Validator. Improper control of generation of code. NVD status is Analyzed, with a CPE. The NVD description names versions prior to 26.12.22.
- CVE-2026-52728. GLPI GenericObject plugin. Improper control of generation of code. NVD status is Analyzed, with a CPE. The NVD description names versions 2.12.0 through 2.14.14.

`dueDate` 2026-12-30 has arrived for CVE-2024-3157 (Google Chromium), CVE-2025-54249 (Adobe Experience Manager), CVE-2025-4123 (Grafana), and CVE-2024-25608 (Liferay Portal and DXP). Those four were already in the catalog. Vigil cannot see those products from a page or a certificate. No doctor check was added.

`https://www.cisa.gov/news-events/alerts` returned HTTP 404. `https://www.cisa.gov/news-events/cybersecurity-advisories` returned HTTP 200. The newest alert on that index is dated 29 December 2026 and is titled as four catalog additions. Hosts named on that index were not opened.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2026-12-30T08:00:01.1333568`. HTTP last-modified is Wed, 30 Dec 2026 13:00:06 GMT. The newest `lastModified` in the file is `2026-12-30T12:19:38.420`. 1432 records were modified after the 29 December cutoff `2026-12-29T12:19:34.153`.

No configuration in the file names a new PHP, CPython, Node.js, nginx, OpenSSL, curl, Go toolchain, WordPress core, or Brotli floor.

132 records modified after that cutoff use the Linux kernel resolved-commit template. Those records name no released kernel line that this scan used as a floor. No kernel floor was invented. `vigil doctor` already compares `uname` for CVE-2026-46300 and PwnEscape. No new kernel check was added. A site scan must not probe a remote kernel.

WordPress plugin records are not WordPress core. PHP-named application records are not the PHP runtime. Node.js package records are not the Node.js runtime. Python package records are not CPython. Nginx UI records are not nginx. The Go, Node, nginx, PHP, Python, and curl floors were not moved from this feed.

The window identifiers that already have NVD records are in the leads note.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Chrome

The Chrome releases HTML stayed on `chromereleases.googleblog.com`. HTTP 200. Last-modified is Tue, 29 Dec 2026 18:38:43 GMT. The 29 December scan saw Mon, 28 Dec 2026 19:30:09 GMT.

The newest post on the index is Tuesday, 29 December 2026, Beta Channel Update for ChromeOS / ChromeOS Flex. The index body names OS version 16905.31.0 and browser version 160.0.8195.88. That post names no CVE id. Vigil does not read the browser version. No doctor check was added. Hosts linked from the post were not opened. A later fetch of that post URL redirected off `chromereleases.googleblog.com` and was discarded.

The next post on the index is still Monday, 21 December 2026. No doctor check was added from the older posts on that index.

The Chrome index HTML on this run did not contain the string emSign.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## OpenSSL

The OpenSSL vulnerabilities index last-modified is Tue, 29 Dec 2026 17:31:15 GMT. The 29 December scan saw Tue, 22 Dec 2026 14:45:30 GMT. The first rows are CVE-2026-136763, CVE-2026-107495, CVE-2026-133887, and CVE-2026-72896, each published 29 December 2026, severity Low.

The advisory on `openssl-library.org` says the fixes are in the public repository and that releases containing those fixes are scheduled for 26 January 2027. Named upgrade targets on that advisory are 4.1.2, 4.0.5, 3.5.11, 3.0.25, 1.1.1zl, and 1.0.2zu, depending on the CVE. `https://openssl-library.org/source/` last-modified is still Tue, 01 Dec 2026 15:07:35 GMT. It still lists openssl-4.1.1, openssl-4.0.4, and openssl-3.5.10. openssl-4.1.2, openssl-4.0.5, and openssl-3.5.11 are absent. Those scheduled versions are not treated as shipped.

NVD status for the four CVEs is Received, with no CPE. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

Source: [OpenSSL vulnerabilities](https://openssl-library.org/news/vulnerabilities/), [OpenSSL advisory 29 December 2026](https://openssl-library.org/news/secadv/20261229.txt), [OpenSSL source](https://openssl-library.org/source/)

## 30 December oss-security

The 30 December index has 5 messages. No doctor check was added. No remote probe was added. Hosts named in the messages were not opened. Reproduction steps and mitigation commands were not copied.

- CVE-2026-114632. Audio::Scan before 1.15. Audio::Scan is a Perl distribution. The Python floors were not moved.
- CVE-2026-107891. A reply on the musl libc thread. The message says the original fix was incomplete and attaches a patch. It names no new released musl version. `vigil doctor` does not read musl.
- OVE-20261229-0001. musl libc from 1.1.4 through 1.2.6. The message names no CVE id. It names a patch. No musl floor was invented.
- Mojolicious for Perl. The message names 69 CVEs. Affected lines on that message end before 9.51, 9.55, or 9.56, depending on the CVE. Mojolicious is a Perl distribution, not CPython. The Python floors were not moved.
- A reply on the CVE-2026-157840 thread. It names no new released kernel line.

None of these products is a page, a certificate, or a toolchain `vigil doctor` already reads.

Source: [oss-security, 30 December 2026](https://www.openwall.com/lists/oss-security/2026/12/30/)

## 29 December oss-security, messages added after the last scan

The 29 December index now has 13 messages. The 29 December scan recorded 3. No doctor check was added. No remote probe was added. Hosts named in the messages were not opened. Reproduction steps, proof-of-concept blocks, and mitigation commands were not copied.

- Message 4. Multiple terminal emulators, Kitty Graphics protocol. The message names no CVE id and no fixed release.
- Message 5. CVE-2026-144985. Tie::RangeHash through 1.05. That identifier was already in the 29 December leads note.
- Message 6. rsyslog, 5 advisories. The message names GHSA-wff6-g33m-whhp, GHSA-qm87-cvvw-87vx, GHSA-x9jx-f564-pv6h, GHSA-6j75-chcv-fv6f, and GHSA-w4rw-gg9r-495f. Affected lines on that message end before 8.2612.30. rsyslog is not a toolchain `vigil doctor` already reads.
- Message 7. CVE-2026-161366. MIME::Lite from 3.039 before 3.040.
- Message 8. DateTime before 1.69. The message names CVE-2026-161367 and CVE-2026-161368.
- Message 9. CVE-2026-157840. The message names the Linux kernel. It says a fix is in v7.4, 7.3.11, and 6.18.71, and that a patch is not available for 6.12, 6.6, and 6.1 as of 29 December 2026. NVD status is Received, with no CPE. The NVD description uses the resolved-commit template and names no released kernel line. No kernel floor was invented from the mailing list. The mitigation commands on that message were not copied.
- Message 10. OpenSSL, 4 Low severity fixes. The four CVE ids are the OpenSSL rows above.
- Message 11 is a reply on the CVE-2026-157840 thread. It names no new released kernel line.
- Message 12 is a reply on the GNU C Library thread. It names CVE-2026-136270. `vigil doctor` does not read glibc.
- Message 13. IO::Socket::SSL before 2.100. The message names CVE-2026-161326, CVE-2026-161327, and CVE-2026-161328.

None of these products is a page, a certificate, or a toolchain `vigil doctor` already reads, except the kernel row, which still has no NVD released-line floor.

Source: [oss-security, 29 December 2026](https://www.openwall.com/lists/oss-security/2026/12/29/)

The 28 December index still has 23 messages. The 27 December index still has 2. The 26 December index still has 16. The 25 December index still has 10. The 24 December index still has 26. The 23 December index still has 11. The 22 December index still has 32. The 21 December index still has 1.

## Left unchanged

php.net's archive last-modified is still Thu, 17 Dec 2026 14:00:00 GMT. The changelog last-modified is still Thu, 17 Dec 2026 14:40:02 GMT. The releases JSON still lists PHP 8.6.1, dated 17 Dec 2026. PHP 8.5.15 and 8.6.2 are absent. The PHP floors on main were not moved.

`https://nodejs.org/dist/index.json` last-modified is Wed, 30 Dec 2026 13:57:42 GMT. The 29 December scan saw Wed, 23 Dec 2026 15:31:15 GMT. v27.0.0-alpha.0.6.0 is the 2026-12-29 release, with `security` false. v26.15.1 remains the 2026-12-17 release. v22.24.0 and v24.24.0 remain the 2026-12-07 releases. The vulnerability index still lists the 9 December post as the newest item. Node 27 is not compared. The Node floors on main were not moved.

go.dev still lists go1.27.5 and go1.26.12. go1.27.6 and go1.26.13 are absent. The Go floors on main were not moved. The 10 November floors stay 1.27.4 and 1.26.11.

nginx.org's security page last-modified is Tue, 29 Dec 2026 17:38:08 GMT. The 29 December scan saw Mon, 28 Dec 2026 11:52:54 GMT. `https://nginx.org/en/CHANGES` last-modified is Tue, 29 Dec 2026 17:38:08 GMT. `https://nginx.org/en/CHANGES-1.30` last-modified is Tue, 29 Dec 2026 17:38:03 GMT. Both changes files still open with nginx 1.31.11 and 1.30.9, dated 09 Dec 2026. 1.31.12 and 1.30.10 are absent. The first advisories on the security page are still the six from 9 December, not vulnerable in 1.31.11+ and 1.30.9+. The nginx floors on main were not moved. The 14 October floors stay 1.31.7 and 1.30.6.

curl's `vuln.json` last-modified is still Tue, 29 Dec 2026 10:05:09 GMT. The newest `published` value is still 2026-12-09. The curl floors were not moved.

The Python blog last-modified is still Sun, 27 Dec 2026 14:59:41 GMT. The newest dated post on the index is still 27 December 2026. That post is not a CPython release. The newest release post is still Python 3.16.0 alpha 3, 15 December 2026. python.org still lists 3.15.3, 3.14.11, 3.13.18, 3.12.16, and 3.11.18. The Python floors were not moved. `python --version` is not compared with 3.16.0.

The emSign ECC Root CA - G3 block was not changed. This run did not re-read the Chrome root-program post. The Chrome index HTML did not contain the string emSign. No G1 block was added.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
