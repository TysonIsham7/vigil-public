# Threat scan, 2 January 2027

This note records what changed after the 1 January scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added. No scanner change was made. No advisory file was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `openssl-library.org`, `curl.se`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2027-01-02-leads.md`. This note does not repeat that identifier table.

The 16 December scan notes stay on open pull request 70. The 22 December scan notes stay on open pull request 80. The 23 December scan notes stay on open pull request 81. The 24 December scan notes stay on open pull request 82. The 28 December scan notes stay on open pull request 86. The 29 December scan notes stay on open pull request 87. The 30 December scan notes stay on open pull request 88. The 31 December scan notes stay on open pull request 89. The 1 January scan notes stay on open pull request 90. They are not on main. The 21, 25, 26, and 27 December notes are on main. December Node, PHP, nginx, Go, and curl checks are already on main. They were not copied again.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## CISA catalog

The Known Exploited Vulnerabilities catalog is still `2026.12.31`, released `2026-12-31T16:00:17.7836Z`, count 1883. HTTP last-modified is still Thu, 31 Dec 2026 16:00:17 GMT. No entry has `dateAdded` after 2026-12-31.

`dueDate` 2027-01-02 has arrived for CVE-2026-107105, CVE-2026-13403, and CVE-2026-107101 (Trellix HX Console), CVE-2026-149566 (VMware vCenter), and CVE-2026-94182 and CVE-2026-160619 (PaperCut). Those six were already recorded. Vigil cannot see those products from a page or a certificate. No doctor check was added. The catalog notes name hosts that were not opened.

`dueDate` 2027-01-03 is still ahead for CVE-2026-160777 (HaloPSA).

`https://www.cisa.gov/news-events/alerts` returned HTTP 403. `https://www.cisa.gov/news-events/cybersecurity-advisories` returned HTTP 403. This note does not describe those indexes.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2027-01-02T10:00:01.2486675`. HTTP last-modified is Sat, 02 Jan 2027 15:00:06 GMT. The newest `lastModified` in the file is `2027-01-02T14:19:45.633`. 288 records were modified after the 1 January cutoff `2027-01-01T12:19:17.843`.

No configuration in the file names a new PHP, Node.js, nginx, OpenSSL, curl, Go toolchain, Linux kernel, WordPress core, or Brotli floor. No record modified after that cutoff uses the Linux kernel resolved-commit template.

CVE-2026-159501 is in this feed. NVD status is Awaiting Analysis, with no CPE. The CNA affected data names CPython before 3.14.12, 3.15.0 before 3.15.4, and 3.16.0a1 before 3.16.0a4. The description says the client side of `asyncio.StreamWriter.start_tls()` is affected. python.org does not list 3.14.12, 3.15.4, or 3.16.0a4. Those download pages returned HTTP 404. The Python floors were not moved. No doctor check was added for a release that has not shipped.

WordPress plugin records are not WordPress core. PHP-named application records are not the PHP runtime. Node.js package records are not the Node.js runtime. Python package records are not CPython. The Go, Node, nginx, PHP, and curl floors were not moved from this feed.

The window identifiers that already have NVD records are in the leads note.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz), [NVD CVE-2026-159501](https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-159501)

## Chrome

The Chrome releases HTML stayed on `chromereleases.googleblog.com`. HTTP 200. Last-modified is Sat, 02 Jan 2027 07:51:07 GMT. The 1 January scan saw Fri, 01 Jan 2027 08:43:35 GMT. No post on the index is dated 31 December 2026, 1 January 2027, or 2 January 2027. The newest post is still Wednesday, 30 December 2026, Dev Channel Update for ChromeOS / ChromeOS Flex, OS version 16921.18.0, browser version 161.0.8219.21. That post was already recorded. It names no CVE id. Vigil does not read the browser version. No doctor check was added. Hosts linked from the post were not opened.

The Chrome index HTML on this run did not contain the string emSign.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## 2 January oss-security

The 2 January index has 2 messages. No doctor check was added. No remote probe was added. Hosts named in the messages were not opened. The reproduction steps in the shim message were not copied.

- Message 1 is a reply on the Northstar and LLM-review thread. It names no CVE id and no fixed release.
- Message 2 names shim 15.7 and later and a Secure Boot bypass. It names no CVE id and no fixed shim release. The message says the issue needs superuser access on a system that was not booted with shim. shim is not a page, a certificate, or a toolchain `vigil doctor` already reads. No shim floor was invented.

Source: [oss-security, 2 January 2027](https://www.openwall.com/lists/oss-security/2027/01/02/)

## 1 January oss-security, messages added after the last scan

The 1 January index now has 11 messages. The 1 January scan recorded 2. No doctor check was added. No remote probe was added. Hosts named in the messages were not opened. The Qt patch text was not copied.

- Message 3 forwards CPython CVE-2026-159501. The forwarded note names no affected release and no fixed release. It points at a CVE record and a GitHub pull request. Those hosts were not opened. The NVD record is in the section above.
- CVE-2026-86266. Apache Kyuubi 1.7.0 through 1.12.0. The message says upgrade to 1.12.1 or later. That identifier is absent from the NVD CVE API on this run.
- CVE-2026-102617. Apache Kyuubi 1.6.0 through 1.12.0. The message says upgrade to 1.12.1 or later. That identifier is absent from the NVD CVE API on this run.
- Messages 6, 7, 8, 9, and 11 are Northstar or LLM-review replies. They name no CVE id.
- Message 10 is a reply on the Qt IPv6 certificate thread. It names no CVE id and no fixed Qt release. The earlier note said there is no CVE number yet.

None of these products except CPython is a runtime `vigil doctor` already reads. Kyuubi is not a page or a certificate check. Apache Kyuubi is not nginx.

Source: [oss-security, 1 January 2027](https://www.openwall.com/lists/oss-security/2027/01/01/)

The 31 December index still has 17 messages. The 30 December index still has 18. The 29 December index still has 13. The 28 December index still has 23. The 27 December index still has 2. The 26 December index still has 16. The 25 December index still has 10. The 24 December index still has 26. The 23 December index still has 11. The 22 December index still has 32. The 21 December index still has 1.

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
