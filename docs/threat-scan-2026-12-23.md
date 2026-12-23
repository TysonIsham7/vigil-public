# Threat scan, 23 December 2026

This note records what changed after the 22 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added. No scanner change was made. No advisory file was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `www.openssl-library.org`, `curl.se`, `blog.google`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-12-23-leads.md`. This note does not repeat that identifier table.

The 16 December scan notes stay on open pull request 70. The 21 December scan notes stay on open pull request 79. The 22 December scan notes stay on open pull request 80. They are not on main. December Node, PHP, nginx, Go, and curl checks are already on main. They were not copied again.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## CISA catalog

The Known Exploited Vulnerabilities catalog is `2026.12.22`, released `2026-12-22T17:44:22.387Z`, count 1863. HTTP last-modified is Tue, 22 Dec 2026 17:44:22 GMT. The 22 December scan still saw catalog `2026.12.18`, count 1861. Two entries have `dateAdded` 2026-12-22. Ransomware use is Unknown for each. Forensic triage is Yes for each. Both are due 2026-12-25. Catalog notes name hosts that were not opened. No doctor check was added. Vigil cannot see these products from a page or a certificate.

`https://www.cisa.gov/news-events/alerts` returned HTTP 403. `https://www.cisa.gov/news-events/cybersecurity-advisories` returned HTTP 403. This note does not describe those indexes.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

- CVE-2026-138442. ServiceNow AI Platform. Unsafe reflection. NVD status Analyzed, with a CPE. The NVD description says ServiceNow deployed an update to hosted instances and provided the update to partners and self-hosted customers. It names no dotted self-hosted floor on that sentence.
- CVE-2026-145459. Apple iOS and iPadOS. SQL injection in MobileBackup. NVD status Analyzed, with a CPE. The NVD description says the issue is fixed in iOS 27.3.1 and iPadOS 27.3.1. Vigil does not read the iOS version.

`dueDate` 2026-12-23 has arrived for CVE-2026-23871 (WhatsApp) and CVE-2026-144435 (F5 AI Guardrails). `dueDate` 2026-12-24 is CVE-2026-0342 (Palo Alto Networks PAN-OS). Those three were already recorded. Vigil cannot see those products from a page or a certificate. No doctor check was added.

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2026-12-23T08:00:01.6960702`. HTTP last-modified is Wed, 23 Dec 2026 13:00:07 GMT. The newest `lastModified` in the file is `2026-12-23T12:18:21.040`. 1976 records were modified after the 22 December cutoff `2026-12-22T12:19:25.600`.

No configuration in the file names a new PHP, CPython, Node.js, nginx, OpenSSL, curl, Go toolchain, Linux kernel, WordPress core, or Brotli floor.

553 records modified after that cutoff use the Linux kernel resolved-commit template. Status is Received. None has a CPE. Dotted numbers in those descriptions are test banners or specification versions, not released kernel lines. CVE-2026-143665, from the leads window, is one of those records and is listed in the leads note. No kernel floor was invented. No doctor check was added.

WordPress plugin records are not WordPress core. PHP-named application records are not the PHP runtime. CVE-2026-123823 names DRIMO CMS, not the PHP runtime. CVE-2026-154341 names wolfSSL, not nginx. CVE-2026-102738 names NPMplus, not nginx. CVE-2026-147405 and CVE-2026-147407 name Netty, not the OpenSSL library. The OpenSSL floors were not moved from those records. Curl records already in the 9 December curl advisory were modified again. The curl floors were not moved. The Go, Node, nginx, PHP, and Python floors were not moved from this feed.

The window identifiers that already have NVD records are in the leads note.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Chrome

The Chrome releases HTML stayed on `chromereleases.googleblog.com`. HTTP 200. Last-modified is Wed, 23 Dec 2026 07:45:18 GMT. No post on the index is dated 22 or 23 December. The newest post is still Monday, 21 December 2026, Dev Channel Update for ChromeOS / ChromeOS Flex, OS version 16921.7.0, browser version 161.0.8219.10. That post was already recorded. It names no CVE id. Vigil does not read the browser version. No doctor check was added. Hosts linked from the post were not opened.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## 23 December oss-security

The 23 December index has 5 messages. No doctor check was added. No remote probe was added. Hosts named in the messages were not opened. Reproduction steps were not copied.

- CryptX before 0.092_001: CVE-2026-151777 and CVE-2026-156512. The messages also name GHSA-6m3v-rfwh-943h and GHSA-9cj3-4h27-hvjx. Each message says upgrade to CryptX 0.093 or later. `vigil doctor` does not read a Perl distribution.
- CHI: CVE-2026-140322, CVE-2026-140323, CVE-2026-140324, and CVE-2026-140325 affect versions before 0.62. The messages say upgrade to CHI 0.62 or later. CVE-2026-140326 affects versions before 0.63. The message says upgrade to CHI 0.63 or later. Workarounds in those messages were not copied.
- Mail-Make before 0.24.0: CVE-2026-149784, CVE-2026-149785, CVE-2026-149786, CVE-2026-149787, CVE-2026-149788, CVE-2026-149789, and CVE-2026-149790. CVE-2026-149784 is from 0.23.0 before 0.24.0. Each message says upgrade to Mail-Make v0.24.0 or later.
- CVE-2026-156462. Apache APISIX Ingress Controller 2.1.0 through 2.2.0. The message says upgrade to 2.3.0. The workaround in that message was not copied.
- CVE-2026-156463. Apache APISIX Ingress Controller 2.0.0 through 2.2.0, when used with Apache APISIX 3.17.0 through 3.21.0. The message says upgrade to 2.3.0.

None of these products is a page, a certificate, or a toolchain `vigil doctor` already reads. APISIX is not nginx. The nginx floors were not moved.

Source: [oss-security, 23 December 2026](https://www.openwall.com/lists/oss-security/2026/12/23/)

## 22 December oss-security, messages added after the last scan

The 22 December index now has 32 messages. The 22 December scan recorded 17. No doctor check was added. No remote probe was added. Hosts named in the messages were not opened. Reproduction steps were not copied.

- Apache Syncope 4.2.0 and 4.1.5, released 18 December 2026. The message names 24 CVE ids: CVE-2026-126689, CVE-2026-127107, CVE-2026-135064, CVE-2026-135104, CVE-2026-135903, CVE-2026-136896, CVE-2026-137654, CVE-2026-137900, CVE-2026-138704, CVE-2026-139813, CVE-2026-141352, CVE-2026-143863, CVE-2026-143950, CVE-2026-146426, CVE-2026-146684, CVE-2026-149407, CVE-2026-152139, CVE-2026-152153, CVE-2026-152231, CVE-2026-152296, CVE-2026-152657, CVE-2026-152665, CVE-2026-154895, and CVE-2026-154960. It says the issues affect 3.0.0-M0 through 3.0.16, 4.0.0-M0 through 4.0.9, and 4.1.0-M0 through 4.1.4, and that users should upgrade to 4.1.5 or 4.2.0.
- intarweb. The message requests a CVE id and does not name one. It says the fix is intarweb 2.2.0 for CHICKEN 5 and intarweb 3.1.0 for CHICKEN 6.
- Spiffy. The message requests a CVE id and does not name one. It says the fix is Spiffy 6.6.
- Emacs CVE-2026-155801 and CVE-2026-155802. The message also names CVE-2026-149590, already recorded. It says the patches will be included in the upcoming Emacs 31.2 release. It names no shipped Emacs release. Do not invent an Emacs floor.
- OpenSSL. The message repeats CVE-2026-120664, CVE-2026-121481, and CVE-2026-95690, already recorded on 22 December. It says releases containing the fixes are scheduled for 26 January 2027.
- hashcat 8.0.0. The message names GHSA-26fr-2x73-c3wr and GHSA-5jmc-75x6-p4g2. It says hashcat 8.1.0 fixes both issues. It says no CVE id has been assigned. CVE-2026-68766 is named as the earlier restore-file issue.
- Apache CouchDB through 3.5.3: CVE-2026-121605, CVE-2026-141361, CVE-2026-147182, CVE-2026-147194, CVE-2026-147195, CVE-2026-147196, CVE-2026-147197, CVE-2026-147198, and CVE-2026-147205. Each message says upgrade to 3.5.4.

None of these products is a page, a certificate, or a toolchain `vigil doctor` already reads.

Source: [oss-security, 22 December 2026](https://www.openwall.com/lists/oss-security/2026/12/22/)

The 21 December index still has 1 message. The 20 December index still has 3. The 19 December index still has 3. The 18 December index still has 9.

## Left unchanged

php.net's releases JSON still lists PHP 8.6.1, dated 17 Dec 2026. The changelog last-modified is still Thu, 17 Dec 2026 14:40:02 GMT. The newest changelog versions are still 8.6.1 and 8.5.14. PHP 8.5.15 and 8.6.2 are absent. The PHP floors on main were not moved.

`https://nodejs.org/dist/index.json` last-modified is still Thu, 17 Dec 2026 17:25:30 GMT. v26.15.1 and v27.0.0-alpha.0.4.0 are still the 2026-12-17 releases. v22.24.0 and v24.24.0 are still the 2026-12-07 security releases. The vulnerability index still lists the 17 December JSON.parse post as the newest item. The Node floors on main were not moved.

go.dev still lists go1.27.5 and go1.26.12. go1.27.6 and go1.26.13 are absent. The Go floors on main were not moved. The 10 November floors stay 1.27.4 and 1.26.11.

nginx.org's security page last-modified is still Tue, 15 Dec 2026 13:14:10 GMT. `https://nginx.org/en/CHANGES` and `https://nginx.org/en/CHANGES-1.30` last-modified are still 15 December 2026. Both changes files still open with nginx 1.31.11 and 1.30.9, dated 09 Dec 2026. 1.31.12 and 1.30.10 are absent. The nginx floors on main were not moved. The 14 October floors stay 1.31.7 and 1.30.6.

curl's `vuln.json` last-modified is still Wed, 09 Dec 2026 07:45:06 GMT. The newest `published` value is still 2026-12-09. The curl floors were not moved.

The OpenSSL vulnerabilities index last-modified is still Tue, 22 Dec 2026 14:45:30 GMT. The first rows are still CVE-2026-120664, CVE-2026-121481, and CVE-2026-95690. `https://openssl-library.org/source/` last-modified is still Tue, 01 Dec 2026 15:07:35 GMT. It still lists openssl-4.1.1, openssl-4.0.4, and openssl-3.5.10. openssl-4.1.2, openssl-4.0.5, and openssl-3.5.11 are absent. Those scheduled versions are not treated as shipped. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

The Python blog last-modified is still Tue, 15 Dec 2026 18:17:53 GMT. The newest dated post on the index is still 15 December 2026. python.org still lists 3.15.3, 3.14.11, 3.13.18, 3.12.16, and 3.11.18. The Python floors were not moved. `python --version` is not compared with 3.16.0.

The emSign ECC Root CA - G3 block was not changed. The Chrome post still says that root removal is expected to be released for all devices Tuesday morning, October 27, 2026 PDT, and does not say that release has shipped. The same post still says certificates that validate to emSign Root CA - G1 and whose earliest signed certificate timestamp is after November 16, 2026 11:59:59 PM UTC will no longer be trusted by default in Chrome 153 and higher. Certificates with an earlier timestamp are unaffected. That is not a removal of the whole root. No G1 block was added. Vigil cannot see a signed certificate timestamp.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
