# Threat scan, 1 December 2026

This note records what changed after the 30 November scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `www.openssl-library.org`, `curl.se`, `blog.google`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-12-01-leads.md`. This note does not repeat that identifier table.

No scanner change on this day. No intel bump. `TOOLCHAIN_NGINX_2026_11_23` stays on draft pull request 43 and was not copied. `TOOLCHAIN_NGINX_2026_11_18` and the CVE-2026-115560 comparison stay on draft pull request 38 and were not copied. `TOOLCHAIN_NODE_2026_11_11` stays on draft pull request 30 and was not copied.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## CISA catalog

The Known Exploited Vulnerabilities catalog is `2026.11.30`, released 2026-11-30T19:44:39.2733Z, count 1810. HTTP last-modified is Mon, 30 Nov 2026 19:44:39 GMT. On the 30 November scan the catalog was `2026.11.27`, count 1808, last-modified Fri, 27 Nov 2026 18:03:12 GMT. Two entries were added on 2026-11-30. Ransomware use is Unknown for each. `https://www.cisa.gov/news-events/alerts` and `https://www.cisa.gov/news-events/cybersecurity-advisories` both returned HTTP 403, so this note does not describe those indexes. The catalog notes name hosts that were not opened.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

- CVE-2026-125160. TYPO3 CMS. Information disclosure. Due 2026-12-14. Forensic triage No. Vigil cannot see TYPO3 from a page or a certificate. No doctor check was added.
- CVE-2026-61500. Rejetto HTTP File Server (HFS). Due 2026-12-03. Forensic triage Yes. Vigil cannot see HFS from a page or a certificate. No doctor check was added.

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2026-12-01T08:00:00.7759878`. HTTP last-modified is Tue, 01 Dec 2026 13:00:06 GMT. The newest `lastModified` in the file is `2026-12-01T12:17:35.830`. The oldest `lastModified` in the file is `2026-11-23T12:18:16.510`.

No configuration modified after `2026-11-30T12:18:05.663` names a CPE for PHP, CPython, Node.js, nginx, OpenSSL, curl, the Go toolchain, the Linux kernel, WordPress, or Brotli.

1257 Linux kernel records were modified after that cutoff. 201 of those timestamps fall on 1 December. Status is Received. None has a CPE. Each description says the vulnerability has been resolved and names no released kernel version. No kernel floor was added. A site scan must not probe a remote kernel.

Fifty-seven descriptions modified after that cutoff contain the word WordPress. None has a CPE. None is WordPress core. No plugin list was added.

Twelve descriptions contain Node.js and name another package. None is the Node.js runtime. The Node floors were not moved.

CVE-2026-84785 is the OpenSSL advisory already recorded from the 24 November vendor page. NVD status is now Awaiting Analysis, last modified `2026-11-30T17:18:57.517`, with no CPE. The NVD description names no dotted version. The vendor page still names 4.1.0 before 4.1.1, 4.0.0 before 4.0.4, and 3.5.0 before 3.5.10. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

CVE-2026-139876 is Axios 1.7.6 before 1.21.0. Status is Received, with no CPE. The description names a prototype-pollution crash in the fetch adapter. `DEP_AXIOS_COMPROMISED` remains the exact pins 1.14.1 and 0.30.4. Axios was not compared with 1.21.0. No advisory file was added.

CVE-2026-136440 names Python Packaging Authority pip. Status is Awaiting Analysis, with no CPE. The description names no version and no fixed release. This is not the eMudhra pip advisory. No doctor check was added.

Records that use the words nginx, curl, or OpenSSL and are not those products:

- CVE-2026-136412. Received. OpenResty stream-lua-nginx-module before 0.0.20rc4. This is not nginx. The nginx floors were not moved.
- CVE-2026-137182. Deferred. Tinyauth 5.0.5 until 5.2.0. The description names an nginx header. This is not nginx.
- CVE-2026-133757. Awaiting Analysis. Symfony. The description names curl only as a word inside another client. The curl floors were not moved.
- CVE-2026-138029. Received. Wazuh-MCP-Server. The description names curl as a client. This is not the curl library.
- CVE-2026-137562. Received. web-token jwt-framework before 3.4.13, 4.0.0 before 4.0.9, 4.1.0 before 4.1.11, and 4.2.0 before 4.2.6. The description says OpenSSL zero-pads a short key. This is not the OpenSSL library.

Two descriptions contain the word PHP and are not the PHP runtime. Both are Deferred, with no CPE. They name PHP applications, not php.net releases. The PHP floors were not moved.

None of the 50 lead-window identifiers is in this feed.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Node index

`https://nodejs.org/dist/index.json` last-modified is now Mon, 30 Nov 2026 23:01:00 GMT. It was Thu, 26 Nov 2026 08:44:21 GMT on the 30 November scan. The first row is still v27.0.0-alpha.0.2.0, dated 2026-11-25, and `security` is false.

Two rows dated 2026-11-30 were added. v26.14.0 is LTS Lithium and `security` is false. v24.23.0 is LTS Krypton and `security` is false. v22.23.5, dated 2026-11-11, is still the newest 22.x row, and `security` is true. v26.13.1, v24.22.3, and v22.23.5 are still the security rows. The November security page still contains CVE-2026-106071 and does not contain CVE-2026-123873. It still does not contain 22.23.6, 24.22.4, or 26.13.2. The Node floors were not moved.

Source: [Node.js distribution index](https://nodejs.org/dist/index.json)

## nginx.org

`https://nginx.org/en/security_advisories.html` last-modified is now Tue, 01 Dec 2026 07:12:28 GMT. It was Wed, 25 Nov 2026 22:44:42 GMT. The top advisory is still CVE-2026-132779. Not vulnerable is still 1.31.10+ and 1.30.8+. Vulnerable is still 1.21.4-1.31.9. `https://nginx.org/en/CHANGES` last-modified is now Tue, 01 Dec 2026 07:12:22 GMT and still starts with nginx 1.31.10, dated 23 Nov 2026. 1.31.11 and 1.30.9 are absent. The page names a host in a banner. That host was not opened. The nginx floors were not moved.

Source: [nginx security advisories](https://nginx.org/en/security_advisories.html)

## Chrome releases

The Chrome releases page stayed on `chromereleases.googleblog.com`. HTTP 200. Last-modified is now Tue, 01 Dec 2026 00:01:01 GMT. It was Mon, 30 Nov 2026 08:20:50 GMT on the 30 November scan. No post on the index is dated 28, 29, or 30 November 2026, or 1 December 2026. The dates on the index are still Friday, November 27, 2026, Tuesday, November 24, 2026, and Monday, November 23, 2026. Vigil does not read the browser version. No doctor check was added.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## 1 December oss-security

The 1 December index has 5 messages. None of these products is a page, a certificate, or a toolchain `vigil doctor` already reads. No doctor check was added. No remote probe was added. Hosts named only in the messages were not opened. Patch instructions in those messages were not copied.

- CVE-2026-74249. Apache TinkerPop through 3.7.6, and 3.8.0 through 3.8.1. The message says upgrade to 3.7.7 or 3.8.2.
- CVE-2026-134135. Apache TinkerPop gremlin-server before 3.7.7, and 3.8.0 before 3.8.2. The message says upgrade to 3.7.7 or 3.8.2.
- CVE-2026-120351. Apache Airflow 2.4.0 before 3.0.0, and 3.0.0 before 3.4.0. The message says upgrade to 3.4.0 or later, and that Airflow 2 has reached end of life and will not receive a fix. It says only deployments that restrict users to a subset of Dags are affected.
- Net::PublicSuffixList. CVE-2026-129977, CVE-2026-129978, and CVE-2026-129979 affect versions before 0.99_01. CVE-2026-129980 affects versions before 0.99_03. The message says upgrade to Net-PublicSuffixList 1.001 or later.
- CVE-2026-140880. Apache Karaf before 4.4.13. The message says the fix for CVE-2026-91012 in 4.4.12 is not sufficient, and that 4.4.13 or 4.5.0 fixes this issue. The configuration sentence was not copied.

Source: [oss-security, 1 December 2026](https://www.openwall.com/lists/oss-security/2026/12/01/)

## 30 November oss-security, messages added after the last scan

The 30 November index had 18 messages on the 30 November scan. It now has 23. The first 18 were already recorded. No doctor check was added. No remote probe was added. Hosts named only in the messages were not opened.

- Message 19. A reply on the shadow `newgidmap` thread. It names no new CVE id.
- Message 20. Quantum Scan 0.7. The message names no CVE id. Quantum Scan is not a page, a certificate, or a toolchain `vigil doctor` already reads.
- CVE-2026-138277. Apache Commons BCEL before 6.14.1. The message says this is an incomplete fix for CVE-2026-105111, and that 6.14.1 fixes it.
- CVE-2026-90640. Apache OpenOffice through 4.1.16. The message says 4.1.17 fixes it. CVE-2026-90625 and CVE-2026-90638 were already recorded at that same release.
- CVE-2026-137097. Net::WoRMS before 1.901. The message says upgrade to Net-WoRMS 1.901 or later.

Source: [oss-security, 30 November 2026](https://www.openwall.com/lists/oss-security/2026/11/30/)

The 29 November index still has 7 messages. All seven were already recorded.

## Left unchanged

`https://www.php.net/archive/2026.php` last-modified is still Thu, 26 Nov 2026 10:13:24 GMT. The newest item is still the phpday 2027 call for papers. 8.5.14 is absent. The PHP floors were not moved. PHP 8.6.0 is still not a comparison target for older lines.

`https://go.dev/doc/devel/release` still lists go1.27.4 and go1.26.11, both released 2026-11-10. go1.27.5 and go1.26.12 are absent. The Go floors were not moved. The eMudhra floors were not moved.

The Python blog last-modified is now Tue, 01 Dec 2026 14:31:00 GMT. It was Sat, 28 Nov 2026 16:36:12 GMT. The newest post is still the 16 November 2026 Transifex note. It is not a security release. python.org still lists 3.15.2, 3.14.10, 3.13.18, 3.12.16, and 3.11.18. 3.14.11, 3.13.19, 3.12.17, and 3.11.19 are absent. The Python floors were not moved.

curl's security page last-modified is still Tue, 10 Nov 2026 09:05:07 GMT. The first row is still CVE-2026-107929. The curl floors were not moved.

The OpenSSL vulnerabilities index last-modified is still Tue, 24 Nov 2026 10:07:26 GMT. The first advisory is still CVE-2026-84785, published 24 November 2026. CVE-2026-121481 is still absent from that page. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

The emSign ECC Root CA - G3 block was not changed. The Google post still says that root removal is expected Tuesday morning, October 27, 2026 PDT, and does not say that release has shipped.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
