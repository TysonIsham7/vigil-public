# Threat scan, 8 December 2026

This note records what changed after the 7 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added. No scanner change was made. No advisory file was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `www.openssl-library.org`, `curl.se`, `blog.google`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-12-08-leads.md`. This note does not repeat that identifier table.

`TOOLCHAIN_NGINX_2026_11_23` stays on draft pull request 43. `TOOLCHAIN_NGINX_2026_11_18` and the CVE-2026-115560 comparison stay on draft pull request 38. `TOOLCHAIN_NODE_2026_11_11` stays on draft pull request 30. Those checks were not copied onto this branch.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## CISA catalog

The Known Exploited Vulnerabilities catalog is `2026.12.07`, released 2026-12-07T17:52:49.0146Z, count 1815. HTTP last-modified is Mon, 07 Dec 2026 17:52:49 GMT. That is one entry above `2026.12.04`. The new entry was added on 2026-12-07.

The cybersecurity advisories page returned HTTP 403, so this note does not describe that index.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

- CVE-2026-145693. Microsoft Exchange Server. Cross-site scripting in Outlook on the web. Due 2026-12-10. Forensic triage Yes. Ransomware use Unknown. NVD status Analyzed. The CPE names Microsoft Exchange Server. Vigil cannot see Exchange from a page or a certificate. No doctor check was added. The catalog notes name hosts that were not opened.
- CVE-2026-139934, CVE-2026-80325, and CVE-2026-80326 were already recorded. Their due date was 2026-12-07. That date has passed. Forensic triage is Yes. Ransomware use is Unknown. No doctor check was added. CVE-2026-61500 was already recorded. It is still absent from the NVD recent feed.

## Go pre-announcement

`https://go.dev/doc/devel/release` still lists go1.27.4 and go1.26.11. go1.27.5 and go1.26.12 are absent. CVE-2026-97044, CVE-2026-97047, CVE-2026-97048, CVE-2026-97049, CVE-2026-97050, and CVE-2026-97053 are still absent from the NVD recent feed. The Go floors were not moved. The eMudhra floors were not moved.

Source: [Go release history](https://go.dev/doc/devel/release)

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2026-12-08T08:00:01.8961502`. HTTP last-modified is Tue, 08 Dec 2026 13:00:06 GMT. The newest `lastModified` in the file is `2026-12-08T12:19:07.247`.

No configuration modified after `2026-12-07T12:18:30.120` names the PHP runtime, CPython, the Node.js runtime, nginx, OpenSSL, curl, the Go toolchain, WordPress core, or Brotli. Records that name a WordPress plugin are not WordPress core.

Fourteen records in that set describe undici, an HTTP client for Node.js: CVE-2026-129981, CVE-2026-132045, CVE-2026-133890, CVE-2026-135194, CVE-2026-137980, CVE-2026-137987, CVE-2026-138000, CVE-2026-139823, CVE-2026-139829, CVE-2026-139839, CVE-2026-139849, CVE-2026-141996, CVE-2026-141997, and CVE-2026-144348. Status is Awaiting Analysis. None has a CPE. The descriptions name undici version bounds. They do not name a Node.js runtime release. The Node December page still names no CVE id. The Node floors were not moved.

CVE-2026-145589 is Deferred, with no CPE. The description says Crawl4AI before 0.9.6 ships a Brotli build affected by CVE-2026-111497. That is not a new Brotli floor. `vigil doctor` already names CVE-2026-111497 for an old local Node.

CVE-2026-120665 and CVE-2026-120666 were modified in this feed. Status is still Awaiting Analysis, with no CPE. They were already recorded. The OpenSSL index was not changed. No doctor check was added.

Linux kernel descriptions modified after that cutoff are 75 records. Status is Received. None has a CPE. Each description uses the resolved-commit template. Seven descriptions contain a dotted triple. Those numbers sit in reproduction sentences, or, for CVE-2026-143532, the dotted token is an address. They are not an unaffected release line. No kernel floor was invented.

All 34 unverified CVE identifiers from the 7 December leads note are now in this feed. Twenty-one are Received. Eleven are Deferred. Two are Awaiting Analysis: CVE-2026-146594 and CVE-2026-146593. None has a CPE. None of the descriptions names the PHP runtime, CPython, the Node.js runtime, nginx, OpenSSL, curl, the Go toolchain, WordPress core, or Brotli. CVE-2026-146588 is node-fetch, not Node.js. CVE-2026-146660 is cogent3, not CPython. CVE-2026-146608 is DooTask, not PHP.

These identifiers stay absent: CVE-2026-118066, CVE-2026-12394, CVE-2026-116006, CVE-2026-118539, CVE-2026-120201, CVE-2026-123270, CVE-2026-111057, CVE-2023-1679, CVE-2026-125742, CVE-2026-135390, CVE-2026-14534, CVE-2026-42140, CVE-2025-15503, CVE-2026-61500, and CVE-2026-1340.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Chrome releases

The Chrome releases HTML stayed on `chromereleases.googleblog.com` this run. HTTP 200. Last-modified is Tue, 08 Dec 2026 11:28:33 GMT. The 7 December scan discarded a redirect off that host, so this page was not described then.

The Chrome Dev for Android update dated Tuesday, December 8, 2026 names 161.0.8207.0. It lists no CVE id. The desktop dev update dated Friday, December 4, 2026 is still 161.0.8198.0 and lists no CVE id.

The ChromeOS and ChromeOS Flex stable update dated Wednesday, December 2, 2026 names browser version 158.0.8127.123. It lists CVE-2026-141685, CVE-2026-141694, CVE-2026-141698, CVE-2026-141702, CVE-2026-141711, CVE-2026-141712, CVE-2026-141722, CVE-2026-141727, CVE-2026-141731, CVE-2026-141830, CVE-2026-141839, CVE-2026-141903, and CVE-2026-141907. Vigil does not read the browser version. No doctor check was added.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## 8 December oss-security

The 8 December index has 2 messages. No doctor check was added. No remote probe was added. Hosts named only in the messages were not opened.

- Message 1. A reply on CVE-2026-143532. It names no new fixed release. The mitigation quoted from the previous message was not copied. No IPv6 check was added.
- Message 2. `@shelf/aws-lambda-libreoffice` on npm, through 8.0.5. The message names no CVE id. It says no fixed version exists. This package is not a page, a certificate, or a toolchain `vigil doctor` already reads.

Source: [oss-security, 8 December 2026](https://www.openwall.com/lists/oss-security/2026/12/08/)

## 7 December oss-security, messages added after the last scan

The 7 December index was empty at the last scan. It now has 4 messages. No doctor check was added. No remote probe was added. Hosts named only in the messages were not opened. Attached patches were not copied.

- CVE-2026-143532. Linux TCP port hijack by an unprivileged user. The message says the flaw was introduced in v4.11 and is fixed in v7.4-rc4, released 2026-11-22. NVD status is Received, with no CPE. v7.4-rc4 is a release candidate. No stable unaffected line was named. No kernel floor was invented. A site scan must not probe a remote kernel.
- p7zip and 7-Zip. The subject names CVE-2026-138296 and CVE-2026-139947 through CVE-2026-139951. The message also names CVE-2026-48092 and CVE-2026-48104 as code present in p7zip 16.02 whose records name only 7-Zip. Each bug has its own 7-Zip bound. The latest bound named there is 24.05. p7zip 16.02 and p7zip-project through 17.06 are named as affected. p7zip is not a page, a certificate, or a toolchain `vigil doctor` already reads.
- zip4j. Seven issues in archive parsing and extraction. The message names no CVE id and no fixed release. It asks for CVE identifiers. No identifier was invented.
- Message 4 is a reply on the p7zip thread. It names no new fixed release.

Source: [oss-security, 7 December 2026](https://www.openwall.com/lists/oss-security/2026/12/07/)

The 6 December index still has 2 messages. The 5 December index still has 1 message. XZ Utils 5.8.5 was already recorded.

## Left unchanged

php.net's archive last-modified is still Thu, 26 Nov 2026 10:13:24 GMT. The newest security headings are still PHP 8.5.13, 8.4.28, 8.3.37, and 8.2.36. PHP 8.6.0 is still not a comparison target. PHP 8.5.14 is absent. The 8.x changelog last-modified is still Thu, 19 Nov 2026 14:20:02 GMT.

The Python blog last-modified is Tue, 08 Dec 2026 14:38:51 GMT. The 7 December scan recorded Tue, 01 Dec 2026 14:31:00 GMT. The newest post is still the 16 November Transifex note. python.org still lists 3.15.2, 3.14.10, 3.13.18, 3.12.16, and 3.11.18. There is no 3.14.11 on that page. The Python floors were not moved.

The Node December page last-updated line is still Dec 02, 2026. It still says the 26.x, 24.x, and 22.x lines will be released on or shortly after Wednesday, 9 December 2026. The highest severity named is HIGH. The page names no CVE id and no dotted fix version. `https://nodejs.org/dist/index.json` last-modified is still Mon, 30 Nov 2026 23:01:00 GMT. v26.14.0 and v24.23.0 still have `security` false. v22.23.5, v24.22.3, and v26.13.1 are still the security rows on those lines. The Node floors were not moved.

nginx.org's security page last-modified is still Thu, 03 Dec 2026 18:23:16 GMT. The newest fixes are still 1.31.10 and 1.30.8. 1.31.11 and 1.30.9 are absent. The nginx floors were not moved.

curl's security page last-modified is still Tue, 10 Nov 2026 09:05:07 GMT. The first row is still CVE-2026-107929. `https://curl.se/docs/vuln.json` last-modified is still Thu, 03 Dec 2026 10:05:09 GMT. The newest `published` time in that file is still 2026-10-14. The curl floors were not moved.

The OpenSSL vulnerabilities index last-modified is still Tue, 01 Dec 2026 16:37:25 GMT. The first four rows are still CVE-2026-120665, CVE-2026-120666, CVE-2026-120667, and CVE-2026-123780. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

The emSign ECC Root CA - G3 block was not changed. The Chrome post still says that root removal is expected Tuesday morning, October 27, 2026 PDT, and does not say that release has shipped. A 4 November 2026 update on the same post says certificates that validate to emSign Root CA - G1 and whose earliest signed certificate timestamp is after 16 November 2026 23:59:59 UTC will no longer be trusted by default in Chrome 153 and higher. Certificates with an earlier timestamp are unaffected. That is not a removal of the whole root. No G1 block was added. Vigil cannot see a signed certificate timestamp.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
