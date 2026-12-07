# Threat scan, 7 December 2026

This note records what changed after the 6 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added. No scanner change was made. No advisory file was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `www.openssl-library.org`, `curl.se`, `blog.google`, `go.dev`, or `www.openwall.com`. The Chrome releases host redirected off `chromereleases.googleblog.com` and that body was discarded.

The cve.now lead window is in `docs/threat-scan-2026-12-07-leads.md`. This note does not repeat that identifier table.

`TOOLCHAIN_NGINX_2026_11_23` stays on draft pull request 43. `TOOLCHAIN_NGINX_2026_11_18` and the CVE-2026-115560 comparison stay on draft pull request 38. `TOOLCHAIN_NODE_2026_11_11` stays on draft pull request 30. Those checks were not copied onto this branch.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## CISA catalog

The Known Exploited Vulnerabilities catalog is still `2026.12.04`, released 2026-12-04T18:49:17.5459Z, count 1814. HTTP last-modified is still Fri, 04 Dec 2026 18:49:17 GMT. No entry has `dateAdded` after 2026-12-04.

The due date for the three additions from 4 December is 2026-12-07. That date is today. Ransomware use is still Unknown for each. CVE-2026-139934 is Microsoft Azure API Management. CVE-2026-80325 and CVE-2026-80326 are Ping Identity PingIDM. Vigil cannot see those products from a page or a certificate. No doctor check was added. CVE-2026-61500 was already recorded. It is still absent from the NVD recent feed.

The cybersecurity advisories page returned HTTP 200. The newest listed item is still the 4 December alert for those three catalog additions. No listed item is dated 5, 6, or 7 December. Links on that page were not opened.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

## Go pre-announcement

`https://go.dev/doc/devel/release` still lists go1.27.4 and go1.26.11. go1.27.5 and go1.26.12 are absent. CVE-2026-97044, CVE-2026-97047, CVE-2026-97048, CVE-2026-97049, CVE-2026-97050, and CVE-2026-97053 are still absent from the NVD recent feed. The Go floors were not moved. The eMudhra floors were not moved.

Source: [Go release history](https://go.dev/doc/devel/release)

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2026-12-07T08:00:02.2672922`. HTTP last-modified is Mon, 07 Dec 2026 13:00:06 GMT. The newest `lastModified` in the file is `2026-12-07T12:18:30.120`.

No configuration modified after `2026-12-06T12:18:02.540` names the PHP runtime, CPython, the Node.js runtime, nginx, OpenSSL, curl, the Go toolchain, WordPress core, or Brotli. None of those records has a CPE. Records that name a WordPress plugin are not WordPress core. Whole-token matches in that set also name CodeIgniter, pyLoad, Lcapy, FiftyOne, a Bluetooth Mesh handler, and a BBRAM verifier. None of those is a runtime `vigil doctor` already reads. No doctor check was added.

Linux kernel descriptions modified after that cutoff are 366 records. Status is Received. None has a CPE. Each description uses the resolved-commit template. Twenty descriptions contain a dotted triple. Those numbers sit in test or reproduction sentences inside the commit text. They are not an unaffected release line. CVE-2026-143711 says packets consumed by XDP or delivered through `IFF_NAPI_FRAGS` are not affected. That sentence does not name a kernel release. No kernel floor was invented.

Twenty-four of the thirty-two unverified CVE identifiers from the 6 December leads note are now in this feed. All twenty-four are Deferred. None has a CPE. None of the descriptions names the PHP runtime, CPython, Node.js, nginx, OpenSSL, curl, the Go toolchain, WordPress core, or Brotli. Eight stay absent: CVE-2026-118066, CVE-2026-12394, CVE-2026-116006, CVE-2026-118539, CVE-2026-120201, CVE-2026-123270, CVE-2026-111057, and CVE-2023-1679. CVE-2026-125742 stays absent. Five identifiers that were already absent on 6 December stay absent: CVE-2026-135390, CVE-2026-14534, CVE-2026-42140, CVE-2025-15503, and CVE-2026-61500. CVE-2026-1340 stays absent. It was already recorded from the CISA catalog.

Sixteen identifiers from today's cve.now window are in this feed. None has a CPE. None names a version. None names the runtime list. The product table is in `docs/threat-scan-2026-12-07-leads.md`.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Chrome releases

The Chrome releases HTML request returned HTTP 302 to a host that is not on the allowlist. The body was discarded. The redirect was not followed. This run did not read a Chrome stable note. Vigil still does not read the browser version. No doctor check was added.

## 7 December oss-security

The 7 December index has no messages.

Source: [oss-security, 7 December 2026](https://www.openwall.com/lists/oss-security/2026/12/07/)

## 6 December oss-security, message added after the last scan

The 6 December index now has 2 messages. Message 1 was already recorded. Message 2 names CVE-2026-145738 and composer-patches. It names no dotted fixed release. That identifier was already recorded on 6 December. composer-patches is not a page, a certificate, or a toolchain `vigil doctor` already reads. No doctor check was added. No remote probe was added. Hosts named only in the message were not opened. The workaround in that message was not copied.

Source: [oss-security, 6 December 2026](https://www.openwall.com/lists/oss-security/2026/12/06/)

## Left unchanged

php.net's archive last-modified is still Thu, 26 Nov 2026 10:13:24 GMT. The newest security headings are still PHP 8.5.13, 8.4.28, 8.3.37, and 8.2.36. PHP 8.6.0 is still not a comparison target. PHP 8.5.14 is absent.

The Python blog last-modified is Tue, 01 Dec 2026 14:31:00 GMT. The 6 December scan recorded Tue, 01 Dec 2026 14:31:04 GMT. The newest post is still the 16 November Transifex note. python.org still lists 3.15.2, 3.14.10, 3.13.18, 3.12.16, and 3.11.18. There is no 3.14.11 on that page. The Python floors were not moved.

The Node December page last-updated line is still Dec 02, 2026. It still says the 26.x, 24.x, and 22.x lines will be released on or shortly after Wednesday, 9 December 2026. The highest severity named is HIGH. The page names no CVE id and no dotted fix version. The footer still links v26.14.0 as Latest LTS and v27.0.0-alpha.0.2.0 as Latest Alpha. Neither is that security release. `https://nodejs.org/dist/index.json` last-modified is still Mon, 30 Nov 2026 23:01:00 GMT. v26.14.0 and v24.23.0 still have `security` false. v22.23.5, v24.22.3, and v26.13.1 are still the security rows. The Node floors were not moved.

nginx.org's security page last-modified is still Thu, 03 Dec 2026 18:23:16 GMT. The newest fixes are still 1.31.10 and 1.30.8. 1.31.11 and 1.30.9 are absent. The nginx floors were not moved.

curl's security page last-modified is still Tue, 10 Nov 2026 09:05:07 GMT. The first row is still CVE-2026-107929. `https://curl.se/docs/vuln.json` last-modified is Thu, 03 Dec 2026 10:05:09 GMT. The newest `published` time in that file is still 2026-10-14. The curl floors were not moved.

The OpenSSL vulnerabilities index last-modified is still Tue, 01 Dec 2026 16:37:25 GMT. The first four rows are still CVE-2026-120665, CVE-2026-120666, CVE-2026-120667, and CVE-2026-123780. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

The emSign ECC Root CA - G3 block was not changed. The Chrome post still says that root removal is expected Tuesday morning, October 27, 2026 PDT, and does not say that release has shipped.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
