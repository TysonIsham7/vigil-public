# Threat scan, 6 December 2026

This note records what changed after the 5 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added. No scanner change was made. No advisory file was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `www.openssl-library.org`, `curl.se`, `blog.google`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-12-06-leads.md`. This note does not repeat that identifier table.

`TOOLCHAIN_NGINX_2026_11_23` stays on draft pull request 43. `TOOLCHAIN_NGINX_2026_11_18` and the CVE-2026-115560 comparison stay on draft pull request 38. `TOOLCHAIN_NODE_2026_11_11` stays on draft pull request 30. Those checks were not copied onto this branch.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## CISA catalog

The Known Exploited Vulnerabilities catalog is still `2026.12.04`, released 2026-12-04T18:49:17.5459Z, count 1814. HTTP last-modified is still Fri, 04 Dec 2026 18:49:17 GMT. No entry has `dateAdded` after 2026-12-04. The three additions from 4 December are unchanged. The cybersecurity advisories page returned HTTP 403, so this note does not describe that index.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

CVE-2026-61500 was already recorded. Its due date, 2026-12-03, has passed. It is still absent from the NVD recent feed.

## Go pre-announcement

`https://go.dev/doc/devel/release` still lists go1.27.4 and go1.26.11. go1.27.5 and go1.26.12 are absent. CVE-2026-97044, CVE-2026-97047, CVE-2026-97048, CVE-2026-97049, CVE-2026-97050, and CVE-2026-97053 are still absent from the NVD recent feed. The Go floors were not moved. The eMudhra floors were not moved.

Source: [Go release history](https://go.dev/doc/devel/release)

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2026-12-06T08:00:00.7735217`. HTTP last-modified is Sun, 06 Dec 2026 13:00:06 GMT. The newest `lastModified` in the file is `2026-12-06T12:18:02.540`.

No configuration modified after `2026-12-05T11:17:43.453` names the PHP runtime, CPython, the Node.js runtime, nginx, OpenSSL, curl, the Go toolchain, WordPress core, or Brotli. Records that name a WordPress plugin are not WordPress core.

The one Analyzed record with a CPE in that set is CVE-2026-108183. The CPE is `ibm:i`. Vigil cannot see IBM i from a page or a certificate. No doctor check was added.

CVE-2026-145589 is Deferred, with no CPE. The description says Crawl4AI before 0.9.6 ships a brotli dependency affected by CVE-2026-111497. That is not a new Brotli floor. The Node check already names CVE-2026-111497. No doctor check was added.

Linux kernel descriptions modified after that cutoff are 420 records. Status is Received. None has a CPE. Each description uses the resolved-commit template. Sixteen descriptions contain a dotted triple. Those numbers sit in test or reproduction sentences inside the commit text. They are not an unaffected release line. No kernel floor was invented.

All 50 unverified CVE identifiers from the 5 December leads note are now in this feed. Thirty-nine are Deferred. Nine are Received. Two are Awaiting Analysis. None has a CPE. CVE-2026-145575 names HAXcms Node.js 25.0.0 before 26.11.0. That is not the Node.js runtime. CVE-2026-145576 and CVE-2026-145577 name SQLite. None of the fifty descriptions names the PHP runtime, CPython, nginx, OpenSSL, curl, the Go toolchain, WordPress core, or Brotli. CVE-2026-125742 stays absent. Five identifiers that were already absent on 5 December stay absent: CVE-2026-135390, CVE-2026-14534, CVE-2026-42140, CVE-2025-15503, and CVE-2026-61500.

Seventeen identifiers from today's cve.now window are in this feed. None has a CPE. None names the runtime list. The product table is in `docs/threat-scan-2026-12-06-leads.md`.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Chrome releases

The Chrome releases HTML stayed on `chromereleases.googleblog.com`. HTTP 200. Last-modified is Sat, 05 Dec 2026 21:44:46 GMT. The 5 December note recorded Fri, 04 Dec 2026 21:14:45 GMT. The desktop dev post from that note is still present. The index also has a Chrome Dev for Android post dated Friday, 4 December 2026. It is Chrome Dev 161 (161.0.8198.0). That post lists no CVE id. The 5 December note did not name it. Vigil does not read the browser version. No doctor check was added. Hosts named in the posts were not opened.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## 6 December oss-security

The 6 December index has 1 message. Text::Minify::XS is not a page, a certificate, or a toolchain `vigil doctor` already reads. No doctor check was added. No remote probe was added. Hosts named only in the message were not opened. Patch text and workaround settings were not copied.

Text::Minify::XS before 0.7.10. CVE-2026-136756 affects 0.3.0 before 0.7.10. CVE-2026-145760 affects versions before 0.7.10. The message says 0.7.10 fixes them. It also names CVE-2026-7040 as a fix that shipped in 0.7.8. Both new identifiers are in the NVD recent feed, status Received, with no CPE. The NVD descriptions name the same bounds and do not add a CPE.

Source: [oss-security, 6 December 2026](https://www.openwall.com/lists/oss-security/2026/12/06/)

The 5 December index still has 1 message. The 4 December index still has 12. The 3 December index still has 22. The 2 December index still has 13. The 1 December index still has 26. The 30 November index still has 23.

## Left unchanged

php.net's archive last-modified is still Thu, 26 Nov 2026 10:13:24 GMT. The newest security headings are still PHP 8.5.13, 8.4.28, 8.3.37, and 8.2.36. PHP 8.6.0 is still not a comparison target.

The Python blog last-modified is now Tue, 01 Dec 2026 14:31:04 GMT. It was Tue, 01 Dec 2026 14:31:00 GMT on the 5 December scan. The newest post is still the 16 November Transifex note. python.org still lists 3.15.2, 3.14.10, 3.13.18, 3.12.16, and 3.11.18. There is no 3.14.11 on that page. The Python floors were not moved.

The Node December page last-updated line is still Dec 02, 2026. It still says the 26.x, 24.x, and 22.x lines will be released on or shortly after Wednesday, 9 December 2026. The highest severity named is HIGH. The page names no CVE id and no dotted fix version. The footer still links v26.14.0 as Latest LTS. `https://nodejs.org/dist/index.json` last-modified is still Mon, 30 Nov 2026 23:01:00 GMT. v26.14.0 and v24.23.0 still have `security` false. v22.23.5, v24.22.3, and v26.13.1 are still the security rows. The Node floors were not moved.

nginx.org's security page last-modified is still Thu, 03 Dec 2026 18:23:16 GMT. The newest fixes are still 1.31.10 and 1.30.8. 1.31.11 and 1.30.9 are absent. The nginx floors were not moved.

curl's security page last-modified is still Tue, 10 Nov 2026 09:05:07 GMT. The first row is still CVE-2026-107929. The curl floors were not moved.

The OpenSSL vulnerabilities index last-modified is still Tue, 01 Dec 2026 16:37:25 GMT. The first four rows are still CVE-2026-120665, CVE-2026-120666, CVE-2026-120667, and CVE-2026-123780. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

The emSign ECC Root CA - G3 block was not changed. The Chrome post still says that root removal is expected Tuesday morning, October 27, 2026 PDT, and does not say that release has shipped.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
