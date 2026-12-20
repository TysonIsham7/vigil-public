# Threat scan, 5 December 2026

This note records what changed after the 4 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added. No scanner change was made. No advisory file was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `www.openssl-library.org`, `curl.se`, `blog.google`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-12-05-leads.md`. This note does not repeat that identifier table.

`TOOLCHAIN_NGINX_2026_11_23` stays on draft pull request 43. `TOOLCHAIN_NGINX_2026_11_18` and the CVE-2026-115560 comparison stay on draft pull request 38. `TOOLCHAIN_NODE_2026_11_11` stays on draft pull request 30. Those checks were not copied onto this branch.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## CISA catalog

The Known Exploited Vulnerabilities catalog is `2026.12.04`, released 2026-12-04T18:49:17.5459Z, count 1814. HTTP last-modified is Fri, 04 Dec 2026 18:49:17 GMT. That is three entries above `2026.12.03`. All three were added on 2026-12-04. Ransomware use is Unknown. Forensic triage is Yes. The cybersecurity advisories page returned HTTP 403, so this note does not describe that index.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

CVE-2026-139934. Microsoft Azure API Management. Due 2026-12-07. NVD status is Analyzed. The description says incorrect authorization lets an unauthorized attacker elevate privileges over a network. The CPE is `microsoft:azure_api_management` with version `-`. That row is not a version floor. Vigil cannot see Azure API Management from a page or a certificate. No doctor check was added. The catalog notes name hosts that were not opened.

CVE-2026-80325. Ping Identity PingIDM. Due 2026-12-07. NVD status is Analyzed. The CPE ranges are 7.3.0 through 7.3.3, 7.4.0 through 7.4.3, 7.5.0 through 7.5.3, 8.0 through 8.0.2, and 8.1 through 8.1.1. The description says new installations of 8.1.2, 8.0.3, and 7.5.4 are unaffected by default, and that upgrading to one of those versions requires a configuration update. Vigil cannot see PingIDM from a page or a certificate. No doctor check was added. The catalog notes name hosts that were not opened.

CVE-2026-80326. Ping Identity PingIDM. Due 2026-12-07. NVD status is Analyzed. The CPE ranges are 7.0.0 through 7.0.4, 7.1.0 through 7.1.6, 7.2.0 through 7.2.2, 7.3.0 through 7.3.3, 7.4.0 through 7.4.3, 7.5.0 through 7.5.3, 8.0 through 8.0.2, and 8.1 through 8.1.1. The description does not print a separate fixed release. Vigil cannot see PingIDM from a page or a certificate. No doctor check was added. The catalog notes name hosts that were not opened.

CVE-2026-61500 was already recorded. Its due date, 2026-12-03, has passed. It is still absent from the NVD recent feed.

## Go pre-announcement

`https://go.dev/doc/devel/release` still lists go1.27.4 and go1.26.11. go1.27.5 and go1.26.12 are absent. CVE-2026-97044, CVE-2026-97047, CVE-2026-97048, CVE-2026-97049, CVE-2026-97050, and CVE-2026-97053 are still absent from the NVD recent feed. The Go floors were not moved. The eMudhra floors were not moved.

Source: [Go release history](https://go.dev/doc/devel/release)

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2026-12-05T08:00:01.8697358`. HTTP last-modified is Sat, 05 Dec 2026 13:00:05 GMT. The newest `lastModified` in the file is `2026-12-05T11:17:43.453`.

No configuration modified after `2026-12-04T12:18:35.670` names the PHP runtime, CPython, the Node.js runtime, nginx, OpenSSL, curl, the Go toolchain, WordPress core, or Brotli. Records that name a WordPress plugin, Nginx Proxy Manager, Nginx UI, undici, or another library are not those products. CVE-2026-142230 names brotli as a compressed response encoding in Pydantic httpx2. That is not the Brotli library.

Linux kernel descriptions modified after that cutoff are 64 records. Status is Received. None has a CPE. None names a released kernel version. No kernel floor was invented.

Twenty-eight of the 29 unverified CVE identifiers from the 4 December leads note are now in this feed. Nineteen are Deferred. Five are Awaiting Analysis. Three are Received. CVE-2026-135653 is Rejected. The reject reason says it is a duplicate of CVE-2026-124995. CVE-2026-124995 is absent from this feed. None of the twenty-eight has a CPE. None of those descriptions names the PHP runtime, CPython, Node.js, nginx, OpenSSL, curl, the Go toolchain, WordPress, or Brotli. CVE-2026-125742 stays absent. Five identifiers that were already absent on 4 December stay absent: CVE-2026-135390, CVE-2026-14534, CVE-2026-42140, CVE-2025-15503, and CVE-2026-61500.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Chrome releases

The Chrome releases HTML stayed on `chromereleases.googleblog.com`. HTTP 200. Last-modified is Fri, 04 Dec 2026 21:14:45 GMT. The new post since the 4 December scan is the desktop dev update. Vigil does not read the browser version. No doctor check was added. Hosts named in the post were not opened.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

Friday, 4 December 2026. Chrome Dev for Desktop, 161.0.8198.0 for Windows, Mac, and Linux. The post lists no CVE id.

## 5 December oss-security

The 5 December index has 1 message. XZ Utils is not a page, a certificate, or a toolchain `vigil doctor` already reads. No doctor check was added. No remote probe was added. Hosts named only in the message were not opened. Patch text was not copied.

XZ Utils 5.8.5. The message names GHSA-vhhh-g38j-pr8q, GHSA-6237-3fq8-r2hg, and GHSA-jvh7-x64f-69mg. It says 5.8.4 and older are affected and that 5.8.5 fixes them. It names no CVE id. No CVE id was invented.

Source: [oss-security, 5 December 2026](https://www.openwall.com/lists/oss-security/2026/12/05/)

## 4 December oss-security, messages added after the last scan

The 4 December index had 3 messages on the 4 December scan. It now has 12. The first 3 were already recorded. No doctor check was added. No remote probe was added. Hosts named only in the messages were not opened. Patch text was not copied.

Messages 4 and 5 are a Vast.ai assessment and a reply. They name no CVE id and no fixed release.

Apache Polaris before 1.9.0. The messages say 0.9.0 before 1.9.0 is affected and that 1.9.0 fixes the issue. The identifiers are CVE-2026-129921, CVE-2026-129962, CVE-2026-129974, CVE-2026-130015, CVE-2026-130017, and CVE-2026-130019.

CVE-2026-48963. Apache Solr 6.0.0 through 9.10.1, and 10.0.0. The message says upgrade to a version outside that range. It does not print a separate fixed release. No fixed release was invented.

Source: [oss-security, 4 December 2026](https://www.openwall.com/lists/oss-security/2026/12/04/)

The 3 December index still has 22 messages. The 2 December index still has 13. The 1 December index still has 26. The 30 November index still has 23.

## Left unchanged

php.net's archive last-modified is still Thu, 26 Nov 2026 10:13:24 GMT. The newest security headings are still PHP 8.5.13, 8.4.28, 8.3.37, and 8.2.36. PHP 8.6.0 is still not a comparison target.

The Python blog last-modified is Tue, 01 Dec 2026 14:31:00 GMT. The newest post is still the 16 November Transifex note. python.org still lists 3.15.2, 3.14.10, 3.13.18, 3.12.16, and 3.11.18. There is no 3.14.11 on that page. The Python floors were not moved.

The Node December page last-updated line is still Dec 02, 2026. It still says the 26.x, 24.x, and 22.x lines will be released on or shortly after Wednesday, 9 December 2026. The highest severity named is HIGH. The page names no CVE id and no dotted fix version. The footer still labels v26.14.0 as Latest LTS. `https://nodejs.org/dist/index.json` last-modified is still Mon, 30 Nov 2026 23:01:00 GMT. v26.14.0 and v24.23.0 still have `security` false. v22.23.5, v24.22.3, and v26.13.1 are still the security rows. The Node floors were not moved.

nginx.org's security page last-modified is still Thu, 03 Dec 2026 18:23:16 GMT. The newest fixes are still 1.31.10 and 1.30.8. 1.31.11 and 1.30.9 are absent. The nginx floors were not moved.

curl's security page last-modified is still Tue, 10 Nov 2026 09:05:07 GMT. The first row is still CVE-2026-107929. The curl floors were not moved.

The OpenSSL vulnerabilities index last-modified is still Tue, 01 Dec 2026 16:37:25 GMT. The first four rows are still CVE-2026-120665, CVE-2026-120666, CVE-2026-120667, and CVE-2026-123780. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

The emSign ECC Root CA - G3 block was not changed. The Chrome post still says that root removal is expected Tuesday morning, 27 October 2026 PDT, and does not say that release has shipped.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
