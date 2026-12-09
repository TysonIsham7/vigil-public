# Threat scan, 9 December 2026

This note records what changed after the 8 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `www.openssl-library.org`, `curl.se`, `blog.google`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-12-09-leads.md`. This note does not repeat that identifier table.

Intel is `2026.12.09.1`. The scanner changes on this day are `TOOLCHAIN_GO_2026_12_08`, `TOOLCHAIN_NODE_2026_12_09`, and `TOOLCHAIN_CURL_2026_12_09`. The eMudhra Go floors stay. The 10 November Go floors stay. The 21 October Node floors stay. CVE-2026-92392 stays on `TOOLCHAIN_CURL`.

`TOOLCHAIN_NGINX_2026_11_23` stays on draft pull request 43. `TOOLCHAIN_NGINX_2026_11_18` and the CVE-2026-115560 comparison stay on draft pull request 38. `TOOLCHAIN_NODE_2026_11_11` stays on draft pull request 30. Those checks were not copied onto this branch.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## Go 1.27.5 and 1.26.12

`https://go.dev/doc/devel/release` now lists go1.27.5 and go1.26.12, both released 2026-12-08. go1.27.5 says it includes security fixes to `encoding/json`, `encoding/json/v2`, `mime`, `mime/multipart`, and `net/http`. go1.26.12 says it includes security fixes to `mime`, `mime/multipart`, and `net/http`. go1.25.14 on that page is dated 2026-08-19 and says "fixes", not "security fixes". It is not a new floor.

The oss-security announcement says those two releases include 6 security fixes: CVE-2026-97044, CVE-2026-97047, CVE-2026-97048, CVE-2026-97049, CVE-2026-97050, and CVE-2026-97053. All six are still absent from the NVD recent feed. The floors are the go.dev release page.

`vigil doctor` reports `TOOLCHAIN_GO_2026_12_08` for a local `go version` below 1.27.5, or below 1.26.12 on the 1.26 line, and `TOOLCHAIN_IMAGE` for a `golang` image tag in that range. The finding is recommendation-only. A distributor may backport a fix without changing the version string. `TOOLCHAIN_GO` is still the eMudhra trust filter at 1.27.3 and 1.26.10. `TOOLCHAIN_GO_2026_11_10` is still the 10 November check at 1.27.4 and 1.26.11. Go 1.27.4 passes that check and fails the new one. `go version` is not compared with golang.org/x/net.

Source: [Go release history](https://go.dev/doc/devel/release#go1.27.5), [oss-security, 8 December 2026](https://www.openwall.com/lists/oss-security/2026/12/08/7)

**Coverage: covered for a local Go toolchain and a `golang` image tag.** The record is `packages/intel/advisories/go-1.27.5.json`.

## Node.js 22.24.0, 24.24.0, and 26.15.0

`https://nodejs.org/dist/index.json` last-modified is Wed, 09 Dec 2026 08:23:29 GMT. It marks v22.24.0, v24.24.0, and v26.15.0 `security` true, with index date 2026-12-07. v26.14.0 and v24.23.0 still have `security` false. v27.0.0-alpha.0.2.0 is still not a security release.

The December page is titled Wednesday, December 9, 2026 Security Releases, and it says security releases are available. It also still contains the earlier sentence that releases will be available on or shortly after that Wednesday. The three release notes are the confirmation. Each of v22.24.0, v24.24.0, and v26.15.0 says "This is a security release." The bulletin rates the highest issue on the 22, 24, and 26 lines HIGH. The three notes do not list the same CVE ids. The ids named with a severity on the bulletin are CVE-2026-143941, CVE-2026-143942, CVE-2026-143943, CVE-2026-143948, CVE-2026-143884, CVE-2026-143936, CVE-2026-144275, CVE-2026-143937, CVE-2026-143938, CVE-2026-143940, CVE-2026-143946, CVE-2026-144276, CVE-2026-144277, CVE-2026-143947, CVE-2026-143949, CVE-2026-144283, and CVE-2026-123873. None of those is in the NVD recent feed. An oss-security reply on 9 December says the December security releases are out and points at the same Node page.

`vigil doctor` reports `TOOLCHAIN_NODE_2026_12_09` for a local Node below 22.24.0, 24.24.0, or 26.15.0 on that line. Node 27 and newer are not compared. The finding is recommendation-only. `TOOLCHAIN_NODE` is still the 21 October check at 22.23.4, 24.22.1, and 26.12.1. `package.json` engines stay on those October lines. A Node image tag is not compared.

Source: [Node.js, 9 December 2026 security releases](https://nodejs.org/en/blog/vulnerability/december-2026-security-releases), [v22.24.0](https://nodejs.org/en/blog/release/v22.24.0), [v24.24.0](https://nodejs.org/en/blog/release/v24.24.0), [v26.15.0](https://nodejs.org/en/blog/release/v26.15.0), [oss-security, 9 December 2026](https://www.openwall.com/lists/oss-security/2026/12/09/5)

**Coverage: covered for a local Node toolchain.** The record is `packages/intel/advisories/node-2026-12-09.json`.

## curl 8.24.0

`https://curl.se/docs/vuln.json` last-modified is Wed, 09 Dec 2026 07:45:06 GMT. Nineteen advisories have `published` `2026-12-09T08:00:00.00Z`. The current-line fix in each SEMVER range is 8.24.0. The same file names patch-branch fixes at 8.14.4, 8.16.3, and 8.20.3. The oss-security announcement says the issues are fixed in 8.24.0, that five are severity Medium, and that the rest are lower. The announcement names the same nineteen CVE ids. None of them is in the NVD recent feed.

`vigil doctor` reports `TOOLCHAIN_CURL_2026_12_09` when the local curl version, or a curl image tag, falls in one of those ranges. The finding is recommendation-only and severity medium. `TOOLCHAIN_CURL` is still CVE-2026-92392, fixed in 8.23.0 and the older patch branches 8.20.2, 8.16.2, and 8.14.3. curl 8.23.0 passes that check and fails the new one. curl 8.24.0, 8.20.3, 8.16.3, and 8.14.4 pass the new check.

Source: [curl vulnerability JSON](https://curl.se/docs/vuln.json), [oss-security, 9 December 2026](https://www.openwall.com/lists/oss-security/2026/12/09/3)

**Coverage: covered for a local curl and a curl image tag.** The record is `packages/intel/advisories/curl-2026-12-09.json`.

## CISA catalog

The Known Exploited Vulnerabilities catalog is `2026.12.08`, released 2026-12-08T17:37:16.9325Z, count 1815. HTTP last-modified is Tue, 08 Dec 2026 17:37:16 GMT. That is the same count as `2026.12.07`. No entry has `dateAdded` on 2026-12-08 or later.

The cybersecurity advisories page was not fetched on this run. The 8 December note already recorded HTTP 403 for that index.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2026-12-08T18:00:01.4205768`. HTTP last-modified is Tue, 08 Dec 2026 23:00:06 GMT. The newest `lastModified` in the file is `2026-12-08T22:22:44.163`.

No configuration modified after `2026-12-08T12:19:07.247` names the PHP runtime, CPython, the Node.js runtime, nginx, the OpenSSL library, the Go toolchain, WordPress core, or Brotli. Records that name a WordPress plugin are not WordPress core. A whole-token `php`, `python`, `nginx`, `openssl`, `golang`, or `node.js` match in a description is not that runtime when the description names another product.

Fourteen undici records that were Awaiting Analysis with no CPE on 8 December are now Analyzed and have a CPE: CVE-2026-129981, CVE-2026-132045, CVE-2026-133890, CVE-2026-135194, CVE-2026-137980, CVE-2026-137987, CVE-2026-138000, CVE-2026-139823, CVE-2026-139829, CVE-2026-139839, CVE-2026-139849, CVE-2026-141996, CVE-2026-141997, and CVE-2026-144348. The descriptions name undici version bounds. They do not name a Node.js runtime release. The Node floors were not moved from these records.

CVE-2026-144468 names NGINX Unit 1.29.0 through 1.35.0. That is not the nginx check. The nginx floors were not moved.

No Linux kernel description modified after the cutoff had a CPE. No unaffected kernel line was taken from a dotted triple in a description. No kernel floor was invented.

CVE-2026-97044, CVE-2026-97047, CVE-2026-97048, CVE-2026-97049, CVE-2026-97050, and CVE-2026-97053 stay absent. The Node and curl identifiers in the sections above also stay absent.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Chrome stable, 8 December 2026

The Chrome releases HTML stayed on `chromereleases.googleblog.com` this run. HTTP 200. Last-modified is Wed, 09 Dec 2026 01:45:15 GMT.

The stable channel update dated Tuesday, 8 December 2026 promotes Chrome 159. Windows and Mac are 159.0.8154.58/.59. Linux is 159.0.8154.58. The note lists browser security fixes, including CVE-2026-147933 and CVE-2026-148045. The Beta channel update for ChromeOS dated the same day names browser version 160.0.8195.17. Vigil does not read the browser version. No doctor check was added.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## 9 December oss-security

The 9 December index has 8 messages. No doctor check was added for a product other than curl and Node, which are covered above from `curl.se` and `nodejs.org`. No remote probe was added. Hosts named only in the messages were not opened.

- Messages 1 and 2 are replies on the rsyslog thread. They name no new fixed release.
- Message 3 is the curl 8.24.0 announcement, covered above.
- Message 4 uses a `NotCVE-` id for mwguerra FileManager. That is not a CVE id. No identifier was invented.
- Message 5 says the Node.js December security releases are out. The versions come from `nodejs.org`, not from this reply.
- Message 6. Unbound 1.26.3. The message names 11 CVE ids. Unbound is not a page, a certificate, or a toolchain `vigil doctor` already reads.
- Message 7 is a reply on Sun RPC. It names no new fixed release.
- Message 8. Jenkins plugins. The message names no CVE id in the subject.

Source: [oss-security, 9 December 2026](https://www.openwall.com/lists/oss-security/2026/12/09/)

## 8 December oss-security, messages added after the last scan

The 8 December index now has 19 messages. The first 2 were already recorded. No doctor check was added for the new messages except the Go release, which is covered above. No remote probe was added. Hosts named only in the messages were not opened. Attached patches were not copied.

- CVE-2026-118978. cups. A later message in the same index says the fixes are in cups 2.4.21. cups is not a toolchain `vigil doctor` already reads.
- librelp. The subject says three security issues were fixed on 2026-12-08. The message names CVE-2026-146709, CVE-2026-146710, and CVE-2026-146711.
- CVE-2026-146712. rsyslog. The subject describes a template disclosure. No doctor check was added.
- Message 7 is the Go 1.27.5 and 1.26.12 announcement, covered above.
- GNU C Library. The message names CVE-2026-84243, which was already recorded, and CVE-2026-136270, CVE-2026-100290, CVE-2026-145112, CVE-2026-146837, and CVE-2026-146838. `vigil doctor` does not read the local glibc version. No doctor check was added.
- CVE-2026-123771. EV::ClickHouse before 0.09 for Perl. This is not the ClickHouse Server advisory. The ClickHouse record was not changed.
- Message 11. AWS-S3 for Perl. Five CVE ids. No doctor check was added.
- dbus 1.16.6. The message names CVE-2026-143951, CVE-2026-94422, and CVE-2026-143952. No doctor check was added.
- CPAN-InGit before 0.011. Three CVE ids. No doctor check was added.
- JRuby. The message names GHSA-jwmh-hw8c-qhhg and no CVE id. No doctor check was added.
- CVE-2026-126533 and CVE-2026-124275. Kubernetes. Vigil cannot see kube-apiserver from a page or a certificate. No cluster probe was added.

The other new messages are replies and name no new fixed release.

Source: [oss-security, 8 December 2026](https://www.openwall.com/lists/oss-security/2026/12/08/)

## Left unchanged

php.net's archive last-modified is now Tue, 08 Dec 2026 11:50:00 GMT. The new item dated 08 Dec 2026 is a conference announcement. The newest security headings are still PHP 8.5.13, 8.4.28, 8.3.37, and 8.2.36. PHP 8.6.0 is still not a comparison target. PHP 8.5.14 is absent. The 8.x changelog last-modified is still Thu, 19 Nov 2026 14:20:02 GMT.

The Python blog last-modified is Tue, 08 Dec 2026 16:11:28 GMT. The newest post is Python 3.15.3 and 3.14.11, dated 8 December 2026. The post calls both maintenance releases and describes bug fixes, build improvements, and documentation changes. It names no CVE id. python.org lists 3.15.3 and 3.14.11, and still lists 3.13.18, 3.12.16, and 3.11.18. The Python floors were not moved. There is still no 3.14.11 floor for CVE-2026-119170.

nginx.org's security page last-modified is still Thu, 03 Dec 2026 18:23:16 GMT. The newest fixes are still 1.31.10 and 1.30.8. 1.31.11 and 1.30.9 are absent. The nginx floors on main stay 1.31.7 and 1.30.6. The later nginx checks stay on their draft pull requests.

The OpenSSL vulnerabilities index last-modified is still Tue, 01 Dec 2026 16:37:25 GMT. The first four rows are still CVE-2026-120665, CVE-2026-120666, CVE-2026-120667, and CVE-2026-123780. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

The emSign ECC Root CA - G3 block was not changed. The Chrome post still says that root removal is expected for all devices, and does not say that release has shipped. The same post still says certificates that validate to emSign Root CA - G1 and whose earliest signed certificate timestamp is after 16 November 2026 23:59:59 UTC will no longer be trusted by default in Chrome 153 and higher. Certificates with an earlier timestamp are unaffected. That is not a removal of the whole root. No G1 block was added. Vigil cannot see a signed certificate timestamp.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
