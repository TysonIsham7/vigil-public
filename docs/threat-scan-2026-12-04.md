# Threat scan, 4 December 2026

This note records what changed after the 3 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added. No scanner change was made. No advisory file was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `www.openssl-library.org`, `curl.se`, `blog.google`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-12-04-leads.md`. This note does not repeat that identifier table.

`TOOLCHAIN_NGINX_2026_11_23` stays on draft pull request 43. `TOOLCHAIN_NGINX_2026_11_18` and the CVE-2026-115560 comparison stay on draft pull request 38. `TOOLCHAIN_NODE_2026_11_11` stays on draft pull request 30. Those checks were not copied onto this branch.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## CISA catalog

The Known Exploited Vulnerabilities catalog is `2026.12.03`, released 2026-12-03T17:50:29.3601Z, count 1811. HTTP last-modified is Thu, 03 Dec 2026 17:50:29 GMT. That is one entry above `2026.11.30`. The new entry was added on 2026-12-03. Ransomware use is Unknown. Forensic triage is No. The alerts URL and the cybersecurity advisories index both returned HTTP 403, so this note does not describe those indexes.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

CVE-2026-87887. Acronis Backup plugin for cPanel and WHM, and Acronis Backup extension for Plesk. Due 2026-12-17. This identifier was an unverified lead on 3 December because a whole-token `linux` match was not in the NVD recent feed that day. NVD status is now Analyzed. The description says the cPanel plugin before build 1.9.3.1031 is affected, cPanel build 1.9.4 is affected, and the Plesk extension before build 1.8.12.659 is affected. The CPE rows are `acronis:acronis_backup`. One CPE row is `linux:linux_kernel` with version `-`. That row is not a kernel floor. Vigil cannot see Acronis from a page or a certificate. No doctor check was added. The catalog notes name hosts that were not opened.

CVE-2026-61500 was already recorded. Its due date, 2026-12-03, has passed. It is still absent from the NVD recent feed.

## Go pre-announcement

`https://go.dev/doc/devel/release` still lists go1.27.4 and go1.26.11. go1.27.5 and go1.26.12 are absent. CVE-2026-97044, CVE-2026-97047, CVE-2026-97048, CVE-2026-97049, CVE-2026-97050, and CVE-2026-97053 are still absent from the NVD recent feed. The Go floors were not moved. The eMudhra floors were not moved.

Source: [Go release history](https://go.dev/doc/devel/release)

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2026-12-04T08:00:02.2349315`. HTTP last-modified is Fri, 04 Dec 2026 13:00:07 GMT. The newest `lastModified` in the file is `2026-12-04T12:18:35.670`.

No configuration modified after `2026-12-03T12:18:09.950` names PHP, CPython, Node.js, nginx, OpenSSL, curl, the Go toolchain, WordPress, or Brotli. The only new CPE that names `linux:linux_kernel` is the Acronis row above, and its kernel version is `-`.

Linux kernel descriptions modified after that cutoff are Received and have no CPE. None names a released kernel version. Three descriptions contain a "Not tainted" banner with `7.2.0-rc6` or `7.3.0`. That banner is not a floor. CVE-2026-139281 is in today's lead window. Status is Received, with no CPE. The description says the vulnerability has been resolved and names no released kernel version. No kernel floor was invented.

Twenty-nine of the 34 unverified identifiers from the 3 December leads note are now in this feed. Twenty-eight have no CPE. CVE-2026-87887 is the Acronis record above. Five stay absent: CVE-2026-135390, CVE-2026-14534, CVE-2026-42140, CVE-2025-15503, and CVE-2026-61500. CVE-2026-135390 is still not the Go toolchain. CVE-2026-14534 is still not CPython. A description that says a plugin can upload PHP files is not the PHP runtime.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Chrome releases

The Chrome releases HTML stayed on `chromereleases.googleblog.com`. HTTP 200. Last-modified is Fri, 04 Dec 2026 12:13:32 GMT. The 3 December scan discarded a redirect off that host, so the posts below were not described then. Vigil does not read the browser version. No doctor check was added. Hosts named in the posts were not opened.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

- Friday, 4 December 2026. Chrome Dev for Android, 161.0.8198.0. The post lists no CVE id.
- Thursday, 3 December 2026. ChromeOS Dev channel, OS version 16905.5.0, browser 160.0.8195.11. The post lists no CVE id.
- Wednesday, 2 December 2026. Chrome 159 for Android, 159.0.8154.58, early stable to a small percentage of users. The post lists no CVE id.
- Wednesday, 2 December 2026. Desktop early stable, 159.0.8154.58/.59 for Windows and Mac. The post lists no CVE id.
- Wednesday, 2 December 2026. Chrome Stable for iOS, 159.0.8154.57. The post lists no CVE id.
- Wednesday, 2 December 2026. Chrome Beta for desktop, 160.0.8195.7 for Windows, Mac, and Linux. The post lists no CVE id.
- Wednesday, 2 December 2026. ChromeOS stable, OS version 16868.37.0, browser 158.0.8127.123. The post lists 13 fixes. Critical: CVE-2026-141839, CVE-2026-141903, CVE-2026-141711, and CVE-2026-141722. High: CVE-2026-141694, CVE-2026-141685, CVE-2026-141830, CVE-2026-141712, CVE-2026-141698, CVE-2026-141727, CVE-2026-141702, CVE-2026-141731, and CVE-2026-141907. The four Critical ids were already on the 2 December extended stable note.

## 4 December oss-security

The 4 December index has 3 messages. None of these products is a page, a certificate, or a toolchain `vigil doctor` already reads. No doctor check was added. No remote probe was added. Hosts named only in the messages were not opened. Patch text was not copied.

- GHSA-654c-pch2-4pcx. pyxattr through 0.8.1. The message says 0.8.2 fixes it. It says a CVE id was requested and has not been assigned. No CVE id was invented. This is a Python C extension, not CPython. The Python floors were not moved.
- CVE-2026-55109. Apache Ozone Recon 2.0.0 before 2.0.1, and 2.1.0 through 2.1.1. The message says 2.1.2, 2.2.0, or later fixes it.
- A reply on the Sun RPC thread. The message names no new CVE id and no new fixed release.

Source: [oss-security, 4 December 2026](https://www.openwall.com/lists/oss-security/2026/12/04/)

## 3 December oss-security, messages added after the last scan

The 3 December index had 13 messages on the 3 December scan. It now has 22. The first 13 were already recorded. No doctor check was added. No remote probe was added. Hosts named only in the messages were not opened. Patch text was not copied.

- CVE-2026-132810. OpenStack Nova 26.0.0 before 32.2.2, 33.0.0 before 33.0.3, and 34.0.0 before 34.0.1. The message does not print a separate fixed release outside those bounds.
- Mercurial 7.2.6. The message names HG-SA-2026-001, HG-SA-2026-002, HG-SA-2026-003, and HG-SA-2026-004. It names no CVE id. HG-SA-2026-001 and HG-SA-2026-004 name all versions. HG-SA-2026-002 names 7.1 through 7.2.5. HG-SA-2026-003 names 2.6 through 7.2.5. The message says this release fixes them and that no new upstream release is planned for older series. No CVE id was invented.
- Two messages on a VAST Data assessment. They name no CVE id.
- Apache OFBiz 24.09.09. Thirty-two identifiers affect versions prior to 24.09.09: CVE-2026-129475, CVE-2026-129793, CVE-2026-129819, CVE-2026-129828, CVE-2026-129841, CVE-2026-129901, CVE-2026-129910, CVE-2026-129917, CVE-2026-129918, CVE-2026-133677, CVE-2026-133679, CVE-2026-133711, CVE-2026-133731, CVE-2026-133732, CVE-2026-133741, CVE-2026-134928, CVE-2026-135072, CVE-2026-135074, CVE-2026-135076, CVE-2026-135077, CVE-2026-135085, CVE-2026-135086, CVE-2026-135093, CVE-2026-136802, CVE-2026-136804, CVE-2026-136819, CVE-2026-136820, CVE-2026-136826, CVE-2026-136827, CVE-2026-136828, CVE-2026-136829, and CVE-2026-137442. CVE-2026-143960 affects 24.09.03 through 24.09.07. The message says 24.09.09 addresses both groups.
- CVE-2026-144427 and CVE-2026-39304. Apache ActiveMQ Client, Broker, All, and ActiveMQ before 5.19.5, and 6.0.0 before 6.2.4. The message says the 144427 description is the 39304 description with updated version info.
- CVE-2026-142563. Xen 4.11 and later. The resolution is an attached patch. No released version was named.
- CVE-2026-142564. Xen 4.0 and later. The resolution is an attached patch. No released version was named.
- GNU GRUB. The message says three parser issues are still being looked at by upstream. It names no new CVE id and no fixed release. Older CVE ids in the forwarded report are from an earlier disclosure. No floor was invented.

Source: [oss-security, 3 December 2026](https://www.openwall.com/lists/oss-security/2026/12/03/)

The 2 December index still has 13 messages. The 1 December index still has 26. The 30 November index still has 23.

## Left unchanged

php.net's archive last-modified is still Thu, 26 Nov 2026 10:13:24 GMT. The newest security headings are still PHP 8.5.13, 8.4.28, 8.3.37, and 8.2.36. PHP 8.6.0 is still not a comparison target.

The Python blog last-modified is now Tue, 01 Dec 2026 14:31:04 GMT. The newest post is still the 16 November Transifex note. python.org still lists 3.15.2, 3.14.10, 3.13.18, 3.12.16, and 3.11.18. There is no 3.14.11 on that page. The Python floors were not moved.

The Node December page last-updated line is still Dec 02, 2026. It still says the 26.x, 24.x, and 22.x lines will be released on or shortly after Wednesday, 9 December 2026. The highest severity named is HIGH. The page names no CVE id and no dotted fix version. The footer still labels v26.14.0 as Latest LTS. `https://nodejs.org/dist/index.json` last-modified is still Mon, 30 Nov 2026 23:01:00 GMT. v26.14.0 and v24.23.0 still have `security` false. v22.23.5, v24.22.3, and v26.13.1 are still the security rows. The Node floors were not moved.

nginx.org's security page last-modified is now Thu, 03 Dec 2026 18:23:16 GMT. CHANGES and CHANGES-1.30 were last-modified at 18:23 GMT the same day. The newest fixes are still 1.31.10 and 1.30.8. 1.31.11 and 1.30.9 are absent. The nginx floors were not moved.

curl's security page last-modified is still Tue, 10 Nov 2026 09:05:07 GMT. The first row is still CVE-2026-107929. The curl floors were not moved.

The OpenSSL vulnerabilities index last-modified is still Tue, 01 Dec 2026 16:37:25 GMT. The first four rows are still CVE-2026-120665, CVE-2026-120666, CVE-2026-120667, and CVE-2026-123780. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

The emSign ECC Root CA - G3 block was not changed. The Chrome post still says that root removal is expected Tuesday morning, 27 October 2026 PDT, and does not say that release has shipped.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
