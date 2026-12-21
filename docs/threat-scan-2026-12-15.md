# Threat scan, 15 December 2026

This note records what changed after the 14 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `www.openssl-library.org`, `curl.se`, `blog.google`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-12-15-leads.md`. This note does not repeat that identifier table.

No intel bump. No scanner change. `TOOLCHAIN_NGINX_2026_12_09` stays on draft pull request 63. `TOOLCHAIN_GO_2026_12_08`, `TOOLCHAIN_NODE_2026_12_09`, and `TOOLCHAIN_CURL_2026_12_09` stay on draft pull request 62. `TOOLCHAIN_NGINX_2026_11_23` stays on draft pull request 43. `TOOLCHAIN_NGINX_2026_11_18` and the CVE-2026-115560 comparison stay on draft pull request 38. `TOOLCHAIN_NODE_2026_11_11` stays on draft pull request 30. Those checks were not copied onto this branch.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## CISA catalog

The Known Exploited Vulnerabilities catalog is still `2026.12.11`, released 2026-12-11T20:18:40.5654Z, count 1826. HTTP last-modified is still Fri, 11 Dec 2026 20:18:40 GMT. No entry has `dateAdded` after 2026-12-11. No entry has `dueDate` of 2026-12-15.

`https://www.cisa.gov/news-events/alerts` returned HTTP 404. The cybersecurity advisories index returned HTTP 200. Its newest row is still the 11 December alert that one vulnerability was added to the catalog. No row is newer than that.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

## NVD recent feed

The CVE 2.0 recent feed timestamp is still `2026-12-10T10:00:00.8619115`. HTTP last-modified is still Thu, 10 Dec 2026 15:00:10 GMT. The newest `lastModified` in the file is still `2026-12-10T14:55:12.110`. No record was modified after the 14 December scan.

No new configuration names the PHP runtime, CPython, the Node.js runtime, nginx, the OpenSSL library, curl, the Go toolchain, WordPress core, Brotli, or `linux:linux_kernel`. The Go, Node, curl, nginx, and Python floors were not moved from this feed.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Chrome releases

The Chrome releases HTML stayed on `chromereleases.googleblog.com`. HTTP 200. Last-modified is Tue, 15 Dec 2026 11:43:32 GMT.

The newest post is Chrome Dev for Android, dated Tuesday, 15 December 2026. The version is 161.0.8218.0. That post names no CVE id. The previous post on the index is still Chrome Dev for Desktop, dated 11 December 2026, version 161.0.8212.0, which was already recorded. Vigil does not read the browser version. No doctor check was added. Hosts linked from the posts were not opened.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## Python blog

`https://blog.python.org/` last-modified is Mon, 14 Dec 2026 16:18:58 GMT. The newest post is Stable ABI for Free-Threaded Builds, dated 14 December 2026. The index names no CVE id for that post. The 8 December post is still Python 3.15.3 and 3.14.11. python.org still lists 3.15.3, 3.14.11, 3.13.18, 3.12.16, and 3.11.18. 3.15.4 and 3.14.12 are absent. The Python floors were not moved.

Source: [Python Insider](https://blog.python.org/)

## 15 December oss-security

The 15 December index has no messages.

Source: [oss-security, 15 December 2026](https://www.openwall.com/lists/oss-security/2026/12/15/)

## 14 December oss-security, messages added after the last scan

The 14 December index now has 21 messages. The first 11 were already recorded. No doctor check was added. No remote probe was added. Hosts named only in a message were not opened. Reproduction steps were not copied. None of the new identifiers is in the NVD recent feed.

- GHSA-5ffx-w6g8-6wqj. rsyslog mmanon and pmdb2diag. The message names no CVE id. Affected: 8.1904.0 through 8.2612.12. Fixed in 8.2612.13. rsyslog is not a page, a certificate, or a toolchain `vigil doctor` already reads.
- CVE-2026-111983. Apache JSPWiki. The affected-versions list names 3.0.0. The description says 2.12.5 and earlier and 3.0.0. The message says upgrade to 2.12.6 or 3.0.1.
- CVE-2026-144929. Apache OFBiz 24.09 before 24.09.08. The message says upgrade to 24.09.08.
- CVE-2026-144932. Apache OFBiz 24.09 before 24.09.08. The message says upgrade to 24.09.08. This identifier was an unverified lead on 14 December. OFBiz is not a page, a certificate, or a toolchain `vigil doctor` already reads. The 4 November note already names 24.09.08 for a different list of OFBiz issues.
- CVE-2026-151128. Module::Load before 0.40. The message says upgrade to Module-Load 0.40.
- CVE-2026-151129. Module::Load from 0.22 before 0.40. The message says upgrade to Module-Load 0.40. The references name CVE-2011-10043. The subject says two CVEs. CVE-2011-10043 is not a third issue in that subject.
- Messages 17 and 18 are replies on CVE-2026-79062. That identifier was already recorded on 12 December. The replies name no new CVE id and no fixed release.
- CVE-2026-139841, CVE-2026-139842, and CVE-2026-139843. File::Path before 2.21. The same message names perl through 5.45.5 for those three. CVE-2026-139845 is File::Path from 2.12_008 before 2.21, and perl from 5.27.1 through 5.45.5. The message says upgrade to File-Path 2.21. That perl line is not CPython. The Python floors were not moved. `vigil doctor` does not read a Perl distribution.
- krb5-1.22.4, released 2026-12-14. The message says this bugfix release corrects CVE-2026-138338, CVE-2026-131918, CVE-2026-144716, CVE-2026-144713, CVE-2026-131917, CVE-2026-137717, and CVE-2026-144714. It names no affected range. No floor was invented. krb5-1.22.3 was already recorded for a different set of issues.
- WeeChat 4.10.6, released 13 December 2026. The message names WSA-2026-35 and no CVE id. It names no affected range. No floor was invented. The host in that message was not opened.

Source: [oss-security, 14 December 2026](https://www.openwall.com/lists/oss-security/2026/12/14/)

The 13 December index still has 6 messages. The 12 December index still has 6. The 11 December index still has 40. The 10 December index still has 11.

## Left unchanged

php.net's archive last-modified is still Tue, 08 Dec 2026 11:50:00 GMT. The newest security headings are still PHP 8.5.13, 8.4.28, 8.3.37, and 8.2.36. PHP 8.5.14 is absent. PHP 8.6.0 on that page is still the 19 Nov 2026 major release and is not a comparison target. The 8.x changelog last-modified is still Thu, 19 Nov 2026 14:20:02 GMT. The November PHP comparison stays on draft pull request 38.

`https://nodejs.org/dist/index.json` last-modified is still Wed, 09 Dec 2026 23:31:27 GMT. v22.24.0, v24.24.0, and v26.15.0 are still the security releases dated 2026-12-07. The newest entry is still v27.0.0-alpha.0.3.0, with `security` false. The Node floors on this branch stay at the 21 October check. The 9 December Node check stays on draft pull request 62. `package.json` engines stay on the October lines.

go.dev still lists go1.27.5 and go1.26.12, both released 2026-12-08. go1.27.6 and go1.26.13 are absent. The Go floors on this branch stay at the 10 November check and the eMudhra check. The 8 December Go check stays on draft pull request 62.

`https://nginx.org/en/security_advisories.html` last-modified is now Tue, 15 Dec 2026 13:14:10 GMT. `https://nginx.org/en/CHANGES` last-modified is now Tue, 15 Dec 2026 13:14:03 GMT. `https://nginx.org/en/CHANGES-1.30` last-modified is now Tue, 15 Dec 2026 13:14:04 GMT. Both changes files still open with nginx 1.31.11 and 1.30.9, dated 09 Dec 2026. 1.31.12 and 1.30.10 are absent. The first rows on the security page are still the 9 December issues, not vulnerable in 1.31.11+ and 1.30.9+. The nginx floors on this branch stay at the 14 October check. The 9 December nginx check stays on draft pull request 63.

`https://curl.se/docs/vuln.json` last-modified is still Wed, 09 Dec 2026 07:45:06 GMT. The newest `published` value is still 2026-12-09. CVE-2026-94266 in that file is the 14 October advisory recorded in the leads note. The curl floors on this branch stay at CVE-2026-92392. The 9 December curl check stays on draft pull request 62.

The OpenSSL vulnerabilities index last-modified is still Tue, 01 Dec 2026 16:37:25 GMT. The first rows are still CVE-2026-120665, CVE-2026-120666, CVE-2026-120667, and CVE-2026-123780. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

The emSign ECC Root CA - G3 block was not changed. The Chrome post still says that root removal is expected to be released for all devices Tuesday morning, October 27, 2026 PDT, and does not say that release has shipped. The same post still says certificates that validate to emSign Root CA - G1 and whose earliest signed certificate timestamp is after November 16, 2026 11:59:59 PM UTC will no longer be trusted by default in Chrome 153 and higher. Certificates with an earlier timestamp are unaffected. That is not a removal of the whole root. No G1 block was added. Vigil cannot see a signed certificate timestamp.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
