# Threat scan, 17 December 2026

This note records what changed after the 16 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `www.openssl-library.org`, `curl.se`, `blog.google`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-12-17-leads.md`. This note does not repeat that identifier table. Fifteen identifiers in that window are the PHP release below. They were confirmed on `www.php.net`.

Intel is `2026.12.17.1`. The scanner change on this day is `PHP_2026_12_17`. The 21 October PHP floors were not moved. `TOOLCHAIN_NGINX_2026_12_09` stays on draft pull request 63. `TOOLCHAIN_GO_2026_12_08`, `TOOLCHAIN_NODE_2026_12_09`, and `TOOLCHAIN_CURL_2026_12_09` stay on draft pull request 62. The CVE-2026-115560 comparison stays on draft pull request 38. They were not copied.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## PHP 8.2.37, 8.3.38, 8.4.29, 8.5.14, and 8.6.1

php.net's archive last-modified is Thu, 17 Dec 2026 14:00:00 GMT. The changelog last-modified is Thu, 17 Dec 2026 14:40:02 GMT. The new item is dated 17 Dec 2026. It says these five releases are security releases and asks users of PHP 8.2, 8.3, 8.4, 8.5, and 8.6 to upgrade. The archive page names no CVE id. The changelog sections dated 17 Dec 2026 name the same fifteen CVE ids on each line:

CVE-2024-8928, CVE-2026-128988, CVE-2026-150185, CVE-2026-150387, CVE-2026-150630, CVE-2026-150690, CVE-2026-150691, CVE-2026-150728, CVE-2026-150739, CVE-2026-151055, CVE-2026-151056, CVE-2026-151070, CVE-2026-151083, CVE-2026-151112, and CVE-2026-151113.

None of those fifteen is in the NVD recent feed checked on this run. The record is `packages/intel/advisories/php-2026-12-17.json`.

A disclosed `PHP/x.y.z` on 8.2, 8.3, 8.4, 8.5, or 8.6 below 8.2.37, 8.3.38, 8.4.29, 8.5.14, or 8.6.1 is `PHP_2026_12_17`. The finding is recommendation-only. It does not block a deploy and it does not hold a page. A two-component version is not compared. Lines other than those five are not compared. PHP 8.6.0 is below 8.6.1 on this check. The October comparison still treats 8.6.0 as patched for CVE-2026-109618 and CVE-2026-109619. Those October floors stay 8.2.35, 8.3.36, 8.4.27, and 8.5.12.

The 19 November changelog sections for 8.5.13 and 8.6.0 name CVE-2026-115560. That comparison stays on draft pull request 38. It was not copied. The informational note on main was not rewritten.

Source: [PHP news archive](https://www.php.net/archive/2026.php), [PHP 8 changelog](https://www.php.net/ChangeLog-8.php#8.5.14)

**Coverage: covered for a disclosed `PHP/x.y.z` on the 8.2 through 8.6 lines.** Vigil does not read `php -v` and does not probe a remote server.

## CISA catalog

The Known Exploited Vulnerabilities catalog is `2026.12.16`, released `2026-12-16T20:17:57.528Z`, count 1850. HTTP last-modified is Wed, 16 Dec 2026 20:17:57 GMT. That is 22 entries above `2026.12.15`. All 22 were added on 2026-12-16. Ransomware use is Unknown for each. The alerts URL returned HTTP 404. The cybersecurity advisories index returned HTTP 200, and its static HTML had no dated advisory row. Catalog notes name hosts that were not opened. No doctor check was added. Vigil cannot see these products from a page or a certificate.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

Forensic triage No: CVE-2022-32793 (Apple), CVE-2024-3157 (Google Chromium), CVE-2025-54249 (Adobe Experience Manager), CVE-2025-4576 (Liferay), CVE-2025-4123 (Grafana), CVE-2025-4388 (Liferay), CVE-2024-25608 (Liferay), CVE-2024-37152 (Argo CD), CVE-2023-45648 (Apache Tomcat), and CVE-2026-145705 (Microsoft Windows).

Forensic triage Yes: CVE-2022-26771 (Apple), CVE-2026-120017 (SAP NetWeaver), CVE-2025-29927 (Vercel Next.js), CVE-2026-86934 (Claris FileMaker Server), CVE-2026-58072 and CVE-2026-58073 (Veeam Service Provider Console), CVE-2026-41225 (F5 BIG-IP), CVE-2025-46337 (ADOdb), CVE-2024-38474 (Apache HTTP Server), CVE-2022-0342 (Zyxel), CVE-2026-142383 (Fortinet FortiWeb), and CVE-2026-131524 (Cisco Secure Firewall ASA and FTD).

Due 2026-12-30: CVE-2024-3157, CVE-2025-54249, CVE-2025-4123, and CVE-2024-25608. The other eighteen are due 2026-12-19.

CVE-2026-142383 was already an NVD record on the 11 December leads note. CVE-2024-38474 was already recorded. Apache HTTP Server is not the nginx check. The nginx floors were not moved. This repository does not depend on Next.js. CVE-2025-29927 does not add a page probe.

`dueDate` 2026-12-17 is CVE-2026-87887, Acronis Backup, added 2026-12-03, forensic triage No. That due date has arrived. Vigil cannot see Acronis Backup from a page or a certificate.

## Chrome

The Chrome releases HTML stayed on `chromereleases.googleblog.com`. HTTP 200. Last-modified is Wed, 16 Dec 2026 23:45:49 GMT. Vigil does not read the browser version. No doctor check was added. The posts below name no CVE id.

Early stable for desktop, Wednesday, 16 December 2026, is Chrome 160. Windows and Mac are 160.0.8195.44/.45.

Chrome for Android, the same day, is 160.0.8195.60. The post says stability and performance improvements.

Chrome Beta for desktop, the same day, is 161.0.8219.4.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2026-12-16T20:00:01.3540226`. HTTP last-modified is Thu, 17 Dec 2026 01:00:11 GMT. The newest `lastModified` in the file is `2026-12-17T00:18:48.260`. The 15 December scan still saw timestamp `2026-12-10T10:00:00.8619115`.

No configuration in the file names a new PHP, CPython, nginx, OpenSSL, curl, Go toolchain, Linux kernel, WordPress, or Brotli floor. The PHP identifiers above are not in this file.

Seventeen records name Node.js, have no CPE, and name no dotted version: CVE-2026-143884, CVE-2026-143936, CVE-2026-143937, CVE-2026-143938, CVE-2026-144275, CVE-2026-123873, CVE-2026-143940, CVE-2026-143941, CVE-2026-143942, CVE-2026-143943, CVE-2026-143946, CVE-2026-143947, CVE-2026-143948, CVE-2026-143949, CVE-2026-144276, CVE-2026-144277, and CVE-2026-144283. Status is Awaiting Analysis. `https://nodejs.org/dist/index.json` did not change. The Node floors were not moved. `TOOLCHAIN_NODE_2026_12_09` stays on draft pull request 62.

Six records name Axios, have no CPE, and status Received: CVE-2026-151510 (0.20.0 before 0.35.0 and 1.0.0 before 1.21.0), CVE-2026-151512 (0.30.2 before 0.35.0 and 1.12.0 before 1.21.0), CVE-2026-151513 (0.25.0 before 0.35.0 and 1.0.0 before 1.21.0), CVE-2026-151516 (0.27.0 before 0.35.0 and 1.0.0 before 1.21.0), CVE-2026-151517 (1.0.0 before 1.21.0), and CVE-2026-151519 (1.16.1 before 1.21.0). The existing axios record is the March malicious releases 1.14.1 and 0.30.4. Those pins were not moved. A range check against 1.21.0 was not added.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## 17 December oss-security

The 17 December index has 1 message. No doctor check was added. No remote probe was added. Hosts named in the message were not opened.

Apache Pinot 1.6.1, released 16 December 2026. The message says upgrade to 1.6.1. It names CVE-2026-138352, CVE-2026-136456, CVE-2026-136583, CVE-2026-138348, CVE-2026-138349, CVE-2026-138350, CVE-2026-138351, CVE-2026-140135, CVE-2026-140173, CVE-2026-148701, CVE-2026-138353, CVE-2026-140126, CVE-2026-140134, CVE-2026-140174, CVE-2026-140181, CVE-2026-140182, CVE-2026-140183, CVE-2026-140184, CVE-2026-140191, CVE-2026-144415, CVE-2026-145481, CVE-2026-145482, CVE-2026-148700, and CVE-2026-149217. Pinot is not a page, a certificate, or a toolchain `vigil doctor` already reads.

Source: [oss-security, 17 December 2026](https://www.openwall.com/lists/oss-security/2026/12/17/)

## 16 December oss-security, messages added after the last scan

The 16 December index now has 17 messages. The first 2 were already recorded. No doctor check was added. No remote probe was added. Hosts named in the messages were not opened. Workarounds in those messages were not copied.

- CVE-2026-145930. Linux, from v4.20 through v7.4-rc6. The message says the fix is in v7.4-rc6. It names no stable kernel line. No kernel floor was invented. This is not CVE-2026-46300.
- CVE-2026-152008 and CVE-2026-152014. Apache Pekko. The messages say upgrade to 1.4.2 or above, that Pekko 2.x full releases are not affected, and that 2.0.0-M1 is affected.
- Message 8. OpenStack keystonemiddleware errata 2 for CVE-2026-131922. It names no new release.
- CVE-2026-153332. `@kubernetes/client-node`. The message says upgrade to 2.0.3 or later. It says Kubernetes clusters are not affected.
- Message 11. OpenStack Manila. The subject says a CVE id is pending and does not name one.
- CVE-2026-154239, CVE-2026-154240, and CVE-2026-154241. Perl HTTP::Message::Signature before 0.2.4. The message says upgrade to 0.2.4. `vigil doctor` does not read a Perl distribution.
- CVE-2026-151077, CVE-2026-151078, CVE-2026-151079, CVE-2026-151080, CVE-2026-151081, CVE-2026-151082, and CVE-2026-154483. Perl Clone before 0.53. The message says upgrade to 0.53. This is not CPython. The Python floors were not moved.
- CVE-2026-154630. Apache Grails. The message says upgrade to 7.0.18, 7.1.8, 7.2.5, or 8.0.1.

Messages 6, 7, 9, 15, 16, and 17 are replies. They name no new fixed release.

Source: [oss-security, 16 December 2026](https://www.openwall.com/lists/oss-security/2026/12/16/)

The 15 December index still has 51 messages. The 14 December index still has 21. The 13 December index still has 6. The 12 December index still has 6. The 11 December index still has 40. The 10 December index still has 11.

## Left unchanged

go.dev still lists go1.27.5 and go1.26.12, both released 2026-12-08. go1.27.6 and go1.26.13 are absent. The Go floors on main stay 1.27.4 and 1.26.11. The 8 December floors stay on draft pull request 62. They were not copied.

`https://nodejs.org/dist/index.json` last-modified is still Wed, 09 Dec 2026 23:31:27 GMT. v22.24.0, v24.24.0, and v26.15.0 are still the 2026-12-07 security releases.

nginx.org's security page last-modified is still Tue, 15 Dec 2026 13:14:10 GMT. The current fixes are still 1.31.11 and 1.30.9. 1.31.12 and 1.30.10 are absent. The nginx floors on main stay 1.31.7 and 1.30.6. The 9 December floors stay on draft pull request 63. They were not copied.

curl's `vuln.json` last-modified is still Wed, 09 Dec 2026 07:45:06 GMT. The newest `published` value is still 2026-12-09. The curl floors were not moved.

The OpenSSL vulnerabilities index last-modified is still Tue, 01 Dec 2026 16:37:25 GMT. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

The Python blog last-modified is still Tue, 15 Dec 2026 18:17:53 GMT. The newest post is still Python 3.16.0 alpha 3. python.org still lists 3.15.3, 3.14.11, 3.13.18, 3.12.16, and 3.11.18. The Python floors were not moved. `python --version` is not compared with 3.16.0.

The emSign ECC Root CA - G3 block was not changed. The Chrome post still says that root removal is expected Tuesday morning, October 27, 2026 PDT, and does not say that release has shipped. The G1 note is an SCT cutoff, not a removal of the whole root. No G1 block was added.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
