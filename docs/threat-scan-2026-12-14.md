# Threat scan, 14 December 2026

This note records what changed after the 13 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `www.openssl-library.org`, `curl.se`, `blog.google`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-12-14-leads.md`. This note does not repeat that identifier table.

No intel bump. No scanner change. `TOOLCHAIN_NGINX_2026_12_09` stays on draft pull request 63. `TOOLCHAIN_GO_2026_12_08`, `TOOLCHAIN_NODE_2026_12_09`, and `TOOLCHAIN_CURL_2026_12_09` stay on draft pull request 62. `TOOLCHAIN_NGINX_2026_11_23` stays on draft pull request 43. `TOOLCHAIN_NGINX_2026_11_18` and the CVE-2026-115560 comparison stay on draft pull request 38. `TOOLCHAIN_NODE_2026_11_11` stays on draft pull request 30. Those checks were not copied onto this branch.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## CISA catalog

The Known Exploited Vulnerabilities catalog is still `2026.12.11`, released 2026-12-11T20:18:40.5654Z, count 1826. HTTP last-modified is still Fri, 11 Dec 2026 20:18:40 GMT. No entry has `dateAdded` after 2026-12-11.

The due date 2026-12-14 has arrived for two entries that were already recorded. CVE-2026-140097 is Vite, added 2026-12-11, forensic triage Yes, ransomware use Unknown. CVE-2026-125160 is TYPO3 CMS, added 2026-11-30, forensic triage No, ransomware use Unknown. Vigil cannot see Vite or TYPO3 from a page or a certificate. No doctor check was added. The catalog notes name hosts that were not opened.

`https://www.cisa.gov/news-events/alerts` returned HTTP 404. The cybersecurity advisories index returned HTTP 200. Its newest row links to the 11 December alert that one vulnerability was added to the catalog. No row is newer than that.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

## NVD recent feed

The CVE 2.0 recent feed timestamp is still `2026-12-10T10:00:00.8619115`. HTTP last-modified is still Thu, 10 Dec 2026 15:00:10 GMT. The newest `lastModified` in the file is still `2026-12-10T14:55:12.110`. No record was modified after the 13 December scan.

No new configuration names the PHP runtime, CPython, the Node.js runtime, nginx, the OpenSSL library, curl, the Go toolchain, WordPress core, Brotli, or `linux:linux_kernel`. The Go, Node, curl, nginx, and Python floors were not moved from this feed.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Chrome releases

The Chrome releases HTML stayed on `chromereleases.googleblog.com`. HTTP 200. Last-modified is Mon, 14 Dec 2026 15:02:47 GMT.

The newest post is still Chrome Dev for Desktop, dated 11 December 2026. The version is still 161.0.8212.0. That post names no CVE id. No post on the index is dated 12, 13, or 14 December. CVE-2026-148024 is on the 9 December early stable post for 158.0.8127.135 and was already recorded. Vigil does not read the browser version. No doctor check was added. Hosts linked from the posts were not opened.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## 14 December oss-security

The 14 December index has 11 messages. No doctor check was added. No remote probe was added. Hosts named only in a message were not opened. Reproduction steps were not copied. None of these identifiers is in the NVD recent feed. Apache Airflow, MediaTek firmware, and the Perl modules below are not a page, a certificate, or a toolchain `vigil doctor` already reads.

Messages 1 and 2 are replies on the MediaTek mt_wifi thread from 12 December. They name no new CVE id and no fixed release.

Messages 3 through 11 are Apache Airflow. Each says upgrade to 3.4.1.

- CVE-2026-101030. Apache Airflow before 3.4.1. The message also names CVE-2026-25219 and CVE-2026-45192.
- CVE-2026-129508. Apache Airflow 3.0.0 before 3.4.1.
- CVE-2026-137659. Apache Airflow 3.0.0 before 3.4.1. The message also names CVE-2026-40961 and says that fix is apache-airflow-core 3.4.1.
- CVE-2026-140278. Apache Airflow before 3.4.1. The message also names CVE-2026-86473.
- CVE-2026-140277. Apache Airflow 3.1.0 before 3.4.1. The message also names CVE-2026-38743.
- CVE-2026-140279. Apache Airflow before 3.4.1.
- CVE-2026-146860. Apache Airflow 3.1.7 before 3.4.1.
- CVE-2026-146861. Apache Airflow 3.2.0 before 3.4.1.
- CVE-2026-146862. Apache Airflow 3.0.0 before 3.4.1.

Source: [oss-security, 14 December 2026](https://www.openwall.com/lists/oss-security/2026/12/14/)

## 13 December oss-security, messages added after the last scan

The 13 December index now has 6 messages. Message 1, Merge DICOM Toolkit 5.23.0, was already recorded. No doctor check was added. No remote probe was added. Hosts named only in a message were not opened. None of the new identifiers is in the NVD recent feed.

- Message 2 is a reply on the Dropbear 2026.95 thread. It names CVE-2026-146431, which is already on the 11 December index, and it names no new CVE id.
- CVE-2026-151084. Image::ExifTool from 13.20 before 13.68. The message says upgrade to Image-ExifTool 13.68 or later.
- CVE-2026-124547 and CVE-2026-124548. Date::Parse before 2.37. The message says upgrade to TimeDate 2.37 or later.
- ClearPress before 2026.12.13. The message names CVE-2026-149260, CVE-2026-149261, CVE-2026-149263, CVE-2026-149264, CVE-2026-149265, CVE-2026-149266, and CVE-2026-149267, and says upgrade to ClearPress 2026.12.13 or later.
- Mail::DKIM2. CVE-2026-129847 is from 0.22 before 0.35. CVE-2026-129848 is from 0.20 before 0.35. CVE-2026-129849 is from 0.18 before 0.35. Those three say upgrade to Mail-DKIM2 0.35 or later. CVE-2026-151122 is from 0.23 before 0.37. That one says upgrade to Mail-DKIM2 0.37 or later.

Source: [oss-security, 13 December 2026](https://www.openwall.com/lists/oss-security/2026/12/13/)

The 12 December index still has 6 messages. The 11 December index still has 40. The 10 December index still has 11.

## Left unchanged

php.net's archive last-modified is still Tue, 08 Dec 2026 11:50:00 GMT. The newest security headings are still PHP 8.5.13, 8.4.28, 8.3.37, and 8.2.36. PHP 8.5.14 is absent. PHP 8.6.0 on that page is still the 19 Nov 2026 major release and is not a comparison target. The 8.x changelog last-modified is still Thu, 19 Nov 2026 14:20:02 GMT. The November PHP comparison stays on draft pull request 38.

The Python blog last-modified is still Tue, 08 Dec 2026 16:11:28 GMT. The newest post is still Python 3.15.3 and 3.14.11. python.org still lists 3.15.3, 3.14.11, 3.13.18, 3.12.16, and 3.11.18. The Python floors were not moved.

`https://nodejs.org/dist/index.json` last-modified is still Wed, 09 Dec 2026 23:31:27 GMT. v22.24.0, v24.24.0, and v26.15.0 are still the security releases dated 2026-12-07. The newest entry is still v27.0.0-alpha.0.3.0, with `security` false. The Node floors on this branch stay at the 21 October check. The 9 December Node check stays on draft pull request 62. `package.json` engines stay on the October lines.

go.dev still lists go1.27.5 and go1.26.12. go1.27.6 and go1.26.13 are absent. The Go floors on this branch stay at the 10 November check and the eMudhra check. The 8 December Go check stays on draft pull request 62.

`https://nginx.org/en/security_advisories.html` last-modified is still Thu, 10 Dec 2026 18:03:26 GMT. `https://nginx.org/en/CHANGES` and `https://nginx.org/en/CHANGES-1.30` last-modified are still Thu, 10 Dec 2026 18:03:21 GMT. Both changes files still open with nginx 1.31.11 and 1.30.9, dated 09 Dec 2026. 1.31.12 and 1.30.10 are absent. The nginx floors on this branch stay at the 14 October check. The 9 December nginx check stays on draft pull request 63.

`https://curl.se/docs/vuln.json` last-modified is still Wed, 09 Dec 2026 07:45:06 GMT. The newest `published` value is still 2026-12-09. The curl floors on this branch stay at CVE-2026-92392. The 9 December curl check stays on draft pull request 62.

The OpenSSL vulnerabilities index last-modified is still Tue, 01 Dec 2026 16:37:25 GMT. The first rows are still CVE-2026-120665, CVE-2026-120666, CVE-2026-120667, and CVE-2026-123780. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

The emSign ECC Root CA - G3 block was not changed. The Chrome post still says that root removal is expected to be released for all devices Tuesday morning, October 27, 2026 PDT, and does not say that release has shipped. The same post still says certificates that validate to emSign Root CA - G1 and whose earliest signed certificate timestamp is after November 16, 2026 11:59:59 PM UTC will no longer be trusted by default in Chrome 153 and higher. Certificates with an earlier timestamp are unaffected. That is not a removal of the whole root. No G1 block was added. Vigil cannot see a signed certificate timestamp.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
