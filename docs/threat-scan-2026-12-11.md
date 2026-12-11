# Threat scan, 11 December 2026

This note records what changed after the 10 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `www.openssl-library.org`, `curl.se`, `blog.google`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-12-11-leads.md`. This note does not repeat that identifier table.

No intel bump. No scanner change. `TOOLCHAIN_NGINX_2026_12_09` stays on draft pull request 63. `TOOLCHAIN_GO_2026_12_08`, `TOOLCHAIN_NODE_2026_12_09`, and `TOOLCHAIN_CURL_2026_12_09` stay on draft pull request 62. `TOOLCHAIN_NGINX_2026_11_23` stays on draft pull request 43. `TOOLCHAIN_NGINX_2026_11_18` and the CVE-2026-115560 comparison stay on draft pull request 38. `TOOLCHAIN_NODE_2026_11_11` stays on draft pull request 30. Those checks were not copied onto this branch.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## CISA catalog

The Known Exploited Vulnerabilities catalog is `2026.12.10`, released 2026-12-10T20:48:33.5411Z, count 1825. HTTP last-modified is Thu, 10 Dec 2026 20:48:33 GMT. That is four entries above `2026.12.09`. All four were added on 2026-12-10. Ransomware use is Unknown for each. The alerts HTML page returned HTTP 403, so this note does not describe that index. The catalog notes name hosts that were not opened.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

- CVE-2026-136858. JetBrains TeamCity. Due 2026-12-13. Forensic triage Yes. This identifier was already recorded on the 6 December leads note, with affected lines before 2026.3, 2026.2.3, and 2026.1.7. NVD status is now Analyzed. The description still names those lines and no other product. Vigil cannot see TeamCity from a page or a certificate. No doctor check was added.
- CVE-2026-147577. Fortinet FortiAnalyzer and FortiManager. Due 2026-12-13. Forensic triage Yes. NVD status is Received, with no CPE. The description names FortiAnalyzer and FortiAnalyzer Cloud 8.0.1 through 8.0.2 and 7.6.8, and FortiManager and FortiManager Cloud 8.0.1 through 8.0.2 and 7.6.8. It names no fixed release. Vigil cannot see those products from a page or a certificate. No doctor check was added.
- CVE-2026-0342. Palo Alto Networks PAN-OS. Due 2026-12-24. Forensic triage No. NVD status is Awaiting Analysis, with no CPE. The description names no fixed release. It says Cloud NGFW is not affected. Vigil cannot see PAN-OS from a page or a certificate. No doctor check was added. The hosts in the description were not opened.
- CVE-2026-105519. Microsoft Windows Internet Information Services. Due 2026-12-13. Forensic triage Yes. Not in the NVD recent feed. Vigil cannot see IIS from a page or a certificate. No doctor check was added.

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2026-12-10T10:00:00.8619115`. HTTP last-modified is Thu, 10 Dec 2026 15:00:10 GMT. The newest `lastModified` in the file is `2026-12-10T14:55:12.110`. The 10 December scan saw timestamp `2026-12-10T08:00:00.9612928` and newest `lastModified` `2026-12-10T12:33:47.393`. One hundred fifteen records were modified after that earlier stamp.

No configuration in that set names the PHP runtime, CPython, the Node.js runtime, nginx, the OpenSSL library, curl, the Go toolchain, WordPress core, Brotli, or `linux:linux_kernel`.

Three descriptions in that set match a stack token and are not that product:

- CVE-2026-147640. Awaiting Analysis. No CPE. Traefik 3.0.0 before 3.7.20. The description names the Compress middleware's Brotli writer. This is not the Brotli library. The Node floors were not moved.
- CVE-2026-2574. Awaiting Analysis. No CPE. glib-networking, when the client uses the OpenSSL backend. This is not the OpenSSL library. `vigil doctor` does not read that library version. No doctor check was added.
- CVE-2026-111186. Received. No CPE. orjson 3.12.0 and 3.13.0. The description says unfixed in upstream orjson as of 3.13.0. This is not CPython. The Python floors were not moved. The 11 December oss-security note below names orjson and no CVE id.

The six nginx identifiers from 9 December stay Received with no CPE. CVE-2026-136858 is now Analyzed. CVE-2026-120377 stays Rejected, last modified 2026-12-02. The Go, Node, curl, and nginx floors were not moved from this feed.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Chrome, 11 December 2026

The Chrome releases HTML stayed on `chromereleases.googleblog.com`. HTTP 200. Last-modified is Fri, 11 Dec 2026 12:28:32 GMT.

The new post on that page is Chrome Dev for Android, dated Friday, 11 December 2026. The version is 161.0.8212.0. The post names no CVE id. The 9 December ChromeOS, early stable, and beta notes recorded on 10 December are still the posts under those headings. Vigil does not read the browser version. No doctor check was added.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## 11 December oss-security

The 11 December index has 3 messages. No doctor check was added. No remote probe was added. Hosts named only in the messages were not opened.

- Message 1. orjson. The message names no CVE id. It says there is no patched upstream release. It says affected versions include 3.13.0 and the line from 3.10.6. Do not invent a fixed release. This is not CPython. The Python floors were not moved.
- Message 2. CVE-2026-28920. apple-zlib, Apple's fork of zlib. Not in the NVD recent feed. The message says Apple fixed it in the fork source and names no dotted release. Do not infer a Node, Python, or system zlib floor.
- Message 3. A reply on orjson. It names no CVE id and no fixed release.

Source: [oss-security, 11 December 2026](https://www.openwall.com/lists/oss-security/2026/12/11/)

## 10 December oss-security, messages added after the last scan

The 10 December index now has 11 messages. The first 2 were already recorded. No doctor check was added for the new messages. No remote probe was added. Hosts named only in the messages were not opened. Attached patches were not copied. Workaround text was not copied.

- Samba 4.25.3, 4.24.10, and 4.23.14. The message names CVE-2026-110538, CVE-2026-120972, CVE-2026-126983, CVE-2026-120378, CVE-2026-125627, CVE-2026-125628, CVE-2026-125635, CVE-2026-135111, and CVE-2026-120377. It says CVE-2026-135111 and CVE-2026-120377 were already fixed in 4.25.2 and 4.24.9, and that 4.23.14 fixes them too. CVE-2026-120377 stays Rejected in the NVD recent feed. CVE-2026-120972 is also in today's cve.now window. A whole-token `linux` match on that feed item is this Samba note, not the Linux kernel. `vigil doctor` does not read Samba.
- CVE-2026-132172. Apache Camel Kamelets 4.4.0 before 4.24.0. The message says 4.24.0 is the fix, and that the 4.22.x and 4.18.x lines are not fixed.
- GHSA-cc95-63cx-9c9v. rsyslog imfile. The message says fixed in 8.2612.10, and that releases before 8.2612.10 which have imfile are affected. It names no CVE id.
- CVE-2026-131921. OpenStack Skyline. The message says skyline-apiserver >=1.0.0 <7.0.1, ==8.0.0, and ==9.0.0 are affected. It names no fixed release for 8.0.0 or 9.0.0. Do not invent one.
- CVE-2026-144709. OpenStack Mistral. The message says Mistral >=3.0.0 <21.0.1, ==22.0.0, and ==23.0.0 are affected. It names no fixed release for 22.0.0 or 23.0.0. Do not invent one.
- Xen XSA-544 v2. CVE-2026-145923 and CVE-2026-145927. The 9 December message on this advisory said the CNA covering Linux declined to assign a CVE. These identifiers are the v2 assignment. NVD status for each is Received, with no CPE. Each description says the vulnerability has been resolved and names no released kernel version.
- Xen XSA-545 v2. CVE-2026-145924. NVD status Received, no CPE, no released kernel version in the description.
- Xen XSA-546 v2. CVE-2026-145925. The message says Linux 4.2 or older is not vulnerable, and that systems not using xen-netback are not vulnerable. It names no kernel.org release.
- Xen XSA-547 v2. CVE-2026-145926. The message says Linux 4.6 or older is not vulnerable, and that systems not using xen-netback are not vulnerable. It names no kernel.org release.

No kernel floor was invented. A site scan must not probe a remote kernel.

Source: [oss-security, 10 December 2026](https://www.openwall.com/lists/oss-security/2026/12/10/)

## Left unchanged

php.net's archive last-modified is still Tue, 08 Dec 2026 11:50:00 GMT. The newest security headings are still PHP 8.5.13, 8.4.28, 8.3.37, and 8.2.36. PHP 8.5.14 is absent. PHP 8.6.0 on that page is still the 19 Nov 2026 major release and is not a comparison target. The 8.x changelog last-modified is still Thu, 19 Nov 2026 14:20:02 GMT. The November PHP comparison stays on draft pull request 38.

The Python blog last-modified is still Tue, 08 Dec 2026 16:11:28 GMT. python.org still lists 3.15.3, 3.14.11, 3.13.18, 3.12.16, and 3.11.18. The Python floors were not moved.

`https://nodejs.org/dist/index.json` last-modified is still Wed, 09 Dec 2026 23:31:27 GMT. v22.24.0, v24.24.0, and v26.15.0 are still the security releases dated 2026-12-07. The newest entry is still v27.0.0-alpha.0.3.0, with `security` false. The Node floors on this branch stay at the 21 October check. The 9 December Node check stays on draft pull request 62. `package.json` engines stay on the October lines.

go.dev still lists go1.27.5 and go1.26.12. go1.27.6 and go1.26.13 are absent. The Go floors on this branch stay at the 10 November check and the eMudhra check. The 8 December Go check stays on draft pull request 62.

`https://nginx.org/en/security_advisories.html` last-modified is now Thu, 10 Dec 2026 18:03:26 GMT. `https://nginx.org/en/CHANGES` and `https://nginx.org/en/CHANGES-1.30` last-modified are now Thu, 10 Dec 2026 18:03:21 GMT. Both changes files still open with nginx 1.31.11 and 1.30.9, dated 09 Dec 2026. The six advisories ahead of CVE-2026-132779 are unchanged. 1.31.12 and 1.30.10 are absent. The nginx floors on this branch stay at the 14 October check. The 9 December nginx check stays on draft pull request 63.

`https://curl.se/docs/vuln.json` last-modified is still Wed, 09 Dec 2026 07:45:06 GMT. The newest `published` value is still 2026-12-09. The curl floors on this branch stay at CVE-2026-92392. The 9 December curl check stays on draft pull request 62.

The OpenSSL vulnerabilities index last-modified is still Tue, 01 Dec 2026 16:37:25 GMT. The first rows are still CVE-2026-120665, CVE-2026-120666, CVE-2026-120667, and CVE-2026-123780. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

The emSign ECC Root CA - G3 block was not changed. The Chrome post still says that root removal is expected to be released for all devices Tuesday morning, 27 October 2026 PDT, and does not say that release has shipped. The same post still says certificates that validate to emSign Root CA - G1 and whose earliest signed certificate timestamp is after 16 November 2026 23:59:59 UTC will no longer be trusted by default in Chrome 153 and higher. Certificates with an earlier timestamp are unaffected. That is not a removal of the whole root. No G1 block was added. Vigil cannot see a signed certificate timestamp.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
