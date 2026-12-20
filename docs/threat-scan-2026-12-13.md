# Threat scan, 13 December 2026

This note records what changed after the 12 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `www.openssl-library.org`, `curl.se`, `blog.google`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-12-13-leads.md`. This note does not repeat that identifier table.

No intel bump. No scanner change. `TOOLCHAIN_NGINX_2026_12_09` stays on draft pull request 63. `TOOLCHAIN_GO_2026_12_08`, `TOOLCHAIN_NODE_2026_12_09`, and `TOOLCHAIN_CURL_2026_12_09` stay on draft pull request 62. `TOOLCHAIN_NGINX_2026_11_23` stays on draft pull request 43. `TOOLCHAIN_NGINX_2026_11_18` and the CVE-2026-115560 comparison stay on draft pull request 38. `TOOLCHAIN_NODE_2026_11_11` stays on draft pull request 30. Those checks were not copied onto this branch.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## CISA catalog

The Known Exploited Vulnerabilities catalog is still `2026.12.11`, released 2026-12-11T20:18:40.5654Z, count 1826. HTTP last-modified is still Fri, 11 Dec 2026 20:18:40 GMT. No entry was added after the 12 December scan. CVE-2026-140097 remains the 11 December addition. The alerts HTML page returned HTTP 403, so this note does not describe that index.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

## NVD recent feed

The CVE 2.0 recent feed timestamp is still `2026-12-10T10:00:00.8619115`. HTTP last-modified is still Thu, 10 Dec 2026 15:00:10 GMT. The newest `lastModified` in the file is still `2026-12-10T14:55:12.110`. No record was modified after the 12 December scan.

No new configuration names the PHP runtime, CPython, the Node.js runtime, nginx, the OpenSSL library, curl, the Go toolchain, WordPress core, Brotli, or `linux:linux_kernel`. Three window identifiers that already have NVD records, and one that is already in the catalog, are in the leads note. None of them is that stack. The Go, Node, curl, nginx, and Python floors were not moved from this feed.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Chrome dev, 11 December 2026

One request for the Chrome releases HTML redirected off `chromereleases.googleblog.com` and that body was discarded. A later request stayed on that host. HTTP 200. Last-modified is Sun, 13 Dec 2026 02:41:26 GMT.

The newest post is still Chrome Dev for Desktop, dated Friday, 11 December 2026. The version is still 161.0.8212.0 for Windows, Mac, and Linux. The post names no CVE id. The Chrome Dev for Android note at the same version is still the next post. No newer post was on the index. Vigil does not read the browser version. No doctor check was added. Hosts linked from the post were not opened.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## 13 December oss-security

The 13 December index has 1 message. No doctor check was added. No remote probe was added. Hosts named only in the message were not opened. Reproduction steps were not copied.

- Merge DICOM Toolkit 5.23.0. The message says four issues can be triggered by a DICOM peer without credentials. It names no CVE id. It says a CVE was requested on 2026-12-11 and is not yet assigned. Finding 1 is fixed in 5.23.0 Patch 01. Findings 2 through 4 have no fix listed. Merge DICOM Toolkit is not a page, a certificate, or a toolchain `vigil doctor` already reads.

Source: [oss-security, 13 December 2026](https://www.openwall.com/lists/oss-security/2026/12/13/)

## 12 December oss-security, messages added after the last scan

The 12 December index now has 6 messages. The first 5 were already recorded. No doctor check was added. No remote probe was added. Hosts named only in the message were not opened. The attached patch was not copied.

- CVE-2026-149590. Emacs since 22.1. The message says Emacs, in its default configuration, executes Lisp from VHDL project files, and that the fix will be in the upcoming Emacs 31.2 release. It is not in the NVD recent feed. `vigil doctor` does not read Emacs.

Source: [oss-security, 12 December 2026](https://www.openwall.com/lists/oss-security/2026/12/12/)

The 11 December index still has 40 messages. The 10 December index still has 11.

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
