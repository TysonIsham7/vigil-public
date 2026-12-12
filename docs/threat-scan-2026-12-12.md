# Threat scan, 12 December 2026

This note records what changed after the 11 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `www.openssl-library.org`, `curl.se`, `blog.google`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-12-12-leads.md`. This note does not repeat that identifier table.

No intel bump. No scanner change. `TOOLCHAIN_NGINX_2026_12_09` stays on draft pull request 63. `TOOLCHAIN_GO_2026_12_08`, `TOOLCHAIN_NODE_2026_12_09`, and `TOOLCHAIN_CURL_2026_12_09` stay on draft pull request 62. `TOOLCHAIN_NGINX_2026_11_23` stays on draft pull request 43. `TOOLCHAIN_NGINX_2026_11_18` and the CVE-2026-115560 comparison stay on draft pull request 38. `TOOLCHAIN_NODE_2026_11_11` stays on draft pull request 30. Those checks were not copied onto this branch.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## CISA catalog

The Known Exploited Vulnerabilities catalog is `2026.12.11`, released 2026-12-11T20:18:40.5654Z, count 1826. HTTP last-modified is Fri, 11 Dec 2026 20:18:40 GMT. That is one entry above `2026.12.10`. It was added on 2026-12-11. Ransomware use is Unknown. The alerts HTML page returned HTTP 403, so this note does not describe that index. The catalog notes name hosts that were not opened.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

- CVE-2026-140097. Vite. Due 2026-12-14. Forensic triage Yes. Not in the NVD recent feed. Vigil cannot see Vite from a page or a certificate. No doctor check was added.

## NVD recent feed

The CVE 2.0 recent feed timestamp is still `2026-12-10T10:00:00.8619115`. HTTP last-modified is still Thu, 10 Dec 2026 15:00:10 GMT. The newest `lastModified` in the file is still `2026-12-10T14:55:12.110`. No record was modified after the 11 December scan.

No new configuration names the PHP runtime, CPython, the Node.js runtime, nginx, the OpenSSL library, curl, the Go toolchain, WordPress core, Brotli, or `linux:linux_kernel`. The four window identifiers that already have NVD records are in the leads note. None of them is that stack. The Go, Node, curl, nginx, and Python floors were not moved from this feed.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Chrome dev, 11 December 2026

The Chrome releases HTML stayed on `chromereleases.googleblog.com`. HTTP 200. Last-modified is Sat, 12 Dec 2026 14:05:57 GMT.

The new post on that page is Chrome Dev for Desktop, dated Friday, 11 December 2026. The version is 161.0.8212.0 for Windows, Mac, and Linux. The post names no CVE id. The Chrome Dev for Android note at the same version, recorded on 11 December, is still the next post. Vigil does not read the browser version. No doctor check was added. Hosts linked from the post were not opened.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## CPython CVE-2026-147483

CVE-2026-147483 was an unverified lead on 11 December. Message 36 on the 11 December oss-security index is a forwarded CPython security announce for that id. The subject says `http.client` accepts responses with conflicting Content-Lengths. The message says the severity is medium and names no affected release and no fixed release. It is still absent from the NVD recent feed. python.org still lists 3.15.3, 3.14.11, 3.13.18, 3.12.16, and 3.11.18. The Python floors were not moved. The hosts named in that message were not opened.

Source: [oss-security, 11 December 2026, message 36](https://www.openwall.com/lists/oss-security/2026/12/11/36)

## 12 December oss-security

The 12 December index has 5 messages. No doctor check was added. No remote probe was added. Hosts named only in the messages were not opened. Workaround text was not copied.

- CVE-2026-149992. XML::Parser for Perl, versions before 2.61. The message says upgrade to XML-Parser 2.61 or later. `vigil doctor` does not read a Perl distribution.
- CVE-2026-8246. XML::LibXML for Perl, versions before 2.0210_11. The message says upgrade to XML-LibXML 2.0211 or later, and that 2.0210_11 contains the fix. `vigil doctor` does not read a Perl distribution.
- CVE-2026-136121. Apache Velocity Engine 1.5 before 2.5. The message says 1.5 through 2.4.1 allows a template author to read JVM system properties, and that 2.5 fixes it.
- GLIBC-SA-2026-0037 is CVE-2026-148716. GNU C Library 2.36 and later can read past a DNS response buffer when `RES_NOAAAA` is set. The message names no fixed release. `vigil doctor` does not read the local glibc version. No doctor check was added.
- MediaTek mt_wifi. The message names CVE-2025-20674, CVE-2023-32831, and CVE-2024-20137. It names no new CVE id and no kernel.org release. No kernel floor was invented.

Source: [oss-security, 12 December 2026](https://www.openwall.com/lists/oss-security/2026/12/12/)

## 11 December oss-security, messages added after the last scan

The 11 December index now has 40 messages. The first 3 were already recorded. No doctor check was added for the new messages. No remote probe was added. Hosts named only in the messages were not opened. Workaround text was not copied. Attached patches were not copied.

- Dropbear 2026.95. The message names CVE-2026-146431 and says that release includes the fix. It names no second CVE id. Dropbear is not a toolchain `vigil doctor` already reads.
- CVE-2026-79062. MediaTek mt_wifi. The message names no fixed release. This is not a new kernel floor.
- CVE-2026-148997. Apache Tika 3.0.0-BETA2 through 3.3.2, and 4.0.0-alpha-1 and 4.0.0-beta-1. The message says upgrade to 3.3.3 or 4.0.0.
- CVE-2026-149049. Apache Tika 4.0.0-alpha-1 and 4.0.0-beta-1. The message says 3.x is not affected and says upgrade to 4.0.0.
- CVE-2026-149050. Apache Tika 3.0.0-BETA2 before 3.4.0 and 4.0.0-alpha-1 before 4.2.0. The message says upgrade to 3.4.0 or 4.2.0.
- CVE-2026-149053. Apache Tika 4.0.0 before 4.2.0. The message says 4.0.0 through 4.1.0 and says upgrade to 4.2.0.
- CVE-2026-149058. Apache Tika. The affected header says 2.0.0 before 3.4.0 and 4.0.0-alpha-1 before 4.3.0. The description also says 1.7 through 3.3.3 and 4.0.0-alpha-1 through 4.2.0. The message says upgrade to 3.4.0 or 4.3.0.
- Apache CXF before 4.2.5, 4.1.10, and 3.6.14. The affected lines are 4.2.0 before 4.2.5, 4.0.0 before 4.1.10, and versions before 3.6.14. The messages say upgrade to 4.2.5, 4.1.10, or 3.6.14. The identifiers are CVE-2026-118950, CVE-2026-123794, CVE-2026-123795, CVE-2026-126696, CVE-2026-130013, CVE-2026-130642, CVE-2026-135912, CVE-2026-141273, CVE-2026-145151, CVE-2026-145155, and CVE-2026-146495.
- Apache StreamPipes, upgrade to 0.99.0. CVE-2026-129457, CVE-2026-129458, CVE-2026-129459, CVE-2026-129460, CVE-2026-101297, CVE-2026-102482, CVE-2026-103240, and CVE-2026-105940 affect 0.97.0 before 0.99.0. CVE-2026-53443 affects 0.69.0 through 0.98.0. CVE-2026-46742 names the same 0.69.0 through 0.98.0 range. CVE-2026-59699 names through 0.98.0 and does not name a lower bound. CVE-2026-63049 affects 0.98.0 before 0.99.0. CVE-2026-103874 affects 0.95.0 before 0.99.0. CVE-2026-104987 affects 0.90.0 before 0.99.0.
- MapServer 8.6.7. The message names no CVE id. It names GHSA-5w5w-2385-fggq, GHSA-qw8v-q578-hwx5, GHSA-r94g-g65w-vjxr, GHSA-4jrx-3wx7-6pm4, GHSA-rmjj-g3j8-p473, and GHSA-7j2h-58cc-4c74.
- Xen XSA-549, CVE-2026-142566. Xen 4.9 and later on x86. The resolution is a patch. The message names no release tarball.
- Xen XSA-550, CVE-2026-142567. Xen 4.9 and later on x86. The resolution is a patch. The message names no release tarball.
- Xen XSA-551, CVE-2026-142568. Xen 4.13 and later on x86. The resolution is a patch. The message names no release tarball.
- Message 36 is CVE-2026-147483, recorded above.

Tika, CXF, StreamPipes, MapServer, Dropbear, and Xen are not a page, a certificate, or a toolchain `vigil doctor` already reads. No kernel floor was invented. A site scan must not probe a remote kernel.

Source: [oss-security, 11 December 2026](https://www.openwall.com/lists/oss-security/2026/12/11/)

The 10 December index still has 11 messages.

## Left unchanged

php.net's archive last-modified is still Tue, 08 Dec 2026 11:50:00 GMT. The newest security headings are still PHP 8.5.13, 8.4.28, 8.3.37, and 8.2.36. PHP 8.5.14 is absent. PHP 8.6.0 on that page is still the 19 Nov 2026 major release and is not a comparison target. The 8.x changelog last-modified is still Thu, 19 Nov 2026 14:20:02 GMT. The November PHP comparison stays on draft pull request 38.

The Python blog last-modified is still Tue, 08 Dec 2026 16:11:28 GMT. python.org still lists 3.15.3, 3.14.11, 3.13.18, 3.12.16, and 3.11.18. The Python floors were not moved.

`https://nodejs.org/dist/index.json` last-modified is still Wed, 09 Dec 2026 23:31:27 GMT. v22.24.0, v24.24.0, and v26.15.0 are still the security releases dated 2026-12-07. The newest entry is still v27.0.0-alpha.0.3.0, with `security` false. The Node floors on this branch stay at the 21 October check. The 9 December Node check stays on draft pull request 62. `package.json` engines stay on the October lines.

go.dev still lists go1.27.5 and go1.26.12. go1.27.6 and go1.26.13 are absent. The Go floors on this branch stay at the 10 November check and the eMudhra check. The 8 December Go check stays on draft pull request 62.

`https://nginx.org/en/security_advisories.html` last-modified is still Thu, 10 Dec 2026 18:03:26 GMT. `https://nginx.org/en/CHANGES` and `https://nginx.org/en/CHANGES-1.30` last-modified are still Thu, 10 Dec 2026 18:03:21 GMT. Both changes files still open with nginx 1.31.11 and 1.30.9, dated 09 Dec 2026. 1.31.12 and 1.30.10 are absent. The nginx floors on this branch stay at the 14 October check. The 9 December nginx check stays on draft pull request 63.

`https://curl.se/docs/vuln.json` last-modified is still Wed, 09 Dec 2026 07:45:06 GMT. The newest `published` value is still 2026-12-09. The curl floors on this branch stay at CVE-2026-92392. The 9 December curl check stays on draft pull request 62.

The OpenSSL vulnerabilities index last-modified is still Tue, 01 Dec 2026 16:37:25 GMT. The first rows are still CVE-2026-120665, CVE-2026-120666, CVE-2026-120667, and CVE-2026-123780. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

The emSign ECC Root CA - G3 block was not changed. The Chrome post still says that root removal is expected to be released for all devices Tuesday morning, October 27, 2026 PDT, and does not say that release has shipped. The same post still says certificates that validate to emSign Root CA - G1 and whose earliest signed certificate timestamp is after November 16, 2026 11:59:59 PM UTC will no longer be trusted by default in Chrome 153 and higher. Certificates with an earlier timestamp are unaffected. That is not a removal of the whole root. No G1 block was added. Vigil cannot see a signed certificate timestamp.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
