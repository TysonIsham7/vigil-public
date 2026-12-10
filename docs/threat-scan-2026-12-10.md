# Threat scan, 10 December 2026

This note records what changed after the 9 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `www.openssl-library.org`, `curl.se`, `blog.google`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-12-10-leads.md`. This note does not repeat that identifier table.

Intel is `2026.12.10.1`. The scanner change on this day is `TOOLCHAIN_NGINX_2026_12_09`. The 14 October nginx floors stay 1.31.7 and 1.30.6.

`TOOLCHAIN_GO_2026_12_08`, `TOOLCHAIN_NODE_2026_12_09`, and `TOOLCHAIN_CURL_2026_12_09` stay on draft pull request 62. `TOOLCHAIN_NGINX_2026_11_23` stays on draft pull request 43. `TOOLCHAIN_NGINX_2026_11_18` and the CVE-2026-115560 comparison stay on draft pull request 38. `TOOLCHAIN_NODE_2026_11_11` stays on draft pull request 30. Those checks were not copied onto this branch.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## nginx 1.31.11 and 1.30.9

`https://nginx.org/en/security_advisories.html` last-modified is Wed, 09 Dec 2026 15:46:02 GMT. Six advisories now sit ahead of CVE-2026-132779. Each says not vulnerable in 1.31.11+ and 1.30.9+.

`https://nginx.org/en/CHANGES` last-modified is Wed, 09 Dec 2026 15:46:01 GMT. `https://nginx.org/en/CHANGES-1.30` last-modified is Wed, 09 Dec 2026 15:45:56 GMT. Both open with Changes with nginx 1.31.11 and 1.30.9, dated 09 Dec 2026. The security items on those pages are the same six identifiers.

All six are in the NVD recent feed, status Received, with no CPE. The floors are the nginx.org pages.

- CVE-2026-137663. Use-after-free when discarding a request body. Vulnerable: 0.8.21-1.31.10.
- CVE-2026-141128. Segmentation fault in TLS 1.3 keepalive connections. Vulnerable: 1.13.0-1.31.10.
- CVE-2026-141132. Buffer overflow when using `underscores_in_headers`. Vulnerable: 1.23.0-1.31.10.
- CVE-2026-141133. Memory disclosure via `$document_root`. Vulnerable: 0.7.44-1.31.10.
- CVE-2026-141135. Use-after-free in HTTP/3 with OCSP. Vulnerable: 1.25.0-1.31.10.
- CVE-2026-141138. Buffer overflow in `ngx_http_mp4_module`. Vulnerable: 1.21.4-1.31.10.

`vigil doctor` reports `TOOLCHAIN_NGINX_2026_12_09` for a local `nginx -v` below 1.31.11, or below 1.30.9 on the 1.30 line, and `TOOLCHAIN_IMAGE` for an `nginx` or `nginx-unprivileged` image tag in that range. The finding is recommendation-only. A distributor may backport a fix without changing the version string. `TOOLCHAIN_NGINX` is still the 14 October check at 1.31.7 and 1.30.6. nginx 1.31.10 passes that check and fails the new one. A two-component tag on 1.31 or 1.30 is not padded to patch 0. Builds from 0.1.29 through 0.7.43 stay on the October check only. A site scan does not probe a remote nginx.

Source: [nginx security advisories](https://nginx.org/en/security_advisories.html), [CHANGES](https://nginx.org/en/CHANGES), [CHANGES-1.30](https://nginx.org/en/CHANGES-1.30)

**Coverage: covered for a local nginx and an nginx image tag.** The record is `packages/intel/advisories/nginx-2026-12-09.json`.

## CISA catalog

The Known Exploited Vulnerabilities catalog is `2026.12.09`, released 2026-12-09T20:16:27.4496Z, count 1821. HTTP last-modified is Wed, 09 Dec 2026 20:16:27 GMT. That is six entries above `2026.12.08`. All six were added on 2026-12-09. The catalog notes name hosts that were not opened.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

- CVE-2026-23871. Meta Platforms WhatsApp. Due 2026-12-23. Forensic triage No. Ransomware use Unknown. Not in the NVD recent feed. Vigil cannot see WhatsApp from a page or a certificate. No doctor check was added.
- CVE-2026-52910. Linux kernel BPF reuseport race. Due 2026-12-12. Forensic triage Yes. Ransomware use Unknown. Not in the NVD recent feed. The catalog names no unaffected kernel line. No kernel floor was invented. No doctor check was added. A site scan must not probe a remote kernel.
- CVE-2026-142748. Microsoft .NET Framework. Due 2026-12-12. Forensic triage Yes. Ransomware use Unknown. NVD status Analyzed. The CPE is `microsoft:.net_framework`. Vigil cannot see the .NET Framework from a page or a certificate. No doctor check was added.
- CVE-2026-145717. F5 BIG-IP APM. Due 2026-12-12. Forensic triage Yes. Ransomware use Unknown. NVD status Analyzed. Vigil cannot see BIG-IP from a page or a certificate. No doctor check was added.
- CVE-2026-144435. F5 AI Guardrails and Red Team. Due 2026-12-23. Forensic triage No. Ransomware use Unknown. NVD status Analyzed. Vigil cannot see that product from a page or a certificate. No doctor check was added.
- CVE-2026-131530. Cisco Secure Email Gateway. Due 2026-12-12. Forensic triage Yes. Ransomware use Unknown. NVD status Analyzed. Vigil cannot see that product from a page or a certificate. No doctor check was added.

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2026-12-10T08:00:00.9612928`. HTTP last-modified is Thu, 10 Dec 2026 13:00:10 GMT. The newest `lastModified` in the file is `2026-12-10T12:33:47.393`.

No configuration modified after `2026-12-08T22:22:44.163` names the PHP runtime, CPython, the Node.js runtime, nginx, the OpenSSL library, curl, the Go toolchain, WordPress core, Brotli, or `linux:linux_kernel`. Records that name a WordPress plugin are not WordPress core.

The six nginx identifiers above are Received with no CPE. The Node.js identifiers from the 9 December security release are also Received with no CPE. CVE-2026-97044, CVE-2026-97047, CVE-2026-97048, CVE-2026-97049, CVE-2026-97050, and CVE-2026-97053 stay absent. The curl identifiers from 9 December stay absent. The Go, Node, and curl floors were not moved from this feed.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Chrome, 9 December 2026

The Chrome releases HTML stayed on `chromereleases.googleblog.com`. HTTP 200. Last-modified is Wed, 09 Dec 2026 21:39:23 GMT.

The ChromeOS and ChromeOS Flex stable note dated Wednesday, 9 December 2026 is OS version 16868.39.0, browser version 158.0.8127.135. It names CVE-2026-148024 as High. NVD status for that identifier is Awaiting Analysis, with no CPE. The description says Chrome prior to 159.0.8154.58.

The early stable desktop note dated the same day is Chrome 160.0.8195.19/.20 for Windows and Mac. The early stable Android note the same day is Chrome 160.0.8195.35. Vigil does not read the browser version. No doctor check was added.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## 10 December oss-security

The 10 December index has 2 messages. Both are replies. No doctor check was added. No remote probe was added. Hosts named only in the messages were not opened.

- Message 1 is a reply on `@shelf/aws-lambda-libreoffice` through 8.0.5. It names no new CVE id. That package was already on the 8 December index.
- Message 2 is a reply on zip4j. It names CVE-2026-149241, CVE-2026-149242, CVE-2026-149243, CVE-2026-149244, CVE-2026-149245, CVE-2026-149246, and CVE-2026-149247, and says release v2.12.0 fixes them. zip4j is not a page, a certificate, or a toolchain `vigil doctor` already reads.

Source: [oss-security, 10 December 2026](https://www.openwall.com/lists/oss-security/2026/12/10/)

## 9 December oss-security, messages added after the last scan

The 9 December index now has 32 messages. The first 8 were already recorded. No doctor check was added for the new messages. No remote probe was added. Hosts named only in the messages were not opened. Attached patches were not copied.

- Message 9 uses a `NotCVE-` id. That is not a CVE id. No identifier was invented.
- Message 10. Ironic, CVE-2026-122991.
- Message 11. Stork, CVE-2026-112196.
- Message 12. Linux TCP/IP. The message names CVE-2026-143204 and CVE-2026-143466. It names no released kernel version. No kernel floor was invented.
- CVE-2026-123098. Time::Zone before 2.36. The message also names GHSA-978p-9q5g-2633.
- CVE-2026-147192. YAML::Tiny before 1.77.
- CVE-2026-148636. CPAN::Meta::YAML before 0.021.
- CVE-2026-147373. Uniform::HTMX before 0.18.
- Mojo-OAuth2 before 0.002. CVE-2026-145688 and CVE-2026-145689.
- HTTP::Message::Signature. CVE-2026-138259, CVE-2026-147787, and CVE-2026-147788. The message names 0.2.0 and 0.2.1.
- Messages 19 through 22 are Xen advisories XSA-544, XSA-545, XSA-546, and XSA-547. The subjects name Linux. Message 19 says the CNA covering Linux declined to assign a CVE. The messages that were read name an attached patch and no kernel.org release. No kernel floor was invented.
- Message 26. Xen XSA-548, CVE-2026-142565. The message says Xen 4.7 and onwards are vulnerable.
- Apache Airflow provider notes. CVE-2026-140280, CVE-2026-120352, CVE-2026-146866, CVE-2026-141357, CVE-2026-141403, CVE-2026-141125, CVE-2026-149051, and CVE-2026-149052. Those messages name no single fixed release that was copied here.
- Message 29. Apache HTTP Server 2.4.72. The message says upgrade to 2.4.72. It rates the fourteen issues as one critical, four important, four moderate, and five low, and names CVE-2026-137827 as the critical issue. The identifiers are CVE-2026-106165, CVE-2026-121991, CVE-2026-128881, CVE-2026-130807, CVE-2026-130902, CVE-2026-135118, CVE-2026-136280, CVE-2026-137827, CVE-2026-137884, CVE-2026-138782, CVE-2026-138785, CVE-2026-140065, CVE-2026-141404, and CVE-2026-58577. This is not the nginx check. The nginx floors were not moved from this message. `vigil doctor` does not read the Apache HTTP Server version.

`vigil doctor` does not read Perl distributions, Xen, Ironic, Stork, Airflow, or zip4j.

Source: [oss-security, 9 December 2026](https://www.openwall.com/lists/oss-security/2026/12/09/)

The 8 December index still has 19 messages.

## Left unchanged

php.net's archive last-modified is still Tue, 08 Dec 2026 11:50:00 GMT. The 08 Dec 2026 item is still the Balcan PHP 2027 conference announcement. PHP 8.6.0 on that page is still the 19 Nov 2026 major release. The newest security headings are still PHP 8.5.13, 8.4.28, 8.3.37, and 8.2.36. PHP 8.5.14 is absent. PHP 8.6.0 is still not a comparison target. The 8.x changelog last-modified is still Thu, 19 Nov 2026 14:20:02 GMT.

The Python blog last-modified is still Tue, 08 Dec 2026 16:11:28 GMT. python.org still lists 3.15.3, 3.14.11, 3.13.18, 3.12.16, and 3.11.18. The Python floors were not moved.

`https://nodejs.org/dist/index.json` last-modified is now Wed, 09 Dec 2026 23:31:27 GMT. The new entry is v27.0.0-alpha.0.3.0, dated 2026-12-09, with `security` false. v22.24.0, v24.24.0, and v26.15.0 are still the security releases dated 2026-12-07. The Node floors on this branch stay at the 21 October check. The 9 December Node check stays on draft pull request 62. `package.json` engines stay on the October lines.

go.dev still lists go1.27.5 and go1.26.12. go1.27.6 and go1.26.13 are absent. The Go floors on this branch stay at the 10 November check and the eMudhra check. The 8 December Go check stays on draft pull request 62.

`https://curl.se/docs/vuln.json` last-modified is still Wed, 09 Dec 2026 07:45:06 GMT. The newest `published` value is still 2026-12-09. The curl floors on this branch stay at CVE-2026-92392. The 9 December curl check stays on draft pull request 62.

The OpenSSL vulnerabilities index last-modified is still Tue, 01 Dec 2026 16:37:25 GMT. The first rows are still CVE-2026-120665, CVE-2026-120666, CVE-2026-120667, and CVE-2026-123780. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

The emSign ECC Root CA - G3 block was not changed. The Chrome post still says that root removal is expected to be released for all devices Tuesday morning, 27 October 2026 PDT, and does not say that release has shipped. The same post still says certificates that validate to emSign Root CA - G1 and whose earliest signed certificate timestamp is after 16 November 2026 23:59:59 UTC will no longer be trusted by default in Chrome 153 and higher. Certificates with an earlier timestamp are unaffected. That is not a removal of the whole root. No G1 block was added. Vigil cannot see a signed certificate timestamp.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
