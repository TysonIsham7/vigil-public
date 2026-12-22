# Threat scan, 22 December 2026

This note records what changed after the 21 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added. No scanner change was made. No advisory file was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `www.openssl-library.org`, `curl.se`, `blog.google`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-12-22-leads.md`. This note does not repeat that identifier table.

The 16 December scan notes stay on open pull request 70. The 21 December scan notes stay on open pull request 79. They are not on main. December Node, PHP, nginx, Go, and curl checks are already on main. They were not copied again.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## OpenSSL, 22 December 2026

The OpenSSL vulnerabilities index last-modified is Tue, 22 Dec 2026 14:45:30 GMT. The 21 December scan still saw Tue, 01 Dec 2026 16:37:25 GMT. The first rows are now CVE-2026-120664, CVE-2026-121481, and CVE-2026-95690. Each is severity Low and published 22 December 2026.

The advisory text at `https://openssl-library.org/news/secadv/20261222.txt` last-modified is Tue, 22 Dec 2026 14:45:27 GMT. It says the fixes are in the public repository and that releases containing those fixes are scheduled for 26 January 2027. CVE-2026-95690 and CVE-2026-120664 affect 4.1, 4.0, 3.5, 3.0, 1.1.1, and 1.0.2. The advisory says 4.1 users should upgrade to 4.1.2, 4.0 users to 4.0.5, and 3.5 users to 3.5.11. It says 3.0.25, 1.1.1zl, and 1.0.2zu are for premium support customers only. CVE-2026-121481 affects 4.1 and 4.0 only. The advisory says 3.5, 3.0, 1.1.1, and 1.0.2 are not affected by that issue. FIPS impact is no for each.

`https://openssl-library.org/source/` last-modified is still Tue, 01 Dec 2026 15:07:35 GMT. It still lists openssl-4.1.1, openssl-4.0.4, and openssl-3.5.10. openssl-4.1.2, openssl-4.0.5, and openssl-3.5.11 are absent. Those scheduled versions are not treated as shipped.

NVD lists CVE-2026-120664 as Received, and CVE-2026-121481 and CVE-2026-95690 as Awaiting Analysis. None has a CPE. None is in the NVD recent feed. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

Source: [OpenSSL vulnerabilities](https://www.openssl-library.org/news/vulnerabilities/index.html), [OpenSSL advisory, 22 December 2026](https://openssl-library.org/news/secadv/20261222.txt), [OpenSSL source](https://openssl-library.org/source/)

## CISA catalog

The Known Exploited Vulnerabilities catalog is still `2026.12.18`, released `2026-12-18T19:46:51.5617Z`, count 1861. HTTP last-modified is still Fri, 18 Dec 2026 19:46:52 GMT. No entry has `dateAdded` after 2026-12-18. No entry is due 2026-12-22.

`dueDate` 2026-12-23 is CVE-2026-23871 (WhatsApp) and CVE-2026-144435 (F5 AI Guardrails). `dueDate` 2026-12-24 is CVE-2026-0342 (Palo Alto Networks PAN-OS). Those three were already recorded. Vigil cannot see those products from a page or a certificate. No doctor check was added. The catalog notes name hosts that were not opened.

`https://www.cisa.gov/news-events/alerts` returned HTTP 503. `https://www.cisa.gov/news-events/cybersecurity-advisories` returned HTTP 200. The static HTML had no dated advisory row for 18 through 22 December. This note does not describe that index further.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2026-12-22T08:00:00.9206513`. HTTP last-modified is Tue, 22 Dec 2026 13:00:14 GMT. The newest `lastModified` in the file is `2026-12-22T12:19:25.600`. 1531 records were modified after the 21 December cutoff `2026-12-21T12:50:29.870`.

No configuration in the file names a new PHP, CPython, Node.js, nginx, OpenSSL, curl, Go toolchain, Linux kernel, WordPress core, or Brotli floor.

Two records modified after that cutoff use the Linux kernel resolved-commit template: CVE-2026-145931 and CVE-2026-146105. Status is Received. Neither has a CPE. Neither names a released kernel line. CVE-2026-155377 names the wolfSSL Linux kernel module, versions 5.8.0 through 5.9.4. That is not a kernel.org floor. No kernel floor was invented. No doctor check was added.

WordPress plugin records are not WordPress core. PHP-named application records are not the PHP runtime. Node.js package records are not the Node.js runtime. CVE-2026-156548 names Nginx UI, not nginx. CVE-2026-154341 and CVE-2026-154342 name wolfSSL, not nginx. Curl records already in the 9 December curl advisory were modified again. The curl floors were not moved. The Go, Node, nginx, PHP, and Python floors were not moved from this feed.

The window identifiers that already have NVD records are in the leads note.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Chrome

The Chrome releases HTML stayed on `chromereleases.googleblog.com`. HTTP 200. Last-modified is Tue, 22 Dec 2026 06:54:50 GMT. The new post is Monday, 21 December 2026, Dev Channel Update for ChromeOS / ChromeOS Flex, OS version 16921.7.0, browser version 161.0.8219.10. The post names no CVE id. No post on the index is dated 22 December. Vigil does not read the browser version. No doctor check was added. Hosts linked from the post were not opened.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## 22 December oss-security

The 22 December index has 17 messages. No doctor check was added. No remote probe was added. Hosts named in the messages were not opened. Reproduction steps were not copied.

Message 1 is a discussion of CVE assignment. It names no product release.

Apache Mynewt through 1.15.0: CVE-2026-107233, CVE-2026-107234, CVE-2026-107235, CVE-2026-125413, CVE-2026-125426, and CVE-2026-125427. Each message says upgrade to 1.16.0.

Apache NimBLE through 1.10.0: CVE-2026-107749, CVE-2026-107760, CVE-2026-125416, CVE-2026-125417, CVE-2026-125420, CVE-2026-125421, CVE-2026-125422, CVE-2026-125425, CVE-2026-125428, and CVE-2026-151692. Each message says upgrade to 1.11.0.

Apache Mynewt and Apache NimBLE are not a page, a certificate, or a toolchain `vigil doctor` already reads.

Source: [oss-security, 22 December 2026](https://www.openwall.com/lists/oss-security/2026/12/22/)

## 21 December oss-security

The 21 December index now has 1 message. The 21 December scan recorded none. The message is OpenWrt 25.12.7. It says that release fixes a critical unauthenticated command execution in uhttpd and other default components, and that CVE numbers were still being requested for the uhttpd advisories. The named uhttpd advisories on that message are GHSA-788h-w5m4-j5xv, GHSA-p2hf-3hpj-hfpc, and GHSA-8m22-f4hp-hpp4. The message also names CVE-2026-93007 and other component identifiers. OpenWrt is not a page, a certificate, or a toolchain `vigil doctor` already reads. Hosts named in the message were not opened. No doctor check was added. No remote probe was added.

Source: [oss-security, 21 December 2026](https://www.openwall.com/lists/oss-security/2026/12/21/)

The 20 December index still has 3 messages. The 19 December index still has 3. The 18 December index still has 9. The 17 December index still has 13. The 16 December index still has 17. The 15 December index still has 51. The 14 December index still has 21. The 13 December index still has 6. The 12 December index still has 6. The 11 December index still has 40. The 10 December index still has 11.

## Left unchanged

php.net's releases JSON still lists PHP 8.6.1, dated 17 Dec 2026, tagged security. The changelog last-modified is still Thu, 17 Dec 2026 14:40:02 GMT. The newest changelog versions are still 8.6.1 and 8.5.14. PHP 8.5.15 and 8.6.2 are absent. The PHP floors on main were not moved.

`https://nodejs.org/dist/index.json` last-modified is still Thu, 17 Dec 2026 17:25:30 GMT. v26.15.1 and v27.0.0-alpha.0.4.0 are still the 2026-12-17 releases. The vulnerability index still lists the 17 December JSON.parse post as the newest item. The Node floors on main were not moved.

go.dev still lists go1.27.5 and go1.26.12. go1.27.6 and go1.26.13 are absent. The Go floors on main were not moved. The 10 November floors stay 1.27.4 and 1.26.11.

nginx.org's security page last-modified is still Tue, 15 Dec 2026 13:14:10 GMT. `https://nginx.org/en/CHANGES` and `https://nginx.org/en/CHANGES-1.30` last-modified are still 15 December 2026. Both changes files still open with nginx 1.31.11 and 1.30.9, dated 09 Dec 2026. 1.31.12 and 1.30.10 are absent. The nginx floors on main were not moved. The 14 October floors stay 1.31.7 and 1.30.6.

curl's `vuln.json` last-modified is still Wed, 09 Dec 2026 07:45:06 GMT. The newest `published` value is still 2026-12-09. The curl floors were not moved.

The Python blog last-modified is still Tue, 15 Dec 2026 18:17:53 GMT. The newest post is still Python 3.16.0 alpha 3. python.org still lists 3.15.3, 3.14.11, 3.13.18, 3.12.16, and 3.11.18. The Python floors were not moved. `python --version` is not compared with 3.16.0.

The emSign ECC Root CA - G3 block was not changed. The Chrome post still says that root removal is expected to be released for all devices, and does not say that release has shipped. The same post still says certificates that validate to emSign Root CA - G1 and whose earliest signed certificate timestamp is after November 16, 2026 11:59:59 PM UTC will no longer be trusted by default in Chrome 153 and higher. Certificates with an earlier timestamp are unaffected. That is not a removal of the whole root. No G1 block was added. Vigil cannot see a signed certificate timestamp.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
