# Threat scan, 2 December 2026

This note records what changed after the 1 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `www.openssl-library.org`, `curl.se`, `blog.google`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-12-02-leads.md`. This note does not repeat that identifier table.

No scanner change on this day. No intel bump. `TOOLCHAIN_NGINX_2026_11_23` stays on draft pull request 43 and was not copied. `TOOLCHAIN_NGINX_2026_11_18` and the CVE-2026-115560 comparison stay on draft pull request 38 and were not copied. `TOOLCHAIN_NODE_2026_11_11` stays on draft pull request 30 and was not copied.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## OpenSSL, 1 December 2026

`https://www.openssl-library.org/news/vulnerabilities/` last-modified is now Tue, 01 Dec 2026 16:37:25 GMT. It was Tue, 24 Nov 2026 10:07:26 GMT on the 1 December scan. Four advisories were published on 1 December 2026. The oss-security message says patch versions 4.1.1, 4.0.4, and 3.5.10 are released. All four are in the NVD recent feed, status Received, with no CPE. The NVD descriptions do not name a dotted version. The floors below are the vendor page and that oss-security message. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

Source: [OpenSSL vulnerabilities](https://www.openssl-library.org/news/vulnerabilities/), [oss-security, 1 December 2026](https://www.openwall.com/lists/oss-security/2026/12/01/7)

- CVE-2026-120665. Moderate. 4.1.0 before 4.1.1, and 4.0.0 before 4.0.4. The message says 3.5, 3.0, 1.1.1, and 1.0.2 are not affected, and that 4.1 users should upgrade to 4.1.1 and 4.0 users should upgrade to 4.0.4.
- CVE-2026-120666. Low. 4.1.0 before 4.1.1, 4.0.0 before 4.0.4, 3.5.0 before 3.5.10, and 3.0.0 before 3.0.24. The message says 1.1.1 and 1.0.2 are not affected. It says 4.1 users should upgrade to 4.1.1, 4.0 users to 4.0.4, 3.5 users to 3.5.10, and 3.0 users to 3.0.24. The AES-SIV algorithms are not FIPS validated.
- CVE-2026-120667. Moderate. 4.1.0 before 4.1.1, and 4.0.0 before 4.0.4. The message says 3.5, 3.0, 1.1.1, and 1.0.2 are not affected, and that 4.1 users should upgrade to 4.1.1 and 4.0 users should upgrade to 4.0.4. The affected code is outside the FIPS module boundary.
- CVE-2026-123780. Moderate. 4.1.0 before 4.1.1, and 4.0.0 before 4.0.4. The message says 3.5, 3.0, 1.1.1, and 1.0.2 are not affected, and that 4.1 users should upgrade to 4.1.1 and 4.0 users should upgrade to 4.0.4. It says servers in their default configuration are affected, including TLS 1.2 only servers. The affected code is outside the FIPS module boundary.

## Node pre-alert, 9 December 2026

The December security page says the 26.x, 24.x, and 22.x lines will be released on or shortly after Wednesday, 9 December 2026. The highest severity named on each of those lines is HIGH. The page names no CVE id and no dotted fix version. The footer labels v26.14.0 as Latest LTS. `https://nodejs.org/dist/index.json` last-modified is still Mon, 30 Nov 2026 23:01:00 GMT. v26.14.0 and v24.23.0 still have `security` false. v22.23.5, v24.22.3, and v26.13.1 are still the security rows. The November security page still contains CVE-2026-106071 and does not contain CVE-2026-123873. The Node floors were not moved.

Source: [Node.js security releases, December 2026](https://nodejs.org/en/blog/vulnerability/december-2026-security-releases), [oss-security, 2 December 2026](https://www.openwall.com/lists/oss-security/2026/12/02/2)

## CISA catalog

The Known Exploited Vulnerabilities catalog is still `2026.11.30`, released 2026-11-30T19:44:39.2733Z, count 1810. HTTP last-modified is still Mon, 30 Nov 2026 19:44:39 GMT. No entry was added after 2026-11-30. `https://www.cisa.gov/news-events/alerts` returned HTTP 404. `https://www.cisa.gov/news-events/cybersecurity-advisories` returned HTTP 200 and stayed on `www.cisa.gov`. The newest index dates are 30 November 2026. One title on that date is the catalog addition already recorded on 1 December. The other is "Defending Against Malicious Use of Agentic Offensive Frameworks", dated Nov 30, 2026. The index line names no CVE id. The article was not opened. No doctor check was added.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2026-12-02T08:00:01.8488381`. HTTP last-modified is Wed, 02 Dec 2026 13:00:05 GMT. The newest `lastModified` in the file is `2026-12-02T12:17:24.940`. The oldest `lastModified` in the file is `2026-11-24T13:17:21.943`.

No configuration modified after `2026-12-01T12:17:35.830` names a CPE for PHP, CPython, Node.js, nginx, OpenSSL, curl, the Go toolchain, the Linux kernel, WordPress, or Brotli.

Thirty-nine Linux kernel records were modified after that cutoff. Status is Received. None has a CPE. CVE-2026-99983 names GC 9.5.0, 9.4.3, and 9.4.4. Those are not a released kernel version. No kernel floor was added. A site scan must not probe a remote kernel.

Two hundred eighteen descriptions modified after that cutoff contain the word WordPress. None has a CPE. None is WordPress core. No plugin list was added.

Descriptions that contain Node.js name node-tar, cross-spawn, ws, websocket-driver, fast-xml-parser, or another package. None is the Node.js runtime. The Node floors were not moved.

CVE-2026-139876 remains Axios 1.7.6 before 1.21.0. Status is Received, with no CPE. `lastModified` is now `2026-12-01T22:17:58.073`. `DEP_AXIOS_COMPROMISED` remains the exact pins 1.14.1 and 0.30.4. Axios was not compared with 1.21.0.

Five LiteLLM records are Received, with no CPE, and the descriptions name no version: CVE-2026-136536, CVE-2026-136537, CVE-2026-136538, CVE-2026-136539, and CVE-2026-136540. These are not the 1.107.0 release in `packages/intel/advisories/litellm-1.107.0.json`. No doctor check was added.

Records that use the words nginx, curl, or OpenSSL and are not those products:

- CVE-2026-120665, CVE-2026-120666, CVE-2026-120667, and CVE-2026-123780 are the OpenSSL advisories above. A separate record, CVE-2026-127150, names CmpOpenSSL inside CODESYS. That is not the OpenSSL library.
- CVE-2026-82490. Deferred. openIMIS before 2026-10. The description names an nginx header. This is not nginx. The nginx floors were not moved.
- CVE-2026-137182 was already recorded on 1 December. It is Tinyauth, not nginx.
- CVE-2026-133757 was already recorded on 1 December. It is Symfony. The curl floors were not moved.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Chrome releases

The Chrome releases page stayed on `chromereleases.googleblog.com`. The first request returned HTTP 429. A second request returned HTTP 200. Last-modified is now Wed, 02 Dec 2026 13:13:32 GMT. It was Tue, 01 Dec 2026 00:01:01 GMT on the 1 December scan. Vigil does not read the browser version. No doctor check was added. Hosts named in the posts were not opened.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

- Wednesday, 2 December 2026. Chrome Beta 160 for Android, 160.0.8195.6. The post lists no CVE id.
- Tuesday, 1 December 2026. Chrome 158 for Android, 158.0.8127.107. The post says Android releases contain the same security fixes as the corresponding desktop releases, Windows and Mac 158.0.8127.107/.108 and Linux 158.0.8127.107. It does not list CVE ids.
- Tuesday, 1 December 2026. Extended Stable for desktop, 156.0.8078.129 for Windows and Mac. The post says this update includes 151 security fixes: 15 Critical, 126 High, 6 Medium, and 4 Low. The Critical ids are CVE-2026-121229, CVE-2026-141687, CVE-2026-141690, CVE-2026-141711, CVE-2026-141722, CVE-2026-141728, CVE-2026-141751, CVE-2026-141764, CVE-2026-141839, CVE-2026-141840, CVE-2026-141847, CVE-2026-141857, CVE-2026-141877, CVE-2026-141896, and CVE-2026-141903.

## 2 December oss-security

The 2 December index has 4 messages. No doctor check was added. No remote probe was added. Hosts named only in the messages were not opened. Patch instructions in those messages were not copied.

- Samba. The message says security updates for 4.23, 4.24, and 4.25 are scheduled for 2026-12-10. It names no CVE id and no further detail.
- Node.js. The message points at the December pre-alert recorded above. It names no CVE id and no dotted fix version.
- Django. CVE-2026-115868, CVE-2026-119642, CVE-2026-124827, CVE-2026-125673, CVE-2026-127929, CVE-2026-132092, and CVE-2026-132809. The message says the releases are Django 6.1.4, 6.0.11, and 5.2.20, and that supported lines 6.1, 6.0, and 5.2 are affected. It says one issue is a special case of CVE-2010-4534 that regressed in Django 5.0.3. Django is not a page, a certificate, or a toolchain `vigil doctor` already reads.
- CVE-2026-141380. netkit telnetd. The message names Debian package telnet 0.17-42 and earlier, and names no fixed release. It also names CVE-2026-28372 for GNU inetutils telnetd. That is a different product.

Source: [oss-security, 2 December 2026](https://www.openwall.com/lists/oss-security/2026/12/02/)

## 1 December oss-security, messages added after the last scan

The 1 December index had 5 messages on the 1 December scan. It now has 26. The first 5 were already recorded. Message 7 is the OpenSSL advisory recorded above. No doctor check was added. No remote probe was added. Hosts named only in the messages were not opened.

- Exim 4.100.3. The message names no CVE id. It names GCVE-25-2026-11-82-1, severity High, and says 4.100.3 extends the fix in 4.100.2. Exim is not a toolchain `vigil doctor` already reads.
- CVE-2026-141271. Apache Karaf 4.2.7 before 4.4.13. The message says 4.4.12 does not fix it, and that 4.4.13 or 4.5.0 does. The role sentence was not copied.
- illumos. Fifteen CVE ids are now in illumos-gate: CVE-2026-16344, CVE-2026-115530, CVE-2026-115531, CVE-2026-115532, CVE-2026-113871, CVE-2026-113880, CVE-2026-114586, CVE-2026-134177, CVE-2026-136233, CVE-2026-136234, CVE-2026-136236, CVE-2026-136238, CVE-2026-136232, CVE-2026-136237, and CVE-2026-136235. The message names no released version. No floor was invented.
- rsyslog. GHSA-3w8v-2pjp-5r8p, GHSA-pff6-5vr4-hf2h, GHSA-pw82-9r22-hjqg, GHSA-vj8g-x55g-mp3x, GHSA-2j6x-gq6h-q426, GHSA-gp9m-f4cv-wxvg, and GHSA-rj3v-jjhc-8vpf. The fixed field on these notes is the 2026-12-01 daily stable. GHSA-gp9m-f4cv-wxvg also names 8.2612.0 as the next scheduled stable release. GHSA-pff6-5vr4-hf2h and GHSA-rj3v-jjhc-8vpf also say no patched version has yet been assigned. Replies on GHSA-gp9m-f4cv-wxvg, GHSA-rj3v-jjhc-8vpf, and GHSA-2j6x-gq6h-q426 say the fix is in the 2026-12-01 daily stable. rsyslog is not a toolchain `vigil doctor` already reads.
- Apache NiFi. CVE-2026-97733, CVE-2026-97734, CVE-2026-107164, CVE-2026-107163, CVE-2026-107165, CVE-2026-111725, CVE-2026-116607, and CVE-2026-116636. Affected ranges end at 2.12.0. The messages say upgrade to 2.13.0.
- CVE-2026-104357. The message scopes this id to libtirpc and names no fixed release.

Source: [oss-security, 1 December 2026](https://www.openwall.com/lists/oss-security/2026/12/01/)

The 30 November index still has 23 messages. All 23 were already recorded.

## Left unchanged

`https://www.php.net/archive/2026.php` last-modified is still Thu, 26 Nov 2026 10:13:24 GMT. The newest item is still the phpday 2027 call for papers. 8.5.14 is absent. The PHP floors were not moved. PHP 8.6.0 is still not a comparison target for older lines.

`https://go.dev/doc/devel/release` still lists go1.27.4 and go1.26.11, both released 2026-11-10. go1.27.5 and go1.26.12 are absent. The Go floors were not moved. The eMudhra floors were not moved.

The Python blog last-modified is still Tue, 01 Dec 2026 14:31:00 GMT. The newest post is still the 16 November 2026 Transifex note. It is not a security release. python.org still lists 3.15.2, 3.14.10, 3.13.18, 3.12.16, and 3.11.18. 3.14.11, 3.13.19, 3.12.17, and 3.11.19 are absent. The Python floors were not moved.

`https://nginx.org/en/security_advisories.html` last-modified is still Tue, 01 Dec 2026 07:12:28 GMT. The top advisory is still CVE-2026-132779. 1.31.11 and 1.30.9 are absent. The nginx floors were not moved.

curl's security page last-modified is still Tue, 10 Nov 2026 09:05:07 GMT. The first row is still CVE-2026-107929. The curl floors were not moved.

The emSign ECC Root CA - G3 block was not changed. The Google post still says that root removal is expected Tuesday morning, October 27, 2026 PDT, and does not say that release has shipped.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
