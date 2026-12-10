# Threat scan, 3 December 2026

This note records what changed after the 2 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `www.openssl-library.org`, `curl.se`, `blog.google`, `go.dev`, or `www.openwall.com`. The Chrome releases page redirected off `chromereleases.googleblog.com` and was discarded. This note does not describe that index.

The cve.now lead window is in `docs/threat-scan-2026-12-03-leads.md`. This note does not repeat that identifier table.

No scanner change on this day. No intel bump. `TOOLCHAIN_NGINX_2026_11_23` stays on draft pull request 43 and was not copied. `TOOLCHAIN_NGINX_2026_11_18` and the CVE-2026-115560 comparison stay on draft pull request 38 and were not copied. `TOOLCHAIN_NODE_2026_11_11` stays on draft pull request 30 and was not copied.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## Go 1.27.5 and 1.26.12 pre-announcement

`https://go.dev/doc/devel/release` still lists go1.27.4 and go1.26.11, both released 2026-11-10. go1.27.5 and go1.26.12 are absent. The Go floors were not moved. The eMudhra floors were not moved.

An oss-security forward dated 2 December 2026 says Go 1.27.5 and Go 1.26.12 are planned during US business hours on Tuesday, 8 December 2026. It names CVE-2026-97044, CVE-2026-97047, CVE-2026-97048, CVE-2026-97049, CVE-2026-97050, and CVE-2026-97053. It says the fixes are private until those releases. None of the six identifiers is in the NVD recent feed. The hosts named in that forward were not opened. No doctor check was added.

Source: [Go release history](https://go.dev/doc/devel/release), [oss-security, 2 December 2026](https://www.openwall.com/lists/oss-security/2026/12/02/12)

## Node pre-alert, 9 December 2026

The December security page still says the 26.x, 24.x, and 22.x lines will be released on or shortly after Wednesday, 9 December 2026. The highest severity named on each of those lines is HIGH. The page names no CVE id and no dotted fix version. The page's last-updated line is Dec 02, 2026. The footer still labels v26.14.0 as Latest LTS. `https://nodejs.org/dist/index.json` last-modified is still Mon, 30 Nov 2026 23:01:00 GMT. v26.14.0 and v24.23.0 still have `security` false. v22.23.5, v24.22.3, and v26.13.1 are still the security rows. The November security page still contains CVE-2026-106071 and does not contain CVE-2026-123873. The Node floors were not moved.

Source: [Node.js security releases, December 2026](https://nodejs.org/en/blog/vulnerability/december-2026-security-releases)

## CISA catalog

The Known Exploited Vulnerabilities catalog is still `2026.11.30`, released 2026-11-30T19:44:39.2733Z, count 1810. HTTP last-modified is still Mon, 30 Nov 2026 19:44:39 GMT. No entry was added after 2026-11-30. CVE-2026-61500 (Rejetto HTTP File Server) is due 2026-12-03. That due date is today. Forensic triage is Yes. Ransomware use is Unknown. It was already recorded on 1 December. Vigil cannot see HFS from a page or a certificate. No doctor check was added. The catalog notes name hosts that were not opened.

`https://www.cisa.gov/news-events/alerts` returned HTTP 404. `https://www.cisa.gov/news-events/cybersecurity-advisories` returned HTTP 200 and stayed on `www.cisa.gov`. The newest index date is now 2 December 2026. That row is "Defense Critical Infrastructure Community Coordination Guide". The index line names no CVE id. The article was not opened. The 30 November rows are the catalog addition already recorded on 1 December and the agentic-frameworks note already recorded on 2 December.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2026-12-03T08:00:01.686418`. HTTP last-modified is Thu, 03 Dec 2026 13:00:06 GMT. The newest `lastModified` in the file is `2026-12-03T12:18:09.950`. The oldest `lastModified` in the file is `2026-11-25T07:17:19.447`.

No configuration modified after `2026-12-02T12:17:24.940` names a CPE for PHP, CPython, Node.js, nginx, OpenSSL, curl, the Go toolchain, the Linux kernel, WordPress, or Brotli. Thirty-three configurations in that window name Dell Secure Connect Gateway, ImageMagick, Cesanta Mongoose, or LF Projects MLflow. None of those is a toolchain `vigil doctor` already reads.

Six hundred thirty-four Linux kernel records were modified after that cutoff. Each description starts with "In the Linux kernel". Status is Received. None has a CPE. None names a released kernel version. No kernel floor was added. A site scan must not probe a remote kernel.

One hundred descriptions modified after that cutoff contain the word WordPress. None is WordPress core. No plugin list was added.

Descriptions that contain Node.js name node-tar. Those records are not the Node.js runtime. The Node floors were not moved.

CVE-2026-142248 is MLflow. Status is Analyzed. The CPE is `lfprojects:mlflow`. The description names an AI Gateway LiteLLM provider. This is not the 1.107.0 release in `packages/intel/advisories/litellm-1.107.0.json`. No doctor check was added.

CVE-2026-142206 names PyPika through 0.51.1 and a ClickHouse search function. This is not ClickHouse Server. `packages/intel/advisories/clickhouse-cve-2026-116366.json` was not changed.

Thirty-seven of the forty unverified identifiers from the 2 December leads note are now in this feed. None has a CPE. Twenty-one are Received. Ten are Deferred. Five are Awaiting Analysis. CVE-2026-120377 is Rejected. The rejection text says the identifier was rejected upstream. Three stay absent: CVE-2026-85393, CVE-2026-33894, and CVE-2021-3163. Whole-token matches in that set of thirty-seven are not the runtimes. CVE-2026-141094, CVE-2026-140991, and CVE-2026-141093 name Eclipse BaSyx Go Components through 1.1.5. CVE-2026-142153, CVE-2026-142154, and CVE-2026-142155 name CodeIgniter4 before 4.7.5. CVE-2026-35224 names the RSForm!Pro Joomla extension before 3.5.0. The Go and PHP floors were not moved.

The six Go identifiers in the pre-announcement above are not in this feed.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Chrome releases

The first request for `https://chromereleases.googleblog.com/` returned HTTP 302 to `www.google.com`. A second request did the same. The body was discarded. This note does not describe that index. Vigil does not read the browser version. No doctor check was added.

## 3 December oss-security

The 3 December index has 13 messages. None of these products is a page, a certificate, or a toolchain `vigil doctor` already reads. No doctor check was added. No remote probe was added. Hosts named only in the messages were not opened. Patch text and workaround settings in those messages were not copied.

- CVE-2026-133953. Apache TinkerPop gremlin-server 3.4.0 before 3.7.8, and 3.8.0 before 3.8.3. The message says 3.7.8 or 3.8.3 fixes it.
- CVE-2026-134067 and CVE-2026-134127. Apache TinkerPop gremlin-server 3.5.0 before 3.7.8, and 3.8.0 before 3.8.3. The messages say 3.7.8 or 3.8.3 fixes them.
- Roundcube webmail before 1.6.22 and 1.7.7. The message names no CVE id. It says 1.6.22 and 1.7.7 are the releases. No CVE id was invented.
- Linux kernel IPv4 forwarding since v4.16. The message names no CVE id. It says fixes were posted and tested on v7.4-rc1. It names no released kernel version. No kernel floor was invented. The hosts in that message were not opened. No sysctl check was added.
- Apache Camel. The subject says 53 advisories are fixed in 4.18.6, 4.22.3, and 4.24.0. The body names CVE-2026-107485, CVE-2026-107486, CVE-2026-107487, CVE-2026-107489, CVE-2026-107505, CVE-2026-109112, CVE-2026-109120, CVE-2026-109128, CVE-2026-109130, CVE-2026-109146, CVE-2026-110471, CVE-2026-110477, CVE-2026-110480, CVE-2026-110481, CVE-2026-111476, CVE-2026-111556, CVE-2026-111557, CVE-2026-111558, CVE-2026-111580, CVE-2026-112194, CVE-2026-112253, CVE-2026-113632, CVE-2026-114367, CVE-2026-115278, CVE-2026-115674, CVE-2026-115689, CVE-2026-116377, CVE-2026-116379, CVE-2026-116484, CVE-2026-116628, CVE-2026-116629, CVE-2026-117529, CVE-2026-119026, CVE-2026-120397, CVE-2026-120400, CVE-2026-121149, CVE-2026-121883, CVE-2026-122029, CVE-2026-126635, CVE-2026-127042, CVE-2026-128982, CVE-2026-128984, CVE-2026-129893, CVE-2026-129902, CVE-2026-130612, CVE-2026-132828, CVE-2026-132829, CVE-2026-133005, CVE-2026-135915, CVE-2026-135916, CVE-2026-135917, CVE-2026-135918, CVE-2026-135919, and CVE-2026-88901. It says CVE-2026-111580, CVE-2026-135918, and CVE-2026-135919 are fixed in 4.24.0 only. It says the 4.14.x line is end of life and does not get these fixes.
- CVE-2026-92295, CVE-2026-93874, and CVE-2026-93913. Apache Knox 1.6.0 through 2.1.0. The messages say 2.1.1 or 3.0.0 fixes them.
- CVE-2026-93920. Apache Knox 1.1.0 through 2.1.0. The message says 2.1.1 or 3.0.0 fixes it.
- CVE-2026-97633. Apache Knox 0.5.0 through 2.1.0. The message says 2.1.1 or 3.0.0 fixes it.
- CVE-2026-134625. Apache Knox 0.14.0 through 2.1.0. The message says 2.1.1 or 3.0.0 fixes it.
- Message 13 is a reply on the Sun RPC note from 1 December. It names no new CVE id.

Source: [oss-security, 3 December 2026](https://www.openwall.com/lists/oss-security/2026/12/03/)

## 2 December oss-security, messages added after the last scan

The 2 December index had 4 messages on the 2 December scan. It now has 13. The first 4 were already recorded. Message 12 is the Go pre-announcement recorded above. No doctor check was added. No remote probe was added. Hosts named only in the messages were not opened.

Messages 6, 7, and 8 are replies on the Quantum Scan thread. They name no new CVE id.

- CVE-2026-120744. Apache Fineract before 1.16.1. The message says 1.16.1 fixes it.
- GHSA-g53f-qj39-w782 and GHSA-p7vw-m4vm-5cg4. librelp. The first affects 1.2.17 before 1.14.0. The second affects 1.7.0 before 1.14.0. Both notes say 1.14.0 fixes them. The word OpenSSL in those notes is the RELP TLS driver, not the OpenSSL library. The OpenSSL floors were not moved. The advisory hosts in that message were not opened.
- OSSN-0112. Ironic. The message names no CVE id. The affected ranges it writes are `>=36.0.0 <39.0.1`, `>=33.0.0 <35.2.1`, and `<32.2.1`. No separate fixed release was copied from a recommendation line.
- Apache Roller 6.1.8. The subject says 22 vulnerabilities. The body names CVE-2025-24859, CVE-2026-129486, CVE-2026-129487, CVE-2026-129488, CVE-2026-129489, CVE-2026-134176, CVE-2026-134183, CVE-2026-134184, CVE-2026-134185, CVE-2026-134186, CVE-2026-134187, CVE-2026-134188, CVE-2026-134189, CVE-2026-134190, CVE-2026-134626, CVE-2026-134741, CVE-2026-134742, CVE-2026-134743, CVE-2026-134744, CVE-2026-134745, CVE-2026-136676, CVE-2026-138302, and CVE-2026-138303. The message says 6.1.8 fixes them.
- CVE-2026-74250. Ironic `>=35.0.0 <35.2.1` and `>=36.0.0 <39.0.0`. The message says new releases will not be cut for the bugfix/37.0 and bugfix/38.0 branches, and that 2027.1 does not need those patches. No patch text was copied.

Source: [oss-security, 2 December 2026](https://www.openwall.com/lists/oss-security/2026/12/02/)

The 1 December index still has 26 messages. The 30 November index still has 23. All of those were already recorded.

## Left unchanged

`https://www.php.net/archive/2026.php` last-modified is still Thu, 26 Nov 2026 10:13:24 GMT. The newest item is still the phpday 2027 call for papers. 8.5.14 is absent. The PHP floors were not moved. PHP 8.6.0 is still not a comparison target for older lines.

The Python blog last-modified is Tue, 01 Dec 2026 14:31:04 GMT. The newest post is still the 16 November 2026 Transifex note. It is not a security release. python.org still lists 3.15.2, 3.14.10, 3.13.18, 3.12.16, and 3.11.18. 3.14.11, 3.13.19, 3.12.17, and 3.11.19 are absent. The Python floors were not moved.

`https://nginx.org/en/security_advisories.html` last-modified is still Tue, 01 Dec 2026 07:12:28 GMT. The top advisory is still CVE-2026-132779. 1.31.11 and 1.30.9 are absent. The nginx floors were not moved.

`https://www.openssl-library.org/news/vulnerabilities/` last-modified is still Tue, 01 Dec 2026 16:37:25 GMT. The four 1 December advisories are unchanged. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

curl's security page last-modified is still Tue, 10 Nov 2026 09:05:07 GMT. The first row is still CVE-2026-107929. The curl floors were not moved.

The emSign ECC Root CA - G3 block was not changed. The Google post still says that root removal is expected Tuesday morning, October 27, 2026 PDT, and does not say that release has shipped.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
