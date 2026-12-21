# Threat scan, 18 December 2026

This note records what changed after the 17 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `www.openssl-library.org`, `curl.se`, `blog.google`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-12-18-leads.md`. This note does not repeat that identifier table. CVE-2026-143945 was not in that window. It was confirmed on `nodejs.org`.

Intel is `2026.12.18.1`. The scanner change on this day is `TOOLCHAIN_NODE_2026_12_17`. The 21 October Node floors were not moved. `package.json` engines stay on those October lines. `PHP_2026_12_17` stays on draft pull request 71. `TOOLCHAIN_NGINX_2026_12_09` stays on draft pull request 63. `TOOLCHAIN_GO_2026_12_08`, `TOOLCHAIN_NODE_2026_12_09`, and `TOOLCHAIN_CURL_2026_12_09` stay on draft pull request 62. They were not copied.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## Node.js 26.15.1

`https://nodejs.org/dist/index.json` last-modified is Thu, 17 Dec 2026 17:25:30 GMT. It now lists v26.15.1, dated 2026-12-17, with `security` false, and v27.0.0-alpha.0.4.0, also dated 2026-12-17, with `security` false. v22.24.0, v24.24.0, and v26.15.0 remain the 2026-12-07 security releases.

The vulnerability post at `https://nodejs.org/en/blog/vulnerability/december-2026-json-parse-vulnerability` is HTTP 200. It says Node.js 26.15.1 fixes CVE-2026-143945, rated critical, in `JSON.parse()`. It says every earlier Node.js 26 release is affected, and that the fix shipped in the regular 26.15.1 release on 17 December 2026. It says Node.js 24 and Node.js 22 are not affected. It says Node.js 27 alpha releases up to 27.0.0-alpha.0.3.0 are affected and that 27.0.0-alpha.0.4.0 has the fix. It says upgrading is the fix. The release notes for v26.15.1 do not name the CVE. The index `security` flag is false because the post says the fix shipped in a regular release.

The NVD record is Received, with no CPE. The description says Node.js 26.x is affected and does not name 26.15.1. The floor is the nodejs.org post.

`vigil doctor` reports `TOOLCHAIN_NODE_2026_12_17` for a local Node 26 below 26.15.1, including a pre-release of 26.15.1. The finding is recommendation-only. It does not block a deploy. Node 22, 24, and 27 are not compared. A Node image tag is not compared. `TOOLCHAIN_NODE` is still the 21 October check. The record is `packages/intel/advisories/node-2026-12-17.json`.

Source: [Node.js JSON.parse advisory](https://nodejs.org/en/blog/vulnerability/december-2026-json-parse-vulnerability), [Node dist index](https://nodejs.org/dist/index.json)

**Coverage: covered for a local `node` version on the 26 line.**

## CISA catalog

The Known Exploited Vulnerabilities catalog is `2026.12.17`, released `2026-12-17T20:04:47.4534Z`, count 1853. HTTP last-modified is Thu, 17 Dec 2026 20:04:47 GMT. The 16 December catalog file was last modified Wed, 16 Dec 2026 20:17:57 GMT. That is three entries above `2026.12.16`. All three were added on 2026-12-17. Ransomware use is Unknown for each. Catalog notes name hosts that were not opened. No doctor check was added. Vigil cannot see these products from a page or a certificate.

The alerts index at `https://www.cisa.gov/news-events/alerts` returned HTTP 404. The cybersecurity advisories index returned HTTP 200 and now lists dated rows. The new row is the 17 December alert. That alert names the same three CVE ids. The 10 December ASP.NET alert on that index was already recorded and was not copied.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json), [CISA alert, 17 December 2026](https://www.cisa.gov/news-events/alerts/2026/12/17/cisa-adds-three-known-exploited-vulnerabilities-catalog)

- CVE-2026-151754. Barracuda Email Security Gateway. Due 2026-12-20. Forensic triage Yes.
- CVE-2026-154269. Drupal Core. Due 2026-12-20. Forensic triage No. This is not the PHP runtime. The PHP floors were not moved.
- CVE-2026-133146. Ping Identity PingAM. Due 2026-12-20. Forensic triage Yes.

`dueDate` 2026-12-18 has arrived for CVE-2026-142119 (ONLYOFFICE Workspace) and CVE-2026-123903 (VMware vCenter). Both were already recorded on 16 December. Vigil cannot see either product from a page or a certificate.

## Chrome

The Chrome releases HTML stayed on `chromereleases.googleblog.com`. HTTP 200. Last-modified is Fri, 18 Dec 2026 14:13:32 GMT. Vigil does not read the browser version. No doctor check was added.

Chrome Dev for Android, Friday, 18 December 2026, is 162.0.8222.0. The post names no CVE id.

Chrome for Android, Thursday, 17 December 2026, is 159.0.8154.112. The post says that Android release contains the same security fixes as desktop 159.0.8154.112/.113 on Windows and Mac and 159.0.8154.112 on Linux. It names no separate CVE id.

The stable channel the same day is 159.0.8154.112/.113 for Windows and Mac and 159.0.8154.112 for Linux. The post says 16 security fixes: critical CVE-2026-155242, high CVE-2026-155243, CVE-2026-155244, CVE-2026-155245, CVE-2026-155246, CVE-2026-155247, CVE-2026-155248, CVE-2026-155249, CVE-2026-155250, CVE-2026-155251, CVE-2026-155252, CVE-2026-155253, CVE-2026-155254, and CVE-2026-155255, medium CVE-2026-155256, and low CVE-2026-155257.

Extended stable the same day is 156.0.8078.159 for Windows and Mac. The post says 17 security fixes: critical CVE-2026-155242, high CVE-2026-121185, CVE-2026-130982, CVE-2026-153128, CVE-2026-153232, CVE-2026-153233, CVE-2026-153311, CVE-2026-155244, CVE-2026-155247, CVE-2026-155248, CVE-2026-155250, CVE-2026-155251, CVE-2026-155252, and CVE-2026-155255, medium CVE-2026-155256, and low CVE-2026-121189 and CVE-2026-155257.

ChromeOS LTS the same day is 150.0.7871.323. The post says it includes selected security fixes, including critical CVE-2026-153100 and CVE-2026-153285. Vigil does not read the ChromeOS version.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2026-12-18T08:00:22.7356245`. HTTP last-modified is Fri, 18 Dec 2026 13:15:10 GMT. The newest `lastModified` in the file is `2026-12-18T12:18:49.377`.

No configuration in the file names a new PHP, CPython, nginx, OpenSSL, curl, Go toolchain, Linux kernel, WordPress core, or Brotli floor. The fifteen PHP changelog identifiers from 17 December are now in this file. Status is Awaiting Analysis. None has a CPE. `PHP_2026_12_17` stays on draft pull request 71. It was not copied.

CVE-2026-143945 is the Node.js record above. The seventeen Node.js records named on 17 December are not in this file. The Node floors for 22 and 24 were not moved.

The six Axios records from 17 December are still in this file, with no CPE. CVE-2026-151522 is an additional Axios record, status Awaiting Analysis, no CPE. The description says 0.20.0 before 0.35.0 and 1.0.0 before 1.21.0. The March malicious pins were not moved. A range check against 1.21.0 was not added.

CVE-2026-154864 was an unverified lead on 17 December. It is now Deferred, with no CPE. The description says LiteLLM up to 1.114.0 and names no fixed release. CVE-2026-149240 is Awaiting Analysis, with no CPE and no version. CVE-2026-150479 is Deferred, with no CPE. The description names Loom for AWS before 1.10.3, not the LiteLLM 1.107.0 pin. The 1.107.0 pin was not moved. No doctor check was added.

Records modified after `2026-12-17T00:18:48.260` that mention PHP, nginx, curl, node, or WordPress are not the PHP runtime, nginx, curl, Node.js, or WordPress core. WordPress plugin records were not copied into a plugin list. Seventy-five Linux kernel records in that set say the vulnerability has been resolved and name no released kernel version. CVE-2026-146186 mentions 7.2.11 as a host that already contains a commit. That is not a floor. CVE-2026-145930 was already recorded. No kernel floor was invented.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## 18 December oss-security

The 18 December index has 1 message. No doctor check was added. No remote probe was added. Hosts named in the message were not opened.

Template-Toolkit before 3.107. The message says 3.107 fixes twelve issues: CVE-2026-155034, CVE-2026-155035, CVE-2026-155036, CVE-2026-155037, CVE-2026-155039, CVE-2026-155040, CVE-2026-155041, CVE-2026-155042, CVE-2026-155043, CVE-2026-155044, CVE-2026-155045, and CVE-2026-155046. `vigil doctor` does not read a Perl distribution.

Source: [oss-security, 18 December 2026](https://www.openwall.com/lists/oss-security/2026/12/18/)

## 17 December oss-security, messages added after the last scan

The 17 December index now has 13 messages. The first was already recorded. No doctor check was added for the new messages, other than the Node check above, which comes from `nodejs.org`. No remote probe was added. Hosts named in the messages were not opened. Workarounds in those messages were not copied.

Messages 2 and 3 are replies on CVE-2026-145930. They name no stable kernel line. No kernel floor was invented.

- CVE-2026-154815. Apache IoTDB MCP Server 0.3.0 before 0.4.0. The message says upgrade to 0.4.0. This is not `@modelcontextprotocol/sdk`. The SDK floor was not moved.
- CVE-2026-150752 and CVE-2026-150738. Apache Jena Fuseki through 6.3.0. The messages say upgrade to 6.4.0.
- CVE-2026-154844, CVE-2026-144710, and CVE-2026-145740. OpenStack. The messages name the 2026.1 and 2026.2 series. No dotted package floor was copied.
- Apache SpamAssassin 4.0.3. The message says every listed issue is fixed in 4.0.3. The sixty identifiers are CVE-2026-115939, CVE-2026-115944, CVE-2026-116373, CVE-2026-117480, CVE-2026-117481, CVE-2026-117482, CVE-2026-117483, CVE-2026-117484, CVE-2026-118362, CVE-2026-118416, CVE-2026-118473, CVE-2026-118980, CVE-2026-119454, CVE-2026-119455, CVE-2026-119456, CVE-2026-119464, CVE-2026-120137, CVE-2026-120181, CVE-2026-120182, CVE-2026-120183, CVE-2026-120193, CVE-2026-120392, CVE-2026-120393, CVE-2026-120395, CVE-2026-120396, CVE-2026-133485, CVE-2026-133506, CVE-2026-133529, CVE-2026-133550, CVE-2026-133962, CVE-2026-134621, CVE-2026-134653, CVE-2026-134723, CVE-2026-134724, CVE-2026-134726, CVE-2026-134736, CVE-2026-134737, CVE-2026-134738, CVE-2026-134926, CVE-2026-137282, CVE-2026-137332, CVE-2026-137712, CVE-2026-137808, CVE-2026-138116, CVE-2026-138228, CVE-2026-138233, CVE-2026-138234, CVE-2026-138260, CVE-2026-138548, CVE-2026-138587, CVE-2026-138601, CVE-2026-138680, CVE-2026-140344, CVE-2026-140458, CVE-2026-141153, CVE-2026-145765, CVE-2026-145774, CVE-2026-150048, CVE-2026-92866, and CVE-2026-92875.
- CVE-2026-74910. RackTables 0.22.1. The message says 0.22.1 is the release.
- CVE-2026-143945. Node.js 26. The messages say upgrade the 26 line to 26.15.1 and that 22 and 24 are not affected. The same facts are on the nodejs.org post above.

Source: [oss-security, 17 December 2026](https://www.openwall.com/lists/oss-security/2026/12/17/)

The 16 December index still has 17 messages. The 15 December index still has 51. The 14 December index still has 21. The 13 December index still has 6. The 12 December index still has 6. The 11 December index still has 40. The 10 December index still has 11.

## Left unchanged

php.net's archive last-modified is still Thu, 17 Dec 2026 14:00:00 GMT. The changelog last-modified is still Thu, 17 Dec 2026 14:40:02 GMT. The PHP floors on this pull request were not moved.

go.dev still lists go1.27.5 and go1.26.12, both released 2026-12-08. go1.27.6 and go1.26.13 are absent. The Go floors on main stay 1.27.4 and 1.26.11. The 8 December floors stay on draft pull request 62. They were not copied.

nginx.org's security page last-modified is still Tue, 15 Dec 2026 13:14:10 GMT. The current fixes are still 1.31.11 and 1.30.9. 1.31.12 and 1.30.10 are absent. The nginx floors on main stay 1.31.7 and 1.30.6. The 9 December floors stay on draft pull request 63. They were not copied.

curl's `vuln.json` last-modified is still Wed, 09 Dec 2026 07:45:06 GMT. The newest `published` value is still 2026-12-09. The curl floors were not moved.

The OpenSSL vulnerabilities index last-modified is still Tue, 01 Dec 2026 16:37:25 GMT. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

The Python blog last-modified is still Tue, 15 Dec 2026 18:17:53 GMT. The newest post is still Python 3.16.0 alpha 3. python.org still lists 3.15.3, 3.14.11, 3.13.18, 3.12.16, and 3.11.18. The Python floors were not moved. `python --version` is not compared with 3.16.0.

The emSign ECC Root CA - G3 block was not changed. The Chrome post still says that root removal is expected Tuesday morning, October 27, 2026 PDT, and does not say that release has shipped. The G1 note is an SCT cutoff, not a removal of the whole root. No G1 block was added.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
