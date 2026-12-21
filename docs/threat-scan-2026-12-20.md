# Threat scan, 20 December 2026

This note records what changed after the 19 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added. No scanner change was made. No advisory file was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `www.openssl-library.org`, `curl.se`, `blog.google`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-12-20-leads.md`. This note does not repeat that identifier table.

The 16, 17, 18, and 19 December scan notes are on open pull requests 70, 71, 72, and 73. They are not on main. `TOOLCHAIN_NODE_2026_12_17` stays on pull request 72. `PHP_2026_12_17` stays on draft pull request 71. `TOOLCHAIN_NGINX_2026_12_09` stays on draft pull request 63. `TOOLCHAIN_GO_2026_12_08`, `TOOLCHAIN_NODE_2026_12_09`, and `TOOLCHAIN_CURL_2026_12_09` stay on draft pull request 62. They were not copied.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## CISA catalog

The Known Exploited Vulnerabilities catalog is still `2026.12.18`, released `2026-12-18T19:46:51.5617Z`, count 1861. HTTP last-modified is still Fri, 18 Dec 2026 19:46:52 GMT. No entry has `dateAdded` after 2026-12-18.

`dueDate` 2026-12-20 has arrived for three entries that were already recorded on 18 December. CVE-2026-151754 is Barracuda Email Security Gateway, forensic triage Yes, ransomware use Unknown. CVE-2026-154269 is Drupal Core, forensic triage No, ransomware use Unknown. CVE-2026-133146 is Ping Identity PingAM, forensic triage Yes, ransomware use Unknown. Vigil cannot see those products from a page or a certificate. No doctor check was added. The catalog notes name hosts that were not opened. Drupal Core is not the PHP runtime. The PHP floors were not moved.

`dueDate` 2026-12-21 is still ahead for the Mitel entries added on 18 December.

`https://www.cisa.gov/news-events/alerts` returned HTTP 403. `https://www.cisa.gov/news-events/cybersecurity-advisories` returned HTTP 403. This note does not describe those indexes.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2026-12-20T08:00:01.0174133`. HTTP last-modified is Sun, 20 Dec 2026 13:00:07 GMT. The newest `lastModified` in the file is still `2026-12-19T06:41:38.533`. No record was modified after the 19 December scan.

No configuration in the file names a new PHP, CPython, Node.js, nginx, OpenSSL, curl, Go toolchain, Linux kernel, WordPress core, or Brotli floor. The window identifiers that already have NVD records are in the leads note. Neither is that stack. The Go, Node, curl, nginx, PHP, and Python floors were not moved from this feed.

The 55 CVE identifiers and `SZB-55F28BE5CB` from the 19 December unverified table are still absent from this feed. The seven identifiers that were still absent on 19 December stay absent: CVE-2026-3012, CVE-2026-2340, CVE-2026-1933, CVE-2026-18147, CVE-2026-115423, CVE-2026-108122, and CVE-2026-102498.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Chrome

The Chrome releases HTML stayed on `chromereleases.googleblog.com`. HTTP 200. Last-modified is Sat, 19 Dec 2026 23:29:25 GMT. No post on the index is dated 19 or 20 December. The newest posts are still the 18 December ChromeOS note, browser version 158.0.8127.138, and Chrome Dev for Desktop 162.0.8222.0. Those posts were already recorded. Vigil does not read the browser version. No doctor check was added. Hosts linked from the posts were not opened.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## 20 December oss-security

The 20 December index has 2 messages. No doctor check was added. No remote probe was added. Hosts named in the messages were not opened. Reproduction steps were not copied.

- Apache Traffic Server. The message says 39 vulnerabilities are fixed in 9.2.17 and 10.2.2. The identifiers are CVE-2026-150522, CVE-2026-150523, CVE-2026-150524, CVE-2026-150525, CVE-2026-150526, CVE-2026-150527, CVE-2026-150528, CVE-2026-150529, CVE-2026-150530, CVE-2026-150531, CVE-2026-150532, CVE-2026-150533, CVE-2026-150534, CVE-2026-150535, CVE-2026-150536, CVE-2026-150537, CVE-2026-150538, CVE-2026-150539, CVE-2026-150540, CVE-2026-150541, CVE-2026-150542, CVE-2026-150543, CVE-2026-150544, CVE-2026-150545, CVE-2026-150546, CVE-2026-150547, CVE-2026-150548, CVE-2026-150549, CVE-2026-150550, CVE-2026-150551, CVE-2026-150577, CVE-2026-150578, CVE-2026-150579, CVE-2026-150580, CVE-2026-150581, CVE-2026-150582, CVE-2026-150583, CVE-2026-63715, and CVE-2026-63717. Thirty of those identifiers were unverified leads on 17 December. Nine were not in that leads note: CVE-2026-150522, CVE-2026-150523, CVE-2026-150524, CVE-2026-150525, CVE-2026-150534, CVE-2026-150536, CVE-2026-150543, CVE-2026-150577, and CVE-2026-150582. All 39 are in the NVD recent feed. Status is Awaiting Analysis. None has a CPE. Affected ranges on the message differ by issue. The message says 9.x users should upgrade to 9.2.17 or later, and 10.1.x and 10.2.x users should upgrade to 10.2.2 or later. One issue names only ATS 10.2.0 to 10.2.1. Apache Traffic Server is not nginx. The nginx floors were not moved.
- Samba 4.25.4, 4.24.11, and 4.23.15, released 17 December 2026. The message names CVE-2026-151236, CVE-2026-135115, CVE-2026-125632, CVE-2026-125636, CVE-2026-135112, CVE-2026-142144, CVE-2026-142146, CVE-2026-142145, CVE-2026-142149, CVE-2026-120375, CVE-2026-135113, CVE-2026-142147, CVE-2026-154253, CVE-2026-154254, and CVE-2026-154252. It says this release follows the 10 December releases 4.25.3, 4.24.10, and 4.23.14. CVE-2026-151236 is in the NVD recent feed, status Awaiting Analysis, with no CPE. The other fourteen are not in that feed. Samba is not a page, a certificate, or a toolchain `vigil doctor` already reads.

Source: [oss-security, 20 December 2026](https://www.openwall.com/lists/oss-security/2026/12/20/)

The 19 December index still has 3 messages. The 18 December index still has 9. The 17 December index still has 13. The 16 December index still has 17. The 15 December index still has 51. The 14 December index still has 21. The 13 December index still has 6. The 12 December index still has 6. The 11 December index still has 40. The 10 December index still has 11.

## Left unchanged

php.net's archive last-modified is still Thu, 17 Dec 2026 14:00:00 GMT. The changelog last-modified is still Thu, 17 Dec 2026 14:40:02 GMT. The newest changelog versions are still 8.6.1 and 8.5.14. PHP 8.5.15 and 8.6.2 are absent. The PHP floors on main were not moved.

`https://nodejs.org/dist/index.json` last-modified is still Thu, 17 Dec 2026 17:25:30 GMT. v26.15.1 and v27.0.0-alpha.0.4.0 are still the 2026-12-17 releases. The vulnerability index still lists the 17 December JSON.parse post as the newest item. The Node floors on main were not moved.

go.dev still lists go1.27.5 and go1.26.12. go1.27.6 and go1.26.13 are absent. The Go floors on main stay 1.27.4 and 1.26.11.

nginx.org's security page last-modified is still Tue, 15 Dec 2026 13:14:10 GMT. `https://nginx.org/en/CHANGES` and `https://nginx.org/en/CHANGES-1.30` last-modified are still 15 December 2026. Both changes files still open with nginx 1.31.11 and 1.30.9, dated 09 Dec 2026. 1.31.12 and 1.30.10 are absent. The nginx floors on main stay 1.31.7 and 1.30.6.

curl's `vuln.json` last-modified is still Wed, 09 Dec 2026 07:45:06 GMT. The newest `published` value is still 2026-12-09. The curl floors were not moved.

The OpenSSL vulnerabilities index last-modified is still Tue, 01 Dec 2026 16:37:25 GMT. The first rows are still CVE-2026-120665, CVE-2026-120666, CVE-2026-120667, and CVE-2026-123780. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

The Python blog last-modified is still Tue, 15 Dec 2026 18:17:53 GMT. The newest post is still Python 3.16.0 alpha 3. python.org still lists 3.15.3, 3.14.11, 3.13.18, 3.12.16, and 3.11.18. The Python floors were not moved. `python --version` is not compared with 3.16.0.

The emSign ECC Root CA - G3 block was not changed. The Chrome post still says that root removal is expected to be released for all devices Tuesday morning, October 27, 2026 PDT, and does not say that release has shipped. The same post still says certificates that validate to emSign Root CA - G1 and whose earliest signed certificate timestamp is after November 16, 2026 11:59:59 PM UTC will no longer be trusted by default in Chrome 153 and higher. Certificates with an earlier timestamp are unaffected. That is not a removal of the whole root. No G1 block was added. Vigil cannot see a signed certificate timestamp.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
