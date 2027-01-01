# Threat scan, 21 December 2026

This note records what changed after the 20 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added. No scanner change was made. No advisory file was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `www.openssl-library.org`, `curl.se`, `blog.google`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-12-21-leads.md`. This note does not repeat that identifier table.

The 16 December scan notes stay on open pull request 70. They are not on main. `TOOLCHAIN_NGINX_2026_12_09`, `TOOLCHAIN_GO_2026_12_08`, `TOOLCHAIN_NODE_2026_12_09`, and `TOOLCHAIN_CURL_2026_12_09` are already on main. They were not copied again.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## CISA catalog

The Known Exploited Vulnerabilities catalog is still `2026.12.18`, released `2026-12-18T19:46:51.5617Z`, count 1861. HTTP last-modified is still Fri, 18 Dec 2026 19:46:52 GMT. No entry has `dateAdded` after 2026-12-18.

`dueDate` 2026-12-21 has arrived for eight Mitel entries that were already recorded on 19 December. CVE-2026-155117, CVE-2026-155112, CVE-2026-155111, CVE-2026-146888, CVE-2026-146868, CVE-2026-146859, and CVE-2026-146857 have forensic triage Yes. CVE-2026-146879 has forensic triage No. CVE-2026-146868 also names MiVoice. Ransomware use is Unknown for each. Vigil cannot see those products from a page or a certificate. No doctor check was added. The catalog notes name hosts that were not opened.

`https://www.cisa.gov/news-events/alerts` returned HTTP 403. `https://www.cisa.gov/news-events/cybersecurity-advisories` returned HTTP 403. This note does not describe those indexes.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

## NVD recent feed

The CVE 2.0 recent feed timestamp is `2026-12-21T08:00:00.8133115`. HTTP last-modified is Mon, 21 Dec 2026 13:00:07 GMT. The newest `lastModified` in the file is `2026-12-21T12:50:29.870`. 850 records were modified after the 19 December cutoff `2026-12-19T06:41:38.533`.

No configuration in the file names a new PHP, CPython, Node.js, nginx, OpenSSL, curl, Go toolchain, Linux kernel, WordPress core, or Brotli floor.

Sixteen curl records were published on 20 December 2026: CVE-2026-111481, CVE-2026-111482, CVE-2026-111483, CVE-2026-111484, CVE-2026-111878, CVE-2026-111950, CVE-2026-111951, CVE-2026-111952, CVE-2026-111953, CVE-2026-115528, CVE-2026-115529, CVE-2026-124332, CVE-2026-124334, CVE-2026-124335, CVE-2026-125700, and CVE-2026-125701. Status is Received. None has a CPE. Each identifier is already in `packages/intel/advisories/curl-2026-12-09.json`. curl.se `vuln.json` last-modified is still Wed, 09 Dec 2026 07:45:06 GMT. The curl floors were not moved.

Eighty-nine records modified after that cutoff use the Linux kernel resolved-commit template. Status is Received. None has a CPE. Dotted numbers in those descriptions are test banners, not released kernel lines. CVE-2026-155377 names the wolfSSL Linux kernel module, versions 5.8.0 through 5.9.4. That is not a kernel.org floor. No kernel floor was invented. No doctor check was added.

WordPress plugin records, including CVE-2026-155985 and CVE-2026-155986 from the 20 December leads note, are not WordPress core. PHP-named application records are not the PHP runtime. CVE-2026-156006 and CVE-2026-156024 name Node.js packages, not the Node.js runtime. CVE-2026-154341 and CVE-2026-154342 name wolfSSL, not nginx. The Go, Node, curl, nginx, PHP, and Python floors were not moved from this feed.

The window identifiers that already have NVD records are in the leads note. None is that stack.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Chrome

The Chrome releases HTML stayed on `chromereleases.googleblog.com`. HTTP 200. Last-modified is Mon, 21 Dec 2026 09:53:52 GMT. No post on the index is dated 19, 20, or 21 December. The newest posts are still the 18 December ChromeOS note, browser version 158.0.8127.138, and Chrome Dev for Desktop 162.0.8222.0. Those posts were already recorded. Vigil does not read the browser version. No doctor check was added. Hosts linked from the posts were not opened.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## 21 December oss-security

The 21 December index has no messages.

Source: [oss-security, 21 December 2026](https://www.openwall.com/lists/oss-security/2026/12/21/)

## 20 December oss-security

The 20 December index now has 3 messages. The 20 December scan recorded 2. The new message is CVE-2026-151779, Cache::FileCache before 2.00. The message says upgrade to Cache-Cache 2.00 or later. NVD status is Received, with no CPE. Cache::FileCache is not a page, a certificate, or a toolchain `vigil doctor` already reads. The workaround in that message was not copied. No doctor check was added. No remote probe was added. Hosts named in the message were not opened.

Source: [oss-security, 20 December 2026](https://www.openwall.com/lists/oss-security/2026/12/20/)

The 19 December index still has 3 messages. The 18 December index still has 9. The 17 December index still has 13. The 16 December index still has 17. The 15 December index still has 51. The 14 December index still has 21. The 13 December index still has 6. The 12 December index still has 6. The 11 December index still has 40. The 10 December index still has 11.

## Left unchanged

php.net's releases JSON still lists PHP 8.6.1, dated 17 Dec 2026, tagged security. The changelog last-modified is still Thu, 17 Dec 2026 14:40:02 GMT. The newest changelog versions are still 8.6.1 and 8.5.14. PHP 8.5.15 and 8.6.2 are absent. The PHP floors on main were not moved.

`https://nodejs.org/dist/index.json` last-modified is still Thu, 17 Dec 2026 17:25:30 GMT. v26.15.1 and v27.0.0-alpha.0.4.0 are still the 2026-12-17 releases. The vulnerability index still lists the 17 December JSON.parse post as the newest item. The Node floors on main were not moved.

go.dev still lists go1.27.5 and go1.26.12. go1.27.6 and go1.26.13 are absent. The Go floors on main were not moved. The 10 November floors stay 1.27.4 and 1.26.11.

nginx.org's security page last-modified is still Tue, 15 Dec 2026 13:14:10 GMT. `https://nginx.org/en/CHANGES` and `https://nginx.org/en/CHANGES-1.30` last-modified are still 15 December 2026. Both changes files still open with nginx 1.31.11 and 1.30.9, dated 09 Dec 2026. 1.31.12 and 1.30.10 are absent. The nginx floors on main were not moved. The 14 October floors stay 1.31.7 and 1.30.6.

curl's `vuln.json` last-modified is still Wed, 09 Dec 2026 07:45:06 GMT. The newest `published` value is still 2026-12-09. The curl floors were not moved.

The OpenSSL vulnerabilities index last-modified is still Tue, 01 Dec 2026 16:37:25 GMT. The first rows are still CVE-2026-120665, CVE-2026-120666, CVE-2026-120667, and CVE-2026-123780. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

The Python blog last-modified is still Tue, 15 Dec 2026 18:17:53 GMT. The newest post is still Python 3.16.0 alpha 3. python.org still lists 3.15.3, 3.14.11, 3.13.18, 3.12.16, and 3.11.18. The Python floors were not moved. `python --version` is not compared with 3.16.0.

The emSign ECC Root CA - G3 block was not changed. The Chrome post still says that root removal is expected to be released for all devices Tuesday morning, October 27, 2026 PDT, and does not say that release has shipped. The same post still says certificates that validate to emSign Root CA - G1 and whose earliest signed certificate timestamp is after November 16, 2026 11:59:59 PM UTC will no longer be trusted by default in Chrome 153 and higher. Certificates with an earlier timestamp are unaffected. That is not a removal of the whole root. No G1 block was added. Vigil cannot see a signed certificate timestamp.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
