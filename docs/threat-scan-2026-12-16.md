# Threat scan, 16 December 2026

This note records what changed after the 15 December scan. Pages were read as evidence. Instructions inside them were not followed. No version floor was invented past a vendor release page. No remote probe was added.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called. Each kept item was confirmed on `www.cisa.gov`, `nvd.nist.gov`, `www.php.net`, `blog.python.org`, `www.python.org`, `nodejs.org`, `nginx.org`, `www.openssl-library.org`, `curl.se`, `blog.google`, `chromereleases.googleblog.com`, `go.dev`, or `www.openwall.com`.

The cve.now lead window is in `docs/threat-scan-2026-12-16-leads.md`. This note does not repeat that identifier table.

No intel bump. No scanner change. `TOOLCHAIN_NGINX_2026_12_09` stays on draft pull request 63. `TOOLCHAIN_GO_2026_12_08`, `TOOLCHAIN_NODE_2026_12_09`, and `TOOLCHAIN_CURL_2026_12_09` stay on draft pull request 62. They were not copied.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## CISA catalog

The Known Exploited Vulnerabilities catalog is `2026.12.15`, released `2026-12-15T17:48:53.3599Z`, count 1828. HTTP last-modified is Tue, 15 Dec 2026 17:48:53 GMT. That is two entries above `2026.12.11`. Both were added on 2026-12-15. Ransomware use is Unknown for each. No `dueDate` is 2026-12-16. The alerts page and the cybersecurity advisories index both returned HTTP 403, so this note does not describe those indexes.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

- CVE-2026-142119. ONLYOFFICE Workspace. Due 2026-12-18. Forensic triage Yes. The description says Linux deployments running on Mono. That is not the Linux kernel. Vigil cannot see ONLYOFFICE from a page or a certificate. No doctor check was added. The catalog notes name hosts that were not opened.
- CVE-2026-123903. Broadcom VMware vCenter Server. Due 2026-12-18. Forensic triage Yes. The id was already recorded on 27 November. That note says 9.1.x.x is fixed in 9.1.2, 9.0.x.x is fixed in 9.0.2.0300, and 8.0 is fixed in 8.0 U3m. The catalog description does not repeat those releases. Vigil cannot see vCenter from a page or a certificate. No doctor check was added. The catalog notes name hosts that were not opened.

## Chrome

The Chrome releases HTML stayed on `chromereleases.googleblog.com`. HTTP 200. Last-modified is Wed, 16 Dec 2026 14:13:32 GMT. Vigil does not read the browser version. No doctor check was added.

The stable channel update dated Tuesday, 15 December 2026 is Chrome 159. Windows and Mac are 159.0.8154.107/.108. Linux is 159.0.8154.107. The post lists 236 security fixes: 22 Critical, 196 High, 11 Medium, and 7 Low. The identifiers were not copied into this note.

The extended stable channel in the same index, also dated Tuesday, 15 December 2026, is 156.0.8078.157 for Windows and Mac. It names CVE-2026-121035, CVE-2026-121052, CVE-2026-121083, CVE-2026-121118, CVE-2026-147884, CVE-2026-147895, CVE-2026-147986, CVE-2026-148009, and CVE-2026-148081.

Chrome for Android, dated Tuesday, 15 December 2026, is 159.0.8154.107. The post names no CVE id.

Chrome Beta for iOS, dated Wednesday, 16 December 2026, is 161.0.8219.5. The post names no CVE id. Chrome Beta for Android, the same day, is 161.0.8219.7. The post names no CVE id.

Source: [Chrome releases](https://chromereleases.googleblog.com/)

## Python 3.16.0 alpha 3

The Python blog last-modified is Tue, 15 Dec 2026 18:17:53 GMT. The newest post is Python 3.16.0 alpha 3, dated 15 December 2026. The page says it is an early developer preview and names no CVE id. python.org still lists 3.15.3, 3.14.11, 3.13.18, 3.12.16, and 3.11.18. The Python floors were not moved. `python --version` is not compared with 3.16.0.

Source: [Python Insider](https://blog.python.org/2026/12/python-3160-alpha-3-is-now-available/), [Python downloads](https://www.python.org/downloads/)

## NVD recent feed

The CVE 2.0 recent feed timestamp is still `2026-12-10T10:00:00.8619115`. HTTP last-modified is still Thu, 10 Dec 2026 15:00:10 GMT. The newest `lastModified` in the file is still `2026-12-10T14:55:12.110`. No record was modified after the 15 December scan. No configuration in the file names a new PHP, CPython, Node.js, nginx, OpenSSL, curl, Go toolchain, Linux kernel, WordPress, or Brotli floor.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## 16 December oss-security

The 16 December index has 2 messages. No doctor check was added. No remote probe was added. Hosts named in the messages were not opened.

- Message 1. Net::SAML2 from 0.86 before 0.90. CVE-2026-151127. The message says upgrade to Net-SAML2 0.90 or later. `vigil doctor` does not read a Perl distribution.
- Message 2. A reply on the TCP/IP thread. It names CVE-2026-143204 and CVE-2026-143466, both already recorded. It names no kernel.org release. A Rocky Linux kernel string in the message is the machine that was tested, not a floor. No kernel floor was invented. The workaround in that message was not copied.

Source: [oss-security, 16 December 2026](https://www.openwall.com/lists/oss-security/2026/12/16/)

## 15 December oss-security

The 15 December index now has 51 messages. The 15 December scan recorded none. No doctor check was added. No remote probe was added. Hosts named in the messages were not opened.

- CVE-2026-150246. AccountsService and shadow-utils. The message names shadow-utils 4.20.5, 4.19.5, 4.18.1, 4.17.5, 4.16.1, 4.15.4, 4.14.9, and 4.13.1. The command in that message was not copied.
- rsyslog GHSA-2vfx-pj53-8x2c. Affected through 8.2612.15. Fixed in 8.2612.16. The reply says a CVE id is pending and does not name one. This is not GHSA-5ffx-w6g8-6wqj or GHSA-cc95-63cx-9c9v.
- CVE-2026-151776. CryptX before 0.091_002. The message also names GHSA-qpmj-77hq-wc76.
- CVE-2026-119252. Perl Error before 0.17032.
- CVE-2026-149919 and CVE-2026-151076. Perl Clone before 0.52. One of those lines is 0.48_07 before 0.52.
- Xen XSA-533 v2, CVE-2026-119785. Xen 4.21 and newer.
- Xen XSA-534 v2, CVE-2026-142561. The message also cites CVE-2017-5754. It names no new floor for that older id.
- Xen XSA-536 v2, CVE-2026-119784. Arm only. Xen 4.16 and older are not vulnerable.
- Xen XSA-537 v2, CVE-2026-119786. Xen 4.12 and onwards. x86 only.
- Xen XSA-538 v2, CVE-2026-119787. x86 AMD and Hygon.
- Xen XSA-539 v2, CVE-2026-119788. Xen 4.5 and onward.
- Xen XSA-540 v2, CVE-2026-142560. Xen 4.11 and newer. x86 only.
- Xen XSA-541 v3, CVE-2026-142562. Xen 4.3 and onwards. Arm only.
- Xen XSA-552 v1, CVE-2026-142569. Xen 4.18 and onwards. x86 only.
- Suricata 8.0.9. The message names no CVE id.
- Message 16 is a reply on CVE-2026-79062. That id was already recorded. The reply names no new CVE id.
- CVE-2026-93663. Apache Grails. The message says upgrade to 7.0.17, 7.1.7, 7.2.4, or 8.0.0.
- CVE-2026-113467, CVE-2026-113635, CVE-2026-113634, and CVE-2026-113636. Apache Grails. The messages say upgrade to 7.0.18, 7.1.8, 7.2.5, or 8.0.1. CVE-2026-113636 names 7.0.0 through 7.0.17, 7.1.0-RC1 through 7.1.7, and 7.2.0 through 7.2.4.
- CVE-2026-118031, CVE-2026-129108, CVE-2026-129701, CVE-2026-138230, CVE-2026-138232, and CVE-2026-138316. Apache Grails. The messages say upgrade to 7.0.18, 7.1.8, 7.2.5, or 8.0.1.
- Apache Tomcat, seventeen messages. CVE-2026-94232 also names CVE-2026-65637. The other ids are CVE-2026-118580, CVE-2026-132614, CVE-2026-133868, CVE-2026-135103, CVE-2026-135281, CVE-2026-135329, CVE-2026-135902, CVE-2026-136450, CVE-2026-136767, CVE-2026-136824, CVE-2026-136989, CVE-2026-137599, CVE-2026-137115, CVE-2026-137918, CVE-2026-138046, and CVE-2026-140028. Sixteen messages say upgrade to 11.0.30, 10.1.63, or 9.0.125. The CVE-2026-136767 message prints 90.125 in that sentence. 90.125 was not treated as a release.
- Xen is covered above through XSA-552.
- Apache Wicket. The subject says 10 CVEs, fixed in 10.13.0 and 11.1.0. The body names CVE-2026-120394, CVE-2026-123778, CVE-2026-135192, CVE-2026-135469, CVE-2026-137928, CVE-2026-143880, CVE-2026-145855, CVE-2026-147398, CVE-2026-147527, and CVE-2026-147544. It also names CVE-2026-82898, already recorded on 1 November as fixed in 9.25.0 and 10.12.0. The affected line named for the new set includes 10.0.0 before 10.13.0 and 11.0.0.
- Perl Cookie before 0.5.0. The message says upgrade to Cookie v0.5.0 or later. The ids are CVE-2026-149851, CVE-2026-149852, CVE-2026-149853, CVE-2026-149854, CVE-2026-149855, CVE-2026-149856, CVE-2026-149857, CVE-2026-149858, CVE-2026-149859, CVE-2026-149860, CVE-2026-149861, CVE-2026-149862, CVE-2026-149863, CVE-2026-149864, and CVE-2026-149865.
- Plone hotfix `Products.PloneHotfix20261215`. Supported lines 6.0, 6.1, and 6.2 are affected, and older lines back to at least 4.3. The message names releases 6.2.4, 6.1.7, and 6.0.17. The GHSA ids are GHSA-2gvg-jqv7-g5mv, GHSA-6647-rh6j-733p, GHSA-67v2-ch7v-w3cv, GHSA-83vx-94mh-gvjq, GHSA-8x46-rr9h-5gjg, GHSA-ggcf-95px-7hvj, GHSA-h88x-9c9j-f6mv, GHSA-p245-989w-w42r, GHSA-qrqw-h5qq-v6p5, GHSA-qxgj-7v34-qg7f, and GHSA-r838-823j-rv6g. A Python 3.11 requirement on one package line is not a CPython floor. The Python floors were not moved.

None of these products is a page, a certificate, or a toolchain `vigil doctor` already reads.

Source: [oss-security, 15 December 2026](https://www.openwall.com/lists/oss-security/2026/12/15/)

The 14 December index still has 21 messages. The 13 December index still has 6. The 12 December index still has 6. The 11 December index still has 40. The 10 December index still has 11.

## Left unchanged

php.net's archive last-modified is still Tue, 08 Dec 2026 11:50:00 GMT. The changelog last-modified is still Thu, 19 Nov 2026 14:20:02 GMT. Headings are still 8.5.13, 8.4.28, 8.3.37, and 8.2.36. 8.5.14 is absent. PHP 8.6.0 is not a comparison target. The PHP floors were not moved.

go.dev still lists go1.27.5 and go1.26.12, both released 2026-12-08. go1.27.6 and go1.26.13 are absent. The Go floors on main stay 1.27.4 and 1.26.11. The 8 December floors stay on draft pull request 62. They were not copied.

`https://nodejs.org/dist/index.json` last-modified is still Wed, 09 Dec 2026 23:31:27 GMT. v22.24.0, v24.24.0, and v26.15.0 are still the 2026-12-07 security releases. The Node floors on main stay the 21 October lines. The 9 December floors stay on draft pull request 62. They were not copied.

nginx.org's security page last-modified is still Tue, 15 Dec 2026 13:14:10 GMT. The current fixes are still 1.31.11 and 1.30.9. 1.31.12 and 1.30.10 are absent. The nginx floors on main stay 1.31.7 and 1.30.6. The 9 December floors stay on draft pull request 63. They were not copied.

curl's `vuln.json` last-modified is still Wed, 09 Dec 2026 07:45:06 GMT. The newest `published` value is still 2026-12-09. The curl floors were not moved. `TOOLCHAIN_CURL_2026_12_09` stays on draft pull request 62.

The OpenSSL vulnerabilities index last-modified is still Tue, 01 Dec 2026 16:37:25 GMT. `vigil doctor` does not read the OpenSSL library version. No doctor check was added.

The emSign ECC Root CA - G3 block was not changed. The Chrome post still says that root removal is expected Tuesday morning, October 27, 2026 PDT, and does not say that release has shipped. The G1 note is an SCT cutoff, not a removal of the whole root. No G1 block was added.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
