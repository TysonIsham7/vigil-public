# Threat scan leads, 21 December 2026

This note is the cve.now lead pass for 21 December 2026. The CISA catalog, Chrome, NVD, and the oss-security index are in `docs/threat-scan-2026-12-21.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 53 items because 9 items share the cutoff timestamp and 3 of those sit past the newest 50. The newest item is `2026-12-21T14:41:00.225Z`. The cutoff is `2026-12-21T13:51:00.379Z`. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window. No OSV id was in the window. No `SZB-` id was in the window.

CVE-2026-146654 was already recorded on 7 December as an unverified lead. It was not copied again. CVE-2026-141808, CVE-2026-145404, and CVE-2026-149801 have NVD records and are listed below. The other identifiers in this window were not already recorded in `docs/threat-scan-*.md`, `docs/TODO.md`, an open scan pull request, or `packages/intel/advisories/`.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host as a product on the runtime list or in `packages/intel/advisories/`.

Whole-token matches were one `python`, one `nginx`, three `node`, one `nodejs`, one `go`, one `linux`, and three `mcp`. CVE-2026-156536 matched `python`. CVE-2026-156548 matched `nginx` and `node`. CVE-2026-156551 matched `go`. CVE-2026-156558 matched `linux`. CVE-2026-156562 and CVE-2026-156573 matched `node`. CVE-2026-140948 matched `nodejs`. CVE-2026-156571, CVE-2026-156570, and CVE-2026-156561 matched `mcp`. None of those identifiers has an NVD record. The tokens are not CPython, nginx, Node.js, the Go toolchain, the Linux kernel, or `@modelcontextprotocol/sdk`. No doctor check was added from a token.

## NVD records that name another product

These identifiers are in the window and have NVD records. None is in the CISA catalog. Matched is no. Vigil cannot see these products from a page or a certificate. Vigil does not read the browser version. No doctor check was added.

CVE-2026-145404 is in the NVD recent feed. The other three are on the NVD CVE API and are not in that recent feed.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz), timestamp `2026-12-21T08:00:00.8133115`, and the NVD CVE API on `nvd.nist.gov`.

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| Google Chrome (CVE-2026-141808) | prior to 158.0.8127.107 | no | 2026-12-21T14:41:00.225Z | Analyzed |
| Safari, iOS, iPadOS, macOS, visionOS (CVE-2026-145404) | Safari 27.3, iOS 27.3, iPadOS 27.3, iPadOS 26.7.4, macOS Golden Gate 27.3, visionOS 27.3 | no | 2026-12-21T14:11:00.240Z | Awaiting Analysis |
| DataHub (CVE-2026-146654) | 0.8.34.2 before 1.9.0.3 | no | 2026-12-21T14:11:00.240Z | Awaiting Analysis |
| TUXEDO Control Center (CVE-2026-149801) | 2.1.8 before 3.0.10 | no | 2026-12-21T14:11:00.240Z | Deferred |

CVE-2026-141808 has a CPE for Google Chrome. The other three have no CPE. CVE-2026-145404 names no CPE. The English descriptions name those products. None names a runtime `vigil doctor` already reads.

## 20 December unverified leads

Forty-four of the 49 unverified-lead identifiers from the 20 December leads note are now in the NVD recent feed. Status is Deferred. None has a CPE. The descriptions that name a product do not name the PHP runtime, CPython, Node.js, nginx, curl, the Go toolchain, OpenSSL, WordPress core, or Brotli. CVE-2026-155985 and CVE-2026-155986 name PHP applications, not the PHP runtime. WordPress plugin records in that set are not WordPress core. No doctor check was added.

Five identifiers from that note are still absent from the NVD recent feed and now have NVD CVE API records: CVE-2026-75127 (mx-space mx-core before 15.2.0, Deferred, no CPE), CVE-2026-67601 (Rotor CMS before 14.9.0, Deferred, no CPE), CVE-2026-79724 (IBM Langflow OSS 1.0.0 through 1.11.5, Analyzed), CVE-2025-55680 (Windows Cloud Files Mini Filter Driver, Analyzed), and CVE-2019-13627 (libgcrypt, Modified). None is a runtime `vigil doctor` already reads. No doctor check was added.

## 19 December unverified leads

Fifty-four of the 55 CVE identifiers from the 19 December leads table are now in the NVD recent feed. Thirty-one are Received. Twenty-three are Deferred. None has a CPE. CVE-2026-156006 and CVE-2026-156024 name Node.js packages, not the Node.js runtime. CVE-2026-156008, CVE-2026-156009, and CVE-2026-156014 name PHP applications, not the PHP runtime. CVE-2020-19248 is still absent from the NVD recent feed and stays unverified-lead. `SZB-55F28BE5CB` is not a CVE, GHSA, or OSV id and stays unverified-lead.

The seven identifiers that were still absent from the recent feed on 20 December stay absent from that feed. The NVD CVE API now has each of them: CVE-2026-3012, CVE-2026-2340, and CVE-2026-1933 (Samba), and CVE-2026-18147, CVE-2026-115423, CVE-2026-108122, and CVE-2026-102498 (FreeIPA). Samba and FreeIPA are not a page, a certificate, or a toolchain `vigil doctor` already reads. No doctor check was added.

## Unverified leads

These 49 identifiers were in the window and have no NVD record. They are not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-156533 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156534 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156537 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156536 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156538 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156548 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156551 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156550 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156554 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156552 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156553 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156556 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156555 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156549 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156559 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156557 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156560 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156558 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156562 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156564 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156563 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156566 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156567 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156568 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156565 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156569 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156571 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156570 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156572 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156573 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156574 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156561 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156575 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156576 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156578 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-156577 |  | unknown | 2026-12-21T14:41:00.225Z | unverified-lead |
| CVE-2026-85465 |  | unknown | 2026-12-21T14:31:00.143Z | unverified-lead |
| CVE-2026-140948 |  | unknown | 2026-12-21T14:11:00.240Z | unverified-lead |
| CVE-2026-156592 |  | unknown | 2026-12-21T14:11:00.240Z | unverified-lead |
| CVE-2026-2353 |  | unknown | 2026-12-21T14:11:00.240Z | unverified-lead |
| CVE-2026-141174 |  | unknown | 2026-12-21T13:51:00.379Z | unverified-lead |
| CVE-2026-141175 |  | unknown | 2026-12-21T13:51:00.379Z | unverified-lead |
| CVE-2026-141176 |  | unknown | 2026-12-21T13:51:00.379Z | unverified-lead |
| CVE-2026-141177 |  | unknown | 2026-12-21T13:51:00.379Z | unverified-lead |
| CVE-2026-141178 |  | unknown | 2026-12-21T13:51:00.379Z | unverified-lead |
| CVE-2026-148632 |  | unknown | 2026-12-21T13:51:00.379Z | unverified-lead |
| CVE-2026-141179 |  | unknown | 2026-12-21T13:51:00.379Z | unverified-lead |
| CVE-2026-154845 |  | unknown | 2026-12-21T13:51:00.379Z | unverified-lead |
| CVE-2026-156601 |  | unknown | 2026-12-21T13:51:00.379Z | unverified-lead |

## Left unchanged

The CISA catalog, the Chrome index, and the oss-security index are in `docs/threat-scan-2026-12-21.md`. None of the window identifiers is CVE-2026-151779.

Vendor pages checked on this run did not move a floor. The details are in `docs/threat-scan-2026-12-21.md`.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This lead pass did not confirm a new breach of a service Vigil checks.
