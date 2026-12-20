# Threat scan leads, 10 December 2026

This note is the cve.now lead pass for 10 December 2026. The nginx release, the CISA catalog, the Chrome notes, and the oss-security index are in `docs/threat-scan-2026-12-10.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed. The nginx advisory in that other note comes from `nginx.org`, not from this feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 82 items because items that share the cutoff timestamp are kept together. The newest item is `2026-12-10T14:51:00.118Z`. The cutoff is `2026-12-10T14:21:00.046Z`. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window.

None of these 82 identifiers was already recorded in `docs/threat-scan-*.md`, `docs/TODO.md`, an open scan pull request, or `packages/intel/advisories/`.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host as a product on the runtime list or in `packages/intel/advisories/`, except CVE-2026-52910, which is the Linux kernel catalog entry in `docs/threat-scan-2026-12-10.md`. That record names no unaffected kernel line. No doctor check was added from it.

Whole-token matches were three `php`, two `linux`, two `kernel`, and one `nginx`. CVE-2026-52910 is the `linux` and `kernel` match that CISA confirms, and it is not an NVD record. CVE-2026-145928 also matched `linux` and `kernel` and is not in the NVD recent feed. That is not a Linux kernel confirmation. CVE-2026-135497 matched `nginx` and is not in the NVD recent feed. That is not the nginx 1.31.11 release. CVE-2026-149396, CVE-2026-149401, and CVE-2026-149402 matched `php` and are not in the NVD recent feed. That is not the PHP runtime. No doctor check was added from a token.

## Confirmed on oss-security as another product

These ten identifiers are in the window and in the 9 December Apache HTTP Server announcement. The message says 2.4.72 fixes them. None is in the NVD recent feed. Matched is no. This is not the nginx check. No doctor check was added.

Source: [oss-security, 9 December 2026](https://www.openwall.com/lists/oss-security/2026/12/09/29)

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| Apache HTTP Server (CVE-2026-106165) | fixed in 2.4.72 | no | 2026-12-10T14:51:00.118Z | oss-security |
| Apache HTTP Server (CVE-2026-121991) | fixed in 2.4.72 | no | 2026-12-10T14:51:00.118Z | oss-security |
| Apache HTTP Server (CVE-2026-137884) | fixed in 2.4.72 | no | 2026-12-10T14:51:00.118Z | oss-security |
| Apache HTTP Server (CVE-2026-138782) | fixed in 2.4.72 | no | 2026-12-10T14:51:00.118Z | oss-security |
| Apache HTTP Server (CVE-2026-128881) | fixed in 2.4.72 | no | 2026-12-10T14:51:00.118Z | oss-security |
| Apache HTTP Server (CVE-2026-141404) | fixed in 2.4.72 | no | 2026-12-10T14:51:00.118Z | oss-security |
| Apache HTTP Server (CVE-2026-130807) | fixed in 2.4.72 | no | 2026-12-10T14:21:00.046Z | oss-security |
| Apache HTTP Server (CVE-2026-136280) | fixed in 2.4.72 | no | 2026-12-10T14:21:00.046Z | oss-security |
| Apache HTTP Server (CVE-2026-138785) | fixed in 2.4.72 | no | 2026-12-10T14:21:00.046Z | oss-security |
| Apache HTTP Server (CVE-2026-137827) | fixed in 2.4.72 | no | 2026-12-10T14:21:00.046Z | oss-security |

## NVD records that name another product

These four identifiers are in the window and in the NVD recent feed. None has a CPE. The descriptions name firmware and TPM code, not the runtime list. Matched is no. Vigil cannot see these products from a page or a certificate. No doctor check was added.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz), timestamp `2026-12-10T08:00:00.9612928`.

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| Security chip firmware update endpoint (CVE-2026-104206) |  | no | 2026-12-10T14:21:00.046Z | Received |
| TPM disable and wipe (CVE-2026-104210) |  | no | 2026-12-10T14:21:00.046Z | Received |
| TPM disable and wipe (CVE-2026-104209) |  | no | 2026-12-10T14:21:00.046Z | Received |
| Factory mode reset (CVE-2026-104211) |  | no | 2026-12-10T14:21:00.046Z | Received |

## Unverified leads

These identifiers were in the window and were not in the NVD recent feed. They are not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-149523 |  | unknown | 2026-12-10T14:51:00.118Z | unverified-lead |
| CVE-2026-149524 |  | unknown | 2026-12-10T14:51:00.118Z | unverified-lead |
| CVE-2026-149526 |  | unknown | 2026-12-10T14:51:00.118Z | unverified-lead |
| CVE-2026-145928 |  | unknown | 2026-12-10T14:51:00.118Z | unverified-lead |
| CVE-2026-149527 |  | unknown | 2026-12-10T14:51:00.118Z | unverified-lead |
| CVE-2026-149525 |  | unknown | 2026-12-10T14:51:00.118Z | unverified-lead |
| CVE-2026-149305 |  | unknown | 2026-12-10T14:51:00.118Z | unverified-lead |
| CVE-2026-149306 |  | unknown | 2026-12-10T14:51:00.118Z | unverified-lead |
| CVE-2026-141111 |  | unknown | 2026-12-10T14:41:00.291Z | unverified-lead |
| CVE-2026-142352 |  | unknown | 2026-12-10T14:41:00.291Z | unverified-lead |
| CVE-2026-142360 |  | unknown | 2026-12-10T14:41:00.291Z | unverified-lead |
| CVE-2026-142353 |  | unknown | 2026-12-10T14:41:00.291Z | unverified-lead |
| CVE-2026-142355 |  | unknown | 2026-12-10T14:41:00.291Z | unverified-lead |
| CVE-2026-142359 |  | unknown | 2026-12-10T14:41:00.291Z | unverified-lead |
| CVE-2026-142357 |  | unknown | 2026-12-10T14:41:00.291Z | unverified-lead |
| CVE-2026-142358 |  | unknown | 2026-12-10T14:41:00.291Z | unverified-lead |
| CVE-2026-142354 |  | unknown | 2026-12-10T14:41:00.291Z | unverified-lead |
| CVE-2026-142356 |  | unknown | 2026-12-10T14:41:00.291Z | unverified-lead |
| CVE-2026-142361 |  | unknown | 2026-12-10T14:41:00.291Z | unverified-lead |
| CVE-2026-142366 |  | unknown | 2026-12-10T14:41:00.291Z | unverified-lead |
| CVE-2026-142362 |  | unknown | 2026-12-10T14:41:00.291Z | unverified-lead |
| CVE-2026-142363 |  | unknown | 2026-12-10T14:41:00.291Z | unverified-lead |
| CVE-2026-142364 |  | unknown | 2026-12-10T14:41:00.291Z | unverified-lead |
| CVE-2026-142365 |  | unknown | 2026-12-10T14:41:00.291Z | unverified-lead |
| CVE-2026-142368 |  | unknown | 2026-12-10T14:41:00.291Z | unverified-lead |
| CVE-2026-142367 |  | unknown | 2026-12-10T14:41:00.291Z | unverified-lead |
| CVE-2026-148590 |  | unknown | 2026-12-10T14:31:01.073Z | unverified-lead |
| CVE-2026-129693 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-129691 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-142346 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-142345 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-141110 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-142341 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-142344 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-142343 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-135497 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-142342 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-142347 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-148669 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-148587 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-142349 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-142351 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-142384 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-142350 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-142348 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-149394 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-149395 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-149396 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-149398 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-149397 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-149401 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-149400 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-149403 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-149399 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-149402 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-149479 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-149405 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-149480 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-149481 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-149404 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-149483 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-149482 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-149484 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-149552 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-149553 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-149555 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |
| CVE-2026-149554 |  | unknown | 2026-12-10T14:21:00.046Z | unverified-lead |

## Left unchanged

CVE-2026-52910 is the Linux kernel entry added to CISA catalog `2026.12.09`. It is recorded in `docs/threat-scan-2026-12-10.md`. The catalog names no unaffected kernel line. No kernel floor was invented.

The nginx 1.31.11 release is in that other note. None of these 82 identifiers is one of those six nginx CVE ids.

Vendor pages checked on this run did not move a floor except the nginx security release recorded in the other note. The Go, Node, and curl checks from 9 December stay on draft pull request 62 and were not copied.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
