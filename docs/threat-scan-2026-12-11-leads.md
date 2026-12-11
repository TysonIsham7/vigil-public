# Threat scan leads, 11 December 2026

This note is the cve.now lead pass for 11 December 2026. The CISA catalog, the NVD feed, the Chrome dev note, and the oss-security index are in `docs/threat-scan-2026-12-11.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 50 items. The newest item is `2026-12-11T15:01:00.248Z`. The cutoff is `2026-12-11T12:31:00.262Z`. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window.

One identifier in the window, CVE-2026-120972, is the Samba release recorded in `docs/threat-scan-2026-12-11.md`. A whole-token `linux` match on that item is not a Linux kernel confirmation. It was not copied again. The other identifiers were not already recorded in `docs/threat-scan-*.md`, `docs/TODO.md`, an open scan pull request, or `packages/intel/advisories/`.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host as a product on the runtime list or in `packages/intel/advisories/`.

Whole-token matches were seven `wordpress`, three `node`, three `linux`, two `php`, one `python`, one `cpython`, and one `go`. The `linux` match on CVE-2026-120972 is Samba, recorded in the other note. CVE-2026-150108 and CVE-2026-125674 matched `linux` and are not in the NVD recent feed. That is not a Linux kernel confirmation. CVE-2026-147483 matched `python` and `cpython` and is not in the NVD recent feed. That is not CPython. CVE-2026-133326, CVE-2026-135218, and CVE-2026-147697 matched `node` and are not in the NVD recent feed. That is not the Node.js runtime. CVE-2026-149307 and CVE-2026-141082 matched `php` and are not in the NVD recent feed. That is not the PHP runtime. The `wordpress` matches are not in the NVD recent feed. They are not WordPress core. CVE-2023-44487 matched `go` and is not in the NVD recent feed. That is not the Go toolchain. No plugin list was added. No doctor check was added from a token.

## NVD records that name another product

These six identifiers are in the window and in the NVD recent feed. None has a CPE. Matched is no. Vigil cannot see these products from a page or a certificate. No doctor check was added.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz), timestamp `2026-12-10T10:00:00.8619115`.

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| OmniRoute (CVE-2026-149132) | before v3.8.52 | no | 2026-12-11T14:01:00.269Z | Deferred |
| OpenL Studio (CVE-2026-147792) | 5.26.0 before 7.0.0 | no | 2026-12-11T14:01:00.269Z | Received |
| OpenL Studio (CVE-2026-147791) | before 7.0.0 | no | 2026-12-11T14:01:00.269Z | Received |
| Fortinet FortiWeb (CVE-2026-142383) | 8.0.2 through 8.0.5; 7.6.5 through 7.6.9; 7.4.10 through 7.4.12; 7.2.12 | no | 2026-12-11T14:01:00.269Z | Received |
| AREC CI-T10 (CVE-2026-148486) |  | no | 2026-12-11T14:01:00.269Z | Received |
| Archestra Platform (CVE-2026-149088) | through 1.4.48 | no | 2026-12-11T14:01:00.269Z | Received |

## Unverified leads

These identifiers were in the window and were not in the NVD recent feed. They are not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field. The `SZB-` row is not a CVE, GHSA, or OSV id.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-147483 |  | unknown | 2026-12-11T15:01:00.248Z | unverified-lead |
| CVE-2026-110175 |  | unknown | 2026-12-11T14:31:00.661Z | unverified-lead |
| CVE-2026-35017 |  | unknown | 2026-12-11T14:31:00.661Z | unverified-lead |
| CVE-2026-150108 |  | unknown | 2026-12-11T14:31:00.661Z | unverified-lead |
| CVE-2026-22667 |  | unknown | 2026-12-11T14:31:00.661Z | unverified-lead |
| CVE-2026-22668 |  | unknown | 2026-12-11T14:31:00.661Z | unverified-lead |
| CVE-2026-22670 |  | unknown | 2026-12-11T14:31:00.661Z | unverified-lead |
| CVE-2026-56105 |  | unknown | 2026-12-11T14:31:00.661Z | unverified-lead |
| CVE-2026-56107 |  | unknown | 2026-12-11T14:31:00.661Z | unverified-lead |
| CVE-2026-22669 |  | unknown | 2026-12-11T14:31:00.661Z | unverified-lead |
| CVE-2026-56106 |  | unknown | 2026-12-11T14:31:00.661Z | unverified-lead |
| CVE-2026-22671 |  | unknown | 2026-12-11T14:31:00.661Z | unverified-lead |
| CVE-2026-137331 |  | unknown | 2026-12-11T14:21:00.395Z | unverified-lead |
| CVE-2026-143989 |  | unknown | 2026-12-11T14:21:00.395Z | unverified-lead |
| CVE-2026-149999 |  | unknown | 2026-12-11T14:21:00.395Z | unverified-lead |
| CVE-2026-150000 |  | unknown | 2026-12-11T14:21:00.395Z | unverified-lead |
| CVE-2026-150001 |  | unknown | 2026-12-11T14:21:00.395Z | unverified-lead |
| SZB-b53b9adbc1 |  | unknown | 2026-12-11T14:20:00.550Z | unverified-lead |
| CVE-2026-109379 |  | unknown | 2026-12-11T14:01:00.269Z | unverified-lead |
| CVE-2026-133326 |  | unknown | 2026-12-11T14:01:00.269Z | unverified-lead |
| CVE-2026-149307 |  | unknown | 2026-12-11T14:01:00.269Z | unverified-lead |
| CVE-2026-149309 |  | unknown | 2026-12-11T14:01:00.269Z | unverified-lead |
| CVE-2026-149308 |  | unknown | 2026-12-11T14:01:00.269Z | unverified-lead |
| CVE-2026-149437 |  | unknown | 2026-12-11T14:01:00.269Z | unverified-lead |
| CVE-2026-149438 |  | unknown | 2026-12-11T14:01:00.269Z | unverified-lead |
| CVE-2026-149765 |  | unknown | 2026-12-11T14:01:00.269Z | unverified-lead |
| CVE-2026-84612 |  | unknown | 2026-12-11T14:01:00.269Z | unverified-lead |
| CVE-2018-11236 |  | unknown | 2026-12-11T14:01:00.269Z | unverified-lead |
| CVE-2026-147818 |  | unknown | 2026-12-11T14:01:00.269Z | unverified-lead |
| CVE-2023-44487 |  | unknown | 2026-12-11T14:01:00.269Z | unverified-lead |
| CVE-2026-144046 |  | unknown | 2026-12-11T13:11:00.563Z | unverified-lead |
| CVE-2026-144092 |  | unknown | 2026-12-11T13:11:00.563Z | unverified-lead |
| CVE-2026-148132 |  | unknown | 2026-12-11T13:11:00.563Z | unverified-lead |
| CVE-2026-18033 |  | unknown | 2026-12-11T13:01:00.389Z | unverified-lead |
| CVE-2026-18213 |  | unknown | 2026-12-11T13:01:00.389Z | unverified-lead |
| CVE-2026-116547 |  | unknown | 2026-12-11T12:41:00.223Z | unverified-lead |
| CVE-2026-147708 |  | unknown | 2026-12-11T12:41:00.223Z | unverified-lead |
| CVE-2026-125674 |  | unknown | 2026-12-11T12:31:00.262Z | unverified-lead |
| CVE-2026-141082 |  | unknown | 2026-12-11T12:31:00.262Z | unverified-lead |
| CVE-2026-147299 |  | unknown | 2026-12-11T12:31:00.262Z | unverified-lead |
| CVE-2026-135218 |  | unknown | 2026-12-11T12:31:00.262Z | unverified-lead |
| CVE-2026-147697 |  | unknown | 2026-12-11T12:31:00.262Z | unverified-lead |
| CVE-2026-147723 |  | unknown | 2026-12-11T12:31:00.262Z | unverified-lead |

## Left unchanged

The CISA catalog additions for 10 December, the Chrome Dev note, and the oss-security messages are in `docs/threat-scan-2026-12-11.md`. CVE-2026-136858 was already recorded on 6 December and is now in the catalog. It was not in this feed window. The alerts HTML page returned HTTP 403, so this note does not describe that index.

Vendor pages checked on this run did not move a floor. nginx.org's timestamp moved and the 1.31.11 and 1.30.9 advisories are unchanged. The details are in `docs/threat-scan-2026-12-11.md`.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
