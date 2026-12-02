# Threat scan leads, 2 December 2026

This note is the cve.now lead pass for 2 December 2026. The OpenSSL advisories, the Node pre-alert, the Chrome channel notes, and the oss-security index are in `docs/threat-scan-2026-12-02.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 50 items. One item matched two CVE identifiers, so this pass extracted 51 identifiers. Two were already recorded and are not in the tables. Nine are in the NVD table. Forty stay unverified-lead. The newest item is `2026-12-02T15:01:13.738Z`. The cutoff is `2026-12-02T13:51:13.887Z`. Four items share that cutoff. One is in the window. Three were not copied. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id and no OSV id was in the window.

Two identifiers in the window were already recorded. CVE-2026-133641 is Apache Struts, on the 30 November scan. CVE-2026-86154 is Apache Jena through 6.2.0, on the 24 November scan. They were not copied again. The other identifiers were not already recorded in `docs/threat-scan-*.md`, `docs/TODO.md`, an open scan pull request, or `packages/intel/advisories/`.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host as a product on the runtime list or in `packages/intel/advisories/`.

Whole-token matches were three `go`, three `php`, and one `node`. CVE-2026-141094, CVE-2026-140991, and CVE-2026-141093 matched `go`. CVE-2026-142155, CVE-2026-142154, and CVE-2026-35224 matched `php`. One item matched `node` and carries CVE-2026-85393 and CVE-2026-33894. None of those identifiers is in the NVD recent feed. That is not a Go, PHP, or Node confirmation. No doctor check was added from a token.

## NVD records that name another product

These nine identifiers are in the window and in the NVD recent feed. None has a CPE. Matched is no. Vigil cannot see Firefox, Thunderbird, Devolutions Remote Desktop Manager, or Allot Subscriber Management Platform from a page or a certificate. No doctor check was added.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz), timestamp `2026-12-02T08:00:01.8488381`.

| Product | Version | Matched | Date | NVD status |
| --- | --- | --- | --- | --- |
| Firefox (CVE-2026-135607) | Firefox 161 and Thunderbird 161 | no | 2026-12-02T15:01:13.738Z | Deferred |
| Firefox (CVE-2026-135608) | Firefox 161, Firefox ESR 153.8, Thunderbird 161, and Thunderbird 153.8 | no | 2026-12-02T15:01:13.738Z | Deferred |
| Firefox (CVE-2026-135603) | Firefox 161, Firefox ESR 153.8, Thunderbird 161, and Thunderbird 153.8 | no | 2026-12-02T14:51:13.593Z | Deferred |
| Firefox (CVE-2026-135606) | Firefox 161, Firefox ESR 153.8, Thunderbird 161, and Thunderbird 153.8 | no | 2026-12-02T14:51:13.593Z | Deferred |
| Firefox (CVE-2026-135605) | Firefox 161, Firefox ESR 153.8, Thunderbird 161, and Thunderbird 153.8 | no | 2026-12-02T14:51:13.593Z | Deferred |
| Firefox (CVE-2026-135601) | Firefox 161, Firefox ESR 153.8, Thunderbird 161, and Thunderbird 153.8 | no | 2026-12-02T14:21:13.617Z | Deferred |
| Firefox (CVE-2026-135602) | Firefox 161 and Thunderbird 161 | no | 2026-12-02T14:21:13.617Z | Deferred |
| Allot Subscriber Management Platform (CVE-2026-136271) | 18.3.53 | no | 2026-12-02T14:01:13.563Z | Received |
| Devolutions Remote Desktop Manager (CVE-2026-133865) | 2026.3.18.0 and earlier | no | 2026-12-02T13:51:13.887Z | Received |

## Unverified leads

These identifiers were in the window and were not in the NVD recent feed. They are not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
| --- | --- | --- | --- | --- |
| CVE-2026-13615 |  | unknown | 2026-12-02T15:01:13.738Z | unverified-lead |
| CVE-2026-13637 |  | unknown | 2026-12-02T15:01:13.738Z | unverified-lead |
| CVE-2026-141094 |  | unknown | 2026-12-02T15:01:13.738Z | unverified-lead |
| CVE-2026-141947 |  | unknown | 2026-12-02T15:01:13.738Z | unverified-lead |
| CVE-2026-142150 |  | unknown | 2026-12-02T14:51:13.593Z | unverified-lead |
| CVE-2026-140991 |  | unknown | 2026-12-02T14:51:13.593Z | unverified-lead |
| CVE-2026-142151 |  | unknown | 2026-12-02T14:51:13.593Z | unverified-lead |
| CVE-2026-141093 |  | unknown | 2026-12-02T14:51:13.593Z | unverified-lead |
| CVE-2026-142155 |  | unknown | 2026-12-02T14:51:13.593Z | unverified-lead |
| CVE-2026-142153 |  | unknown | 2026-12-02T14:51:13.593Z | unverified-lead |
| CVE-2026-142152 |  | unknown | 2026-12-02T14:51:13.593Z | unverified-lead |
| CVE-2026-142154 |  | unknown | 2026-12-02T14:51:13.593Z | unverified-lead |
| CVE-2026-109416 |  | unknown | 2026-12-02T14:31:13.632Z | unverified-lead |
| CVE-2026-109417 |  | unknown | 2026-12-02T14:31:13.632Z | unverified-lead |
| CVE-2026-109419 |  | unknown | 2026-12-02T14:31:13.632Z | unverified-lead |
| CVE-2026-109418 |  | unknown | 2026-12-02T14:31:13.632Z | unverified-lead |
| CVE-2026-109420 |  | unknown | 2026-12-02T14:31:13.632Z | unverified-lead |
| CVE-2026-109421 |  | unknown | 2026-12-02T14:31:13.632Z | unverified-lead |
| CVE-2026-142138 |  | unknown | 2026-12-02T14:31:13.632Z | unverified-lead |
| CVE-2026-85253 |  | unknown | 2026-12-02T14:31:13.632Z | unverified-lead |
| CVE-2026-93356 |  | unknown | 2026-12-02T14:31:13.632Z | unverified-lead |
| CVE-2026-141984 |  | unknown | 2026-12-02T14:31:13.632Z | unverified-lead |
| CVE-2026-93358 |  | unknown | 2026-12-02T14:31:13.632Z | unverified-lead |
| CVE-2026-93357 |  | unknown | 2026-12-02T14:31:13.632Z | unverified-lead |
| CVE-2026-93360 |  | unknown | 2026-12-02T14:31:13.632Z | unverified-lead |
| CVE-2026-93361 |  | unknown | 2026-12-02T14:31:13.632Z | unverified-lead |
| CVE-2026-93359 |  | unknown | 2026-12-02T14:31:13.632Z | unverified-lead |
| CVE-2026-93362 |  | unknown | 2026-12-02T14:31:13.632Z | unverified-lead |
| CVE-2026-141983 |  | unknown | 2026-12-02T14:21:13.617Z | unverified-lead |
| CVE-2026-84049 |  | unknown | 2026-12-02T14:21:13.617Z | unverified-lead |
| CVE-2026-65892 |  | unknown | 2026-12-02T14:21:13.617Z | unverified-lead |
| CVE-2026-94371 |  | unknown | 2026-12-02T14:21:13.617Z | unverified-lead |
| CVE-2026-35224 |  | unknown | 2026-12-02T14:21:13.617Z | unverified-lead |
| CVE-2026-82192 |  | unknown | 2026-12-02T14:21:13.617Z | unverified-lead |
| CVE-2026-85393 |  | unknown | 2026-12-02T14:11:13.605Z | unverified-lead |
| CVE-2026-33894 |  | unknown | 2026-12-02T14:11:13.605Z | unverified-lead |
| CVE-2021-3163 |  | unknown | 2026-12-02T14:11:13.605Z | unverified-lead |
| CVE-2026-120377 |  | unknown | 2026-12-02T14:01:13.563Z | unverified-lead |
| CVE-2026-103154 |  | unknown | 2026-12-02T14:01:13.563Z | unverified-lead |
| CVE-2026-67108 |  | unknown | 2026-12-02T14:01:13.563Z | unverified-lead |

## Left unchanged

The CISA catalog is still `2026.11.30`. The OpenSSL advisories, the Node 9 December pre-alert, and the Chrome channel notes are in `docs/threat-scan-2026-12-02.md`. None of the window identifiers is one of the four new OpenSSL ids.

Vendor pages checked on this run did not move a PHP, Python, Go, Node, nginx, or curl floor. The details are in `docs/threat-scan-2026-12-02.md`.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
