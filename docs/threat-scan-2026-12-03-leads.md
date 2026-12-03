# Threat scan leads, 3 December 2026

This note is the cve.now lead pass for 3 December 2026. The CISA catalog, the Go pre-announcement, and the oss-security index are in `docs/threat-scan-2026-12-03.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 50 items. The newest item is `2026-12-03T15:01:13.704Z`. The cutoff is `2026-12-03T14:11:13.635Z`. Thirteen items share that cutoff. Seven of them are in this window. Six were not copied. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id and no OSV id were in the window. No `SZB-` id was in the window.

Three identifiers in the window were already recorded. CVE-2026-119781, CVE-2026-119782, and CVE-2026-119783 are the Xen XSA-535 notes from 27 November. They were not copied again. The other identifiers were not already recorded in `docs/threat-scan-*.md`, `docs/TODO.md`, an open scan pull request, or `packages/intel/advisories/`.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host as a product on the runtime list or in `packages/intel/advisories/`.

Whole-token matches were nine `wordpress`, five `php`, one `linux`, one `go`, and one `python`. The seven `wordpress` matches that are in NVD are the plugins below, not WordPress core. CVE-2026-143961 and CVE-2026-143974 matched `wordpress` and are not in the NVD recent feed. That is not a WordPress core confirmation. CVE-2026-137330 matched `php` and the NVD description names vBulletin, not the PHP runtime. CVE-2026-143822, CVE-2026-143821, CVE-2026-143820, and CVE-2026-143966 matched `php` and are not in the NVD recent feed. CVE-2026-87887 matched `linux` and is not in the NVD recent feed. That is not a Linux kernel confirmation. CVE-2026-135390 matched `go` and is not in the NVD recent feed. That is not the Go toolchain. CVE-2026-14534 matched `python` and is not in the NVD recent feed. That is not CPython. No plugin list was added. No doctor check was added from a token.

## NVD records that name another product

These fourteen identifiers are in the window and in the NVD recent feed. None has a CPE. Matched is no. Vigil cannot see these products from a page or a certificate. No doctor check was added.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz), timestamp `2026-12-03T08:00:01.686418`.

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| Android WifiServiceImpl (CVE-2026-58861) |  | no | 2026-12-03T15:01:13.704Z | Awaiting Analysis |
| Drupal GraphQL Core Schema (CVE-2026-126725) | 0.0.0 to 1.0.29 | no | 2026-12-03T15:01:13.704Z | Awaiting Analysis |
| Drupal Smart Trim (CVE-2026-126741) | 0.0.0 to 2.2.2, and 2.3.0 to 2.3.2 | no | 2026-12-03T15:01:13.704Z | Awaiting Analysis |
| HuCommerce WordPress plugin (CVE-2026-103516) | through 2026.2.3 | no | 2026-12-03T14:51:13.587Z | Received |
| Netgíró Payment Gateway for WooCommerce (CVE-2026-103326) | through 5.1.3 | no | 2026-12-03T14:51:13.587Z | Received |
| Custom CSS and JS WordPress plugin (CVE-2026-111944) | through 1.0 | no | 2026-12-03T14:51:13.587Z | Received |
| Participants Database WordPress plugin (CVE-2026-96905) | through 2.7.8.5 | no | 2026-12-03T14:51:13.587Z | Received |
| Participants Database WordPress plugin (CVE-2026-96907) | through 2.7.8.5 | no | 2026-12-03T14:51:13.587Z | Received |
| Participants Database WordPress plugin (CVE-2026-96906) | through 2.7.8.5 | no | 2026-12-03T14:51:13.587Z | Received |
| Participants Database WordPress plugin (CVE-2026-96908) | through 2.7.8.5 | no | 2026-12-03T14:51:13.587Z | Received |
| Drupal Content Synchronizer (CVE-2026-118566) | 0.0.0 to 4.1.1 | no | 2026-12-03T14:21:13.599Z | Awaiting Analysis |
| vBulletin (CVE-2026-137330) | before 6.2.2 Patch Level 1, 6.2.3 Patch Level 1, and 6.2.4 Patch Level 1 | no | 2026-12-03T14:11:13.635Z | Deferred |
| Google Gemini CLI (CVE-2026-85259) | prior to 2026-05-12 | no | 2026-12-03T14:11:13.635Z | Awaiting Analysis |
| CODESYS Control (CVE-2026-127148) |  | no | 2026-12-03T14:11:13.635Z | Deferred |

## Unverified leads

Thirty-three identifiers were in the window and were not in the NVD recent feed. They are not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-143822 |  | unknown | 2026-12-03T15:01:13.704Z | unverified-lead |
| CVE-2025-71477 |  | unknown | 2026-12-03T14:51:13.587Z | unverified-lead |
| CVE-2026-143821 |  | unknown | 2026-12-03T14:51:13.587Z | unverified-lead |
| CVE-2026-144203 |  | unknown | 2026-12-03T14:51:13.587Z | unverified-lead |
| CVE-2026-144215 |  | unknown | 2026-12-03T14:51:13.587Z | unverified-lead |
| CVE-2026-144204 |  | unknown | 2026-12-03T14:51:13.587Z | unverified-lead |
| CVE-2026-144211 |  | unknown | 2026-12-03T14:51:13.587Z | unverified-lead |
| CVE-2026-143820 |  | unknown | 2026-12-03T14:31:13.655Z | unverified-lead |
| CVE-2026-87887 |  | unknown | 2026-12-03T14:31:13.655Z | unverified-lead |
| CVE-2026-121383 |  | unknown | 2026-12-03T14:21:13.599Z | unverified-lead |
| CVE-2026-143961 |  | unknown | 2026-12-03T14:21:13.599Z | unverified-lead |
| CVE-2026-143962 |  | unknown | 2026-12-03T14:21:13.599Z | unverified-lead |
| CVE-2026-143965 |  | unknown | 2026-12-03T14:21:13.599Z | unverified-lead |
| CVE-2026-143964 |  | unknown | 2026-12-03T14:21:13.599Z | unverified-lead |
| CVE-2026-143963 |  | unknown | 2026-12-03T14:21:13.599Z | unverified-lead |
| CVE-2026-143967 |  | unknown | 2026-12-03T14:21:13.599Z | unverified-lead |
| CVE-2026-143968 |  | unknown | 2026-12-03T14:21:13.599Z | unverified-lead |
| CVE-2026-143966 |  | unknown | 2026-12-03T14:21:13.599Z | unverified-lead |
| CVE-2026-143969 |  | unknown | 2026-12-03T14:21:13.599Z | unverified-lead |
| CVE-2026-143970 |  | unknown | 2026-12-03T14:21:13.599Z | unverified-lead |
| CVE-2026-143973 |  | unknown | 2026-12-03T14:21:13.599Z | unverified-lead |
| CVE-2026-143971 |  | unknown | 2026-12-03T14:21:13.599Z | unverified-lead |
| CVE-2026-143972 |  | unknown | 2026-12-03T14:21:13.599Z | unverified-lead |
| CVE-2026-143974 |  | unknown | 2026-12-03T14:21:13.599Z | unverified-lead |
| CVE-2026-143977 |  | unknown | 2026-12-03T14:21:13.599Z | unverified-lead |
| CVE-2026-144188 |  | unknown | 2026-12-03T14:21:13.599Z | unverified-lead |
| CVE-2026-143976 |  | unknown | 2026-12-03T14:21:13.599Z | unverified-lead |
| CVE-2026-143978 |  | unknown | 2026-12-03T14:21:13.599Z | unverified-lead |
| CVE-2026-143975 |  | unknown | 2026-12-03T14:21:13.599Z | unverified-lead |
| CVE-2026-135390 |  | unknown | 2026-12-03T14:11:13.635Z | unverified-lead |
| CVE-2026-14534 |  | unknown | 2026-12-03T14:11:13.635Z | unverified-lead |
| CVE-2026-42140 |  | unknown | 2026-12-03T14:11:13.635Z | unverified-lead |
| CVE-2025-15503 |  | unknown | 2026-12-03T14:11:13.635Z | unverified-lead |

## Left unchanged

The Go pre-announcement for 8 December, the Node pre-alert for 9 December, and the CISA catalog are in `docs/threat-scan-2026-12-03.md`. None of the window identifiers is CVE-2026-61500. The catalog notes name hosts that were not opened.

Thirty-seven of the forty unverified identifiers from the 2 December leads note are now in the NVD recent feed, all with no CPE. Three stay absent. The details are in `docs/threat-scan-2026-12-03.md`.

Vendor pages checked on this run did not move a floor. The Go releases named in the pre-announcement are not on `go.dev`. The details are in `docs/threat-scan-2026-12-03.md`.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
