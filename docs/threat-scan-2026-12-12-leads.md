# Threat scan leads, 12 December 2026

This note is the cve.now lead pass for 12 December 2026. The CISA catalog, the Chrome dev note, and the oss-security index are in `docs/threat-scan-2026-12-12.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 60 items because 50 items share the cutoff timestamp, and 10 of them sit past the newest 50. The newest item is `2026-12-12T15:01:00.205Z`. The cutoff is `2026-12-12T14:21:00.338Z`. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window. No OSV id was in the window.

CVE-2026-124445 was already an unverified lead on 8 November. It was not copied again. CVE-2026-146603 was an unverified lead on 7 December. It now has an NVD record, so it is in the table below and not in the unverified list. CVE-2026-147483 was an unverified lead on 11 December and is not in this window. The oss-security note for it is in `docs/threat-scan-2026-12-12.md`. The other identifiers in this window were not already recorded in `docs/threat-scan-*.md`, `docs/TODO.md`, an open scan pull request, or `packages/intel/advisories/`.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host as a product on the runtime list or in `packages/intel/advisories/`.

Whole-token matches were six `php`, two `wordpress`, two `python`, one `nginx`, and one `node`. CVE-2026-150652, CVE-2026-150653, CVE-2026-150666, CVE-2026-150667, CVE-2026-150680, and CVE-2026-126455 matched `php` and are not in the NVD recent feed. That is not the PHP runtime. CVE-2026-104798 and CVE-2026-148730 matched `wordpress` and are not in the NVD recent feed. They are not WordPress core. CVE-2026-150664 and CVE-2026-150665 matched `python` and are not in the NVD recent feed. That is not CPython. CVE-2026-150654 matched `nginx` and is not in the NVD recent feed. That is not nginx. CVE-2026-150655 matched `node` and is not in the NVD recent feed. That is not the Node.js runtime. No plugin list was added. No doctor check was added from a token.

## NVD records that name another product

These four identifiers are in the window and in the NVD recent feed. None has a CPE. Matched is no. Vigil cannot see these products from a page or a certificate. No doctor check was added. The CRMEB and gitoxide descriptions name no fixed release. The ZITADEL record says the issue is fixed in 3.4.14 and 4.16.2. The OpenEMR description says versions before 8.6.0.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz), timestamp `2026-12-10T10:00:00.8619115`.

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| CRMEB (CVE-2026-146603) | 4.4.2 through 6.0.0 | no | 2026-12-12T14:41:00.238Z | Deferred |
| ZITADEL (CVE-2026-110796) | 3.0.0 until 3.4.14 and 4.16.2 | no | 2026-12-12T14:41:00.238Z | Deferred |
| OpenEMR (CVE-2026-148855) | before 8.6.0 | no | 2026-12-12T14:21:00.338Z | Awaiting Analysis |
| gitoxide (CVE-2026-147644) | through 0.90.0 | no | 2026-12-12T14:21:00.338Z | Deferred |

## Already in the CISA catalog

These two identifiers are in the window and in the Known Exploited Vulnerabilities catalog. They were not added on 11 or 12 December. Neither is in the NVD recent feed. Matched is no. Vigil cannot see these products from a page or a certificate. No doctor check was added.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| MinIO (CVE-2023-28434) |  | no | 2026-12-12T15:01:00.205Z | in catalog since 2023-09-19 |
| Novi Survey (CVE-2023-29492) |  | no | 2026-12-12T14:41:00.238Z | in catalog since 2023-04-13 |

## Unverified leads

These identifiers were in the window and were not in the NVD recent feed. They are not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-104798 |  | unknown | 2026-12-12T15:01:00.205Z | unverified-lead |
| CVE-2026-65014 |  | unknown | 2026-12-12T15:01:00.205Z | unverified-lead |
| CVE-2026-150688 |  | unknown | 2026-12-12T14:51:00.200Z | unverified-lead |
| CVE-2026-150687 |  | unknown | 2026-12-12T14:51:00.200Z | unverified-lead |
| CVE-2026-150689 |  | unknown | 2026-12-12T14:51:00.200Z | unverified-lead |
| CVE-2026-150423 |  | unknown | 2026-12-12T14:51:00.200Z | unverified-lead |
| CVE-2026-148730 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150654 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150422 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150421 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150655 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150649 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150656 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150650 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150651 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150652 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150658 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150657 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150659 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150653 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150660 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150661 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150662 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150664 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150663 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150665 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150666 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150669 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150668 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150670 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150671 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150672 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150667 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150673 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150674 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150675 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150676 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150680 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150677 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150682 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150679 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150678 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150683 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150681 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150684 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-150685 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-112779 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-115355 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-126455 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-126307 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-130677 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-134320 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |
| CVE-2026-134329 |  | unknown | 2026-12-12T14:21:00.338Z | unverified-lead |

## Left unchanged

The CISA catalog addition for 11 December, the Chrome dev note, and the oss-security messages are in `docs/threat-scan-2026-12-12.md`. The alerts HTML page returned HTTP 403, so this note does not describe that index.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This lead pass did not confirm a new breach of a service Vigil checks.
