# Threat scan leads, 7 December 2026

This note is the cve.now lead pass for 7 December 2026. The CISA catalog, the NVD feed, and the oss-security index are in `docs/threat-scan-2026-12-07.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json; charset=utf-8`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 50 items. The newest item is `2026-12-07T15:01:13.416Z`. The cutoff is `2026-12-07T14:21:13.436Z`. Forty-four items share that cutoff. Twenty of them are in the window. Twenty-four at that timestamp were not copied. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window. No OSV id was in the window. Two items in the response used an `SZB-` id. Their `date_modified` values are `2026-12-07T13:10:17.385Z` and `2026-12-07T12:22:17.191Z`, which are before the cutoff, so they are not in the window.

No identifier in the window was already recorded in `docs/threat-scan-*.md`, `docs/TODO.md`, an open scan pull request, or `packages/intel/advisories/`.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host as a product on the runtime list or in `packages/intel/advisories/`.

Whole-token matches were one `python`, one `node`, and one `php`. CVE-2026-146660 matched `python` and is not in the NVD recent feed. That is not a CPython confirmation. CVE-2026-146588 matched `node` and is not in the NVD recent feed. That is not a Node.js confirmation. CVE-2026-146608 matched `php` and is not in the NVD recent feed. That is not a PHP confirmation. No doctor check was added from a token.

## NVD records that name another product

These sixteen identifiers are in the window and in the NVD recent feed. None has a CPE. The description names no version. Matched is no. Vigil cannot see these components from a page or a certificate. No doctor check was added.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz), timestamp `2026-12-07T08:00:02.2672922`.

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| cameraisp (CVE-2026-68630) |  | no | 2026-12-07T15:01:13.416Z | Received |
| cameraisp (CVE-2026-68641) |  | no | 2026-12-07T15:01:13.416Z | Received |
| display (CVE-2026-68643) |  | no | 2026-12-07T15:01:13.416Z | Received |
| imgsys (CVE-2026-68634) |  | no | 2026-12-07T15:01:13.416Z | Received |
| imgsys (CVE-2026-68636) |  | no | 2026-12-07T15:01:13.416Z | Received |
| imgsys (CVE-2026-68635) |  | no | 2026-12-07T15:01:13.416Z | Received |
| imgsys (CVE-2026-68638) |  | no | 2026-12-07T15:01:13.416Z | Received |
| imgsys (CVE-2026-68639) |  | no | 2026-12-07T15:01:13.416Z | Received |
| imgsys (CVE-2026-68640) |  | no | 2026-12-07T15:01:13.416Z | Received |
| cameraisp (CVE-2026-68631) |  | no | 2026-12-07T14:51:13.746Z | Received |
| display (CVE-2026-68647) |  | no | 2026-12-07T14:41:13.723Z | Received |
| secmem (CVE-2026-68646) |  | no | 2026-12-07T14:41:13.723Z | Received |
| ccci (CVE-2026-68645) |  | no | 2026-12-07T14:41:13.723Z | Received |
| ccci (CVE-2026-68644) |  | no | 2026-12-07T14:41:13.723Z | Received |
| display (CVE-2026-68648) |  | no | 2026-12-07T14:31:13.895Z | Received |
| Modem (CVE-2026-68650) |  | no | 2026-12-07T14:31:13.895Z | Received |

## Unverified leads

These identifiers were in the window and were not in the NVD recent feed. They are not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-146654 |  | unknown | 2026-12-07T15:01:13.416Z | unverified-lead |
| CVE-2026-146653 |  | unknown | 2026-12-07T15:01:13.416Z | unverified-lead |
| CVE-2026-146659 |  | unknown | 2026-12-07T15:01:13.416Z | unverified-lead |
| CVE-2026-146660 |  | unknown | 2026-12-07T15:01:13.416Z | unverified-lead |
| CVE-2026-146656 |  | unknown | 2026-12-07T15:01:13.416Z | unverified-lead |
| CVE-2026-146658 |  | unknown | 2026-12-07T15:01:13.416Z | unverified-lead |
| CVE-2026-146655 |  | unknown | 2026-12-07T15:01:13.416Z | unverified-lead |
| CVE-2026-146661 |  | unknown | 2026-12-07T15:01:13.416Z | unverified-lead |
| CVE-2026-146657 |  | unknown | 2026-12-07T15:01:13.416Z | unverified-lead |
| CVE-2026-146662 |  | unknown | 2026-12-07T15:01:13.416Z | unverified-lead |
| CVE-2026-146663 |  | unknown | 2026-12-07T15:01:13.416Z | unverified-lead |
| CVE-2026-146666 |  | unknown | 2026-12-07T15:01:13.416Z | unverified-lead |
| CVE-2025-59173 |  | unknown | 2026-12-07T15:01:13.416Z | unverified-lead |
| CVE-2026-103170 |  | unknown | 2026-12-07T14:31:13.895Z | unverified-lead |
| CVE-2026-146587 |  | unknown | 2026-12-07T14:21:13.436Z | unverified-lead |
| CVE-2026-146588 |  | unknown | 2026-12-07T14:21:13.436Z | unverified-lead |
| CVE-2026-146589 |  | unknown | 2026-12-07T14:21:13.436Z | unverified-lead |
| CVE-2026-146590 |  | unknown | 2026-12-07T14:21:13.436Z | unverified-lead |
| CVE-2026-146591 |  | unknown | 2026-12-07T14:21:13.436Z | unverified-lead |
| CVE-2026-146592 |  | unknown | 2026-12-07T14:21:13.436Z | unverified-lead |
| CVE-2026-146594 |  | unknown | 2026-12-07T14:21:13.436Z | unverified-lead |
| CVE-2026-146595 |  | unknown | 2026-12-07T14:21:13.436Z | unverified-lead |
| CVE-2026-146596 |  | unknown | 2026-12-07T14:21:13.436Z | unverified-lead |
| CVE-2026-146593 |  | unknown | 2026-12-07T14:21:13.436Z | unverified-lead |
| CVE-2026-146598 |  | unknown | 2026-12-07T14:21:13.436Z | unverified-lead |
| CVE-2026-146601 |  | unknown | 2026-12-07T14:21:13.436Z | unverified-lead |
| CVE-2026-146599 |  | unknown | 2026-12-07T14:21:13.436Z | unverified-lead |
| CVE-2026-146602 |  | unknown | 2026-12-07T14:21:13.436Z | unverified-lead |
| CVE-2026-146600 |  | unknown | 2026-12-07T14:21:13.436Z | unverified-lead |
| CVE-2026-146603 |  | unknown | 2026-12-07T14:21:13.436Z | unverified-lead |
| CVE-2026-146597 |  | unknown | 2026-12-07T14:21:13.436Z | unverified-lead |
| CVE-2026-146604 |  | unknown | 2026-12-07T14:21:13.436Z | unverified-lead |
| CVE-2026-146606 |  | unknown | 2026-12-07T14:21:13.436Z | unverified-lead |
| CVE-2026-146608 |  | unknown | 2026-12-07T14:21:13.436Z | unverified-lead |

## Left unchanged

The CISA catalog is still `2026.12.04`. The due date for CVE-2026-139934, CVE-2026-80325, and CVE-2026-80326 is 2026-12-07. None of the window identifiers is one of those three. The 7 December oss-security index has no messages. The second 6 December message names CVE-2026-145738, which was already recorded and is not in this window.

Twenty-four of the thirty-two unverified CVE identifiers from the 6 December leads note are now in the NVD recent feed. None has a CPE. Eight stay absent. CVE-2026-125742 stays absent. The details are in `docs/threat-scan-2026-12-07.md`.

Vendor pages checked on this run did not move a floor. The details are in `docs/threat-scan-2026-12-07.md`.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
