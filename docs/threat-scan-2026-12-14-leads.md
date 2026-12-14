# Threat scan leads, 14 December 2026

This note is the cve.now lead pass for 14 December 2026. The CISA catalog, the Chrome dev note, and the oss-security index are in `docs/threat-scan-2026-12-14.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 50 items. Eight share the newest timestamp `2026-12-14T14:51:00.466Z`. Forty-two share the cutoff `2026-12-14T14:41:00.230Z`. No item past the newest 50 shares that cutoff. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window. No OSV id was in the window. No `SZB-` id was in the window.

CVE-2026-136121 and CVE-2026-135912 were already recorded, on the 12 December and 11 December oss-security indexes. They were not copied again. The other identifiers were not already recorded in `docs/threat-scan-*.md`, `docs/TODO.md`, an open scan pull request, or `packages/intel/advisories/`.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host as a product on the runtime list or in `packages/intel/advisories/`.

Whole-token matches were two `php`, seven `node`, and thirteen `axios`. The `php` matches are CVE-2026-151159 and CVE-2026-151534. The `node` matches are CVE-2026-151499, CVE-2026-151510, CVE-2026-151512, CVE-2026-151513, CVE-2026-151517, CVE-2026-151519, and CVE-2026-151522. The `axios` matches are CVE-2026-151510, CVE-2026-151511, CVE-2026-151512, CVE-2026-151513, CVE-2026-151514, CVE-2026-151515, CVE-2026-151516, CVE-2026-151517, CVE-2026-151518, CVE-2026-151519, CVE-2026-151520, CVE-2026-151521, and CVE-2026-151522. None of those identifiers is in the NVD recent feed. That is not a PHP, Node.js, or axios confirmation. No doctor check was added from a token.

## Unverified leads

These identifiers were in the window and were not in the NVD recent feed. They are not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field.

Source: [cve.now JSON feed](https://cve.now/feed?format=json). The NVD recent feed checked for these ids is timestamped `2026-12-10T10:00:00.8619115`.

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-125939 |  | unknown | 2026-12-14T14:51:00.466Z | unverified-lead |
| CVE-2026-125941 |  | unknown | 2026-12-14T14:51:00.466Z | unverified-lead |
| CVE-2026-125940 |  | unknown | 2026-12-14T14:51:00.466Z | unverified-lead |
| CVE-2026-125943 |  | unknown | 2026-12-14T14:51:00.466Z | unverified-lead |
| CVE-2026-125946 |  | unknown | 2026-12-14T14:51:00.466Z | unverified-lead |
| CVE-2026-125944 |  | unknown | 2026-12-14T14:51:00.466Z | unverified-lead |
| CVE-2026-125945 |  | unknown | 2026-12-14T14:51:00.466Z | unverified-lead |
| CVE-2026-125947 |  | unknown | 2026-12-14T14:51:00.466Z | unverified-lead |
| CVE-2026-146440 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151159 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151496 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151497 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151498 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151499 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151500 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151502 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151501 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151503 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151505 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151506 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151509 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151508 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151504 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151511 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151510 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151512 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151514 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151515 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151520 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151518 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151516 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151517 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151522 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151521 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151519 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151523 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151527 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151526 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151524 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151528 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151530 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151529 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151531 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151513 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151532 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151533 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-151534 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |
| CVE-2026-144932 |  | unknown | 2026-12-14T14:41:00.230Z | unverified-lead |

## Left unchanged

The CISA catalog is still `2026.12.11`. The due date 2026-12-14 has arrived for CVE-2026-140097 and CVE-2026-125160. Both were already recorded. The Chrome dev note and the oss-security index are in `docs/threat-scan-2026-12-14.md`.

Vendor pages checked on this run did not move a floor. The details are in `docs/threat-scan-2026-12-14.md`.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
