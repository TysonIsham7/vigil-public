# Threat scan leads, 18 December 2026

This note is the cve.now lead pass for 18 December 2026. The Node.js 26.15.1 release, the CISA catalog, Chrome, and the oss-security index are in `docs/threat-scan-2026-12-18.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed. The Node advisory in that other note comes from `nodejs.org`, not from this feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 100 items because 51 items share the cutoff timestamp and 50 of those sit past the newest 50. The newest item is `2026-12-18T15:01:00.212Z` (2 items). The cutoff is `2026-12-18T13:31:00.258Z`. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window. No OSV id was in the window. No `SZB-` id was in the window.

Thirteen identifiers in the window were already recorded and were not copied again: CVE-2026-119784, CVE-2026-119786, CVE-2026-119787, CVE-2026-119788, CVE-2026-136824, CVE-2026-141107, CVE-2026-142560, CVE-2026-142562, CVE-2026-142567, CVE-2026-142568, CVE-2026-142569, CVE-2026-151056, and CVE-2026-85091. CVE-2026-151056 is one of the PHP changelog entries confirmed on 17 December. That comparison stays on draft pull request 71.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## NVD records that are not the stack

These six identifiers are in the window and in the NVD recent feed. None has a CPE configuration. A whole-token `node` match is not Node.js. No doctor check was added. The feed named no structured fix version. The version column is the bound in the NVD English description.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| CVE-2026-154488 | containerd 2.2 before 2.2.10 and 2.3 before 2.3.7 | no | 2026-12-18T14:51:00.222Z | Received |
| CVE-2026-154489 | containerd 2.0 before 2.0.14, 2.2 before 2.2.10, 2.3 before 2.3.7, and 2.4 before 2.4.2 | no | 2026-12-18T14:51:00.222Z | Received |
| CVE-2026-154490 | containerd 2.2 before 2.2.10, 2.3 before 2.3.7, and 2.4 before 2.4.2 | no | 2026-12-18T14:51:00.222Z | Received |
| CVE-2026-154224 | Devolutions Password Manager browser extension through 2026.3.7.11 and macOS through 2026.3.5 | no | 2026-12-18T14:31:00.129Z | Received |
| CVE-2026-155240 | Node Feature Discovery Operator, no dotted version | no | 2026-12-18T14:11:00.191Z | Awaiting Analysis |
| CVE-2026-150447 | parse-nested-form-data 1.0.0 before 1.1.0 | no | 2026-12-18T14:01:00.288Z | Deferred |

## No other confirmed stack overlap

Whole-token matches in the rest of the window, and not in the NVD recent feed, were four `linux`, four `wordpress`, one `mcp`, and one `php`. Those identifiers are CVE-2026-102498, CVE-2026-108122, CVE-2026-115423, CVE-2026-149713, CVE-2026-150850, CVE-2026-151482, CVE-2026-152324, CVE-2026-152326, CVE-2026-155645, and CVE-2026-155676. The tokens are not those products. No doctor check was added from a token.

## Unverified leads

These 81 identifiers were in the window and were not in the NVD recent feed. They are not the thirteen identifiers already recorded. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-66962 |  | unknown | 2026-12-18T15:01:00.212Z | unverified-lead |
| CVE-2026-148623 |  | unknown | 2026-12-18T15:01:00.212Z | unverified-lead |
| CVE-2026-66960 |  | unknown | 2026-12-18T14:41:00.219Z | unverified-lead |
| CVE-2026-155719 |  | unknown | 2026-12-18T14:41:00.219Z | unverified-lead |
| CVE-2026-132058 |  | unknown | 2026-12-18T14:21:00.174Z | unverified-lead |
| CVE-2026-59108 |  | unknown | 2026-12-18T14:11:00.191Z | unverified-lead |
| CVE-2026-155698 |  | unknown | 2026-12-18T14:11:00.191Z | unverified-lead |
| CVE-2026-152326 |  | unknown | 2026-12-18T14:11:00.191Z | unverified-lead |
| CVE-2026-152324 |  | unknown | 2026-12-18T14:11:00.191Z | unverified-lead |
| CVE-2026-151482 |  | unknown | 2026-12-18T14:11:00.191Z | unverified-lead |
| CVE-2026-150850 |  | unknown | 2026-12-18T14:11:00.191Z | unverified-lead |
| CVE-2026-3012 |  | unknown | 2026-12-18T14:01:00.288Z | unverified-lead |
| CVE-2026-2340 |  | unknown | 2026-12-18T14:01:00.288Z | unverified-lead |
| CVE-2026-1933 |  | unknown | 2026-12-18T14:01:00.288Z | unverified-lead |
| CVE-2026-18147 |  | unknown | 2026-12-18T14:01:00.288Z | unverified-lead |
| CVE-2026-155686 |  | unknown | 2026-12-18T14:01:00.288Z | unverified-lead |
| CVE-2026-151483 |  | unknown | 2026-12-18T14:01:00.288Z | unverified-lead |
| CVE-2026-128899 |  | unknown | 2026-12-18T14:01:00.288Z | unverified-lead |
| CVE-2026-128898 |  | unknown | 2026-12-18T14:01:00.288Z | unverified-lead |
| CVE-2026-128897 |  | unknown | 2026-12-18T14:01:00.288Z | unverified-lead |
| CVE-2026-115423 |  | unknown | 2026-12-18T14:01:00.288Z | unverified-lead |
| CVE-2026-108122 |  | unknown | 2026-12-18T14:01:00.288Z | unverified-lead |
| CVE-2026-102498 |  | unknown | 2026-12-18T14:01:00.288Z | unverified-lead |
| CVE-2026-155682 |  | unknown | 2026-12-18T13:41:00.184Z | unverified-lead |
| CVE-2026-155681 |  | unknown | 2026-12-18T13:41:00.184Z | unverified-lead |
| CVE-2026-155680 |  | unknown | 2026-12-18T13:41:00.184Z | unverified-lead |
| CVE-2026-155679 |  | unknown | 2026-12-18T13:41:00.184Z | unverified-lead |
| CVE-2026-155630 |  | unknown | 2026-12-18T13:41:00.184Z | unverified-lead |
| CVE-2026-129697 |  | unknown | 2026-12-18T13:41:00.184Z | unverified-lead |
| CVE-2026-110515 |  | unknown | 2026-12-18T13:41:00.184Z | unverified-lead |
| CVE-2026-78298 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-78297 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155676 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155675 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155674 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155673 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155672 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155671 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155670 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155669 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155668 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155667 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155666 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155665 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155664 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155663 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155662 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155661 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155660 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155659 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155658 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155657 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155656 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155655 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155654 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155653 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155652 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155651 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155650 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155649 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155648 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155647 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155646 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155645 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155644 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155643 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155642 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155641 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155640 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155639 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155638 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155637 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155636 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155635 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155634 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155633 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155632 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-155631 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-149713 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-101932 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
| CVE-2026-101931 |  | unknown | 2026-12-18T13:31:00.258Z | unverified-lead |
