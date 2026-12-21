# Threat scan leads, 17 December 2026

This note is the cve.now lead pass for 17 December 2026. The PHP security release, the CISA catalog, Chrome, and the oss-security index are in `docs/threat-scan-2026-12-17.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed. The PHP advisory in that other note comes from `www.php.net`, not from this feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 125 items because 79 items share the cutoff timestamp and 75 of those sit past the newest 50. The newest item is `2026-12-17T15:01:00.188Z` (6 items). The cutoff is `2026-12-17T12:51:00.109Z`. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window. No OSV id was in the window. No `SZB-` id was in the window.

None of these identifiers was already recorded in `docs/threat-scan-*.md`, `docs/TODO.md`, an open scan pull request, or `packages/intel/advisories/`.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## Confirmed on php.net

These fifteen identifiers are in the window and in the 17 December 2026 PHP changelog. Matched is yes. The version column is the fixed release on each line php.net named. The comparison is `PHP_2026_12_17` in the other note. A whole-token `php` match is not what confirmed them.

Source: [PHP 8 changelog](https://www.php.net/ChangeLog-8.php)

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| CVE-2024-8928 | 8.2.37, 8.3.38, 8.4.29, 8.5.14, and 8.6.1 | yes | 2026-12-17T14:21:00.147Z | not in the recent feed |
| CVE-2026-128988 | 8.2.37, 8.3.38, 8.4.29, 8.5.14, and 8.6.1 | yes | 2026-12-17T14:21:00.147Z | not in the recent feed |
| CVE-2026-150387 | 8.2.37, 8.3.38, 8.4.29, 8.5.14, and 8.6.1 | yes | 2026-12-17T14:21:00.147Z | not in the recent feed |
| CVE-2026-150630 | 8.2.37, 8.3.38, 8.4.29, 8.5.14, and 8.6.1 | yes | 2026-12-17T14:21:00.147Z | not in the recent feed |
| CVE-2026-150690 | 8.2.37, 8.3.38, 8.4.29, 8.5.14, and 8.6.1 | yes | 2026-12-17T14:21:00.147Z | not in the recent feed |
| CVE-2026-150691 | 8.2.37, 8.3.38, 8.4.29, 8.5.14, and 8.6.1 | yes | 2026-12-17T14:21:00.147Z | not in the recent feed |
| CVE-2026-150728 | 8.2.37, 8.3.38, 8.4.29, 8.5.14, and 8.6.1 | yes | 2026-12-17T14:21:00.147Z | not in the recent feed |
| CVE-2026-151056 | 8.2.37, 8.3.38, 8.4.29, 8.5.14, and 8.6.1 | yes | 2026-12-17T14:21:00.147Z | not in the recent feed |
| CVE-2026-150739 | 8.2.37, 8.3.38, 8.4.29, 8.5.14, and 8.6.1 | yes | 2026-12-17T14:21:00.147Z | not in the recent feed |
| CVE-2026-151083 | 8.2.37, 8.3.38, 8.4.29, 8.5.14, and 8.6.1 | yes | 2026-12-17T14:21:00.147Z | not in the recent feed |
| CVE-2026-151055 | 8.2.37, 8.3.38, 8.4.29, 8.5.14, and 8.6.1 | yes | 2026-12-17T14:21:00.147Z | not in the recent feed |
| CVE-2026-151070 | 8.2.37, 8.3.38, 8.4.29, 8.5.14, and 8.6.1 | yes | 2026-12-17T14:21:00.147Z | not in the recent feed |
| CVE-2026-151112 | 8.2.37, 8.3.38, 8.4.29, 8.5.14, and 8.6.1 | yes | 2026-12-17T14:21:00.147Z | not in the recent feed |
| CVE-2026-151113 | 8.2.37, 8.3.38, 8.4.29, 8.5.14, and 8.6.1 | yes | 2026-12-17T14:21:00.147Z | not in the recent feed |
| CVE-2026-150185 | 8.2.37, 8.3.38, 8.4.29, 8.5.14, and 8.6.1 | yes | 2026-12-17T14:21:00.147Z | not in the recent feed |

## NVD records that name another product

These two identifiers are in the window and in the NVD recent feed. Neither has a CPE. Matched is no. The `php` token on CVE-2026-142142 is Joomla Fabrik, not the PHP runtime. Vigil cannot see these products from a page or a certificate. No doctor check was added.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz), timestamp `2026-12-16T20:00:01.3540226`.

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| macOS (CVE-2026-113929) | Golden Gate 27.3, Sequoia 15.8.4, Tahoe 26.7.4 | no | 2026-12-17T14:11:00.216Z | Awaiting Analysis |
| Joomla Fabrik (CVE-2026-142142) | 1.0.0-4.7.9 and 5.0.0-5.5.0 | no | 2026-12-17T14:11:00.216Z | Deferred |

## No other confirmed stack overlap

Whole-token matches in the rest of the window were two `linux`, one `litellm`, one `mcp`, three `node`, one `openssl`, one `wordpress`, and two `go`. Those identifiers are not in the NVD recent feed. The tokens are not those products. No doctor check was added from a token.

## Unverified leads

These identifiers were in the window and were not in the NVD recent feed, and they are not the PHP changelog entries above. They are not in the CISA catalog additions recorded today. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-151806 |  | unknown | 2026-12-17T15:01:00.188Z | unverified-lead |
| CVE-2026-150090 |  | unknown | 2026-12-17T15:01:00.188Z | unverified-lead |
| CVE-2026-152073 |  | unknown | 2026-12-17T15:01:00.188Z | unverified-lead |
| CVE-2026-152077 |  | unknown | 2026-12-17T15:01:00.188Z | unverified-lead |
| CVE-2026-154868 |  | unknown | 2026-12-17T15:01:00.188Z | unverified-lead |
| CVE-2026-153857 |  | unknown | 2026-12-17T15:01:00.188Z | unverified-lead |
| CVE-2026-152219 |  | unknown | 2026-12-17T14:51:00.171Z | unverified-lead |
| CVE-2026-154867 |  | unknown | 2026-12-17T14:41:00.219Z | unverified-lead |
| CVE-2026-155088 |  | unknown | 2026-12-17T14:31:00.228Z | unverified-lead |
| CVE-2026-154866 |  | unknown | 2026-12-17T14:21:00.147Z | unverified-lead |
| CVE-2026-154998 |  | unknown | 2026-12-17T14:21:00.147Z | unverified-lead |
| CVE-2026-155065 |  | unknown | 2026-12-17T14:21:00.147Z | unverified-lead |
| CVE-2026-121019 |  | unknown | 2026-12-17T14:11:00.216Z | unverified-lead |
| CVE-2026-125881 |  | unknown | 2026-12-17T14:11:00.216Z | unverified-lead |
| CVE-2026-125880 |  | unknown | 2026-12-17T14:11:00.216Z | unverified-lead |
| CVE-2026-125879 |  | unknown | 2026-12-17T14:11:00.216Z | unverified-lead |
| CVE-2026-125878 |  | unknown | 2026-12-17T14:11:00.216Z | unverified-lead |
| CVE-2026-125882 |  | unknown | 2026-12-17T14:11:00.216Z | unverified-lead |
| CVE-2026-121017 |  | unknown | 2026-12-17T14:11:00.216Z | unverified-lead |
| CVE-2026-154864 |  | unknown | 2026-12-17T14:11:00.216Z | unverified-lead |
| CVE-2023-4674 |  | unknown | 2026-12-17T13:51:00.404Z | unverified-lead |
| CVE-2026-154863 |  | unknown | 2026-12-17T13:51:00.404Z | unverified-lead |
| CVE-2026-154862 |  | unknown | 2026-12-17T13:41:00.141Z | unverified-lead |
| CVE-2026-150738 |  | unknown | 2026-12-17T13:31:00.187Z | unverified-lead |
| CVE-2026-154860 |  | unknown | 2026-12-17T13:31:00.187Z | unverified-lead |
| CVE-2026-154815 |  | unknown | 2026-12-17T13:31:00.187Z | unverified-lead |
| CVE-2026-150752 |  | unknown | 2026-12-17T13:31:00.187Z | unverified-lead |
| CVE-2026-154861 |  | unknown | 2026-12-17T13:31:00.187Z | unverified-lead |
| CVE-2026-155028 |  | unknown | 2026-12-17T13:31:00.187Z | unverified-lead |
| CVE-2023-54428 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2025-71482 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2025-71483 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2025-71484 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2025-71486 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2025-71485 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2025-71490 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2025-71489 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2025-71488 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2025-71491 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2025-71492 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2025-71494 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2025-71493 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2025-71497 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2025-71495 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2025-71498 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2025-71500 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2025-71499 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2025-71496 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2025-71501 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2025-71502 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-114738 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-150526 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-114739 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-150530 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-150529 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-150531 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-150527 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-150532 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-150528 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-150539 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-150535 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-150533 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-150538 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-150537 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-150542 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-150540 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-150541 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-150544 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-150545 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-150546 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-150548 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-150550 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-150547 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-150551 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-150549 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-150578 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-150579 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-150580 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-150581 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-150583 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-154145 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-154144 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-154142 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-155008 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-155009 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-155007 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-155010 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-155011 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-155012 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-155015 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-155014 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-155013 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-155017 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-155018 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-155019 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-155016 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-155020 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-155021 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-155022 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-155024 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-155025 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-155026 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-155023 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-155027 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-63717 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-63715 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-154992 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
| CVE-2026-154856 |  | unknown | 2026-12-17T12:51:00.109Z | unverified-lead |
