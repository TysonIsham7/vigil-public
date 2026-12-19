# Threat scan leads, 19 December 2026

This note is the cve.now lead pass for 19 December 2026. The CISA catalog, Chrome, NVD, and the oss-security index are in `docs/threat-scan-2026-12-19.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 56 items because 21 items share the cutoff timestamp and 6 of those sit past the newest 50. The newest item is `2026-12-19T14:41:00.128Z`. The cutoff is `2026-12-19T11:21:00.342Z`. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window. No OSV id was in the window. One `SZB-` id was in the window.

None of the 55 CVE identifiers in the window was already recorded in `docs/threat-scan-*.md`, `docs/TODO.md`, an open scan pull request, or `packages/intel/advisories/`.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window is in the NVD recent feed or the CISA catalog.

Whole-token matches were one `python`, one `php`, two `node`, two `mcp`, and ten `wordpress`. Those identifiers are CVE-2026-156195, CVE-2026-156008, CVE-2026-156006, CVE-2026-156024, CVE-2026-156019, CVE-2026-156020, CVE-2026-152381, CVE-2026-150972, CVE-2026-150979, CVE-2026-150926, CVE-2026-152347, CVE-2026-152346, CVE-2026-152352, CVE-2026-152377, CVE-2026-152368, and CVE-2026-152378. The tokens are not those products. No doctor check was added from a token.

## 18 December unverified leads now in NVD

Seventy-four of the 81 unverified-lead identifiers from the 18 December leads note are now in the NVD recent feed. None has a CPE configuration. CVE-2026-155630 is Rejected. The descriptions that name a product do not name the PHP runtime, CPython, Node.js, nginx, curl, the Go toolchain, OpenSSL, WordPress core, or Brotli. CVE-2026-155645, CVE-2026-155644, and CVE-2026-155646 name phpxmlrpc, not the PHP runtime. CVE-2026-155676 names a local MCP server, not `@modelcontextprotocol/sdk`. The SDK floor was not moved. No doctor check was added.

Seven identifiers from that note are still absent from the NVD recent feed and stay unverified-lead: CVE-2026-3012, CVE-2026-2340, CVE-2026-1933, CVE-2026-18147, CVE-2026-115423, CVE-2026-108122, and CVE-2026-102498.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz)

## Unverified leads

These 55 CVE identifiers and one `SZB-` identifier were in the window and were not in the NVD recent feed. They are not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field. The `SZB-` row is not a CVE, GHSA, or OSV id.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-152758 |  | unknown | 2026-12-19T14:41:00.128Z | unverified-lead |
| CVE-2026-156195 |  | unknown | 2026-12-19T14:31:00.202Z | unverified-lead |
| CVE-2026-154286 |  | unknown | 2026-12-19T14:01:00.236Z | unverified-lead |
| CVE-2026-154207 |  | unknown | 2026-12-19T14:01:00.236Z | unverified-lead |
| CVE-2020-19248 |  | unknown | 2026-12-19T14:01:00.236Z | unverified-lead |
| CVE-2026-151203 |  | unknown | 2026-12-19T13:51:00.185Z | unverified-lead |
| CVE-2026-154137 |  | unknown | 2026-12-19T13:51:00.185Z | unverified-lead |
| CVE-2026-152381 |  | unknown | 2026-12-19T13:21:00.171Z | unverified-lead |
| CVE-2026-156004 |  | unknown | 2026-12-19T13:21:00.171Z | unverified-lead |
| CVE-2026-156006 |  | unknown | 2026-12-19T13:21:00.171Z | unverified-lead |
| CVE-2026-156005 |  | unknown | 2026-12-19T13:21:00.171Z | unverified-lead |
| CVE-2026-156008 |  | unknown | 2026-12-19T13:21:00.171Z | unverified-lead |
| CVE-2026-156007 |  | unknown | 2026-12-19T13:21:00.171Z | unverified-lead |
| CVE-2026-156009 |  | unknown | 2026-12-19T13:21:00.171Z | unverified-lead |
| CVE-2026-156010 |  | unknown | 2026-12-19T13:21:00.171Z | unverified-lead |
| CVE-2026-156012 |  | unknown | 2026-12-19T13:21:00.171Z | unverified-lead |
| CVE-2026-156011 |  | unknown | 2026-12-19T13:21:00.171Z | unverified-lead |
| CVE-2026-156013 |  | unknown | 2026-12-19T13:21:00.171Z | unverified-lead |
| CVE-2026-156015 |  | unknown | 2026-12-19T13:21:00.171Z | unverified-lead |
| CVE-2026-156016 |  | unknown | 2026-12-19T13:21:00.171Z | unverified-lead |
| CVE-2026-156014 |  | unknown | 2026-12-19T13:21:00.171Z | unverified-lead |
| CVE-2026-156018 |  | unknown | 2026-12-19T13:21:00.171Z | unverified-lead |
| CVE-2026-156017 |  | unknown | 2026-12-19T13:21:00.171Z | unverified-lead |
| CVE-2026-156019 |  | unknown | 2026-12-19T13:21:00.171Z | unverified-lead |
| CVE-2026-156020 |  | unknown | 2026-12-19T13:21:00.171Z | unverified-lead |
| CVE-2026-156024 |  | unknown | 2026-12-19T13:21:00.171Z | unverified-lead |
| CVE-2026-156022 |  | unknown | 2026-12-19T13:21:00.171Z | unverified-lead |
| CVE-2026-156021 |  | unknown | 2026-12-19T13:21:00.171Z | unverified-lead |
| CVE-2026-156023 |  | unknown | 2026-12-19T13:21:00.171Z | unverified-lead |
| CVE-2026-156027 |  | unknown | 2026-12-19T13:21:00.171Z | unverified-lead |
| CVE-2026-156025 |  | unknown | 2026-12-19T13:21:00.171Z | unverified-lead |
| CVE-2026-156026 |  | unknown | 2026-12-19T13:21:00.171Z | unverified-lead |
| CVE-2026-156028 |  | unknown | 2026-12-19T13:21:00.171Z | unverified-lead |
| CVE-2026-156029 |  | unknown | 2026-12-19T13:21:00.171Z | unverified-lead |
| SZB-55F28BE5CB |  | unknown | 2026-12-19T13:00:00.502Z | unverified-lead |
| CVE-2026-144629 |  | unknown | 2026-12-19T11:21:00.342Z | unverified-lead |
| CVE-2026-144631 |  | unknown | 2026-12-19T11:21:00.342Z | unverified-lead |
| CVE-2026-144632 |  | unknown | 2026-12-19T11:21:00.342Z | unverified-lead |
| CVE-2026-144634 |  | unknown | 2026-12-19T11:21:00.342Z | unverified-lead |
| CVE-2026-144630 |  | unknown | 2026-12-19T11:21:00.342Z | unverified-lead |
| CVE-2026-144637 |  | unknown | 2026-12-19T11:21:00.342Z | unverified-lead |
| CVE-2026-144635 |  | unknown | 2026-12-19T11:21:00.342Z | unverified-lead |
| CVE-2026-144633 |  | unknown | 2026-12-19T11:21:00.342Z | unverified-lead |
| CVE-2026-144639 |  | unknown | 2026-12-19T11:21:00.342Z | unverified-lead |
| CVE-2026-144636 |  | unknown | 2026-12-19T11:21:00.342Z | unverified-lead |
| CVE-2026-150972 |  | unknown | 2026-12-19T11:21:00.342Z | unverified-lead |
| CVE-2026-144638 |  | unknown | 2026-12-19T11:21:00.342Z | unverified-lead |
| CVE-2026-150979 |  | unknown | 2026-12-19T11:21:00.342Z | unverified-lead |
| CVE-2026-150926 |  | unknown | 2026-12-19T11:21:00.342Z | unverified-lead |
| CVE-2026-152347 |  | unknown | 2026-12-19T11:21:00.342Z | unverified-lead |
| CVE-2026-152346 |  | unknown | 2026-12-19T11:21:00.342Z | unverified-lead |
| CVE-2026-152352 |  | unknown | 2026-12-19T11:21:00.342Z | unverified-lead |
| CVE-2026-152377 |  | unknown | 2026-12-19T11:21:00.342Z | unverified-lead |
| CVE-2026-152368 |  | unknown | 2026-12-19T11:21:00.342Z | unverified-lead |
| CVE-2026-144640 |  | unknown | 2026-12-19T11:21:00.342Z | unverified-lead |
| CVE-2026-152378 |  | unknown | 2026-12-19T11:21:00.342Z | unverified-lead |

## Left unchanged

The CISA catalog additions for 18 December, the ChromeOS note, and the oss-security index are in `docs/threat-scan-2026-12-19.md`. None of the window identifiers is one of those ten catalog entries.

Vendor pages checked on this run did not move a floor. The details are in `docs/threat-scan-2026-12-19.md`.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
