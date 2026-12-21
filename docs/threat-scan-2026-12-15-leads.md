# Threat scan leads, 15 December 2026

This note is the cve.now lead pass for 15 December 2026. The CISA catalog, the Chrome dev note, the Python blog, and the oss-security index are in `docs/threat-scan-2026-12-15.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 54 items because 8 share the cutoff timestamp and 4 of those sit past the newest 50. The newest item is `2026-12-15T15:01:00.214Z` (9 items). The cutoff is `2026-12-15T13:51:00.228Z` (8 items). Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window. No OSV id was in the window.

CVE-2026-94266 is in the window and is recorded below from `curl.se`. It is not copied into the unverified table. The other identifiers were not already recorded in `docs/threat-scan-*.md`, `docs/TODO.md`, an open scan pull request, or `packages/intel/advisories/`.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host as a new release of a product on the runtime list or in `packages/intel/advisories/`.

Whole-token matches were three `kernel`, ten `linux`, one `python`, one `go`, and one `curl`. The `curl` match is CVE-2026-94266, below. The `kernel`, `linux`, and `python` matches are not in the NVD recent feed. The `go` match is `SZB-c9bfbe2af9`, which is not a CVE, GHSA, or OSV id. Those matches are not a Linux kernel confirmation, a CPython confirmation, or a Go toolchain confirmation. No doctor check was added from a token.

## curl CVE-2026-94266

This identifier is in the window and in the curl vulnerability JSON. It is not in the NVD recent feed. It is not in the CISA catalog. The record id is `CURL-CVE-2026-94266`. Published `2026-10-14T08:00:00.00Z`. Modified `2026-10-24T23:17:46.00Z`. Severity on that record is Low. Last affected is 8.22.0. The fixed versions named on that record are 8.23.0, 8.20.2, 8.16.2, and 8.14.3. The first introduced version on that record is 7.62.0.

That is the 14 October curl advisory. `https://curl.se/docs/vuln.json` last-modified is still Wed, 09 Dec 2026 07:45:06 GMT. The newest `published` value is still 2026-12-09. `TOOLCHAIN_CURL` already names 8.23.0 for CVE-2026-92392, and that check starts at 8.12.0. The curl floors were not moved. The 9 December curl check stays on draft pull request 62. Matched is no. No doctor check was added from the feed.

Source: [curl vulnerability JSON](https://curl.se/docs/vuln.json)

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| curl (CVE-2026-94266) | last affected 8.22.0; fixed in 8.23.0, 8.20.2, 8.16.2, and 8.14.3 | no | 2026-12-15T14:01:00.364Z | curl.se, published 2026-10-14 |

## Unverified leads

These identifiers were in the window and were not in the NVD recent feed. They are not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field. The two `SZB-` rows are not CVE, GHSA, or OSV ids.

Source: [cve.now JSON feed](https://cve.now/feed?format=json). The NVD CVE 2.0 recent feed timestamp is still `2026-12-10T10:00:00.8619115`.

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-132420 |  | unknown | 2026-12-15T15:01:00.214Z | unverified-lead |
| CVE-2026-132456 |  | unknown | 2026-12-15T15:01:00.214Z | unverified-lead |
| CVE-2026-113894 |  | unknown | 2026-12-15T15:01:00.214Z | unverified-lead |
| CVE-2026-114016 |  | unknown | 2026-12-15T15:01:00.214Z | unverified-lead |
| CVE-2026-132445 |  | unknown | 2026-12-15T15:01:00.214Z | unverified-lead |
| CVE-2026-132443 |  | unknown | 2026-12-15T15:01:00.214Z | unverified-lead |
| CVE-2026-132457 |  | unknown | 2026-12-15T15:01:00.214Z | unverified-lead |
| CVE-2026-145386 |  | unknown | 2026-12-15T15:01:00.214Z | unverified-lead |
| CVE-2026-145417 |  | unknown | 2026-12-15T15:01:00.214Z | unverified-lead |
| CVE-2026-112932 |  | unknown | 2026-12-15T14:51:00.222Z | unverified-lead |
| CVE-2026-152684 |  | unknown | 2026-12-15T14:51:00.222Z | unverified-lead |
| CVE-2026-152159 |  | unknown | 2026-12-15T14:51:00.222Z | unverified-lead |
| CVE-2026-115818 |  | unknown | 2026-12-15T14:51:00.222Z | unverified-lead |
| CVE-2026-145391 |  | unknown | 2026-12-15T14:51:00.222Z | unverified-lead |
| CVE-2026-152160 |  | unknown | 2026-12-15T14:51:00.222Z | unverified-lead |
| CVE-2026-132458 |  | unknown | 2026-12-15T14:51:00.222Z | unverified-lead |
| CVE-2026-132523 |  | unknown | 2026-12-15T14:51:00.222Z | unverified-lead |
| CVE-2026-65386 |  | unknown | 2026-12-15T14:51:00.222Z | unverified-lead |
| CVE-2026-135220 |  | unknown | 2026-12-15T14:41:00.211Z | unverified-lead |
| CVE-2026-65352 |  | unknown | 2026-12-15T14:36:00.154Z | unverified-lead |
| CVE-2025-33021 |  | unknown | 2026-12-15T14:21:00.241Z | unverified-lead |
| CVE-2025-52932 |  | unknown | 2026-12-15T14:21:00.241Z | unverified-lead |
| CVE-2026-5421 |  | unknown | 2026-12-15T14:21:00.241Z | unverified-lead |
| CVE-2026-146477 |  | unknown | 2026-12-15T14:21:00.241Z | unverified-lead |
| CVE-2026-152679 |  | unknown | 2026-12-15T14:21:00.241Z | unverified-lead |
| CVE-2026-135219 |  | unknown | 2026-12-15T14:11:00.482Z | unverified-lead |
| CVE-2026-65387 |  | unknown | 2026-12-15T14:11:00.482Z | unverified-lead |
| CVE-2026-152158 |  | unknown | 2026-12-15T14:11:00.482Z | unverified-lead |
| CVE-2026-86980 |  | unknown | 2026-12-15T14:11:00.482Z | unverified-lead |
| SZB-c9bfbe2af9 |  | unknown | 2026-12-15T14:08:00.245Z | unverified-lead |
| SZB-8184c54ed3 |  | unknown | 2026-12-15T14:08:00.245Z | unverified-lead |
| CVE-2026-133313 |  | unknown | 2026-12-15T14:01:00.364Z | unverified-lead |
| CVE-2026-133315 |  | unknown | 2026-12-15T14:01:00.364Z | unverified-lead |
| CVE-2026-133314 |  | unknown | 2026-12-15T14:01:00.364Z | unverified-lead |
| CVE-2026-135702 |  | unknown | 2026-12-15T14:01:00.364Z | unverified-lead |
| CVE-2026-47446 |  | unknown | 2026-12-15T14:01:00.364Z | unverified-lead |
| CVE-2026-152131 |  | unknown | 2026-12-15T14:01:00.364Z | unverified-lead |
| CVE-2026-101892 |  | unknown | 2026-12-15T14:01:00.364Z | unverified-lead |
| CVE-2026-103871 |  | unknown | 2026-12-15T14:01:00.364Z | unverified-lead |
| CVE-2026-151763 |  | unknown | 2026-12-15T14:01:00.364Z | unverified-lead |
| CVE-2026-118490 |  | unknown | 2026-12-15T14:01:00.364Z | unverified-lead |
| CVE-2026-15251 |  | unknown | 2026-12-15T14:01:00.364Z | unverified-lead |
| CVE-2026-15705 |  | unknown | 2026-12-15T14:01:00.364Z | unverified-lead |
| CVE-2026-6288 |  | unknown | 2026-12-15T14:01:00.364Z | unverified-lead |
| CVE-2026-63324 |  | unknown | 2026-12-15T14:01:00.364Z | unverified-lead |
| CVE-2026-147147 |  | unknown | 2026-12-15T13:51:00.228Z | unverified-lead |
| CVE-2026-147405 |  | unknown | 2026-12-15T13:51:00.228Z | unverified-lead |
| CVE-2026-147413 |  | unknown | 2026-12-15T13:51:00.228Z | unverified-lead |
| CVE-2026-147416 |  | unknown | 2026-12-15T13:51:00.228Z | unverified-lead |
| CVE-2026-147768 |  | unknown | 2026-12-15T13:51:00.228Z | unverified-lead |
| CVE-2026-151049 |  | unknown | 2026-12-15T13:51:00.228Z | unverified-lead |
| CVE-2026-24256 |  | unknown | 2026-12-15T13:51:00.228Z | unverified-lead |
| CVE-2026-67464 |  | unknown | 2026-12-15T13:51:00.228Z | unverified-lead |
