# Threat scan leads, 9 December 2026

This note is the cve.now lead pass for 9 December 2026. The Go, Node, and curl releases, the CISA catalog, and the oss-security index are in `docs/threat-scan-2026-12-09.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed. The Go, Node, and curl advisories in that other note come from `go.dev`, `nodejs.org`, `curl.se`, and oss-security, not from this feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 50 items. The newest item is `2026-12-09T14:51:13.330Z`. The cutoff is `2026-12-09T14:41:13.374Z`. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window. No OSV id was in the window. No `SZB-` id was in the window.

None of these 50 identifiers was already recorded in `docs/threat-scan-*.md` on main, `docs/TODO.md`, or `packages/intel/advisories/`. Their `date_modified` values are all 9 December 2026, after the 8 December scan.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host. None of the 50 is in the NVD recent feed. None is in the CISA catalog.

Whole-token matches were one `node` and one `wordpress`. CVE-2026-148490 matched `node`. CVE-2026-148821 matched `wordpress`. Neither identifier is in the NVD recent feed. Those matches are not Node.js and not WordPress core. No doctor check was added from a token.

## Unverified leads

These identifiers were in the window and were not in the NVD recent feed. They are not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown, except the two token rows above, which stay unknown until a corroborating page names the product. No fix version was present as a structured field.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-148830 |  | unknown | 2026-12-09T14:51:13.330Z | unverified-lead |
| CVE-2026-141755 |  | unknown | 2026-12-09T14:51:13.330Z | unverified-lead |
| CVE-2026-141741 |  | unknown | 2026-12-09T14:51:13.330Z | unverified-lead |
| CVE-2026-141777 |  | unknown | 2026-12-09T14:51:13.330Z | unverified-lead |
| CVE-2026-141753 |  | unknown | 2026-12-09T14:51:13.330Z | unverified-lead |
| CVE-2026-141692 |  | unknown | 2026-12-09T14:51:13.330Z | unverified-lead |
| CVE-2026-141800 |  | unknown | 2026-12-09T14:51:13.330Z | unverified-lead |
| CVE-2026-141803 |  | unknown | 2026-12-09T14:51:13.330Z | unverified-lead |
| CVE-2026-141806 |  | unknown | 2026-12-09T14:51:13.330Z | unverified-lead |
| CVE-2026-141809 |  | unknown | 2026-12-09T14:51:13.330Z | unverified-lead |
| CVE-2026-141841 |  | unknown | 2026-12-09T14:51:13.330Z | unverified-lead |
| CVE-2026-141825 |  | unknown | 2026-12-09T14:51:13.330Z | unverified-lead |
| CVE-2026-141877 |  | unknown | 2026-12-09T14:51:13.330Z | unverified-lead |
| CVE-2026-141887 |  | unknown | 2026-12-09T14:51:13.330Z | unverified-lead |
| CVE-2026-148491 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-148490 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-148493 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-148497 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-148492 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-148495 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-148496 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-148494 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-148498 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-148499 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-148500 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-148501 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-148503 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-148504 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-148505 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-148502 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-148506 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-148821 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-148507 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-141842 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-141769 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-141878 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-147852 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-147929 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-147938 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-147955 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-147941 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-147987 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-147973 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-147965 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-147916 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-148050 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-148064 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-147989 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-148077 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
| CVE-2026-148093 |  | unknown | 2026-12-09T14:41:13.374Z | unverified-lead |
