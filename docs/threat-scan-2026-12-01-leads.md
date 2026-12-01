# Threat scan leads, 1 December 2026

This note is the cve.now lead pass for 1 December 2026. The CISA catalog, the NVD recent feed, the Node index, the nginx page, the Chrome index, and the oss-security indexes are in `docs/threat-scan-2026-12-01.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken with a deterministic regex. Titles and `content_text` were discarded. No item in the window had a structured dotted version outside those fields. No GHSA id and no OSV id was in the window.

The newest timestamp is `2026-12-01T14:51:13.379Z`, and five items share it. The next timestamp is `2026-12-01T14:41:13.554Z`, and 83 items share it. The cap is 50. The window is those five items plus the first 45 of the tied items in feed order. Thirty-eight items that share the cutoff timestamp were not copied. The newest item is `2026-12-01T14:51:13.379Z`. The cutoff is `2026-12-01T14:41:13.554Z`.

None of these 50 identifiers is in `docs/threat-scan-*.md` on main, `docs/TODO.md` on main, an open scan pull request, or `packages/intel/advisories/`.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host. None of the 50 is in the NVD recent feed timestamped `2026-12-01T08:00:00.7759878`. None is in the CISA catalog.

One item matched the token `php` and one matched `go`. Those matches were only inside discarded `content_text` fields. They were not in `id` or `url`. That match is not a PHP confirmation and it is not a Go confirmation. No other runtime token appeared in the 50. No doctor check was added from a token.

## Unverified leads

These identifiers were in the window and were not in the NVD recent feed. They are not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-135489 |  | unknown | 2026-12-01T14:51:13.379Z | unverified-lead |
| CVE-2026-135492 |  | unknown | 2026-12-01T14:51:13.379Z | unverified-lead |
| CVE-2026-135488 |  | unknown | 2026-12-01T14:51:13.379Z | unverified-lead |
| CVE-2026-135490 |  | unknown | 2026-12-01T14:51:13.379Z | unverified-lead |
| CVE-2026-135491 |  | unknown | 2026-12-01T14:51:13.379Z | unverified-lead |
| CVE-2026-105416 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140351 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140348 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-105417 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-138590 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140350 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-138591 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140352 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140349 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140353 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140354 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140356 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140358 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140357 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140359 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140360 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140363 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140361 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140362 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140365 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140364 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140366 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140355 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140369 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140370 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140367 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140368 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140372 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140371 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140373 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140374 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140375 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140377 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140378 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140380 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140379 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140382 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140381 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140383 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140384 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140386 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140385 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140376 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140387 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |
| CVE-2026-140388 |  | unknown | 2026-12-01T14:41:13.554Z | unverified-lead |


## Left unchanged

The CISA catalog additions for 30 November, the Node index rows dated 2026-11-30, and the nginx page timestamp are in `docs/threat-scan-2026-12-01.md`. None of them is one of the 50 identifiers above. The alerts and cybersecurity advisories indexes returned HTTP 403, so this note does not describe those indexes.

Vendor pages checked on this run did not move a floor. The details are in `docs/threat-scan-2026-12-01.md`.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
