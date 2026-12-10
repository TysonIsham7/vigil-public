# Threat scan leads, 30 November 2026

This note is the cve.now lead pass for 30 November 2026. The CISA catalog, the NVD recent feed, the Chrome index, and the oss-security indexes are in `docs/threat-scan-2026-11-30.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken with a deterministic regex. Titles and `content_text` were discarded. No item in the window had a structured dotted version outside those fields. No GHSA id and no OSV id was in the window.

The feed has two timestamps. One hundred sixty-four items share `date_modified` `2026-11-30T15:01:13.440Z`. Thirty-six items are `2026-11-30T14:51:13.921Z` and were ignored. The cap is 50. The window is the first 50 of the tied items in feed order. One hundred fourteen items that share the newest timestamp were not copied. The newest item and the cutoff are the same timestamp.

None of these 50 identifiers is in `docs/threat-scan-*.md` on main, `docs/TODO.md` on main, an open scan pull request, or `packages/intel/advisories/`.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host. None of the 50 is in the NVD recent feed timestamped `2026-11-30T08:00:02.4054509`. None is in the CISA catalog.

All 50 matched the tokens `linux` and `kernel`. Those matches were only inside discarded `title` and `content_text` fields. They were not in `id` or `url`. That match is not a Linux kernel confirmation. No other runtime token appeared in the 50. No doctor check was added from a token.

## Unverified leads

These identifiers were in the window and were not in the NVD recent feed. They are not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-139321 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139323 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139324 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139328 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139327 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139326 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139330 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139329 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139332 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139331 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139333 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139334 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139335 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139322 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139336 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139325 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139337 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139340 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139339 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139341 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139342 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139343 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139344 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139345 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139346 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139348 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139347 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139351 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139350 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139352 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139354 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139349 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139356 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139357 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139353 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139358 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139355 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139359 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139364 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139361 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139365 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139363 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139360 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139366 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139362 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139367 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139370 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139368 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139371 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |
| CVE-2026-139372 |  | unknown | 2026-11-30T15:01:13.440Z | unverified-lead |

## Left unchanged

The CISA catalog is still `2026.11.27`. The kernel, WordPress-plugin, PHP-named, and OpenSSL-named NVD records from this run are in `docs/threat-scan-2026-11-30.md`. None of them is one of the 50 identifiers above. The alerts and cybersecurity advisories indexes returned HTTP 403, so this note does not describe those indexes.

Vendor pages checked on this run did not move a floor. The details are in `docs/threat-scan-2026-11-30.md`.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
