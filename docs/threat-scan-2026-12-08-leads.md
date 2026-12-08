# Threat scan leads, 8 December 2026

This note is the cve.now lead pass for 8 December 2026. The CISA catalog, the NVD feed, the Chrome releases index, and the oss-security index are in `docs/threat-scan-2026-12-08.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json; charset=utf-8`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 50 items. The newest item is `2026-12-08T14:52:17.867Z`. The cutoff is `2026-12-08T14:31:13.413Z`. Sixteen items share that cutoff. One of them is in the window. Fifteen at that timestamp were not copied. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window. No OSV id was in the window. One item in the window used an `SZB-` id. That token is not a CVE, GHSA, or OSV id.

No identifier in the window was already recorded in `docs/threat-scan-*.md`, `docs/TODO.md`, an open scan pull request, or `packages/intel/advisories/`.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host as a product on the runtime list or in `packages/intel/advisories/`.

One whole-token match was `php`, on CVE-2026-146984. That identifier is not in the NVD recent feed. That is not a PHP confirmation. No doctor check was added from a token.

## Unverified leads

These identifiers were in the window and were not in the NVD recent feed. They are not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field. The `SZB-` row is not a CVE, GHSA, or OSV id.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| SZB-8fe32cd7cd |  | unknown | 2026-12-08T14:52:17.867Z | unverified-lead |
| CVE-2026-132184 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-132152 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-132188 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-132179 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-132187 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-132183 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-132189 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-147027 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-147032 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-147035 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-147029 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-147033 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-147036 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-132190 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-147039 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-147038 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-147048 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-147040 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-147046 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-147053 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-147051 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-147066 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-147056 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-147067 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-147069 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-147074 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-147076 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-147072 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-147078 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-147079 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-147080 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-147075 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-147083 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-147085 |  | unknown | 2026-12-08T14:51:13.347Z | unverified-lead |
| CVE-2026-132191 |  | unknown | 2026-12-08T14:41:13.366Z | unverified-lead |
| CVE-2026-132186 |  | unknown | 2026-12-08T14:41:13.366Z | unverified-lead |
| CVE-2026-146984 |  | unknown | 2026-12-08T14:41:13.366Z | unverified-lead |
| CVE-2026-147030 |  | unknown | 2026-12-08T14:41:13.366Z | unverified-lead |
| CVE-2026-147060 |  | unknown | 2026-12-08T14:41:13.366Z | unverified-lead |
| CVE-2026-147086 |  | unknown | 2026-12-08T14:41:13.366Z | unverified-lead |
| CVE-2026-147118 |  | unknown | 2026-12-08T14:41:13.366Z | unverified-lead |
| CVE-2026-147065 |  | unknown | 2026-12-08T14:41:13.366Z | unverified-lead |
| CVE-2026-147140 |  | unknown | 2026-12-08T14:41:13.366Z | unverified-lead |
| CVE-2026-1237 |  | unknown | 2026-12-08T14:41:13.366Z | unverified-lead |
| CVE-2026-147116 |  | unknown | 2026-12-08T14:41:13.366Z | unverified-lead |
| CVE-2026-147374 |  | unknown | 2026-12-08T14:41:13.366Z | unverified-lead |
| CVE-2026-147109 |  | unknown | 2026-12-08T14:41:13.366Z | unverified-lead |
| CVE-2026-147068 |  | unknown | 2026-12-08T14:41:13.366Z | unverified-lead |
| CVE-2026-147343 |  | unknown | 2026-12-08T14:31:13.413Z | unverified-lead |

## Left unchanged

The CISA catalog is `2026.12.07`. CVE-2026-145693 was not in this window. The 8 December oss-security index has 2 messages. Neither identifier from those messages is in this window. The 7 December index now has 4 messages. CVE-2026-143532 was not in this window.

All 34 unverified CVE identifiers from the 7 December leads note are now in the NVD recent feed. None has a CPE. The details are in `docs/threat-scan-2026-12-08.md`.

Vendor pages checked on this run did not move a floor. The details are in `docs/threat-scan-2026-12-08.md`.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
