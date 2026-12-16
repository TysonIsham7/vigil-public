# Threat scan leads, 16 December 2026

This note is the cve.now lead pass for 16 December 2026. The CISA catalog, the Chrome stable note, the Python 3.16.0 alpha 3 post, and the oss-security index are in `docs/threat-scan-2026-12-16.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 65 items because 51 items share the cutoff timestamp and 15 of those sit past the newest 50. The newest item is `2026-12-16T15:01:00.212Z` (8 items). The cutoff is `2026-12-16T14:31:00.225Z`. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window. No OSV id was in the window. One `SZB-` id was in the window.

Three identifiers in the window were not copied into the table. CVE-2026-4641 was already an unverified lead on 27 November. CVE-2024-21412 is already in the CISA catalog, added 2024-02-13, for Microsoft Windows, due 2024-03-05. It is not a new catalog entry and it is not in the NVD recent feed. CVE-2026-144208 is in the NVD recent feed and is listed below. The other identifiers were not already recorded in `docs/threat-scan-*.md`, `docs/TODO.md`, an open scan pull request, or `packages/intel/advisories/`.

One feed item carried both CVE-2026-145685 and CVE-2026-6665. Both stay unverified-lead.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host as a product on the runtime list or in `packages/intel/advisories/`.

Whole-token matches were four `php`, two `kernel`, one `linux`, two `wordpress`, one `mcp`, and one `node`. None of those identifiers is in the NVD recent feed. The match is not a confirmation. CVE-2026-153408, CVE-2026-73689, CVE-2026-73690, and CVE-2026-73691 matched `php`. CVE-2026-73690 also matched `node`. CVE-2026-145929 matched `kernel` and `linux`. CVE-2026-84494 matched `kernel`. CVE-2026-152338 and CVE-2026-120523 matched `wordpress`. CVE-2026-154174 matched `mcp`. Those matches are not PHP, Node.js, the Linux kernel, WordPress core, or the MCP SDK. No plugin list was added. No doctor check was added from a token.

## NVD record that names another product

This identifier is in the window and in the NVD recent feed. It has no CPE. Matched is no. Vigil cannot see this product from a page or a certificate. No doctor check was added.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz), timestamp `2026-12-10T10:00:00.8619115`.

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| NETGEAR D6400 (CVE-2026-144208) |  | no | 2026-12-16T14:31:00.225Z | Received |

The English description names an authentication bypass in the listed NETGEAR D6400 router firmware. It names no fixed release.

## Unverified leads

These identifiers were in the window and were not in the NVD recent feed. They are not new CISA catalog entries. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field. The `SZB-` row is not a CVE, GHSA, or OSV id.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-153408 |  | unknown | 2026-12-16T15:01:00.212Z | unverified-lead |
| CVE-2026-110950 |  | unknown | 2026-12-16T15:01:00.212Z | unverified-lead |
| CVE-2026-142109 |  | unknown | 2026-12-16T15:01:00.212Z | unverified-lead |
| CVE-2026-109589 |  | unknown | 2026-12-16T15:01:00.212Z | unverified-lead |
| CVE-2026-145929 |  | unknown | 2026-12-16T15:01:00.212Z | unverified-lead |
| CVE-2026-96458 |  | unknown | 2026-12-16T15:01:00.212Z | unverified-lead |
| CVE-2026-135892 |  | unknown | 2026-12-16T15:01:00.212Z | unverified-lead |
| CVE-2026-142110 |  | unknown | 2026-12-16T15:01:00.212Z | unverified-lead |
| CVE-2026-141107 |  | unknown | 2026-12-16T14:51:00.317Z | unverified-lead |
| CVE-2026-154230 |  | unknown | 2026-12-16T14:51:00.317Z | unverified-lead |
| CVE-2026-152338 |  | unknown | 2026-12-16T14:51:00.317Z | unverified-lead |
| CVE-2026-82036 |  | unknown | 2026-12-16T14:41:00.148Z | unverified-lead |
| CVE-2026-153406 |  | unknown | 2026-12-16T14:41:00.148Z | unverified-lead |
| SZB-31ca2d5aed |  | unknown | 2026-12-16T14:36:00.249Z | unverified-lead |
| CVE-2026-120523 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-84494 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2024-38474 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-152983 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-152984 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-153405 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154162 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154161 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154163 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154164 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154165 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154167 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154166 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154170 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154171 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154168 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154169 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154172 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154175 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154173 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154174 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154178 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154177 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154176 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154180 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154179 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154181 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154183 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154182 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154184 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154200 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154202 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154201 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154185 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-73689 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-73690 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-73691 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-145679 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-145678 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-145680 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-145681 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-145683 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-145686 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-145682 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-145685 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-6665 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-145687 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-145684 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |
| CVE-2026-154228 |  | unknown | 2026-12-16T14:31:00.225Z | unverified-lead |


## Left unchanged

The CISA catalog additions for 15 December, the Chrome 159 stable note, and Python 3.16.0 alpha 3 are in `docs/threat-scan-2026-12-16.md`. Neither new catalog entry is in this window. The alerts page and the cybersecurity advisories index both returned HTTP 403, so this note does not describe those indexes.

Vendor pages checked on this run did not move a floor. The details are in `docs/threat-scan-2026-12-16.md`.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
