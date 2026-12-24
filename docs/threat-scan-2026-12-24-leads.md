# Threat scan leads, 24 December 2026

This note is the cve.now lead pass for 24 December 2026. The CISA catalog, Chrome, NVD, Node.js, and the oss-security index are in `docs/threat-scan-2026-12-24.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 69 items because 67 items share the cutoff timestamp and 19 of those sit past the newest 50. One item carried both CVE-2026-136512 and CVE-2026-159037, so the window has 70 identifiers. The newest item is `2026-12-24T14:51:00.558Z`. The cutoff is `2026-12-24T14:41:00.447Z`. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window. No OSV id was in the window. No `SZB-` id was in the window.

None of these identifiers was already recorded in `docs/threat-scan-*.md`, `docs/TODO.md`, an open scan pull request, or `packages/intel/advisories/`.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host as a product on the runtime list or in `packages/intel/advisories/` that `vigil doctor` can check.

Whole-token matches were five `node`, three `php`, two `next`, one `mcp`, and one `go`. CVE-2020-37295, CVE-2026-159416, CVE-2026-159425, CVE-2026-159427, and CVE-2026-159428 matched `node`. CVE-2026-159430, CVE-2026-159441, and CVE-2026-159443 matched `php`. CVE-2026-159436 and CVE-2026-159451 matched `next`. CVE-2026-159434 matched `mcp`. CVE-2026-159033 matched `go`. None of those identifiers has an NVD record. The tokens are not Node.js, the PHP runtime, Next.js, `@modelcontextprotocol/sdk`, or the Go toolchain. No doctor check was added from a token. The Node, PHP, and Go floors were not moved.

## NVD record that names another product

CVE-2026-136512 is in the window and on the NVD CVE 2.0 yearly feed. It is not in the NVD recent feed and not in the CISA catalog. Status is Awaiting Analysis. It has no CPE. The English description names psqlODBC through 18.00.0006 and names no fixed release. Matched is no. psqlODBC is not a page, a certificate, or a toolchain `vigil doctor` already reads. The connection advice in that description was not copied. No doctor check was added. Hosts named in the NVD references were not opened.

CVE-2026-159037 shared that feed item and has no NVD record. It stays unverified-lead.

Source: [NVD CVE 2.0 yearly feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026.json.gz), last-modified Thu, 24 Dec 2026 08:15:12 GMT.

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| psqlODBC (CVE-2026-136512) | through 18.00.0006 | no | 2026-12-24T14:41:00.447Z | Awaiting Analysis |

## 23 December unverified leads

The 39 CVE identifiers from the 23 December unverified table are now in the NVD recent feed. Status is Deferred or Awaiting Analysis. None has a CPE. None is a runtime `vigil doctor` already reads. CVE-2026-158766 is VikBooking, not WordPress core. CVE-2026-158825 is TanStack devtools-vite, not the Vite package Vigil already records. CVE-2026-158807 is Outline, not the Node.js runtime. CVE-2026-158812 is mcp-workspace, not `@modelcontextprotocol/sdk`. CVE-2026-158820, CVE-2026-158821, and CVE-2026-158799 are Emlog, web2Project, and MagazineNP, not the PHP runtime. `SZB-07F5519C41` is not a CVE, GHSA, or OSV id and stays unverified-lead. No doctor check was added.

## Unverified leads

These 69 identifiers were in the window and have no NVD record. They are not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-143922 |  | unknown | 2026-12-24T14:51:00.558Z | unverified-lead |
| CVE-2026-143923 |  | unknown | 2026-12-24T14:51:00.558Z | unverified-lead |
| CVE-2026-128953 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-128949 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2020-37295 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-128955 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159123 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159125 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159126 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159417 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159420 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159419 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159421 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159423 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159422 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159416 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159424 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159426 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159425 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159427 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159428 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159429 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159433 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159432 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159434 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159431 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159430 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159436 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159435 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159438 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159440 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159439 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159441 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159437 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159442 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159443 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159418 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159444 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159445 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159447 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159448 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159446 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159450 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159451 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159452 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159453 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159454 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159456 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159455 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159457 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159458 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159460 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-128930 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-128940 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159459 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-128937 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-128932 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-128946 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-152239 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159032 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-155451 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159033 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159034 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159449 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159035 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159036 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159037 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159039 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |
| CVE-2026-159038 |  | unknown | 2026-12-24T14:41:00.447Z | unverified-lead |

## Left unchanged

The CISA catalog, the Chrome index, Node.js, OpenSSL, and the oss-security index are in `docs/threat-scan-2026-12-24.md`. None of the window identifiers is CVE-2026-125615, CVE-2026-144980, CVE-2026-156441, or CVE-2026-156442.

Vendor pages checked on this run did not move a floor. The details are in `docs/threat-scan-2026-12-24.md`.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This lead pass did not confirm a new breach of a service Vigil checks.
