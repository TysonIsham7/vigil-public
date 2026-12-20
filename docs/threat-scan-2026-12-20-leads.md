# Threat scan leads, 20 December 2026

This note is the cve.now lead pass for 20 December 2026. The CISA catalog, Chrome, NVD, and the oss-security index are in `docs/threat-scan-2026-12-20.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 51 items because 4 items share the cutoff timestamp and 1 of those sits past the newest 50. The newest item is `2026-12-20T14:51:00.191Z`. The cutoff is `2026-12-20T08:21:00.148Z`. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window. No OSV id was in the window. No `SZB-` id was in the window.

CVE-2026-146888 was already recorded on 19 December as a CISA catalog entry for Mitel MiCollab. It was not copied again. CVE-2026-155121 is in the NVD recent feed and is listed below. The other identifiers in this window were not already recorded in `docs/threat-scan-*.md`, `docs/TODO.md`, an open scan pull request, or `packages/intel/advisories/`.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host as a product on the runtime list or in `packages/intel/advisories/`.

Whole-token matches were four `php` and fifteen `wordpress`. CVE-2026-156202, CVE-2026-156199, CVE-2026-152457, and CVE-2026-155985 matched `php`. CVE-2026-152457 also matched `wordpress`. The other `wordpress` matches are CVE-2026-152429, CVE-2026-152428, CVE-2026-152464, CVE-2026-152430, CVE-2026-152444, CVE-2026-152454, CVE-2026-152460, CVE-2026-152399, CVE-2026-152395, CVE-2026-152425, CVE-2026-152426, CVE-2026-150906, CVE-2026-152494, and CVE-2026-152500. None of those identifiers is in the NVD recent feed. The tokens are not the PHP runtime or WordPress core. No plugin list was added. No doctor check was added from a token.

## NVD record that names another product

This identifier is in the window and in the NVD recent feed. It has no CPE. It is not in the CISA catalog. Matched is no. Vigil cannot see this product from a page or a certificate. No doctor check was added. The English description names Mitel MiCollab through 10.3 (10.3.0.18) and names no fixed release.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz), timestamp `2026-12-20T08:00:01.0174133`.

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| Mitel MiCollab (CVE-2026-155121) | through 10.3 (10.3.0.18) | no | 2026-12-20T14:01:00.236Z | Deferred |

## Already in the CISA catalog

CVE-2026-146888 is in the window and in the Known Exploited Vulnerabilities catalog. It was added on 2026-12-18 and was already recorded. It is also in the NVD recent feed, status Deferred, with no CPE. The description names Mitel MiCollab through 10.3 (10.3.0.18). Matched is no. No doctor check was added.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

## 19 December unverified leads

The 55 CVE identifiers and `SZB-55F28BE5CB` from the 19 December leads note are still absent from the NVD recent feed and stay unverified-lead. The seven identifiers that were still absent on 19 December stay absent: CVE-2026-3012, CVE-2026-2340, CVE-2026-1933, CVE-2026-18147, CVE-2026-115423, CVE-2026-108122, and CVE-2026-102498.

## Unverified leads

These 49 identifiers were in the window and were not in the NVD recent feed. They are not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-156204 |  | unknown | 2026-12-20T14:51:00.191Z | unverified-lead |
| CVE-2026-156202 |  | unknown | 2026-12-20T14:21:00.243Z | unverified-lead |
| CVE-2026-156203 |  | unknown | 2026-12-20T14:21:00.243Z | unverified-lead |
| CVE-2026-75127 |  | unknown | 2026-12-20T14:01:00.236Z | unverified-lead |
| CVE-2026-67601 |  | unknown | 2026-12-20T14:01:00.236Z | unverified-lead |
| CVE-2026-156201 |  | unknown | 2026-12-20T14:01:00.236Z | unverified-lead |
| CVE-2026-79724 |  | unknown | 2026-12-20T14:01:00.236Z | unverified-lead |
| CVE-2025-55680 |  | unknown | 2026-12-20T14:01:00.236Z | unverified-lead |
| CVE-2019-13627 |  | unknown | 2026-12-20T14:01:00.236Z | unverified-lead |
| CVE-2026-156200 |  | unknown | 2026-12-20T13:51:00.217Z | unverified-lead |
| CVE-2026-156199 |  | unknown | 2026-12-20T13:31:00.174Z | unverified-lead |
| CVE-2026-156198 |  | unknown | 2026-12-20T13:11:00.196Z | unverified-lead |
| CVE-2026-156197 |  | unknown | 2026-12-20T12:51:00.193Z | unverified-lead |
| CVE-2026-156196 |  | unknown | 2026-12-20T12:41:00.149Z | unverified-lead |
| CVE-2026-156193 |  | unknown | 2026-12-20T12:31:00.202Z | unverified-lead |
| CVE-2026-156192 |  | unknown | 2026-12-20T12:21:00.216Z | unverified-lead |
| CVE-2026-156190 |  | unknown | 2026-12-20T11:51:00.237Z | unverified-lead |
| CVE-2026-156191 |  | unknown | 2026-12-20T11:51:00.237Z | unverified-lead |
| CVE-2026-155998 |  | unknown | 2026-12-20T11:21:00.163Z | unverified-lead |
| CVE-2026-155997 |  | unknown | 2026-12-20T11:11:00.227Z | unverified-lead |
| CVE-2026-155995 |  | unknown | 2026-12-20T10:51:00.179Z | unverified-lead |
| CVE-2026-155996 |  | unknown | 2026-12-20T10:51:00.179Z | unverified-lead |
| CVE-2026-155994 |  | unknown | 2026-12-20T10:21:00.189Z | unverified-lead |
| CVE-2026-152429 |  | unknown | 2026-12-20T10:11:00.167Z | unverified-lead |
| CVE-2026-152428 |  | unknown | 2026-12-20T10:11:00.167Z | unverified-lead |
| CVE-2026-155993 |  | unknown | 2026-12-20T10:11:00.167Z | unverified-lead |
| CVE-2026-152464 |  | unknown | 2026-12-20T10:11:00.167Z | unverified-lead |
| CVE-2026-152430 |  | unknown | 2026-12-20T10:11:00.167Z | unverified-lead |
| CVE-2026-152449 |  | unknown | 2026-12-20T10:11:00.167Z | unverified-lead |
| CVE-2026-152444 |  | unknown | 2026-12-20T10:11:00.167Z | unverified-lead |
| CVE-2026-152457 |  | unknown | 2026-12-20T10:11:00.167Z | unverified-lead |
| CVE-2026-152454 |  | unknown | 2026-12-20T10:11:00.167Z | unverified-lead |
| CVE-2026-152460 |  | unknown | 2026-12-20T10:11:00.167Z | unverified-lead |
| CVE-2026-155992 |  | unknown | 2026-12-20T10:01:00.219Z | unverified-lead |
| CVE-2026-155991 |  | unknown | 2026-12-20T09:41:00.179Z | unverified-lead |
| CVE-2026-155990 |  | unknown | 2026-12-20T09:31:00.187Z | unverified-lead |
| CVE-2026-152399 |  | unknown | 2026-12-20T09:21:00.135Z | unverified-lead |
| CVE-2026-152395 |  | unknown | 2026-12-20T09:21:00.135Z | unverified-lead |
| CVE-2026-152425 |  | unknown | 2026-12-20T09:21:00.135Z | unverified-lead |
| CVE-2026-152426 |  | unknown | 2026-12-20T09:21:00.135Z | unverified-lead |
| CVE-2026-152427 |  | unknown | 2026-12-20T09:21:00.135Z | unverified-lead |
| CVE-2026-155988 |  | unknown | 2026-12-20T09:11:00.151Z | unverified-lead |
| CVE-2026-155989 |  | unknown | 2026-12-20T09:11:00.151Z | unverified-lead |
| CVE-2026-155986 |  | unknown | 2026-12-20T08:41:00.210Z | unverified-lead |
| CVE-2026-155987 |  | unknown | 2026-12-20T08:41:00.210Z | unverified-lead |
| CVE-2026-150906 |  | unknown | 2026-12-20T08:21:00.148Z | unverified-lead |
| CVE-2026-152494 |  | unknown | 2026-12-20T08:21:00.148Z | unverified-lead |
| CVE-2026-152500 |  | unknown | 2026-12-20T08:21:00.148Z | unverified-lead |
| CVE-2026-155985 |  | unknown | 2026-12-20T08:21:00.148Z | unverified-lead |

## Left unchanged

The CISA catalog, the Chrome index, and the oss-security index are in `docs/threat-scan-2026-12-20.md`. None of the window identifiers is one of the Apache Traffic Server or Samba identifiers on that index.

Vendor pages checked on this run did not move a floor. The details are in `docs/threat-scan-2026-12-20.md`.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This lead pass did not confirm a new breach of a service Vigil checks.
