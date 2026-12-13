# Threat scan leads, 13 December 2026

This note is the cve.now lead pass for 13 December 2026. The CISA catalog, the Chrome dev note, and the oss-security index are in `docs/threat-scan-2026-12-13.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 53 items because 5 share the cutoff timestamp `2026-12-13T07:41:00.623Z` and 3 of those sit past the newest 50. The newest item is `2026-12-13T14:51:00.217Z`. The cutoff is `2026-12-13T07:41:00.623Z`. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window. No OSV id was in the window.

CVE-2026-150678 was already an unverified lead on 12 December. It was not copied again. The other identifiers were not already recorded in `docs/threat-scan-*.md`, `docs/TODO.md`, an open scan pull request, or `packages/intel/advisories/`.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host as a product on the runtime list or in `packages/intel/advisories/`.

Whole-token matches were fourteen `php`, fifteen `wordpress`, two `linux`, and one `kernel`. The `php` matches are CVE-2026-150709, CVE-2026-150701, CVE-2026-150700, CVE-2026-150699, CVE-2026-150698, CVE-2026-54237, CVE-2026-150697, CVE-2026-150696, CVE-2026-148799, CVE-2026-150637, CVE-2026-150636, CVE-2026-150635, CVE-2026-150634, and CVE-2026-150633. The `wordpress` matches are CVE-2026-148778, CVE-2026-141003, CVE-2026-148775, CVE-2026-148777, CVE-2026-148795, CVE-2026-148796, CVE-2026-148799, CVE-2026-148743, CVE-2026-148745, CVE-2026-148746, CVE-2026-148819, CVE-2026-147314, CVE-2026-148809, CVE-2026-150576, and CVE-2026-150814. CVE-2026-92574 matched `linux`. CVE-2026-98276 matched `linux` and `kernel`. None of those identifiers is in the NVD recent feed. That is not a PHP, WordPress core, or Linux kernel confirmation. No plugin list was added. No doctor check was added from a token.

## NVD records that name another product

These three identifiers are in the window and in the NVD recent feed. None has a CPE. Matched is no. None names a fixed release. Vigil cannot see these products from a page or a certificate. No doctor check was added. The 11 December oss-security index already has an orjson note that does not name CVE-2026-120506. This record is not CPython. The Python floors were not moved.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz), timestamp `2026-12-10T10:00:00.8619115`.

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| orjson (CVE-2026-120506) | 3.10.6 through 3.13.0, and certain 3.8.x wheels | no | 2026-12-13T14:01:00.225Z | Received |
| Unbound (CVE-2026-129515) | through 1.26.2 | no | 2026-12-13T08:01:00.563Z | Awaiting Analysis |
| Ivanti Virtual Traffic Manager (CVE-2026-141275) | before 22.9R7 | no | 2026-12-13T08:01:00.563Z | Received |

## Already in the CISA catalog

This identifier is in the window and in the Known Exploited Vulnerabilities catalog. It was not added on 12 or 13 December. It is not in the NVD recent feed. Matched is no. Vigil cannot see this product from a page or a certificate. No doctor check was added. The catalog notes name hosts that were not opened.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| Atlassian Bitbucket Server and Data Center (CVE-2022-36804) |  | no | 2026-12-13T14:01:00.225Z | in catalog since 2022-09-30 |

## Unverified leads

These identifiers were in the window and were not in the NVD recent feed. They are not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-150719 |  | unknown | 2026-12-13T14:51:00.217Z | unverified-lead |
| CVE-2026-150718 |  | unknown | 2026-12-13T14:41:00.162Z | unverified-lead |
| CVE-2026-150717 |  | unknown | 2026-12-13T14:21:00.176Z | unverified-lead |
| CVE-2026-150710 |  | unknown | 2026-12-13T14:11:00.237Z | unverified-lead |
| CVE-2026-92574 |  | unknown | 2026-12-13T14:01:00.225Z | unverified-lead |
| CVE-2026-150709 |  | unknown | 2026-12-13T13:51:00.184Z | unverified-lead |
| CVE-2026-150708 |  | unknown | 2026-12-13T13:41:00.214Z | unverified-lead |
| CVE-2026-150701 |  | unknown | 2026-12-13T13:21:00.221Z | unverified-lead |
| CVE-2026-150702 |  | unknown | 2026-12-13T13:21:00.221Z | unverified-lead |
| CVE-2026-150700 |  | unknown | 2026-12-13T12:51:00.278Z | unverified-lead |
| CVE-2026-150699 |  | unknown | 2026-12-13T12:41:00.281Z | unverified-lead |
| CVE-2026-150698 |  | unknown | 2026-12-13T12:31:00.282Z | unverified-lead |
| CVE-2026-54237 |  | unknown | 2026-12-13T12:11:00.188Z | unverified-lead |
| CVE-2026-150697 |  | unknown | 2026-12-13T12:11:00.188Z | unverified-lead |
| CVE-2026-150696 |  | unknown | 2026-12-13T12:01:00.210Z | unverified-lead |
| CVE-2026-150695 |  | unknown | 2026-12-13T11:51:00.270Z | unverified-lead |
| CVE-2026-150694 |  | unknown | 2026-12-13T11:21:00.216Z | unverified-lead |
| CVE-2026-148778 |  | unknown | 2026-12-13T11:11:00.255Z | unverified-lead |
| CVE-2026-136086 |  | unknown | 2026-12-13T10:21:00.250Z | unverified-lead |
| CVE-2026-141003 |  | unknown | 2026-12-13T10:21:00.250Z | unverified-lead |
| CVE-2026-148775 |  | unknown | 2026-12-13T10:21:00.250Z | unverified-lead |
| CVE-2026-148777 |  | unknown | 2026-12-13T10:21:00.250Z | unverified-lead |
| CVE-2026-148795 |  | unknown | 2026-12-13T10:21:00.250Z | unverified-lead |
| CVE-2026-148796 |  | unknown | 2026-12-13T10:21:00.250Z | unverified-lead |
| CVE-2026-148797 |  | unknown | 2026-12-13T10:21:00.250Z | unverified-lead |
| CVE-2026-148799 |  | unknown | 2026-12-13T10:21:00.250Z | unverified-lead |
| CVE-2026-148803 |  | unknown | 2026-12-13T10:21:00.250Z | unverified-lead |
| CVE-2026-148743 |  | unknown | 2026-12-13T10:21:00.250Z | unverified-lead |
| CVE-2026-150692 |  | unknown | 2026-12-13T10:21:00.250Z | unverified-lead |
| CVE-2026-150693 |  | unknown | 2026-12-13T10:21:00.250Z | unverified-lead |
| CVE-2026-150637 |  | unknown | 2026-12-13T09:41:00.190Z | unverified-lead |
| CVE-2026-150636 |  | unknown | 2026-12-13T09:11:00.203Z | unverified-lead |
| CVE-2026-150635 |  | unknown | 2026-12-13T09:01:00.174Z | unverified-lead |
| CVE-2026-148745 |  | unknown | 2026-12-13T08:21:00.572Z | unverified-lead |
| CVE-2026-148746 |  | unknown | 2026-12-13T08:21:00.572Z | unverified-lead |
| CVE-2026-148756 |  | unknown | 2026-12-13T08:21:00.572Z | unverified-lead |
| CVE-2026-148819 |  | unknown | 2026-12-13T08:21:00.572Z | unverified-lead |
| CVE-2026-148761 |  | unknown | 2026-12-13T08:21:00.572Z | unverified-lead |
| CVE-2026-150634 |  | unknown | 2026-12-13T08:21:00.572Z | unverified-lead |
| CVE-2026-72002 |  | unknown | 2026-12-13T08:01:00.563Z | unverified-lead |
| CVE-2026-150648 |  | unknown | 2026-12-13T08:01:00.563Z | unverified-lead |
| CVE-2026-96785 |  | unknown | 2026-12-13T08:01:00.563Z | unverified-lead |
| CVE-2026-98276 |  | unknown | 2026-12-13T08:01:00.563Z | unverified-lead |
| CVE-2026-147314 |  | unknown | 2026-12-13T07:41:00.623Z | unverified-lead |
| CVE-2026-148809 |  | unknown | 2026-12-13T07:41:00.623Z | unverified-lead |
| CVE-2026-150576 |  | unknown | 2026-12-13T07:41:00.623Z | unverified-lead |
| CVE-2026-150633 |  | unknown | 2026-12-13T07:41:00.623Z | unverified-lead |
| CVE-2026-150814 |  | unknown | 2026-12-13T07:41:00.623Z | unverified-lead |

## Left unchanged

The CISA catalog is still `2026.12.11`. The Chrome Dev for Desktop note and the Emacs and Merge DICOM Toolkit messages are in `docs/threat-scan-2026-12-13.md`. None of the window identifiers is CVE-2026-140097 or CVE-2026-149590. The alerts HTML page returned HTTP 403, so this note does not describe that index.

Vendor pages checked on this run did not move a floor. The details are in `docs/threat-scan-2026-12-13.md`.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
