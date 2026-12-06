# Threat scan leads, 29 November 2026

This note is the cve.now lead pass for 29 November 2026. The CISA catalog, the NVD follow-up, the Chrome index, and the oss-security index are in `docs/threat-scan-2026-11-29.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 50 items. The newest item is `2026-11-29T15:01:13.580Z`. The cutoff is `2026-11-29T07:31:13.589Z`. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window. No OSV id was in the window. No `SZB-` id was in the window.

None of these identifiers was already recorded in `docs/threat-scan-*.md`, `docs/TODO.md`, an open scan pull request, or `packages/intel/advisories/`.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host as a product on the runtime list or in `packages/intel/advisories/` that `vigil doctor` can check.

Whole-token matches were nine `php`. Seven of those are in the NVD table below. They are itsourcecode applications that name a `.php` file, not the PHP runtime. CVE-2026-138275 and CVE-2026-138224 matched `php` and are not in the NVD recent feed. That is not a PHP confirmation. No doctor check was added from a token.

## Confirmed on CISA, not the runtime list

This identifier is in the window and in the CISA catalog. It is not in the NVD recent feed. It is not a catalog entry added after 2026-11-27. Matched is no. Vigil cannot see this product from a page or a certificate. No doctor check was added. The catalog notes point at `nvd.nist.gov`. The recent feed does not contain this id.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| Apache HTTP Server (CVE-2021-41773) | path traversal; added 2021-11-03; due 2021-11-17; ransomware Known | no | 2026-11-29T14:11:13.453Z | In the CISA catalog since 2021-11-03 |

## Confirmed on NVD, not the runtime list

These 19 identifiers are in the window and in the NVD recent feed. None has a CPE. None is in the CISA catalog. Matched is no. Version is the bound on the NVD description. Each description names no fixed release. No doctor check was added. Vigil cannot see these products from a page or a certificate.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz), timestamp `2026-11-29T08:00:00.780742`.

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| itsourcecode Stock Management System (CVE-2026-138222) | 1.0, no fixed release | no | 2026-11-29T12:11:13.908Z | Deferred |
| itsourcecode Stock Management System (CVE-2026-138221) | 1.0, no fixed release | no | 2026-11-29T12:01:13.573Z | Deferred |
| itsourcecode Stock Management System (CVE-2026-138220) | 1.0, no fixed release | no | 2026-11-29T11:41:13.365Z | Deferred |
| itsourcecode Stock Management System (CVE-2026-138219) | 1.0, no fixed release | no | 2026-11-29T11:31:13.546Z | Deferred |
| itsourcecode Stock Management System (CVE-2026-138218) | 1.0, no fixed release | no | 2026-11-29T11:11:13.669Z | Deferred |
| itsourcecode Insurance Management System (CVE-2026-138217) | 1.0, no fixed release | no | 2026-11-29T11:01:13.774Z | Deferred |
| kyz libmspack (CVE-2026-138216) | up to 1.11, no fixed release | no | 2026-11-29T10:41:13.543Z | Deferred |
| OSGeo libgeotiff (CVE-2026-138215) | up to 1.7.4, no fixed release | no | 2026-11-29T10:31:13.406Z | Deferred |
| OSGeo libgeotiff (CVE-2026-138214) | up to 1.7.4, no fixed release | no | 2026-11-29T10:11:13.568Z | Deferred |
| KhronosGroup KTX-Software (CVE-2026-138213) | up to 5.0.0-rc2, no fixed release | no | 2026-11-29T09:51:13.390Z | Deferred |
| CCExtractor (CVE-2026-138212) | up to 0.96.6, no fixed release | no | 2026-11-29T09:41:13.595Z | Deferred |
| CCExtractor (CVE-2026-138211) | up to 0.96.6, no fixed release | no | 2026-11-29T09:31:13.559Z | Deferred |
| BBC bmx (CVE-2026-138210) | 1.6.0, no fixed release | no | 2026-11-29T09:11:13.562Z | Deferred |
| BBC bmx (CVE-2026-138209) | up to 1.7, no fixed release | no | 2026-11-29T09:01:13.643Z | Deferred |
| MediaArea MediaInfoLib (CVE-2026-138208) | up to 26.10, no fixed release | no | 2026-11-29T08:41:13.605Z | Deferred |
| letta-ai letta-code (CVE-2026-138207) | up to 0.34.71, no fixed release | no | 2026-11-29T08:31:13.903Z | Deferred |
| Neovateai neovate-code (CVE-2026-138206) | up to 0.28.5, no fixed release | no | 2026-11-29T08:11:13.691Z | Deferred |
| shareAI-lab Kode-CLI (CVE-2026-138205) | up to 2.2.1, no fixed release | no | 2026-11-29T07:41:13.645Z | Deferred |
| itsourcecode Event Management System (CVE-2026-138203) | 1.0, no fixed release | no | 2026-11-29T07:31:13.589Z | Deferred |

## Unverified leads

These identifiers were in the window and were not in the NVD recent feed. They are not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-138280 |  | unknown | 2026-11-29T15:01:13.580Z | unverified-lead |
| CVE-2026-138279 |  | unknown | 2026-11-29T14:41:13.376Z | unverified-lead |
| CVE-2026-138278 |  | unknown | 2026-11-29T14:31:13.560Z | unverified-lead |
| CVE-2026-11824 |  | unknown | 2026-11-29T14:11:13.453Z | unverified-lead |
| CVE-2026-138275 |  | unknown | 2026-11-29T14:11:13.453Z | unverified-lead |
| CVE-2026-111183 |  | unknown | 2026-11-29T14:11:13.453Z | unverified-lead |
| CVE-2026-138276 |  | unknown | 2026-11-29T14:11:13.453Z | unverified-lead |
| CVE-2006-3464 |  | unknown | 2026-11-29T14:11:13.453Z | unverified-lead |
| CVE-2026-138274 |  | unknown | 2026-11-29T13:41:13.380Z | unverified-lead |
| CVE-2025-71475 |  | unknown | 2026-11-29T13:31:13.536Z | unverified-lead |
| CVE-2026-138227 |  | unknown | 2026-11-29T13:31:13.536Z | unverified-lead |
| CVE-2025-71476 |  | unknown | 2026-11-29T13:31:13.536Z | unverified-lead |
| CVE-2026-138368 |  | unknown | 2026-11-29T13:31:13.536Z | unverified-lead |
| CVE-2026-138369 |  | unknown | 2026-11-29T13:31:13.536Z | unverified-lead |
| CVE-2026-138370 |  | unknown | 2026-11-29T13:31:13.536Z | unverified-lead |
| CVE-2026-138372 |  | unknown | 2026-11-29T13:31:13.536Z | unverified-lead |
| CVE-2026-138375 |  | unknown | 2026-11-29T13:31:13.536Z | unverified-lead |
| CVE-2026-138376 |  | unknown | 2026-11-29T13:31:13.536Z | unverified-lead |
| CVE-2026-138373 |  | unknown | 2026-11-29T13:31:13.536Z | unverified-lead |
| CVE-2026-138377 |  | unknown | 2026-11-29T13:31:13.536Z | unverified-lead |
| CVE-2026-138371 |  | unknown | 2026-11-29T13:31:13.536Z | unverified-lead |
| CVE-2026-138374 |  | unknown | 2026-11-29T13:31:13.536Z | unverified-lead |
| CVE-2026-138378 |  | unknown | 2026-11-29T13:31:13.536Z | unverified-lead |
| CVE-2026-138380 |  | unknown | 2026-11-29T13:31:13.536Z | unverified-lead |
| CVE-2026-138379 |  | unknown | 2026-11-29T13:31:13.536Z | unverified-lead |
| CVE-2026-138381 |  | unknown | 2026-11-29T13:31:13.536Z | unverified-lead |
| CVE-2026-138226 |  | unknown | 2026-11-29T13:11:13.839Z | unverified-lead |
| CVE-2026-138225 |  | unknown | 2026-11-29T12:51:13.601Z | unverified-lead |
| CVE-2026-138224 |  | unknown | 2026-11-29T12:41:13.583Z | unverified-lead |
| CVE-2026-138223 |  | unknown | 2026-11-29T12:21:13.603Z | unverified-lead |

## Left unchanged

The CISA catalog is still `2026.11.27`. The kernel versions named for CVE-2026-99362, and the Chrome index dates, are in `docs/threat-scan-2026-11-29.md`. Vendor pages checked on this run did not move a floor. The details are in `docs/threat-scan-2026-11-29.md`.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
