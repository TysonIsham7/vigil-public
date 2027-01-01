# Threat scan leads, 1 January 2027

This note is the cve.now lead pass for 1 January 2027. The CISA catalog, Chrome, NVD, and the oss-security index are in `docs/threat-scan-2027-01-01.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 55 items because 15 items share the cutoff timestamp and 5 of those sit past the newest 50. The newest item is `2027-01-01T14:11:00.216Z` (1 item). The cutoff is `2027-01-01T08:01:00.393Z`. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window. No OSV id was in the window. Three `SZB-` ids were in the window: `SZB-96C37ED15D`, `SZB-11C38D95AE`, and `SZB-6A84A8607C`.

These identifiers were already recorded and were not copied again: CVE-2026-160808, CVE-2026-160795, CVE-2026-149358, CVE-2026-52728, CVE-2026-162534, CVE-2026-162535, CVE-2026-163523, CVE-2026-163524, CVE-2026-163526, and CVE-2026-163525.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host as a product on the runtime list or in `packages/intel/advisories/` that `vigil doctor` can check.

Whole-token matches were `wordpress`, `mcp`, `php`, and `python`. The `wordpress` matches are WordPress plugins, not WordPress core. CVE-2027-1972 matched `mcp` and is Postiz, not `@modelcontextprotocol/sdk`. CVE-2026-52728 matched `php` and is the GLPI GenericObject plugin, not the PHP runtime. CVE-2026-163738 and CVE-2026-163739 matched `python` and are SModelS and Mindee docTR, not CPython. No plugin list was added. No doctor check was added from a token. The WordPress core, PHP, Python, and MCP SDK floors were not moved.

## NVD records that name another product

These identifiers are in the window and have NVD records. CVE-2026-149358 and CVE-2026-52728 are already in the CISA catalog. Those two were already recorded and are not repeated in the table. The other rows are not in the CISA catalog. CVE-2026-132519 has a CPE. The other new rows do not. Matched is no. Vigil cannot see these products from a page or a certificate. No doctor check was added. Hosts named in the NVD references were not opened.

Thirty-five of the new identifiers are in the NVD recent feed. The other eight new identifiers are on the NVD CVE API and are not in that recent feed: CVE-2026-160013, CVE-2026-148695, CVE-2026-148696, CVE-2026-163877, CVE-2026-163878, CVE-2026-132519, CVE-2026-148694, and CVE-2027-26722.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz), timestamp `2027-01-01T08:00:01.2219451`, and the NVD CVE API on `nvd.nist.gov`.

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| Contest Gallery (CVE-2026-160013) | before 35.0.3 | no | 2027-01-01T14:11:00.216Z | Deferred |
| HAProxy (CVE-2026-158615) | 3.2.5 before 3.2.30, 3.3 before 3.3.21, 3.4 before 3.4.11, and 3.5 before 3.5.2 | no | 2027-01-01T14:01:00.130Z | Received |
| Dolibarr (CVE-2026-163740) | 8.0.0 through 24.0.4 | no | 2027-01-01T14:01:00.130Z | Deferred |
| eMudhra emBridge (CVE-2026-148695) |  | no | 2027-01-01T13:41:00.259Z | Received |
| eMudhra emBridge (CVE-2026-148696) |  | no | 2027-01-01T13:41:00.259Z | Received |
| Lunalytics (CVE-2026-163877) | through 0.10.23 | no | 2027-01-01T13:41:00.259Z | Received |
| GNOME Evolution (CVE-2026-163878) | 3.35.1 through 3.62.2 | no | 2027-01-01T13:41:00.259Z | Received |
| Apple Safari, iOS, iPadOS, macOS, and visionOS (CVE-2026-132519) | fixed in Safari 27.3, iOS 27.3, iPadOS 27.3, iPadOS 26.7.4, macOS Golden Gate 27.3, and visionOS 27.3 | no | 2027-01-01T13:38:00.417Z | Analyzed |
| eMudhra emBridge (CVE-2026-148694) |  | no | 2027-01-01T13:31:00.183Z | Received |
| Top 10 (CVE-2027-26722) | before 4.8.1 | no | 2027-01-01T12:41:00.206Z | Deferred |
| Autolinks Manager (CVE-2026-143988) | before 1.10.17 | no | 2027-01-01T11:21:00.390Z | Deferred |
| ECPay Ecommerce for WooCommerce (CVE-2026-159977) | before 1.1.2612280 | no | 2027-01-01T11:21:00.390Z | Deferred |
| Academy LMS (CVE-2026-159978) | before 4.4.0 | no | 2027-01-01T11:21:00.390Z | Deferred |
| YayExtra (CVE-2026-159093) | before 2.2.0 | no | 2027-01-01T11:21:00.390Z | Deferred |
| WordPress Social Login and Register (CVE-2026-159979) | before 7.9.5 | no | 2027-01-01T11:21:00.390Z | Deferred |
| WDesignkit (CVE-2026-159985) | before 2.9.1 | no | 2027-01-01T11:21:00.390Z | Deferred |
| Subscriptions for WooCommerce (CVE-2026-159995) | before 1.3.0 | no | 2027-01-01T11:21:00.390Z | Deferred |
| KiviCare (CVE-2026-159999) | before 4.5.7 | no | 2027-01-01T11:21:00.390Z | Deferred |
| DesignSetGo (CVE-2027-26714) | before 2.11.5 | no | 2027-01-01T11:21:00.390Z | Deferred |
| Sastra Essential Addons for Elementor (CVE-2027-26709) | before 1.0.40 | no | 2027-01-01T11:21:00.390Z | Deferred |
| Payment gateway via Teya SecurePay for WooCommerce (CVE-2026-144109) | before 1.3.44 | no | 2027-01-01T11:21:00.390Z | Deferred |
| Better Post and Filter Widgets for Elementor (CVE-2026-159832) | before 1.9.6 | no | 2027-01-01T11:21:00.390Z | Deferred |
| WpTravelly (CVE-2026-159885) | before 2.3.25 | no | 2027-01-01T11:21:00.390Z | Deferred |
| Booking and Rental Manager (CVE-2026-159883) | before 2.8.13 | no | 2027-01-01T11:21:00.390Z | Deferred |
| Nexter Blocks (CVE-2026-159922) | before 5.0.20 | no | 2027-01-01T11:21:00.390Z | Deferred |
| WPFunnels (CVE-2026-159974) | before 3.13.16 | no | 2027-01-01T11:21:00.390Z | Deferred |
| Postiz (CVE-2027-1980) |  | no | 2027-01-01T10:11:00.289Z | Received |
| Postiz (CVE-2027-1977) |  | no | 2027-01-01T10:01:00.216Z | Received |
| Postiz (CVE-2027-1976) |  | no | 2027-01-01T10:01:00.216Z | Received |
| Postiz (CVE-2027-1978) |  | no | 2027-01-01T10:01:00.216Z | Received |
| Postiz (CVE-2027-1979) |  | no | 2027-01-01T10:01:00.216Z | Received |
| Postiz (CVE-2027-1973) |  | no | 2027-01-01T09:51:00.224Z | Received |
| Postiz (CVE-2027-1975) |  | no | 2027-01-01T09:51:00.224Z | Received |
| Postiz (CVE-2027-1974) |  | no | 2027-01-01T09:51:00.224Z | Received |
| Postiz (CVE-2027-1972) |  | no | 2027-01-01T09:41:00.225Z | Received |
| PyScada (CVE-2027-26554) | through 0.8.3 | no | 2027-01-01T08:01:00.393Z | Received |
| SpeechBrain (CVE-2026-161564) | through 1.1.2 | no | 2027-01-01T08:01:00.393Z | Deferred |
| ModelScope (CVE-2026-161562) | through 1.40.3 | no | 2027-01-01T08:01:00.393Z | Received |
| MyBibliotheca (CVE-2026-161563) | through 3.0.4 | no | 2027-01-01T08:01:00.393Z | Received |
| OCELOT (CVE-2026-161565) | through 26.6.1 | no | 2027-01-01T08:01:00.393Z | Awaiting Analysis |
| OpenSID (CVE-2026-162918) | before 2607.0.1 | no | 2027-01-01T08:01:00.393Z | Received |
| SModelS (CVE-2026-163738) | through 3.3.0 | no | 2027-01-01T08:01:00.393Z | Received |
| Mindee docTR (CVE-2026-163739) | through 1.2.0 | no | 2027-01-01T08:01:00.393Z | Received |

HAProxy is not nginx. The WordPress plugin rows are not WordPress core. SModelS and docTR are not CPython. Postiz is not `@modelcontextprotocol/sdk`. eMudhra emBridge is not the eMudhra CA block already in `packages/intel/data/distrusted-cas.json`. Vigil does not read the Safari or iOS version. The eMudhra emBridge records and the Postiz records name no dotted fixed release.

## 31 December unverified leads

CVE-2026-163566, CVE-2026-162773, CVE-2026-163565, CVE-2026-162772, CVE-2026-163563, CVE-2026-140091, CVE-2026-162766, CVE-2026-160809, CVE-2026-160808, CVE-2026-93469, CVE-2026-160810, and CVE-2026-161207 were unverified leads on 31 December. They now have NVD records. None has a CPE. Matched is no.

- CVE-2026-163566. Deferred. Jpom before 2.11.17.
- CVE-2026-162773 and CVE-2026-162772. Deferred. Tencent WeKnora up to 0.9.3.
- CVE-2026-163565. Received. pandora 1.14.1.
- CVE-2026-163563. Deferred. Cube-studio before 2026.11.01.
- CVE-2026-140091. Received. Net::FTP before 3.18.
- CVE-2026-162766. Deferred. Dataelement BiSheng 2.6.0-fix2.
- CVE-2026-160809. Received. Net::NNTP from 3.03 before 3.19.
- CVE-2026-160808. Received. Net::FTP from 1.28 before 3.19.
- CVE-2026-93469. Received. Net::Cmd before 3.16.
- CVE-2026-160810. Received. Net::SMTP before 3.19.
- CVE-2026-161207. Received. Net::Config from 1.0607 before 3.19.

Those products are not a page, a certificate, or a toolchain `vigil doctor` already reads. Perl modules are not CPython. No doctor check was added.

`SZB-FB9148C3FB` was an unverified lead on 31 December. `SZB-1A07044BAE` was an unverified lead on 29 December. `SZB-017F14F397` was an unverified lead on 28 December. `SZB-CDA7460BE8` was an unverified lead on 26 December. Those four stay unverified-lead.

## Unverified leads

No new CVE identifier in the window lacks an NVD record.

`SZB-11C38D95AE` and `SZB-6A84A8607C` were in the window. They are not CVE, GHSA, or OSV ids. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field.

`SZB-96C37ED15D` was on the same feed item as CVE-2026-132519. It is not a CVE, GHSA, or OSV id. The CVE row is in the table above.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| SZB-11C38D95AE |  | unknown | 2027-01-01T11:36:00.435Z | unverified-lead |
| SZB-6A84A8607C |  | unknown | 2027-01-01T10:34:00.343Z | unverified-lead |

## Left unchanged

The CISA catalog, the Chrome index, and the oss-security index are in `docs/threat-scan-2027-01-01.md`. CVE-2026-160777 is the catalog addition dated 2026-12-31. It was not in this lead window.

Vendor pages checked on this run did not move a floor. The details are in `docs/threat-scan-2027-01-01.md`.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This lead pass did not confirm a new breach of a service Vigil checks.
