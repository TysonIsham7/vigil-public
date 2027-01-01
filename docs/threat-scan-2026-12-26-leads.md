# Threat scan leads, 26 December 2026

This note is the cve.now lead pass for 26 December 2026. The CISA catalog, Chrome, NVD, and the oss-security index are in `docs/threat-scan-2026-12-26.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 51 items because 2 items share the cutoff timestamp and 1 of those sits past the newest 50. The newest item is `2026-12-26T14:01:00.345Z` (6 items). The cutoff is `2026-12-26T11:31:00.409Z`. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window. No OSV id was in the window. One `SZB-` id was in the window, `SZB-CDA7460BE8`.

None of these identifiers was already recorded in `docs/threat-scan-*.md`, `docs/TODO.md`, an open scan pull request, or `packages/intel/advisories/`.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host as a product on the runtime list or in `packages/intel/advisories/` that `vigil doctor` can check.

Whole-token matches were one `nginx`, four `php`, three `node`, one `next`, five `python`, and one `wordpress`. CVE-2026-160086 matched `nginx` and is authentik, not nginx. CVE-2026-160077, CVE-2026-160216, CVE-2026-160227, and CVE-2026-160229 matched `php` and are TinyFileManager, Admidio, CodeFever, and Wallos, not the PHP runtime. CVE-2026-160214, CVE-2026-160220, and CVE-2026-160211 matched `node` and are `@inverz/shield`, Jaal, and Engine.IO, not the Node.js runtime. CVE-2026-160213 matched `next` and is tsx, not Next.js. CVE-2026-160221, CVE-2026-160222, CVE-2026-160224, CVE-2026-160226, and CVE-2026-160205 matched `python` and are Python packages, not CPython. CVE-2026-159325 matched `wordpress` and is Smart Admin Assistant, not WordPress core. No plugin list was added. No doctor check was added from a token. The nginx, PHP, Node, Next.js, Python, and WordPress core floors were not moved.

## NVD records that name another product

These identifiers are in the window and have NVD records. None is in the CISA catalog. None has a CPE. Matched is no. Vigil cannot see these products from a page or a certificate. No doctor check was added. Hosts named in the NVD references were not opened.

Eight of these identifiers are in the NVD recent feed. CVE-2026-107803 is on the NVD CVE 2.0 yearly 2026 feed and is not in that recent feed. The yearly feed timestamp is `2026-12-26T03:00:06.6684144`. The other identifiers are on the NVD CVE API.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz), timestamp `2026-12-26T08:00:01.3078454`, [NVD CVE 2.0 yearly 2026 feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026.json.gz), and the NVD CVE API on `nvd.nist.gov`.

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| jackc pgx (CVE-2026-160082) | 5.0.0 before 5.14.0 | no | 2026-12-26T14:01:00.345Z | Received |
| Teable (CVE-2026-160088) | before 2026-11-26T23-38-15Z.4093 | no | 2026-12-26T14:01:00.345Z | Received |
| OpenSign (CVE-2026-160093) | before 3.3.1 | no | 2026-12-26T14:01:00.345Z | Deferred |
| CharLS (CVE-2026-160089) | 1.0 before 2.4.6 | no | 2026-12-26T14:01:00.345Z | Received |
| authentik (CVE-2026-160086) | before 2026.5.9, and 2026.8.0 before 2026.8.7 | no | 2026-12-26T14:01:00.345Z | Deferred |
| ProcessMaker (CVE-2026-107803) | prior to 2026.14.3 | no | 2026-12-26T14:01:00.345Z | Awaiting Analysis |
| TinyFileManager (CVE-2026-160077) | up to 2.6 | no | 2026-12-26T13:51:00.223Z | Deferred |
| Kener (CVE-2026-160206) | 4.0.23 before 4.3.2 | no | 2026-12-26T13:41:00.193Z | Received |
| eventsource (CVE-2023-54430) | 1.0.0 before 3.0.0 | no | 2026-12-26T13:41:00.193Z | Received |
| @inverz/shield (CVE-2026-160214) | 0.3.0 before 0.4.2 | no | 2026-12-26T13:41:00.193Z | Received |
| tsx (CVE-2026-160213) | before 4.23.16 | no | 2026-12-26T13:41:00.193Z | Received |
| OneUptime (CVE-2026-160215) | before 14.0.70 | no | 2026-12-26T13:41:00.193Z | Deferred |
| Admidio (CVE-2026-160216) | 5.0.0 before 5.0.19 | no | 2026-12-26T13:41:00.193Z | Deferred |
| django-helpdesk (CVE-2026-160218) | 0.3.5 before 2.4.2 | no | 2026-12-26T13:41:00.193Z | Received |
| django-helpdesk (CVE-2026-160217) | before 2.4.2 | no | 2026-12-26T13:41:00.193Z | Received |
| Jaal (CVE-2026-160220) | before 0.2.0 | no | 2026-12-26T13:41:00.193Z | Received |
| ScadaBR (CVE-2026-160219) | through 1.2.0 | no | 2026-12-26T13:41:00.193Z | Deferred |
| Bonfire (CVE-2026-160208) | before 1.0.8-alpha.30 | no | 2026-12-26T13:41:00.193Z | Received |
| mdfreader (CVE-2026-160221) | through 4.8.1 | no | 2026-12-26T13:41:00.193Z | Received |
| Kotori (CVE-2026-160222) | through 0.29.1 | no | 2026-12-26T13:41:00.193Z | Received |
| Jarvis Registry (CVE-2026-160207) | asc0.3.0 before asc0.6.0 | no | 2026-12-26T13:41:00.193Z | Received |
| Muximux (CVE-2026-160209) | 3.1.0 before 3.7.7 | no | 2026-12-26T13:41:00.193Z | Received |
| Yalqen (CVE-2026-160223) | 0.5.21 before 0.5.34 | no | 2026-12-26T13:41:00.193Z | Received |
| markdown-to-jsx (CVE-2026-160210) | 3.1.0 before 9.10.6 | no | 2026-12-26T13:41:00.193Z | Received |
| AeroSandbox (CVE-2026-160224) | before 4.3.0 | no | 2026-12-26T13:41:00.193Z | Received |
| NDlib (CVE-2026-160225) | 6.0.0 through 6.0.1 | no | 2026-12-26T13:41:00.193Z | Received |
| pyOpenRiverCam (CVE-2026-160226) | through 0.9.10 | no | 2026-12-26T13:41:00.193Z | Received |
| PGYER CodeFever (CVE-2026-160227) | before commit 21078db | no | 2026-12-26T13:41:00.193Z | Received |
| MySqlConnector (CVE-2026-160212) | 2.4.0 before 3.1.0 | no | 2026-12-26T13:41:00.193Z | Received |
| Engine.IO (CVE-2026-160211) | before 3.6.3, and 4.0.0 through 6.6.13 | no | 2026-12-26T13:41:00.193Z | Received |
| Schmitech ORBIT (CVE-2026-160230) | 2.3.1 before 2.3.7 | no | 2026-12-26T13:41:00.193Z | Received |
| extract-msg (CVE-2026-160228) | 0.34.0 before 0.60.0 | no | 2026-12-26T13:41:00.193Z | Received |
| Wallos (CVE-2026-160229) | 5.13.1 before 6.2.1 | no | 2026-12-26T13:41:00.193Z | Deferred |
| Ryot (CVE-2026-160231) | 7.4.0 before 10.7.1 | no | 2026-12-26T13:41:00.193Z | Deferred |
| LinkAce (CVE-2026-160232) | before 2.6.1 | no | 2026-12-26T13:41:00.193Z | Received |
| Pebble Templates (CVE-2026-160233) | 3.1.4 before 4.2.0 | no | 2026-12-26T13:41:00.193Z | Received |
| Dulwich (CVE-2026-160234) | 0.24.0 before 1.2.13 | no | 2026-12-26T13:41:00.193Z | Deferred |
| Ycode (CVE-2026-160235) | 1.8.0 before 1.43.0 | no | 2026-12-26T13:41:00.193Z | Received |
| Folio (CVE-2026-160236) | 0.1.0 before 0.4.9 | no | 2026-12-26T13:41:00.193Z | Received |
| PwnDrop (CVE-2026-160237) | through 1.0.1 | no | 2026-12-26T13:41:00.193Z | Received |
| fused-render (CVE-2026-160238) | before 0.9.62 | no | 2026-12-26T13:41:00.193Z | Received |
| rustguac (CVE-2026-160240) | 1.14.0 before 1.15.5 | no | 2026-12-26T13:41:00.193Z | Received |
| rustguac (CVE-2026-160239) | 0.2.0 before 1.15.5 | no | 2026-12-26T13:41:00.193Z | Received |
| Smart Admin Assistant (CVE-2026-159325) | before 2.4.6 | no | 2026-12-26T13:21:00.411Z | Deferred |
| ThinkCMF (CVE-2026-160076) | up to 5.1.5, 6.0.8, and 8.0.2 | no | 2026-12-26T13:21:00.411Z | Deferred |
| Project Zomboid (CVE-2026-160203) | before Build 42.23 | no | 2026-12-26T12:51:00.404Z | Received |
| dots.ocr (CVE-2026-160205) | through commit 36d7248 | no | 2026-12-26T12:51:00.404Z | Received |
| MuseHub for Windows (CVE-2026-160204) | before 3.4.0 (2335) | no | 2026-12-26T12:51:00.404Z | Received |
| Apinizer API GW (CVE-2026-160190) | before 2027.01.02 | no | 2026-12-26T11:31:00.409Z | Received |
| Apinizer API GW (CVE-2026-160191) | before 2027.01.02 | no | 2026-12-26T11:31:00.409Z | Received |

authentik is not nginx. TinyFileManager, Admidio, CodeFever, Wallos, and ThinkCMF are not the PHP runtime. `@inverz/shield`, Jaal, and Engine.IO are not the Node.js runtime. tsx is not Next.js. The Python package rows are not CPython. Smart Admin Assistant is not WordPress core.

## 25 December unverified lead

CVE-2026-155565 was an unverified lead on 25 December. It is now in the NVD recent feed, status Received, with no CPE. The description names Pardus Certificate Manager from 1.0.3 before 1.0.4. Matched is no. That product is not a page, a certificate, or a toolchain `vigil doctor` already reads. No doctor check was added.

## Unverified leads

`SZB-CDA7460BE8` was in the window. It is not a CVE, GHSA, or OSV id. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| SZB-CDA7460BE8 |  | unknown | 2026-12-26T13:20:00.460Z | unverified-lead |

## Left unchanged

The CISA catalog, the Chrome index, and the oss-security index are in `docs/threat-scan-2026-12-26.md`. None of the window identifiers is CVE-2026-125615, CVE-2026-144980, CVE-2026-156441, or CVE-2026-156442.

Vendor pages checked on this run did not move a floor. The details are in `docs/threat-scan-2026-12-26.md`.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This lead pass did not confirm a new breach of a service Vigil checks.
