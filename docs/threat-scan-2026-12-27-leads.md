# Threat scan leads, 27 December 2026

This note is the cve.now lead pass for 27 December 2026. The CISA catalog, Chrome, NVD, and the oss-security index are in `docs/threat-scan-2026-12-27.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 50 items. The newest item is `2026-12-27T14:51:00.363Z`. The cutoff is `2026-12-27T12:11:00.452Z`. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window. No OSV id was in the window. No `SZB-` id was in the window.

None of these identifiers was already recorded in `docs/threat-scan-*.md`, `docs/TODO.md`, an open scan pull request, or `packages/intel/advisories/`.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host as a product on the runtime list or in `packages/intel/advisories/` that `vigil doctor` can check.

Whole-token matches were six `php`, one `python`, and one `next`. CVE-2026-160552, CVE-2026-160551, CVE-2026-160554, CVE-2026-160558, CVE-2026-160559, and CVE-2026-160182 matched `php` and are canSnippet, SadFile, ZanborPanel, OSHMI, and koala-framework, not the PHP runtime. CVE-2026-160569 matched `python` and is ESPnet, not CPython. CVE-2026-160577 matched `next` and is Lektor, not Next.js. No plugin list was added. No doctor check was added from a token. The PHP, Python, and Next.js floors were not moved.

## NVD records that name another product

These identifiers are in the window and have NVD records. None is in the CISA catalog. None has a CPE. Matched is no. Vigil cannot see these products from a page or a certificate. No doctor check was added. Hosts named in the NVD references were not opened.

CVE-2026-160174 is in the NVD recent feed. The other identifiers are on the NVD CVE API and are not in that recent feed.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz), timestamp `2026-12-27T08:00:01.0136389`, and the NVD CVE API on `nvd.nist.gov`.

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| canSnippet (CVE-2026-160552) | through 2.0.0 | no | 2026-12-27T14:11:00.299Z | Received |
| Conquest DICOM Server (CVE-2026-160550) | before 1.5.0h | no | 2026-12-27T14:11:00.299Z | Received |
| SadFile (CVE-2026-160551) | through 2.0 | no | 2026-12-27T14:11:00.299Z | Received |
| Spug (CVE-2023-54431) | through 4.1.2 | no | 2026-12-27T14:11:00.299Z | Deferred |
| Gossa (CVE-2026-160553) | through 1.1.2 | no | 2026-12-27T14:11:00.299Z | Received |
| ZanborPanel (CVE-2026-160554) | through 2.5 | no | 2026-12-27T14:11:00.299Z | Received |
| PyScada (CVE-2026-160557) | through 0.8.3 | no | 2026-12-27T14:11:00.299Z | Received |
| brook-web (CVE-2026-160555) | through 1.1 | no | 2026-12-27T14:11:00.299Z | Received |
| OSHMI (CVE-2026-160558) | through 6.32 | no | 2026-12-27T14:11:00.299Z | Received |
| OSHMI (CVE-2026-160559) | through 6.32 | no | 2026-12-27T14:11:00.299Z | Received |
| iot-master (CVE-2026-160560) | 0.7.0 | no | 2026-12-27T14:11:00.299Z | Received |
| omxremote (CVE-2026-160556) | through 0.2.0 | no | 2026-12-27T14:11:00.299Z | Received |
| PHPOffice PHPWord (CVE-2026-142202) | through 1.4.0 | no | 2026-12-27T14:11:00.299Z | Awaiting Analysis |
| iot-master (CVE-2026-160561) | 0.7.0 | no | 2026-12-27T14:11:00.299Z | Received |
| SiYuan (CVE-2026-160563) | through 3.9.1 | no | 2026-12-27T14:11:00.299Z | Deferred |
| SiYuan (CVE-2026-160562) | through 3.9.1 | no | 2026-12-27T14:11:00.299Z | Deferred |
| SiYuan (CVE-2026-160564) | 3.6.0 through 3.9.1 | no | 2026-12-27T14:11:00.299Z | Deferred |
| OpenProject (CVE-2026-160568) | before 17.9.7 | no | 2026-12-27T14:11:00.299Z | Deferred |
| OpenCOOP opencode-plugin (CVE-2026-160567) | before 1.15.0 | no | 2026-12-27T14:11:00.299Z | Received |
| SiYuan (CVE-2026-160566) | 3.6.0 through 3.9.1 | no | 2026-12-27T14:11:00.299Z | Deferred |
| SiYuan (CVE-2026-160565) | 3.6.0 through 3.9.1 | no | 2026-12-27T14:11:00.299Z | Deferred |
| ESPnet (CVE-2026-160569) | before 202609.post2 | no | 2026-12-27T14:11:00.299Z | Deferred |
| GoDoxy (CVE-2026-160570) | 0.30.1 before 0.36.1 | no | 2026-12-27T14:11:00.299Z | Received |
| Alerta (CVE-2026-160571) | 8.0.0 before 9.3.1 | no | 2026-12-27T14:11:00.299Z | Received |
| Flask-CORS (CVE-2026-160572) | through 6.0.5 | no | 2026-12-27T14:11:00.299Z | Received |
| Seroval (CVE-2026-160574) | before 1.5.6 | no | 2026-12-27T14:11:00.299Z | Deferred |
| Solon (CVE-2026-160573) | before 3.10.4 | no | 2026-12-27T14:11:00.299Z | Received |
| istanbul-middleware-ts (CVE-2026-160575) | before 1.1.5 | no | 2026-12-27T14:11:00.299Z | Received |
| Posta (CVE-2026-160576) | before v0.24.0 | no | 2026-12-27T14:11:00.299Z | Deferred |
| Lektor (CVE-2026-160577) | through 3.3.14 and 3.4.0b15 | no | 2026-12-27T14:11:00.299Z | Deferred |
| NASA CryptoLib (CVE-2026-160578) | through 1.5.2 | no | 2026-12-27T14:11:00.299Z | Received |
| Tududi (CVE-2026-160580) | before 2.1.8 | no | 2026-12-27T14:11:00.299Z | Received |
| NASA CryptoLib (CVE-2026-160579) | through 1.5.2 | no | 2026-12-27T14:11:00.299Z | Received |
| Movary (CVE-2026-160582) | 0.70.0 before 0.84.2 | no | 2026-12-27T14:11:00.299Z | Received |
| Tencent APIJSON (CVE-2026-160181) | up to 8.4.5 | no | 2026-12-27T14:11:00.299Z | Deferred |
| LimeSurvey (CVE-2026-160581) | 4.4.0 before 7.16.0 | no | 2026-12-27T14:11:00.299Z | Deferred |
| ecc-universal (CVE-2026-160584) | 1.10.0 before 2.2.2 | no | 2026-12-27T14:11:00.299Z | Received |
| CyberPanel (CVE-2026-160583) | through 3.0.22 | no | 2026-12-27T14:11:00.299Z | Deferred |
| koala-framework (CVE-2026-160182) | up to 5.4 | no | 2026-12-27T14:11:00.299Z | Deferred |
| Linksys E5600 (CVE-2026-160180) | 1.1.0.26 | no | 2026-12-27T13:41:02.008Z | Deferred |
| NASA Trick (CVE-2026-160179) | 25.0.0, 25.1.0, and 25.2.0 | no | 2026-12-27T13:41:02.008Z | Deferred |
| oumi (CVE-2026-160178) | up to 0.10.1 | no | 2026-12-27T13:11:00.233Z | Deferred |
| NASA Trick (CVE-2026-160177) | 25.1.1 and 25.2.0 | no | 2026-12-27T12:51:00.406Z | Deferred |
| D-Link DCS-6501LH (CVE-2026-160176) | 3.03.02 | no | 2026-12-27T12:41:00.303Z | Deferred |
| D-Link DCS-6501LH (CVE-2026-160175) | 3.03.02 | no | 2026-12-27T12:21:00.167Z | Deferred |
| D-Link DCS-1100 and DCS-1130L (CVE-2026-160174) | 1.08.8707 | no | 2026-12-27T12:11:00.452Z | Deferred |

canSnippet, SadFile, ZanborPanel, OSHMI, koala-framework, PHPWord, and CyberPanel are not the PHP runtime. ESPnet and Flask-CORS are not CPython. Lektor is not Next.js. GoDoxy is not the Go toolchain. ecc-universal is not `@modelcontextprotocol/sdk`.

## 26 December unverified lead

`SZB-CDA7460BE8` was an unverified lead on 26 December. It is not a CVE, GHSA, or OSV id. It stays unverified-lead. No doctor check was added.

## Unverified leads

These 4 identifiers were in the window and have no NVD record. They are not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-160185 |  | unknown | 2026-12-27T14:51:00.363Z | unverified-lead |
| CVE-2026-160184 |  | unknown | 2026-12-27T14:41:00.207Z | unverified-lead |
| CVE-2026-160588 |  | unknown | 2026-12-27T14:31:00.408Z | unverified-lead |
| CVE-2026-160183 |  | unknown | 2026-12-27T14:21:00.381Z | unverified-lead |

## Left unchanged

The CISA catalog, the Chrome index, and the oss-security index are in `docs/threat-scan-2026-12-27.md`. None of the window identifiers is CVE-2026-159651 or an Apache MINA SSHD identifier from that index.

Vendor pages checked on this run did not move a floor. The details are in `docs/threat-scan-2026-12-27.md`.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This lead pass did not confirm a new breach of a service Vigil checks.
