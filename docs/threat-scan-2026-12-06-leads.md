# Threat scan leads, 6 December 2026

This note is the cve.now lead pass for 6 December 2026. The CISA catalog, the Chrome Dev for Android post, and the oss-security index are in `docs/threat-scan-2026-12-06.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 50 items. The newest item is `2026-12-06T14:21:13.930Z`. The cutoff is `2026-12-06T02:01:13.385Z`. Ten items share that cutoff. One of them is in the window. Nine at that timestamp were not copied. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window. No OSV id was in the window. One item in the response used an `SZB-` id. Its `date_modified` is `2026-12-05T20:34:17.326Z`, which is before the cutoff, so it is not in the window.

No identifier in the window was already recorded in `docs/threat-scan-*.md`, `docs/TODO.md`, an open scan pull request, or `packages/intel/advisories/`.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host as a product on the runtime list or in `packages/intel/advisories/`.

Whole-token matches were thirty-five `wordpress`, one `python`, and two `php`. CVE-2026-111057 matched `python` and is not in the NVD recent feed. That is not a CPython confirmation. CVE-2026-136104 matched `php` and `wordpress`. CVE-2026-141047 matched `php`. Both are in the NVD recent feed as WordPress plugins, not the PHP runtime and not WordPress core. The other `wordpress` matches that are in the NVD recent feed are plugins. The `wordpress` matches that are not in that feed stay unverified-lead. No plugin list was added. No doctor check was added from a token.

## Already in the CISA catalog

CVE-2026-1340 is in the window and in the Known Exploited Vulnerabilities catalog. It is not in the NVD recent feed. It is not a new catalog row. `dateAdded` is 2026-04-08. The due date, 2026-04-11, has passed. Forensic triage is No. Ransomware use is Unknown. The catalog names Ivanti Endpoint Manager Mobile (EPMM). The short description says code injection that could allow unauthenticated remote code execution. No version is printed in the catalog fields this note used. Vigil cannot see EPMM from a page or a certificate. Matched is no. No doctor check was added. The catalog notes name hosts that were not opened.

Source: [CISA KEV catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| Ivanti Endpoint Manager Mobile (CVE-2026-1340) |  | no | 2026-12-06T14:21:13.930Z | catalog `dateAdded` 2026-04-08 |

## NVD records that name another product

These seventeen identifiers are in the window and in the NVD recent feed. None has a CPE. The version column is the bound in the NVD English description. Matched is no. Vigil cannot see these products from a page or a certificate. The WordPress rows are plugins, not WordPress core. No plugin list was added. No doctor check was added. CVE-2026-136756 and CVE-2026-145760 are the Text::Minify::XS note in `docs/threat-scan-2026-12-06.md`.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz), timestamp `2026-12-06T08:00:00.7735217`.

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| Text::Minify::XS (CVE-2026-136756) | 0.3.0 before 0.7.10 | no | 2026-12-06T11:21:13.354Z | Received |
| Text::Minify::XS (CVE-2026-145760) | before 0.7.10 | no | 2026-12-06T11:21:13.354Z | Received |
| OpenSAML C++ (CVE-2026-145755) | before 3.3.2; Shibboleth SP example before 3.6.1 on Windows | no | 2026-12-06T08:31:13.913Z | Received |
| All-in-One WP Migration (CVE-2026-136104) | before 7.114 | no | 2026-12-06T08:11:13.424Z | Deferred |
| less (CVE-2026-145754) | before 713 | no | 2026-12-06T08:01:13.423Z | Received |
| dotCMS (CVE-2026-64883) | before 26.10.19-01; 25.07.10 LTS before v21 | no | 2026-12-06T08:01:13.423Z | Received |
| JetBrains TeamCity (CVE-2026-136858) | before 2026.3, 2026.2.3, and 2026.1.7 | no | 2026-12-06T08:01:13.423Z | Awaiting Analysis |
| composer-patches (CVE-2026-145738) | 2.0.0 | no | 2026-12-06T07:01:13.410Z | Received |
| Gutenberg Block Editor Toolkit (CVE-2026-104640) | through 1.40.6 | no | 2026-12-06T06:11:13.381Z | Received |
| Webcomic (CVE-2026-132060) | through 5.0.8 | no | 2026-12-06T06:11:13.381Z | Received |
| WP Crowdfunding (CVE-2026-119041) | through 2.2.2 | no | 2026-12-06T06:11:13.381Z | Received |
| Social News Center (CVE-2026-128903) | through 0.0.8 | no | 2026-12-06T06:11:13.381Z | Received |
| WP Directory Kit (CVE-2026-118419) | before 1.6.5 | no | 2026-12-06T06:11:13.381Z | Deferred |
| Hostinger Tools (CVE-2026-13141) | before 3.0.70 | no | 2026-12-06T06:11:13.381Z | Received |
| Mail Subscribe List (CVE-2026-111968) | through 2.1.10 | no | 2026-12-06T06:11:13.381Z | Received |
| Amazon Product in a Post (CVE-2026-132067) | through 5.2.2 | no | 2026-12-06T06:11:13.381Z | Received |
| Newsletters (CVE-2026-141047) | before 4.18.3 | no | 2026-12-06T02:01:13.385Z | Deferred |

## Unverified leads

These identifiers were in the window and were not in the NVD recent feed. CVE-2026-1340 is in the CISA catalog and is listed above, so it is not in this table. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-118066 |  | unknown | 2026-12-06T14:21:13.930Z | unverified-lead |
| CVE-2026-12394 |  | unknown | 2026-12-06T14:21:13.930Z | unverified-lead |
| CVE-2026-116006 |  | unknown | 2026-12-06T14:21:13.930Z | unverified-lead |
| CVE-2026-118539 |  | unknown | 2026-12-06T14:21:13.930Z | unverified-lead |
| CVE-2026-120201 |  | unknown | 2026-12-06T14:21:13.930Z | unverified-lead |
| CVE-2026-123270 |  | unknown | 2026-12-06T14:21:13.930Z | unverified-lead |
| CVE-2026-111057 |  | unknown | 2026-12-06T14:21:13.930Z | unverified-lead |
| CVE-2026-144031 |  | unknown | 2026-12-06T13:21:13.420Z | unverified-lead |
| CVE-2026-144026 |  | unknown | 2026-12-06T13:21:13.420Z | unverified-lead |
| CVE-2026-144030 |  | unknown | 2026-12-06T13:21:13.420Z | unverified-lead |
| CVE-2026-135978 |  | unknown | 2026-12-06T12:31:13.400Z | unverified-lead |
| CVE-2026-136111 |  | unknown | 2026-12-06T12:31:13.400Z | unverified-lead |
| CVE-2026-137892 |  | unknown | 2026-12-06T12:31:13.400Z | unverified-lead |
| CVE-2026-137891 |  | unknown | 2026-12-06T12:31:13.400Z | unverified-lead |
| CVE-2026-136102 |  | unknown | 2026-12-06T12:31:13.400Z | unverified-lead |
| CVE-2026-137890 |  | unknown | 2026-12-06T12:31:13.400Z | unverified-lead |
| CVE-2026-137984 |  | unknown | 2026-12-06T12:31:13.400Z | unverified-lead |
| CVE-2026-137983 |  | unknown | 2026-12-06T12:31:13.400Z | unverified-lead |
| CVE-2026-143986 |  | unknown | 2026-12-06T12:31:13.400Z | unverified-lead |
| CVE-2026-141090 |  | unknown | 2026-12-06T12:31:13.400Z | unverified-lead |
| CVE-2026-138323 |  | unknown | 2026-12-06T12:31:13.400Z | unverified-lead |
| CVE-2026-143993 |  | unknown | 2026-12-06T12:31:13.400Z | unverified-lead |
| CVE-2026-143992 |  | unknown | 2026-12-06T12:31:13.400Z | unverified-lead |
| CVE-2026-144000 |  | unknown | 2026-12-06T12:31:13.400Z | unverified-lead |
| CVE-2026-144002 |  | unknown | 2026-12-06T12:31:13.400Z | unverified-lead |
| CVE-2026-144008 |  | unknown | 2026-12-06T12:31:13.400Z | unverified-lead |
| CVE-2026-144009 |  | unknown | 2026-12-06T12:31:13.400Z | unverified-lead |
| CVE-2026-144016 |  | unknown | 2026-12-06T12:31:13.400Z | unverified-lead |
| CVE-2026-144007 |  | unknown | 2026-12-06T12:31:13.400Z | unverified-lead |
| CVE-2026-144180 |  | unknown | 2026-12-06T12:31:13.400Z | unverified-lead |
| CVE-2026-144021 |  | unknown | 2026-12-06T12:31:13.400Z | unverified-lead |
| CVE-2023-1679 |  | unknown | 2026-12-06T08:01:13.423Z | unverified-lead |

## Left unchanged

The CISA catalog is still `2026.12.04`. The Chrome desktop dev post and the oss-security notes from 5 December are in `docs/threat-scan-2026-12-05.md`. None of the window identifiers is one of the three catalog entries added on 4 December.

All 50 unverified CVE identifiers from the 5 December leads note are now in the NVD recent feed. None has a CPE. CVE-2026-125742 stays absent. The details are in `docs/threat-scan-2026-12-06.md`.

Vendor pages checked on this run did not move a floor. The details are in `docs/threat-scan-2026-12-06.md`.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
