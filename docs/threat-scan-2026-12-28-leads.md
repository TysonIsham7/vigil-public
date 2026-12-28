# Threat scan leads, 28 December 2026

This note is the cve.now lead pass for 28 December 2026. The CISA catalog, Chrome, NVD, and the oss-security index are in `docs/threat-scan-2026-12-28.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 58 items because 9 items share the cutoff timestamp and 8 of those sit past the newest 50. The newest item is `2026-12-28T15:01:00.364Z` (2 items). The cutoff is `2026-12-28T11:01:00.333Z`. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window. No OSV id was in the window. One `SZB-` id was in the window, `SZB-017F14F397`.

None of these identifiers was already recorded in `docs/threat-scan-*.md`, `docs/TODO.md`, an open scan pull request, or `packages/intel/advisories/`.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## Linux kernel records

Four identifiers in the window are Linux kernel records on NVD. Matched is unknown. A site scan cannot see the host kernel. `vigil doctor` already compares `uname` for CVE-2026-46300 and PwnEscape. No new kernel check was added. No kernel floor was invented past the NVD record.

- CVE-2026-46315. Analyzed, with a CPE. The CPE match is Linux kernel 6.7 before 6.12.92, 6.13 before 6.18.34, and 6.19 before 7.0.11, plus 7.1-rc1 through 7.1-rc4.
- CVE-2026-64556. Analyzed, with a CPE. The CPE match is Linux kernel 5.13 before 6.1.191, 6.2 before 6.6.145, 6.7 before 6.12.96, 6.13 before 6.18.39, and 6.19 before 7.1.4, plus 7.2-rc1.
- CVE-2026-72402. Received, with no CPE. The description names no released kernel line.
- CVE-2026-89746. Received, with no CPE. The description names no released kernel line.

Whole-token matches were four `linux`, four `kernel`, and one `next`. The `linux` and `kernel` matches are the four records above. CVE-2026-146959 matched `next` and is Apache Karaf, not Next.js. The Next.js floors were not moved.

## No other confirmed stack overlap

No other identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host as a product on the runtime list or in `packages/intel/advisories/` that `vigil doctor` can check.

## NVD records that name another product

These identifiers are in the window and have NVD records. CVE-2025-20281 is already in the CISA catalog. The other identifiers are not. Matched is no, except the kernel rows above, where matched is unknown. Vigil cannot see these products from a page or a certificate. No doctor check was added. Hosts named in the NVD references were not opened.

Some of these identifiers are in the NVD recent feed or the yearly feeds. The others are on the NVD CVE API and are not in those feeds.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz), timestamp `2026-12-28T08:00:01.4520101`, the NVD CVE 2.0 yearly feeds on `nvd.nist.gov`, and the NVD CVE API.

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| Qt Framework (CVE-2026-124632) |  | no | 2026-12-28T12:01:00.477Z | Received |
| Apache Answer (CVE-2026-134938) | through 2.0.3 | no | 2026-12-28T11:01:00.333Z | Received |
| Apache Karaf (CVE-2026-135274) |  | no | 2026-12-28T11:01:00.333Z | Awaiting Analysis |
| Apache HttpClient (CVE-2026-135460) | 5.6 through 5.6.5, and 5.7.0-alpha1 through 5.7.0-beta1 | no | 2026-12-28T13:31:00.370Z | Received |
| Apache HttpClient (CVE-2026-135461) | 5.6 through 5.7-beta1 | no | 2026-12-28T13:31:00.370Z | Received |
| Apache Answer (CVE-2026-136737) | through 2.0.3 | no | 2026-12-28T11:01:00.333Z | Received |
| Mattermost Mobile Apps (CVE-2026-136754) | through 2.0.46.0 | no | 2026-12-28T11:41:00.332Z | Awaiting Analysis |
| Mattermost (CVE-2026-136757) | 2.46.-1.x through 2.46.-1.1 | no | 2026-12-28T11:51:00.101Z | Awaiting Analysis |
| Apache Answer (CVE-2026-137361) | through 2.0.3 | no | 2026-12-28T11:01:00.333Z | Received |
| Apache HttpComponents Core (CVE-2026-137904) | 5.5.0 | no | 2026-12-28T13:21:00.314Z | Received |
| Apache Karaf (CVE-2026-139910) |  | no | 2026-12-28T11:01:00.333Z | Awaiting Analysis |
| Apache Calcite Avatica (CVE-2026-141098) |  | no | 2026-12-28T13:01:00.383Z | Received |
| Apache Karaf (CVE-2026-146959) |  | no | 2026-12-28T11:01:00.333Z | Awaiting Analysis |
| Apache ActiveMQ (CVE-2026-149118) |  | no | 2026-12-28T14:01:00.274Z | Awaiting Analysis |
| Wing FTP Server (CVE-2026-149663) | fixed in 8.2.7 | no | 2026-12-28T11:01:00.333Z | Received |
| Apache Karaf (CVE-2026-149701) |  | no | 2026-12-28T11:01:00.333Z | Awaiting Analysis |
| Apache Perl (CVE-2026-151086) | 1.99_11 through 2.0.14 | no | 2026-12-28T13:01:00.383Z | Received |
| Apache Perl (CVE-2026-154396) | 1.99_09 through 2.0.14 | no | 2026-12-28T13:01:00.383Z | Received |
| Apache Perl (CVE-2026-154397) | 1.99_09 through 2.0.14 | no | 2026-12-28T13:01:00.383Z | Received |
| Apache Perl (CVE-2026-154398) | 1.99_09 through 2.0.14 | no | 2026-12-28T13:01:00.383Z | Received |
| ProxMenux Monitor (CVE-2026-155828) | 1.2.9 before 1.3.1 | no | 2026-12-28T14:11:00.142Z | Received |
| Apache Answer (CVE-2026-156475) | through 2.0.3 | no | 2026-12-28T11:01:00.333Z | Received |
| TZ Portfolio+ (CVE-2026-157923) | 1.0.0-2.7.5 | no | 2026-12-28T14:01:00.274Z | Received |
| TZ Portfolio+ (CVE-2026-157924) | 1.0.0-2.7.5 | no | 2026-12-28T14:11:00.142Z | Received |
| TZ Portfolio+ (CVE-2026-157925) | 1.0.0-2.7.5 | no | 2026-12-28T13:51:00.339Z | Received |
| TZ Portfolio+ (CVE-2026-157926) | 1.0.0-2.7.5 | no | 2026-12-28T14:01:00.274Z | Received |
| TZ Portfolio+ (CVE-2026-157946) | 1.0.0-2.7.5 | no | 2026-12-28T14:01:00.274Z | Received |
| TZ Portfolio+ and TZ Portfolio (CVE-2026-157947) | 1.0.0-2.7.6 and 4.0.0-5.1.1 | no | 2026-12-28T13:51:00.339Z | Received |
| TZ Portfolio (CVE-2026-157948) | 4.0.0-5.0.1 | no | 2026-12-28T14:01:00.274Z | Received |
| TZ Portfolio (CVE-2026-158705) | 4.0.0-5.1.0 | no | 2026-12-28T14:01:00.274Z | Received |
| ContentBuilder NG (CVE-2026-158930) | 6.1.3-6.1.22.5 | no | 2026-12-28T12:41:00.321Z | Received |
| ContentBuilder NG (CVE-2026-158931) | 6.1.8-6.1.22.5 | no | 2026-12-28T12:51:00.325Z | Received |
| ContentBuilder NG (CVE-2026-158963) | 6.1.3-6.1.22.5 | no | 2026-12-28T12:41:00.321Z | Received |
| ContentBuilder NG (CVE-2026-158964) | 6.1.8-6.1.22.5 | no | 2026-12-28T12:51:00.325Z | Received |
| Quantum Manager (CVE-2026-158965) | 1.0.0-3.3.2 | no | 2026-12-28T13:31:00.370Z | Received |
| Quantum Manager (CVE-2026-158966) | 1.0.0-3.3.2 | no | 2026-12-28T13:31:00.370Z | Received |
| SW JProjects (CVE-2026-159705) | 1.0.0-2.7.1 | no | 2026-12-28T13:31:00.370Z | Received |
| OpenSign (CVE-2026-160414) | through 3.3.3 | no | 2026-12-28T14:01:00.274Z | Deferred |
| vibe-kanban (CVE-2026-160695) | before 0.1.47 | no | 2026-12-28T14:01:00.274Z | Received |
| LeedRSS Leed (CVE-2026-160697) | before 1.16.1 | no | 2026-12-28T14:01:00.274Z | Received |
| XWiki Platform (CVE-2026-160766) |  | no | 2026-12-28T14:01:00.274Z | Deferred |
| XWiki Platform (CVE-2026-160819) |  | no | 2026-12-28T14:11:00.142Z | Deferred |
| Digismart (CVE-2026-19242) | 4.4.1 through 2026-12-28 | no | 2026-12-28T12:51:00.325Z | Received |
| Feng Office (CVE-2026-124499) | up to 3.11.13.11/4.2.1.2 | no | 2026-12-28T14:01:00.274Z | Deferred |
| Feng Office (CVE-2026-124500) | up to 3.11.13.11/4.2.1.2 | no | 2026-12-28T14:01:00.274Z | Deferred |
| Apache Karaf (CVE-2018-11786) | prior to 4.2.0 | no | 2026-12-28T11:01:00.333Z | Modified |
| yt-dlp and youtube-dl (CVE-2024-38519) | yt-dlp before 2024.07.01 | no | 2026-12-28T14:01:00.274Z | Deferred |
| Cisco ISE and ISE-PIC (CVE-2025-20281) |  | no | 2026-12-28T14:01:00.274Z | Analyzed |
| yt-dlp (CVE-2026-50023) | before 2026.06.09 | no | 2026-12-28T14:01:00.274Z | Analyzed |
| Linux kernel (CVE-2026-46315) | 6.7 before 6.12.92, 6.13 before 6.18.34, 6.19 before 7.0.11 | unknown | 2026-12-28T14:01:00.274Z | Analyzed |
| Linux kernel (CVE-2026-64556) | 5.13 before 6.1.191, 6.2 before 6.6.145, 6.7 before 6.12.96, 6.13 before 6.18.39, 6.19 before 7.1.4 | unknown | 2026-12-28T14:01:00.274Z | Analyzed |
| Linux kernel (CVE-2026-72402) |  | unknown | 2026-12-28T14:01:00.274Z | Received |
| Linux kernel (CVE-2026-89746) |  | unknown | 2026-12-28T14:01:00.274Z | Received |

Apache Perl is not the PHP runtime. LeedRSS Leed is not the PHP runtime. vibe-kanban is not the Node.js runtime. Apache Karaf is not Next.js. The Joomla extensions are not WordPress core.

## 27 December unverified leads

CVE-2026-160185, CVE-2026-160184, CVE-2026-160588, and CVE-2026-160183 were unverified leads on 27 December. They now have NVD records. None has a CPE. Matched is no.

- CVE-2026-160185. Deferred. HestiaCP up to 1.10.5.
- CVE-2026-160184. Deferred. HestiaCP up to 1.10.5.
- CVE-2026-160588. Received. OverblogGraphQLBundle 1.0.0 before 1.11.0.
- CVE-2026-160183. Deferred. StacklokLabs model-context-shell up to 0.0.8.

Those products are not a page, a certificate, or a toolchain `vigil doctor` already reads. model-context-shell is not `@modelcontextprotocol/sdk`. No doctor check was added.

`SZB-CDA7460BE8` was an unverified lead on 26 December. It stays unverified-lead.

## Unverified leads

These 6 CVE identifiers and `SZB-017F14F397` were in the window and have no NVD record. They are not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-145723 |  | unknown | 2026-12-28T15:01:00.364Z | unverified-lead |
| CVE-2026-145722 |  | unknown | 2026-12-28T15:01:00.364Z | unverified-lead |
| CVE-2026-160912 |  | unknown | 2026-12-28T14:51:00.429Z | unverified-lead |
| CVE-2026-153756 |  | unknown | 2026-12-28T14:41:00.228Z | unverified-lead |
| CVE-2026-153757 |  | unknown | 2026-12-28T14:41:00.228Z | unverified-lead |
| CVE-2026-153758 |  | unknown | 2026-12-28T14:41:00.228Z | unverified-lead |
| SZB-017F14F397 |  | unknown | 2026-12-28T12:26:00.230Z | unverified-lead |

## Left unchanged

The CISA catalog, the Chrome index, and the oss-security index are in `docs/threat-scan-2026-12-28.md`. None of the window identifiers is CVE-2026-157519, CVE-2026-159183, or a Vim identifier from that index.

Vendor pages checked on this run did not move a floor. The details are in `docs/threat-scan-2026-12-28.md`.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This lead pass did not confirm a new breach of a service Vigil checks.
