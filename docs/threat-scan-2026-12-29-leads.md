# Threat scan leads, 29 December 2026

This note is the cve.now lead pass for 29 December 2026. The CISA catalog, Chrome, NVD, and the oss-security index are in `docs/threat-scan-2026-12-29.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 54 items because 22 items share the cutoff timestamp and 4 of those sit past the newest 50. The newest item is `2026-12-29T15:01:00.359Z` (2 items). The cutoff is `2026-12-29T13:41:00.391Z`. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. Two GHSA ids were in the window, `GHSA-MG5X-M6RF-R5QF` and `GHSA-7PX4-CQXM-CG2P`. No other OSV id was in the window. One `SZB-` id was in the window, `SZB-1A07044BAE`.

CVE-2026-129497 was already recorded on 24 December. CVE-2026-151692 was already recorded on 22 December. CVE-2026-139910 and CVE-2026-149118 were already recorded on 28 December. Those four were not copied again.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## Linux kernel record

One identifier in the window is a Linux kernel record on NVD. Matched is unknown. A site scan cannot see the host kernel. `vigil doctor` already compares `uname` for CVE-2026-46300 and PwnEscape. No new kernel check was added. No kernel floor was invented.

- CVE-2026-143222. Received, with no CPE. The description uses the resolved-commit template and names no released kernel line.

Whole-token matches were two `linux`, two `kernel`, one `php`, one `next`, and three `mcp`. CVE-2026-143222 matched `linux` and `kernel`. CVE-2026-161870 matched `linux` and `kernel` and is accountsservice, not the Linux kernel. CVE-2026-160850 matched `php` and is phpxmlrpc, not the PHP runtime. CVE-2026-150238 matched `next` and `mcp` and is `@agent-infra/mcp-server-filesystem`, not Next.js and not `@modelcontextprotocol/sdk`. CVE-2026-82515 and CVE-2026-82516 matched `mcp` and are Pulumi MCP Server, not `@modelcontextprotocol/sdk`. The PHP, Next.js, and MCP SDK floors were not moved.

## No other confirmed stack overlap

No other identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host as a product on the runtime list or in `packages/intel/advisories/` that `vigil doctor` can check.

## NVD records that name another product

These identifiers are in the window and have NVD records. None is in the CISA catalog. None has a CPE, except CVE-2024-53459. Matched is no, except the kernel row above, where matched is unknown. Vigil cannot see these products from a page or a certificate. No doctor check was added. Hosts named in the NVD references were not opened.

Some of these identifiers are in the NVD recent feed or the yearly feeds. The others are on the NVD CVE API and are not in those feeds. The yearly 2026 feed timestamp is `2026-12-29T03:00:06.9704645`.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz), timestamp `2026-12-29T08:00:01.2373288`, the NVD CVE 2.0 yearly feeds on `nvd.nist.gov`, and the NVD CVE API.

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| OxyMenu (CVE-2026-19427) | 1.0.0 before 1.1.0 | no | 2026-12-29T14:11:00.259Z | Received |
| XWiki Platform (CVE-2026-161908) | since 13.2-rc-1, patched in 16.10.18, 17.10.9, and 18.4.0 | no | 2026-12-29T14:11:00.259Z | Deferred |
| phpxmlrpc (CVE-2026-160850) | before 4.11.8 | no | 2026-12-29T14:11:00.259Z | Received |
| Linux kernel (CVE-2026-143222) |  | unknown | 2026-12-29T14:11:00.259Z | Received |
| proxygen (CVE-2026-155695) | prior to v2026.12.28.00 | no | 2026-12-29T14:11:00.259Z | Deferred |
| Phoca Gallery (CVE-2026-160365) | 2.7.0-6.1.9, fixed in 6.1.10 | no | 2026-12-29T14:01:00.394Z | Received |
| XWiki Platform (CVE-2026-161905) | since 2.4-milestone-2, patched in 16.10.18, 17.10.9, and 18.4.0 | no | 2026-12-29T14:01:00.394Z | Deferred |
| XWiki Platform (CVE-2026-161903) | since 3.0-milestone-1, patched in 16.10.18, 17.10.9, and 18.4.0 | no | 2026-12-29T13:51:00.363Z | Deferred |
| three.js (CVE-2026-160787) | prior to 0.188.0 | no | 2026-12-29T13:51:00.363Z | Received |
| @agent-infra/mcp-server-filesystem (CVE-2026-150238) | through 1.2.29 | no | 2026-12-29T13:51:00.363Z | Deferred |
| Tie::RangeHash (CVE-2026-144985) | through 1.05 | no | 2026-12-29T13:51:00.363Z | Received |
| WP Hide Post (CVE-2026-160788) | prior to 2.0.5 | no | 2026-12-29T13:51:00.363Z | Received |
| HTTPX2 (CVE-2026-161067, GHSA-MG5X-M6RF-R5QF) | before 2.17.0 | no | 2026-12-29T13:51:00.363Z | Received |
| HTTPX2 (CVE-2026-161138, GHSA-7PX4-CQXM-CG2P) | before 2.18.4 | no | 2026-12-29T13:51:00.363Z | Received |
| Phoca Restaurant Menu (CVE-2026-160366) | 1.1.1-6.1.0, fixed in 6.1.1 | no | 2026-12-29T13:41:00.391Z | Received |
| accountsservice (CVE-2026-161870) |  | no | 2026-12-29T13:41:00.391Z | Awaiting Analysis |
| Sysax Multi Server (CVE-2024-53459) | 6.99 | no | 2026-12-29T13:41:00.391Z | Analyzed |
| PhoneBox (CVE-2026-161872) | before 0.13.3 | no | 2026-12-29T13:41:00.391Z | Received |
| PhoneBox (CVE-2026-161874) | 0.11.8 before 0.13.4 | no | 2026-12-29T13:41:00.391Z | Received |
| PhoneBox (CVE-2026-161873) | 0.11.8 before 0.13.4 | no | 2026-12-29T13:41:00.391Z | Received |
| Semantica (CVE-2026-161876) | 0.2.4 before 0.8.0 | no | 2026-12-29T13:41:00.391Z | Received |
| Skyphone (CVE-2026-161875) | before 0.3.5 | no | 2026-12-29T13:41:00.391Z | Received |
| HeyGen HyperFrames (CVE-2026-161878) | before 0.9.38 | no | 2026-12-29T13:41:00.391Z | Deferred |
| HolyArrs (CVE-2026-161877) | before 1.3.19 | no | 2026-12-29T13:41:00.391Z | Received |
| HolyArrs (CVE-2026-161879) | before 1.3.32 | no | 2026-12-29T13:41:00.391Z | Received |
| Arkeep (CVE-2026-161881) | before 0.14.1 | no | 2026-12-29T13:41:00.391Z | Received |
| Paperclip (CVE-2026-161880) | through 2026.1221.0 | no | 2026-12-29T13:41:00.391Z | Received |
| MailFlow (CVE-2026-161882) | before 4.8.1 | no | 2026-12-29T13:41:00.391Z | Received |
| Mikochi (CVE-2026-161883) | 1.12.0 before 1.14.2 | no | 2026-12-29T13:41:00.391Z | Received |
| vutuv (CVE-2026-161884) | 7.76.0 before commit e85a67df | no | 2026-12-29T13:41:00.391Z | Received |
| Jimp (CVE-2026-161886) | before 2.4.0 | no | 2026-12-29T13:41:00.391Z | Received |
| vutuv (CVE-2026-161885) | 7.94.0 before commit e85a67df | no | 2026-12-29T13:41:00.391Z | Received |
| Pulumi MCP Server (CVE-2026-82515) | from 0.1.6 before 0.3.0 | no | 2026-12-29T13:41:00.391Z | Received |
| Pulumi MCP Server (CVE-2026-82516) | prior to 0.3.0 | no | 2026-12-29T13:41:00.391Z | Received |
| XWiki Platform (CVE-2026-161902) | since 10.11-rc-1, patched in 16.10.18, 17.10.10, 18.4.1, and 18.5.0-rc-1 | no | 2026-12-29T13:41:00.391Z | Deferred |
| rdiffweb (CVE-2026-160914) | 7.2.3 and earlier | no | 2026-12-29T13:41:00.391Z | Received |
| Apple platforms (CVE-2026-132369) | fixed in 27.3 | no | 2026-12-29T14:31:00.328Z | Awaiting Analysis |
| proxygen (CVE-2026-155691) | prior to v2026.12.28.00 | no | 2026-12-29T14:21:00.547Z | Deferred |
| proxygen (CVE-2026-155694) | prior to v2026.12.28.00 | no | 2026-12-29T14:21:00.547Z | Deferred |
| Pangolin (CVE-2026-160887) | 1.0.0-beta.9 before 1.26.0 | no | 2026-12-29T14:11:00.259Z | Deferred |

phpxmlrpc is not the PHP runtime. HTTPX2 is not CPython. WP Hide Post is not WordPress core. three.js and Jimp are not the Node.js runtime. Pulumi MCP Server and `@agent-infra/mcp-server-filesystem` are not `@modelcontextprotocol/sdk`. accountsservice is not the Linux kernel. The XWiki workaround text was not copied.

## 28 December unverified leads

CVE-2026-145722, CVE-2026-145723, CVE-2026-153756, CVE-2026-153757, CVE-2026-153758, and CVE-2026-160912 were unverified leads on 28 December. They now have NVD records. None has a CPE. Matched is no.

- CVE-2026-145722. Received. Systancia CyberElements Gate through 8.9.1 and CyberElements Cleanroom through 4.6.1. The description says this vulnerability has been exploited in the wild. It is not in the CISA catalog on this run.
- CVE-2026-145723. Received. The same Systancia products and bounds. The description says this vulnerability has been exploited in the wild. It is not in the CISA catalog on this run.
- CVE-2026-153756. Received. Invoice Ninja, verified in 5.13.43. The description names no fixed release.
- CVE-2026-153757. Received. Invoice Ninja, verified in 5.13.43. The description names no fixed release.
- CVE-2026-153758. Received. Invoice Ninja, verified in 5.13.43. The description names no fixed release.
- CVE-2026-160912. Deferred. XWiki on Windows with the provided Jetty package. Patched in 16.10.18 and 17.8.0-rc-1, and the scripts themselves in 17.10.10, 18.4.2, and 18.5.0. The workaround on that record was not copied.

Those products are not a page, a certificate, or a toolchain `vigil doctor` already reads. No doctor check was added.

`SZB-017F14F397` was an unverified lead on 28 December. `SZB-CDA7460BE8` was an unverified lead on 26 December. Both stay unverified-lead.

## Unverified leads

These 9 CVE identifiers and `SZB-1A07044BAE` were in the window and have no NVD record. They are not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-19428 |  | unknown | 2026-12-29T15:01:00.359Z | unverified-lead |
| SZB-1A07044BAE |  | unknown | 2026-12-29T15:00:00.630Z | unverified-lead |
| CVE-2026-160373 |  | unknown | 2026-12-29T14:41:00.382Z | unverified-lead |
| CVE-2026-160374 |  | unknown | 2026-12-29T14:41:00.382Z | unverified-lead |
| CVE-2026-160368 |  | unknown | 2026-12-29T14:41:00.382Z | unverified-lead |
| CVE-2026-160369 |  | unknown | 2026-12-29T14:41:00.382Z | unverified-lead |
| CVE-2026-160372 |  | unknown | 2026-12-29T14:41:00.382Z | unverified-lead |
| CVE-2026-160370 |  | unknown | 2026-12-29T14:31:00.328Z | unverified-lead |
| CVE-2026-160371 |  | unknown | 2026-12-29T14:31:00.328Z | unverified-lead |
| CVE-2026-161909 |  | unknown | 2026-12-29T14:31:00.328Z | unverified-lead |

## Left unchanged

The CISA catalog, the Chrome index, and the oss-security index are in `docs/threat-scan-2026-12-29.md`. The three catalog additions on 28 December are not in this window.

Vendor pages checked on this run did not move a floor. The details are in `docs/threat-scan-2026-12-29.md`.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This lead pass did not confirm a new breach of a service Vigil checks.
