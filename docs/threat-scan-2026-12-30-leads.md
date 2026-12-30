# Threat scan leads, 30 December 2026

This note is the cve.now lead pass for 30 December 2026. The CISA catalog, Chrome, NVD, OpenSSL, and the oss-security index are in `docs/threat-scan-2026-12-30.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 95 items because 69 items share the cutoff timestamp and 45 of those sit past the newest 50. The newest item is `2026-12-30T14:51:01.051Z` (1 item). The cutoff is `2026-12-30T14:01:00.213Z`. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window. No OSV id was in the window. No `SZB-` id was in the window.

CVE-2026-138348 was already recorded on 17 December. It was not copied again.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## Linux kernel records

Fifty-four identifiers in the window are Linux kernel records on NVD. Status is Received. None has a CPE. Each description uses the resolved-commit template and names no released kernel line. Matched is unknown. A site scan cannot see the host kernel. `vigil doctor` already compares `uname` for CVE-2026-46300 and PwnEscape. No new kernel check was added. No kernel floor was invented.

CVE-2026-157840 is in that set. The 29 December oss-security message names v7.4, 7.3.11, and 6.18.71, and says 6.12, 6.6, and 6.1 had no patch as of 29 December 2026. The NVD record does not name those released lines. The mailing-list versions were not used as a floor. The mitigation commands on that message were not copied.

The kernel identifiers are CVE-2026-161750, CVE-2026-157694, CVE-2026-157698, CVE-2026-157709, CVE-2026-157713, CVE-2026-157721, CVE-2026-157732, CVE-2026-157728, CVE-2026-157734, CVE-2026-157714, CVE-2026-157738, CVE-2026-157741, CVE-2026-157747, CVE-2026-157756, CVE-2026-157755, CVE-2026-157774, CVE-2026-157770, CVE-2026-157771, CVE-2026-157765, CVE-2026-157776, CVE-2026-157778, CVE-2026-157783, CVE-2026-157794, CVE-2026-157799, CVE-2026-157798, CVE-2026-157796, CVE-2026-157800, CVE-2026-157803, CVE-2026-157792, CVE-2026-157805, CVE-2026-157807, CVE-2026-157808, CVE-2026-157813, CVE-2026-157818, CVE-2026-157821, CVE-2026-157835, CVE-2026-157834, CVE-2026-157836, CVE-2026-157840, CVE-2026-157841, CVE-2026-157839, CVE-2026-161599, CVE-2026-161597, CVE-2026-161618, CVE-2026-161612, CVE-2026-161640, CVE-2026-161628, CVE-2026-161637, CVE-2026-161688, CVE-2026-161656, CVE-2026-161680, CVE-2026-161667, CVE-2026-161715, and CVE-2026-161722.

Whole-token matches included `wordpress`, `linux`, `kernel`, and `node`. CVE-2026-159389 matched `wordpress` and is ShortPixel Image Optimizer through 6.6.3, not WordPress core. CVE-2026-137688 matched `linux` and is QEMU vhost-net, not the Linux kernel. CVE-2026-157734 and CVE-2026-157821 matched `node` and are Linux kernel records, not the Node.js runtime. The other `linux` and `kernel` matches are the kernel records above. The WordPress core, Node, and kernel floors were not moved.

## No other confirmed stack overlap

No other identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host as a product on the runtime list or in `packages/intel/advisories/` that `vigil doctor` can check.

## NVD records that name another product

These identifiers are in the window and have NVD records. None is in the CISA catalog. None has a CPE. Matched is no. Vigil cannot see these products from a page or a certificate. No doctor check was added. Hosts named in the NVD references were not opened.

Some of these identifiers are in the NVD recent feed or the yearly 2026 feed. The others are on the NVD CVE API and are not in those feeds. The yearly 2026 feed timestamp is `2026-12-30T03:00:06.3456778`.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz), timestamp `2026-12-30T08:00:01.1333568`, [NVD CVE 2.0 yearly 2026 feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026.json.gz), and the NVD CVE API.

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| Penpot (CVE-2026-162529) | before 2.19.6, and 2.20.0 before 2.20.2 | no | 2026-12-30T14:21:00.347Z | Deferred |
| MiroTalk SFU (CVE-2026-162528) | before 3.1.93 | no | 2026-12-30T14:21:00.347Z | Received |
| OpenGRC (CVE-2026-162531) | before 1.1.0 | no | 2026-12-30T14:21:00.347Z | Received |
| piflow (CVE-2026-162534) | 2.0.1 | no | 2026-12-30T14:21:00.347Z | Received |
| rustguac (CVE-2026-162532) | 1.14.0 before 1.16.2 | no | 2026-12-30T14:21:00.347Z | Received |
| Piflow (CVE-2026-162535) | 2.0.0 through 2.0.1 | no | 2026-12-30T14:21:00.347Z | Received |
| Formbricks (CVE-2026-162536) | before 5.4.0 | no | 2026-12-30T14:21:00.347Z | Deferred |
| Formbricks (CVE-2026-162537) | before 4.8.0 | no | 2026-12-30T14:21:00.347Z | Deferred |
| Formbricks (CVE-2026-162538) | before 4.7.0 | no | 2026-12-30T14:21:00.347Z | Deferred |
| GLPI (CVE-2026-162533) | 10.0.21 through 10.0.28, 11.0.2 through 11.0.14, and 12.0.0 through 12.0.3 | no | 2026-12-30T14:21:00.347Z | Deferred |
| Formbricks (CVE-2026-162539) | before 4.7.0 | no | 2026-12-30T14:21:00.347Z | Deferred |
| FeatBit (CVE-2026-162530) | 5.3.1 before 6.1.6 | no | 2026-12-30T14:21:00.347Z | Received |
| upsat-ecss-services (CVE-2026-162174) | up to 616003e52e2ab282054b89c1dfac0b4bd0f96e1b | no | 2026-12-30T14:11:00.205Z | Deferred |
| UniFi OS (CVE-2026-162357) |  | no | 2026-12-30T14:01:00.213Z | Received |
| ShortPixel Image Optimizer (CVE-2026-159389) | through 6.6.3 | no | 2026-12-30T14:01:00.213Z | Deferred |
| SQLite (CVE-2026-162442) | 3.55.0 | no | 2026-12-30T14:01:00.213Z | Awaiting Analysis |
| Meteor (CVE-2026-162164) | before 3.4.4, and 3.5 before 3.5.5 | no | 2026-12-30T14:01:00.213Z | Received |
| OKR Performans Sistemi (CVE-2026-95694) | through 1 Ekim 2026 | no | 2026-12-30T14:01:00.213Z | Received |
| iTerm2 (CVE-2026-160199) | from 3.5.0beta6 before 3.7.11 | no | 2026-12-30T14:01:00.213Z | Received |
| Cisco ISE and ISE-PIC (CVE-2026-20305) |  | no | 2026-12-30T14:01:00.213Z | Awaiting Analysis |
| QEMU vhost-net (CVE-2026-137688) |  | no | 2026-12-30T14:01:00.213Z | Awaiting Analysis |

ShortPixel Image Optimizer is not WordPress core. QEMU vhost-net is not the Linux kernel. GLPI is not the PHP runtime. The XWiki workaround text was not copied.

## Rejected identifiers

These 13 identifiers are in the window. NVD status is Rejected. Matched is no. No doctor check was added.

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| CVE-2026-29016 |  | no | 2026-12-30T14:11:00.205Z | Rejected |
| CVE-2026-29015 |  | no | 2026-12-30T14:11:00.205Z | Rejected |
| CVE-2026-29017 |  | no | 2026-12-30T14:11:00.205Z | Rejected |
| CVE-2026-29018 |  | no | 2026-12-30T14:11:00.205Z | Rejected |
| CVE-2026-64819 |  | no | 2026-12-30T14:11:00.205Z | Rejected |
| CVE-2026-29021 |  | no | 2026-12-30T14:11:00.205Z | Rejected |
| CVE-2026-60110 |  | no | 2026-12-30T14:11:00.205Z | Rejected |
| CVE-2026-60116 |  | no | 2026-12-30T14:01:00.213Z | Rejected |
| CVE-2026-74230 |  | no | 2026-12-30T14:01:00.213Z | Rejected |
| CVE-2026-39905 |  | no | 2026-12-30T14:01:00.213Z | Rejected |
| CVE-2026-39916 |  | no | 2026-12-30T14:01:00.213Z | Rejected |
| CVE-2026-73526 |  | no | 2026-12-30T14:01:00.213Z | Rejected |
| CVE-2026-39917 |  | no | 2026-12-30T14:01:00.213Z | Rejected |

## 29 December unverified leads

CVE-2026-19428, CVE-2026-160373, CVE-2026-160374, CVE-2026-160368, CVE-2026-160369, CVE-2026-160372, CVE-2026-160370, CVE-2026-160371, and CVE-2026-161909 were unverified leads on 29 December. They now have NVD records. None has a CPE. Matched is no.

- CVE-2026-19428. Received. OxyFitClub from 1.0.0 before 1.1.0.
- CVE-2026-160373, CVE-2026-160374, CVE-2026-160369, CVE-2026-160372, CVE-2026-160370, and CVE-2026-160371. Received. JoomVideos 1.0.0 through 6.1.8.
- CVE-2026-160368. Received. JoomVideos 1.0.0 through 6.1.7.
- CVE-2026-161909. Received. XWiki Blog Application from 6.2-milestone-2 before 9.15.11. The patched version on that record is 9.15.11. The workaround on that record was not copied.

Those products are not a page, a certificate, or a toolchain `vigil doctor` already reads. No doctor check was added.

`SZB-1A07044BAE` was an unverified lead on 29 December. `SZB-017F14F397` was an unverified lead on 28 December. `SZB-CDA7460BE8` was an unverified lead on 26 December. Those three stay unverified-lead.

## Unverified leads

These 6 CVE identifiers were in the window and have no NVD record. They are not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-162176 |  | unknown | 2026-12-30T14:51:01.051Z | unverified-lead |
| CVE-2026-162175 |  | unknown | 2026-12-30T14:41:00.280Z | unverified-lead |
| CVE-2026-162316 |  | unknown | 2026-12-30T14:41:00.280Z | unverified-lead |
| CVE-2026-162547 |  | unknown | 2026-12-30T14:41:00.280Z | unverified-lead |
| CVE-2026-162548 |  | unknown | 2026-12-30T14:41:00.280Z | unverified-lead |
| CVE-2026-133712 |  | unknown | 2026-12-30T14:31:00.324Z | unverified-lead |

## Left unchanged

The CISA catalog, the Chrome index, OpenSSL, and the oss-security index are in `docs/threat-scan-2026-12-30.md`. None of the window identifiers is CVE-2020-15175, CVE-2026-149358, CVE-2026-161211, or CVE-2026-52728.

Vendor pages checked on this run did not move a floor. The details are in `docs/threat-scan-2026-12-30.md`.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This lead pass did not confirm a new breach of a service Vigil checks.
