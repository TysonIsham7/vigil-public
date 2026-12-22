# Threat scan leads, 22 December 2026

This note is the cve.now lead pass for 22 December 2026. The OpenSSL advisory, the CISA catalog, Chrome, NVD, and the oss-security index are in `docs/threat-scan-2026-12-22.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 77 items because 77 items share the cutoff timestamp and 27 of those sit past the newest 50. The newest item is `2026-12-22T14:51:00.274Z`. The cutoff is the same timestamp. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window. No OSV id was in the window. No `SZB-` id was in the window.

None of these identifiers was already recorded in `docs/threat-scan-*.md`, `docs/TODO.md`, an open scan pull request, or `packages/intel/advisories/`.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## Linux kernel records with no released line

These 67 identifiers are in the window and have NVD CVE API records. Each English description uses the Linux kernel resolved-commit template. Status is Received. None has a CPE. None names a released kernel line. They are not in the NVD recent feed and not in the CISA catalog. A whole-token `linux` or `kernel` match is not what confirmed them. CVE-2026-146390 and CVE-2026-146391 also matched `node`. Those records are the Linux kernel, not Node.js. Matched is unknown. No kernel floor was invented. No doctor check was added. A site scan must not probe a remote kernel.

Source: NVD CVE API on `nvd.nist.gov`.

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| Linux kernel (CVE-2026-146385) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-146387) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-146386) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-146389) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-146388) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-146390) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-146391) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-146394) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-146395) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-146393) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-146392) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156708) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156711) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156712) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156709) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156710) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156713) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156714) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156715) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156716) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156717) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156719) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156718) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156720) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156721) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156722) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156723) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156726) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156727) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156730) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156729) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156728) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156725) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156731) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156733) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156732) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156735) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156736) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156737) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156738) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156734) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156739) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156724) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156740) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156741) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156742) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156743) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156745) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156744) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156746) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156747) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156750) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156749) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156751) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156748) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156753) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156752) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156757) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156755) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156756) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-156754) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-157350) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-157351) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-157352) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-157353) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-157354) |  | unknown | 2026-12-22T14:51:00.274Z | Received |
| Linux kernel (CVE-2026-157355) |  | unknown | 2026-12-22T14:51:00.274Z | Received |

## NVD records that name another product

These four identifiers are in the window and in the NVD recent feed. Status is Awaiting Analysis. None has a CPE. None is in the CISA catalog. Matched is no. They are Drupal modules, not Drupal Core and not the PHP runtime. The PHP floors were not moved. Vigil cannot see these products from a page or a certificate. No doctor check was added. The descriptions name a last affected version and do not name a fixed release.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz), timestamp `2026-12-22T08:00:00.9206513`.

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| Drupal GraphQL Core Schema (CVE-2026-154273) | 0.0.0 to 1.0.32 | no | 2026-12-22T14:51:00.274Z | Awaiting Analysis |
| Drupal Key auth (CVE-2026-154274) | 0.0.0 to 2.2.5 | no | 2026-12-22T14:51:00.274Z | Awaiting Analysis |
| Drupal REST Log (CVE-2026-154275) | 0.0.0 to 2.3.2 | no | 2026-12-22T14:51:00.274Z | Awaiting Analysis |
| Drupal JSON:API Search API (CVE-2026-154276) | 0.0.0 to 1.1.0 | no | 2026-12-22T14:51:00.274Z | Awaiting Analysis |

## 21 December unverified leads

Forty-nine of the 49 unverified-lead identifiers from the 21 December leads note are now in the NVD recent feed. Status is Deferred or Awaiting Analysis. None has a CPE. The descriptions that name a product do not name the PHP runtime, CPython, Node.js, nginx, curl, the Go toolchain, OpenSSL, WordPress core, the Linux kernel, or Brotli. CVE-2026-156548 names Nginx UI, not nginx. CVE-2026-156558 names TailRemote on Linux, not the Linux kernel. CVE-2026-156536 names NiceGUI, not CPython. CVE-2026-156568 names Automattic node-canvas, not the Node.js runtime. CVE-2026-156570 and CVE-2026-156571 name MCP endpoints in other products, not `@modelcontextprotocol/sdk`. No doctor check was added.

CVE-2020-19248 is still absent from the NVD recent feed. The NVD CVE API now has that record: PbootCMS 1.4.1, Analyzed, with a CPE. That is not a runtime `vigil doctor` already reads. `SZB-55F28BE5CB` is not a CVE, GHSA, or OSV id and stays unverified-lead.

## Unverified leads

These six identifiers were in the window and have no NVD record. They are not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field. CVE-2026-138780 matched the whole token `linux`. That match is not a Linux kernel confirmation.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-138780 |  | unknown | 2026-12-22T14:51:00.274Z | unverified-lead |
| CVE-2026-138779 |  | unknown | 2026-12-22T14:51:00.274Z | unverified-lead |
| CVE-2026-143954 |  | unknown | 2026-12-22T14:51:00.274Z | unverified-lead |
| CVE-2026-143953 |  | unknown | 2026-12-22T14:51:00.274Z | unverified-lead |
| CVE-2026-152291 |  | unknown | 2026-12-22T14:51:00.274Z | unverified-lead |
| CVE-2026-156903 |  | unknown | 2026-12-22T14:51:00.274Z | unverified-lead |

## Left unchanged

The CISA catalog, the Chrome index, OpenSSL, and the oss-security index are in `docs/threat-scan-2026-12-22.md`. None of the window identifiers is CVE-2026-120664, CVE-2026-121481, or CVE-2026-95690.

Vendor pages checked on this run did not move a floor. The details are in `docs/threat-scan-2026-12-22.md`.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This lead pass did not confirm a new breach of a service Vigil checks.
