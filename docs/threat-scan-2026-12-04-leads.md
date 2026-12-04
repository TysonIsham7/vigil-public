# Threat scan leads, 4 December 2026

This note is the cve.now lead pass for 4 December 2026. The CISA catalog, the Chrome posts, and the oss-security index are in `docs/threat-scan-2026-12-04.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 50 items. The newest item is `2026-12-04T14:41:13.596Z`. The cutoff is `2026-12-04T12:01:13.899Z`. Sixteen items share that cutoff. Eleven of them are in the window. Five at that timestamp were not copied. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window. No OSV id was in the window.

No identifier in the window was already recorded in `docs/threat-scan-*.md`, `docs/TODO.md`, an open scan pull request, or `packages/intel/advisories/`.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host as a product on the runtime list or in `packages/intel/advisories/`.

Whole-token matches were three `php`, two `linux`, one `kernel`, and five `wordpress`. CVE-2026-136988 matched `php` and the NVD description names a WooCommerce plugin, not the PHP runtime. CVE-2026-136364 matched `php` and the NVD description names a Joomla extension, not the PHP runtime. `SZB-7A0E181A64` matched `php` and is not in the NVD recent feed. CVE-2026-139281 matched `linux` and `kernel` and is the kernel record below, with no released version. CVE-2026-129782 matched `linux` and is not in the NVD recent feed. That is not a Linux kernel confirmation. CVE-2026-119101 matched `linux` and the NVD description names runc, not the kernel. The five `wordpress` matches are not in the NVD recent feed. That is not WordPress core. No plugin list was added. No doctor check was added from a token.

## NVD records that name another product

These 19 identifiers are in the window and in the NVD recent feed. None has a CPE. Matched is no. Vigil cannot see these products from a page or a certificate. No doctor check was added.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz), timestamp `2026-12-04T08:00:02.2349315`.

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| Extra Product Options for WooCommerce (CVE-2026-136988) | through 7.6.2 | no | 2026-12-04T14:01:13.632Z | Deferred |
| Linux kernel nf_conntrack (CVE-2026-139281) | no released version | no | 2026-12-04T14:01:13.632Z | Received |
| ManageEngine Applications Manager (CVE-2026-125736) | 182000 and below | no | 2026-12-04T12:11:13.386Z | Received |
| JoomMedia (CVE-2026-136360) | 1.0.0 through 6.1.5 | no | 2026-12-04T12:11:13.386Z | Received |
| JoomInvoice (CVE-2026-136375) | 1.0.0 through 6.5.2 | no | 2026-12-04T12:11:13.386Z | Received |
| JoomMedia (CVE-2026-136366) | 1.0.0 through 6.1.5 | no | 2026-12-04T12:11:13.386Z | Received |
| JoomInvoice (CVE-2026-136368) | 1.0.0 through 6.5.2 | no | 2026-12-04T12:11:13.386Z | Received |
| JoomInvoice (CVE-2026-136369) | 1.0.0 through 6.5.2 | no | 2026-12-04T12:11:13.386Z | Received |
| runc (CVE-2026-119101) |  | no | 2026-12-04T12:01:13.899Z | Awaiting Analysis |
| Pega Platform (CVE-2026-18327) | 8.6 through 26.1.1 | no | 2026-12-04T12:01:13.899Z | Received |
| JoomInvoice (CVE-2026-136374) | 1.0.0 through 6.5.2 | no | 2026-12-04T12:01:13.899Z | Received |
| JoomRecipe (CVE-2026-136377) | 1.0.0 through 6.9.8 | no | 2026-12-04T12:01:13.899Z | Received |
| JoomInvoice (CVE-2026-136373) | 1.0.0 through 6.5.2 | no | 2026-12-04T12:01:13.899Z | Received |
| JoomMedia (CVE-2026-136364) | 1.0.0 through 6.1.5 | no | 2026-12-04T12:01:13.899Z | Received |
| JoomMedia (CVE-2026-136363) | 1.0.0 through 6.1.5 | no | 2026-12-04T12:01:13.899Z | Received |
| JoomInvoice (CVE-2026-136370) | 1.0.0 through 6.5.2 | no | 2026-12-04T12:01:13.899Z | Received |
| JoomMedia (CVE-2026-136365) | 1.0.0 through 6.1.5 | no | 2026-12-04T12:01:13.899Z | Received |
| ManageEngine Applications Manager (CVE-2026-123027) | 182600 and below | no | 2026-12-04T12:01:13.899Z | Received |
| JoomMedia (CVE-2026-136358) | 1.0.0 through 6.1.5 | no | 2026-12-04T12:01:13.899Z | Received |

## Unverified leads

These identifiers were in the window and were not in the NVD recent feed. They are not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field. The two `SZB-` rows are not CVE, GHSA, or OSV ids.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-144744 |  | unknown | 2026-12-04T14:41:13.596Z | unverified-lead |
| CVE-2026-144743 |  | unknown | 2026-12-04T14:31:13.848Z | unverified-lead |
| CVE-2026-135653 |  | unknown | 2026-12-04T14:11:13.787Z | unverified-lead |
| CVE-2026-144944 |  | unknown | 2026-12-04T14:01:13.632Z | unverified-lead |
| CVE-2026-125742 |  | unknown | 2026-12-04T14:01:13.632Z | unverified-lead |
| CVE-2026-129964 |  | unknown | 2026-12-04T13:41:14.595Z | unverified-lead |
| CVE-2026-129965 |  | unknown | 2026-12-04T13:41:14.595Z | unverified-lead |
| CVE-2026-129966 |  | unknown | 2026-12-04T13:41:14.595Z | unverified-lead |
| CVE-2026-144742 |  | unknown | 2026-12-04T13:41:14.595Z | unverified-lead |
| SZB-0A488363BF |  | unknown | 2026-12-04T13:40:17.695Z | unverified-lead |
| CVE-2026-139898 |  | unknown | 2026-12-04T13:21:13.548Z | unverified-lead |
| CVE-2026-139866 |  | unknown | 2026-12-04T13:21:13.548Z | unverified-lead |
| CVE-2026-144210 |  | unknown | 2026-12-04T13:21:13.548Z | unverified-lead |
| CVE-2026-139828 |  | unknown | 2026-12-04T13:21:13.548Z | unverified-lead |
| CVE-2026-144906 |  | unknown | 2026-12-04T13:21:13.548Z | unverified-lead |
| CVE-2026-144907 |  | unknown | 2026-12-04T13:21:13.548Z | unverified-lead |
| CVE-2026-137408 |  | unknown | 2026-12-04T13:21:13.548Z | unverified-lead |
| SZB-7A0E181A64 |  | unknown | 2026-12-04T13:08:17.362Z | unverified-lead |
| CVE-2026-144033 |  | unknown | 2026-12-04T12:51:13.527Z | unverified-lead |
| CVE-2026-144032 |  | unknown | 2026-12-04T12:51:13.527Z | unverified-lead |
| CVE-2026-144741 |  | unknown | 2026-12-04T12:51:13.527Z | unverified-lead |
| CVE-2026-144038 |  | unknown | 2026-12-04T12:51:13.527Z | unverified-lead |
| CVE-2026-144037 |  | unknown | 2026-12-04T12:51:13.527Z | unverified-lead |
| CVE-2026-144034 |  | unknown | 2026-12-04T12:51:13.527Z | unverified-lead |
| CVE-2026-144040 |  | unknown | 2026-12-04T12:51:13.527Z | unverified-lead |
| CVE-2026-129782 |  | unknown | 2026-12-04T12:31:13.634Z | unverified-lead |
| CVE-2026-136367 |  | unknown | 2026-12-04T12:31:13.634Z | unverified-lead |
| CVE-2026-136359 |  | unknown | 2026-12-04T12:31:13.634Z | unverified-lead |
| CVE-2026-144740 |  | unknown | 2026-12-04T12:31:13.634Z | unverified-lead |
| CVE-2026-136372 |  | unknown | 2026-12-04T12:31:13.634Z | unverified-lead |
| CVE-2026-136376 |  | unknown | 2026-12-04T12:31:13.634Z | unverified-lead |
