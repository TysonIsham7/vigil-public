# Threat scan leads, 25 December 2026

This note is the cve.now lead pass for 25 December 2026. The CISA catalog, Chrome, NVD, and the oss-security index are in `docs/threat-scan-2026-12-25.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 55 items because 9 items share the cutoff timestamp and 5 of those sit past the newest 50. The newest item is `2026-12-25T14:31:00.310Z`. The cutoff is `2026-12-25T11:11:00.348Z`. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window. No OSV id was in the window. No `SZB-` id was in the window.

None of these identifiers was already recorded in `docs/threat-scan-*.md`, `docs/TODO.md`, an open scan pull request, or `packages/intel/advisories/`.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host as a product on the runtime list or in `packages/intel/advisories/` that `vigil doctor` can check.

Whole-token matches were thirty-five `wordpress` and two `node`. The `wordpress` matches are WordPress plugins named on NVD, plus CVE-2026-159684, which is Cool Formkit Lite. They are not WordPress core. CVE-2022-51037 matched `node` and is node-fetch, not the Node.js runtime. CVE-2023-54429 matched `node` and is http-proxy, not the Node.js runtime. No plugin list was added. No doctor check was added from a token. The Node floors were not moved. The WordPress core floors were not moved.

## NVD records that name another product

These identifiers are in the window and have NVD records. None is in the CISA catalog. None has a CPE. Matched is no. Vigil cannot see these products from a page or a certificate. No doctor check was added. Hosts named in the NVD references were not opened.

Fifteen of these identifiers are in the NVD recent feed. The others are on the NVD CVE API and are not in that recent feed. The NVD CVE 2.0 yearly 2026 feed timestamp is `2026-12-25T03:00:06.2082831`, which is earlier than those API records.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz), timestamp `2026-12-25T08:00:01.3193828`, and the NVD CVE API on `nvd.nist.gov`.

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| node-fetch (CVE-2022-51037) | 3.0.0 through 3.3.2 and 4.0.0-beta.1 through 4.0.0-beta.4 | no | 2026-12-25T11:11:00.348Z | Awaiting Analysis |
| http-proxy (CVE-2023-54429) | 0.5.10 through 1.18.1 | no | 2026-12-25T11:11:00.348Z | Received |
| HAProxy (CVE-2026-159626) | 3.5.0 before 3.5.2 | no | 2026-12-25T13:58:22.178Z | Received |
| COROS APEX 2 Pro (CVE-2026-159661) | up to 3.1808.0, upgrade to 3.2008.0 | no | 2026-12-25T11:11:00.348Z | Deferred |
| OpenAirInterface oai-cn5g-amf (CVE-2026-159662) | up to 2.1.9/2.2.2 | no | 2026-12-25T11:21:00.156Z | Deferred |
| Cool Formkit Lite (CVE-2026-159684) | before 2.7.15 | no | 2026-12-25T11:41:00.246Z | Deferred |
| NocoBase plugin-file-manager (CVE-2026-159697) | before 2.2.65 | no | 2026-12-25T11:11:00.348Z | Deferred |
| TastyIgniter ti-theme-orange (CVE-2026-159698) | 4.1.5 before 4.6.2 | no | 2026-12-25T11:11:00.348Z | Received |
| TastyIgniter core (CVE-2026-159699) | 4.0.0 before 4.6.5 | no | 2026-12-25T11:11:00.348Z | Received |
| TastyIgniter core (CVE-2026-159700) | 4.0.0 before 4.6.5 | no | 2026-12-25T11:11:00.348Z | Received |
| TastyIgniter ti-ext-api (CVE-2026-159701) | 4.0.0 before 4.6.6 | no | 2026-12-25T11:11:00.348Z | Received |
| TastyIgniter ti-ext-user and core (CVE-2026-159702) | ti-ext-user before 4.4.3 and core before 4.6.5 | no | 2026-12-25T11:11:00.348Z | Received |
| MeshCentral (CVE-2026-159710) | before 1.3.3 | no | 2026-12-25T13:58:22.178Z | Received |
| JetBrains Hub (CVE-2026-159713) | before 2026.3.2121 | no | 2026-12-25T11:41:00.246Z | Received |
| JetBrains Hub (CVE-2026-159714) | before 2026.3.2121 | no | 2026-12-25T11:41:00.246Z | Received |
| pardus-pen (CVE-2026-127070) | before 4.4.0 | no | 2026-12-25T13:01:00.282Z | Received |
| pardus-pen (CVE-2026-132134) | before 4.4.0 | no | 2026-12-25T13:11:00.591Z | Received |
| Pardus Certificate Manager (CVE-2026-146950) | from 1.0.3 before 1.0.4 | no | 2026-12-25T14:21:00.332Z | Received |
| Thim Elementor Kit (CVE-2026-150905) | before 1.5.2 | no | 2026-12-25T13:11:00.591Z | Deferred |
| Car Rental Manager (CVE-2026-150978) | before 1.5.11 | no | 2026-12-25T14:11:01.641Z | Deferred |
| Abandoned Cart Lite for WooCommerce (CVE-2026-152469) | before 7.0.1 | no | 2026-12-25T14:11:01.641Z | Deferred |
| Thim Elementor Kit (CVE-2026-152474) | before 1.5.2 | no | 2026-12-25T14:11:01.641Z | Deferred |
| Everest Backup (CVE-2026-152525) | before 2.3.19 | no | 2026-12-25T14:11:01.641Z | Deferred |
| Noptin (CVE-2026-152531) | before 4.5.2 | no | 2026-12-25T14:11:01.641Z | Deferred |
| Simply Static (CVE-2026-152540) | before 3.9.7 | no | 2026-12-25T14:11:01.641Z | Deferred |
| KA3 Accessibility Issue Register (CVE-2026-152554) | before 0.2.1 | no | 2026-12-25T14:11:01.641Z | Deferred |
| Custom Price for WooCommerce (CVE-2026-152559) | before 1.1.34 | no | 2026-12-25T14:11:01.641Z | Deferred |
| Majestic Support (CVE-2026-152560) | before 1.2.8 | no | 2026-12-25T14:11:01.641Z | Deferred |
| Flexible Subscriptions (CVE-2026-152561) | before 1.8.15 | no | 2026-12-25T14:11:01.641Z | Deferred |
| Flexible PDF Coupons (CVE-2026-152573) | before 1.14.17 | no | 2026-12-25T14:11:01.641Z | Deferred |
| Webba Booking (CVE-2026-152578) | before 6.5.14 | no | 2026-12-25T14:11:01.641Z | Deferred |
| Appointment Hour Booking (CVE-2026-152580) | before 1.6.18 | no | 2026-12-25T14:11:01.641Z | Deferred |
| weForms (CVE-2026-152581) | before 1.6.32 | no | 2026-12-25T13:11:00.591Z | Deferred |
| Ultimate Membership Pro (CVE-2026-152587) | before 13.7.5.5.1 | no | 2026-12-25T13:11:00.591Z | Deferred |
| Essential Real Estate (CVE-2026-156995) | before 5.4.1 | no | 2026-12-25T14:11:01.641Z | Deferred |
| Participants Database (CVE-2026-157001) | before 2.7.9 | no | 2026-12-25T13:11:00.591Z | Deferred |
| Autoship Cloud for WooCommerce (CVE-2026-157007) | before 2.18.4 | no | 2026-12-25T13:11:00.591Z | Deferred |
| Favicon Rotator (CVE-2026-157009) | before 1.3.1 | no | 2026-12-25T13:11:00.591Z | Deferred |
| RomethemeForm For Elementor (CVE-2026-157138) | before 1.3.0 | no | 2026-12-25T14:11:01.641Z | Deferred |
| Automatic Domain Changer (CVE-2026-157142) | before 3.0.2 | no | 2026-12-25T14:11:01.641Z | Deferred |
| LeadConnector (CVE-2026-157153) | before 4.0.10 | no | 2026-12-25T14:11:01.641Z | Deferred |
| Conversios.io (CVE-2026-157189) | before 7.2.31 | no | 2026-12-25T14:11:01.641Z | Deferred |
| WP Directory Kit (CVE-2026-157194) | before 1.6.10 | no | 2026-12-25T14:11:01.641Z | Deferred |
| Freesoul Deactivate Plugins (CVE-2026-158153) | before 2.9.0 | no | 2026-12-25T14:11:01.641Z | Deferred |
| Ultra Addons for WPForms (CVE-2026-158503) | before 1.1.4 | no | 2026-12-25T14:11:01.641Z | Deferred |
| FloristPress (CVE-2026-158508) | before 7.8.8 | no | 2026-12-25T14:11:01.641Z | Deferred |
| Starbox (CVE-2026-158523) | before 3.5.5 | no | 2026-12-25T14:11:01.641Z | Deferred |
| Testimonial Slider (CVE-2026-158654) | before 3.0.6 | no | 2026-12-25T14:11:01.641Z | Deferred |
| HivePress (CVE-2026-158660) | before 1.8.8 | no | 2026-12-25T14:11:01.641Z | Deferred |
| MailChimp Block (CVE-2026-158662) | before 1.1.21 | no | 2026-12-25T14:11:01.641Z | Deferred |
| Essential Real Estate (CVE-2026-158663) | before 5.4.2 | no | 2026-12-25T13:11:00.591Z | Deferred |
| Ultimate Post Kit (CVE-2026-158754) | before 4.6.9 | no | 2026-12-25T14:11:01.641Z | Deferred |
| Starling Home Hub SHH-01 (CVE-2026-159712) | up to 2025.9.13 | no | 2026-12-25T13:41:00.242Z | Deferred |
| Absolutely Glamorous Custom Admin (CVE-2026-159721) | before 7.2.9 | no | 2026-12-25T13:31:00.324Z | Deferred |

HAProxy is not nginx. TastyIgniter is not the PHP runtime. The WordPress plugin rows are not WordPress core. node-fetch and http-proxy are not the Node.js runtime.

## 24 December unverified leads

The 69 CVE identifiers from the 24 December unverified table are now in NVD. Status is Received, Deferred, or Awaiting Analysis. None has a CPE. None is a runtime `vigil doctor` already reads. CVE-2026-159430, CVE-2026-159441, and CVE-2026-159443 are PHP applications, not the PHP runtime. CVE-2026-159416, CVE-2026-159425, CVE-2026-159427, and CVE-2026-159428 are Node packages, not the Node.js runtime. CVE-2026-159434 is OpenClaw mcporter, not `@modelcontextprotocol/sdk`. CVE-2026-159033 names a libpq driver, not the Linux kernel. CVE-2026-159445 through CVE-2026-159460 and CVE-2026-159449 are SQLite before 3.55.0. SQLite is not a toolchain `vigil doctor` already reads. No doctor check was added.

## Unverified leads

This identifier was in the window and has no NVD record. It is not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-155565 |  | unknown | 2026-12-25T14:31:00.310Z | unverified-lead |

## Left unchanged

The CISA catalog, the Chrome index, Node.js, OpenSSL, and the oss-security index are in `docs/threat-scan-2026-12-25.md`. None of the window identifiers is CVE-2026-138442 or CVE-2026-145459.

Vendor pages checked on this run did not move a floor. The details are in `docs/threat-scan-2026-12-25.md`.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This lead pass did not confirm a new breach of a service Vigil checks.
