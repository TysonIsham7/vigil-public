# Threat scan leads, 2 January 2027

This note is the cve.now lead pass for 2 January 2027. The CISA catalog, Chrome, NVD, and the oss-security index are in `docs/threat-scan-2027-01-02.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 57 items because 10 items share the cutoff timestamp and 7 of those sit past the newest 50. The newest item is `2027-01-02T14:51:00.375Z` (2 items). The cutoff is `2027-01-02T10:11:00.302Z`. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window. No OSV id was in the window. Two `SZB-` ids were in the window: `SZB-E79470C854` and `SZB-70F663876F`. One item carried both CVE-2026-107443 and CVE-2026-96659.

None of these identifiers was already recorded in `docs/threat-scan-*.md`, `docs/TODO.md`, an open scan pull request, or `packages/intel/advisories/`.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host as a product on the runtime list or in `packages/intel/advisories/` that `vigil doctor` can check.

Whole-token matches were `wordpress`, `php`, and `next`. The `wordpress` matches are WordPress plugins, not WordPress core. CVE-2026-163838 matched `php` and has no NVD record yet. CVE-2026-121553 matched `php` and is Cotonti, not the PHP runtime. CVE-2026-163828, CVE-2026-163827, and CVE-2026-163826 matched `php` and are ISPConfig, not the PHP runtime. CVE-2026-163825 and CVE-2026-163824 matched `php` and are openDCIM, not the PHP runtime. CVE-2026-159972 matched `next` and is Quiz And Survey Master, not Next.js. No plugin list was added. No doctor check was added from a token. The WordPress core, PHP, and Next.js floors were not moved.

## NVD records that name another product

These identifiers are in the window and have NVD records. None is in the CISA catalog. CVE-2020-0848 and CVE-2026-96659 have a CPE. The other rows do not. Matched is no. Vigil cannot see these products from a page or a certificate. No doctor check was added. Hosts named in the NVD references were not opened.

Forty-six of the identifiers are in the NVD recent feed. The other seven are on the NVD CVE API and are not in that recent feed: CVE-2020-0848, CVE-2026-97737, CVE-2026-107443, CVE-2026-96659, CVE-2026-121553, CVE-2026-147814, and CVE-2026-110844. CVE-2026-131771, CVE-2026-144103, CVE-2026-163835, CVE-2026-163834, CVE-2026-163833, CVE-2026-163832, CVE-2026-152232, CVE-2026-163831, and CVE-2026-163830 were absent from the first recent-feed download and present in the later download timestamped `2027-01-02T10:00:01.2486675`.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz), timestamp `2027-01-02T10:00:01.2486675`, and the NVD CVE API on `nvd.nist.gov`.

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| ChakraCore (CVE-2020-0848) | unspecified | no | 2027-01-02T14:51:00.375Z | Modified |
| Wakapi (CVE-2026-97737) | before 2.17.6 | no | 2027-01-02T14:11:00.258Z | Deferred |
| ShortPixel Image Optimizer (CVE-2026-131771) | through 6.6.2 | no | 2027-01-02T14:11:00.258Z | Deferred |
| Foreman (CVE-2026-107443) |  | no | 2027-01-02T14:11:00.258Z | Awaiting Analysis |
| Foreman (CVE-2026-96659) |  | no | 2027-01-02T14:11:00.258Z | Analyzed |
| User Registration (CVE-2026-144103) | through 5.3.3 | no | 2027-01-02T14:11:00.258Z | Deferred |
| Tenda HG9 and HG10 (CVE-2026-163835) | 3.3.0-250113 | no | 2027-01-02T14:11:00.258Z | Deferred |
| TranslatePress (CVE-2026-156503) | through 3.4.3 | no | 2027-01-02T14:11:00.258Z | Deferred |
| Cotonti (CVE-2026-121553) | through 1.0.0 | no | 2027-01-02T14:11:00.258Z | Deferred |
| TRENDnet TEW-752DRU (CVE-2026-163815) | 1.03B01 | no | 2027-01-02T14:11:00.258Z | Deferred |
| JetBackup (CVE-2026-147814) | before 3.1.25.1.5 | no | 2027-01-02T14:11:00.258Z | Deferred |
| n8n (CVE-2026-110844) | before 1.123.83 | no | 2027-01-02T14:11:00.258Z | Deferred |
| Tenda HG9 and HG10 (CVE-2026-163834) | 3.3.0-250113 | no | 2027-01-02T14:01:00.221Z | Deferred |
| Tenda HG9 and HG10 (CVE-2026-163833) | 3.3.0-250113 | no | 2027-01-02T13:41:00.435Z | Deferred |
| Tenda HG9 and HG10 (CVE-2026-163832) | 3.3.0-250113 | no | 2027-01-02T13:31:00.175Z | Deferred |
| Gleam (CVE-2026-152232) | 1.18.0 before 1.20.0 | no | 2027-01-02T13:11:00.287Z | Received |
| TOTOLINK EX200 (CVE-2026-163831) | 4.0.3c.131_B20210119 | no | 2027-01-02T12:41:00.156Z | Deferred |
| Ultimate Blocks (CVE-2026-144051) | through 3.7.0 | no | 2027-01-02T12:21:00.273Z | Deferred |
| Product Input Fields for WooCommerce (CVE-2026-163045) | before 2.2.0 | no | 2027-01-02T12:21:00.273Z | Deferred |
| FeinCMS (CVE-2026-163829) | up to 26.12.2 | no | 2027-01-02T12:21:00.273Z | Deferred |
| TOTOLINK N600R (CVE-2026-163830) | 4.3.0cu.7866_B20220506 | no | 2027-01-02T12:21:00.273Z | Deferred |
| ISPConfig (CVE-2026-163828) | up to 3.3.0p2 | no | 2027-01-02T11:51:00.248Z | Deferred |
| ISPConfig (CVE-2026-163827) | up to 3.3.0p2 | no | 2027-01-02T11:41:00.351Z | Deferred |
| ISPConfig (CVE-2026-163826) | up to 3.3.0p2 | no | 2027-01-02T11:21:00.378Z | Deferred |
| openDCIM (CVE-2026-163825) | up to 26.01 | no | 2027-01-02T11:11:00.183Z | Deferred |
| Strong Testimonials (CVE-2026-136054) | before 3.4.0 | no | 2027-01-02T10:41:00.320Z | Deferred |
| Strong Testimonials (CVE-2026-158765) | before 3.4.0 | no | 2027-01-02T10:41:00.320Z | Deferred |
| Amelia (CVE-2026-157186) | before 2.4.18 | no | 2027-01-02T10:41:00.320Z | Deferred |
| Amelia (CVE-2026-159849) | before 2.4.18 | no | 2027-01-02T10:41:00.320Z | Deferred |
| LearnPress (CVE-2026-159317) | before 4.5.3 | no | 2027-01-02T10:41:00.320Z | Deferred |
| Amelia (CVE-2026-159850) | before 2.4.18 | no | 2027-01-02T10:41:00.320Z | Deferred |
| LearnPress (CVE-2026-159887) | before 4.5.3 | no | 2027-01-02T10:41:00.320Z | Deferred |
| LearnPress (CVE-2026-159888) | before 4.5.3 | no | 2027-01-02T10:41:00.320Z | Deferred |
| Contextual Related Posts (CVE-2026-163048) | before 4.7.3 | no | 2027-01-02T10:41:00.320Z | Deferred |
| SureCart (CVE-2026-159927) | before 5.0.4 | no | 2027-01-02T10:41:00.320Z | Deferred |
| SureCart (CVE-2026-163050) | before 5.0.3 | no | 2027-01-02T10:41:00.320Z | Deferred |
| JetFormBuilder (CVE-2026-163052) | before 3.6.9.3 | no | 2027-01-02T10:41:00.320Z | Deferred |
| Ultimate Addons for Contact Form 7 (CVE-2026-163051) | before 3.5.63 | no | 2027-01-02T10:41:00.320Z | Deferred |
| SpeedyCache (CVE-2027-26676) | before 1.4.5 | no | 2027-01-02T10:41:00.320Z | Deferred |
| Strong Testimonials (CVE-2027-26682) | before 3.4.0 | no | 2027-01-02T10:41:00.320Z | Deferred |
| Simple Cloudflare Turnstile (CVE-2027-26708) | before 1.46.1 | no | 2027-01-02T10:41:00.320Z | Deferred |
| Modula Image Gallery (CVE-2027-26711) | before 3.0.28 | no | 2027-01-02T10:41:00.320Z | Deferred |
| openDCIM (CVE-2026-163824) | up to 26.01 | no | 2027-01-02T10:41:00.320Z | Deferred |
| Tainacan (CVE-2026-159866) | before 1.5.4 | no | 2027-01-02T10:11:00.302Z | Deferred |
| Booking calendar, Appointment Booking System (CVE-2026-159953) | through 3.3.05 | no | 2027-01-02T10:11:00.302Z | Deferred |
| Webba Booking (CVE-2026-159964) | before 6.5.16 | no | 2027-01-02T10:11:00.302Z | Deferred |
| Quiz And Survey Master (CVE-2026-159972) | before 11.3.6 | no | 2027-01-02T10:11:00.302Z | Deferred |
| Views for WPForms (CVE-2026-162619) | before 3.5.1 | no | 2027-01-02T10:11:00.302Z | Deferred |
| Tainacan (CVE-2026-159983) | before 1.5.4 | no | 2027-01-02T10:11:00.302Z | Deferred |
| Search and Replace Everything by WPCode (CVE-2026-160006) | before 1.0.11 | no | 2027-01-02T10:11:00.302Z | Deferred |
| Groundhogg (CVE-2026-162604) | before 4.14.5 | no | 2027-01-02T10:11:00.302Z | Deferred |
| Visual Composer Website Builder (CVE-2026-162614) | before 45.16.8 | no | 2027-01-02T10:11:00.302Z | Deferred |
| LubeLog (CVE-2026-163823) | up to 1.7.4 | no | 2027-01-02T10:11:00.302Z | Deferred |

The WordPress plugin rows are not WordPress core. Cotonti, ISPConfig, and openDCIM are not the PHP runtime. Quiz And Survey Master is not Next.js. Gleam is not the Node.js runtime. FeinCMS is not CPython. The Foreman records name Red Hat Satellite packages and do not name a Vigil runtime.

## 27 December unverified leads

CVE-2026-160185, CVE-2026-160184, CVE-2026-160588, and CVE-2026-160183 were unverified leads on 27 December. They now have NVD records. None has a CPE. Matched is no.

- CVE-2026-160185. Deferred. HestiaCP up to 1.10.5.
- CVE-2026-160184. Deferred. HestiaCP up to 1.10.5.
- CVE-2026-160588. Received. OverblogGraphQLBundle 1.0.0 before 1.11.0.
- CVE-2026-160183. Deferred. StacklokLabs model-context-shell up to 0.0.8. That product is not `@modelcontextprotocol/sdk`.

Those products are not a page, a certificate, or a toolchain `vigil doctor` already reads. No doctor check was added.

`SZB-11C38D95AE` and `SZB-6A84A8607C` were unverified leads on 1 January. `SZB-96C37ED15D` was on the same 1 January feed item as CVE-2026-132519. `SZB-FB9148C3FB` was an unverified lead on 31 December. Those four stay unverified-lead.

## Unverified leads

CVE-2026-163838, CVE-2026-163837, and CVE-2026-163836 were in the window and are not in the NVD recent feed. The NVD CVE API did not return a record body for them on this run. They are not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field.

`SZB-E79470C854` and `SZB-70F663876F` were in the window. They are not CVE, GHSA, or OSV ids. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-163838 |  | unknown | 2027-01-02T14:51:00.375Z | unverified-lead |
| CVE-2026-163837 |  | unknown | 2027-01-02T14:41:00.171Z | unverified-lead |
| CVE-2026-163836 |  | unknown | 2027-01-02T14:21:00.235Z | unverified-lead |
| SZB-E79470C854 |  | unknown | 2027-01-02T12:52:01.140Z | unverified-lead |
| SZB-70F663876F |  | unknown | 2027-01-02T12:52:01.140Z | unverified-lead |

## Left unchanged

The CISA catalog, the Chrome index, and the oss-security index are in `docs/threat-scan-2027-01-02.md`. CVE-2026-159501 is the CPython record in that note. It was not in this lead window.

Vendor pages checked on this run did not move a floor. The details are in `docs/threat-scan-2027-01-02.md`.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This lead pass did not confirm a new breach of a service Vigil checks.
