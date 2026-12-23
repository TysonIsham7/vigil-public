# Threat scan leads, 23 December 2026

This note is the cve.now lead pass for 23 December 2026. The CISA catalog, Chrome, NVD, and the oss-security index are in `docs/threat-scan-2026-12-23.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 57 items because 16 items share the cutoff timestamp and 7 of those sit past the newest 50. The newest item is `2026-12-23T14:36:00.448Z`. The cutoff is `2026-12-23T14:01:00.254Z`. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window. No OSV id was in the window. One `SZB-` id was in the window.

None of these identifiers was already recorded in `docs/threat-scan-*.md`, `docs/TODO.md`, an open scan pull request, or `packages/intel/advisories/`.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host as a product on the runtime list or in `packages/intel/advisories/` that `vigil doctor` can check.

Whole-token matches were four `php`, two `wordpress`, one `vite`, one `node`, one `mcp`, one `python`, and one `linux` plus `kernel`. CVE-2026-158820, CVE-2026-158821, and CVE-2026-158799 matched `php` and have no NVD record. CVE-2026-138431 matched `php` and is Kodbox, not the PHP runtime. CVE-2026-158766 matched `wordpress` and has no NVD record. CVE-2026-158760 matched `wordpress` and is the VikBooking plugin, not WordPress core. CVE-2026-158825 matched `vite` and has no NVD record. CVE-2026-158807 matched `node` and has no NVD record. CVE-2026-158812 matched `mcp` and has no NVD record. CVE-2026-59890 matched `python` and is setuptools, not CPython. CVE-2026-143665 matched `linux` and `kernel` and is a Linux kernel resolved-commit record. Those tokens are not confirmations. No plugin list was added. No doctor check was added from a token. The Python floors were not moved. The PHP floors were not moved.

## Linux kernel record with no released line

CVE-2026-143665 is in the window and has an NVD CVE API record. The English description uses the Linux kernel resolved-commit template. Status is Received. It has no CPE. It names no released kernel line. It is not in the NVD recent feed and not in the CISA catalog. Matched is unknown. No kernel floor was invented. No doctor check was added. A site scan must not probe a remote kernel.

Source: NVD CVE API on `nvd.nist.gov`.

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| Linux kernel (CVE-2026-143665) |  | unknown | 2026-12-23T14:01:00.254Z | Received |

## NVD records that name another product

These identifiers are in the window and have NVD records. None is a new CISA catalog entry. CVE-2017-5638 is already in the Known Exploited Vulnerabilities catalog, added 2021-11-03, for Apache Struts. It is not a new catalog entry. Matched is no. Vigil cannot see these products from a page or a certificate. No doctor check was added.

Seven of these identifiers are in the NVD recent feed. The others are on the NVD CVE API and are not in that recent feed.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz), timestamp `2026-12-23T08:00:01.6960702`, and the NVD CVE API on `nvd.nist.gov`.

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| Yordam Medya Arşiv Yönetim Otomasyonu (CVE-2026-132852) | before V.2.1.3 | no | 2026-12-23T14:01:00.254Z | Received |
| Yordam Medya Arşiv Yönetim Otomasyonu (CVE-2026-133008) | before V.2.1.3 | no | 2026-12-23T14:01:00.254Z | Received |
| Yordam Medya Arşiv Yönetim Otomasyonu (CVE-2026-133614) | before V.2.1.3 | no | 2026-12-23T14:01:00.254Z | Received |
| Yordam Kütüphane Otomasyonu (CVE-2026-137819) | from 22.1 before 22.5 | no | 2026-12-23T14:01:00.254Z | Deferred |
| Yordam Kütüphane Otomasyonu (CVE-2026-137824) | from 22.1 before 22.5 | no | 2026-12-23T14:01:00.254Z | Deferred |
| Lucee (CVE-2026-157914) | before 5.4.4.22 and 6.0 before 6.0.1.1 | no | 2026-12-23T14:01:00.254Z | Awaiting Analysis |
| Kodbox (CVE-2026-158243) | before 1.71.04 | no | 2026-12-23T14:01:00.254Z | Received |
| Apache Struts (CVE-2017-5638) | 2.3.x before 2.3.32 and 2.5.x before 2.5.10.1 | no | 2026-12-23T14:01:00.254Z | Analyzed |
| GeoServer (CVE-2026-120704) | before 2.27.7, 2.28.6, and 3.0.2 | no | 2026-12-23T14:01:00.254Z | Awaiting Analysis |
| pgweb (CVE-2026-138429) | up to 0.17.0 | no | 2026-12-23T14:01:00.254Z | Deferred |
| Kodbox (CVE-2026-138431) | up to 1.68.10 | no | 2026-12-23T14:01:00.254Z | Deferred |
| TOTOLINK N350RT (CVE-2026-158534) | 9.3.5u.6466_B20250825 | no | 2026-12-23T14:01:00.254Z | Deferred |
| TOTOLINK N350RT (CVE-2026-158535) | 9.3.5u.6466_B20250825 and 9.3.5u.6468_84ad6c0_B20250827 | no | 2026-12-23T14:11:00.432Z | Deferred |
| VikBooking Hotel Booking Engine (CVE-2026-158760) | before 1.8.25 | no | 2026-12-23T14:01:00.254Z | Deferred |
| Kargo CRM (CVE-2026-19235) | from 03.045 before 04.0268 | no | 2026-12-23T14:01:00.254Z | Deferred |
| setuptools (CVE-2026-59890) | before 83.0.0 | no | 2026-12-23T14:01:00.254Z | Analyzed |

CVE-2017-5638 and CVE-2026-59890 have a CPE. The other records in this table have no CPE. Lucee is not the PHP runtime. setuptools is not CPython. VikBooking is not WordPress core.

## 22 December unverified leads

The six unverified-lead identifiers from the 22 December leads note are now in the NVD recent feed. None has a CPE. None is a runtime `vigil doctor` already reads. CVE-2026-138780 and CVE-2026-138779 name Dell Secure Connect Gateway Virtual Edition prior to 5.38.00.14. The Linux token on CVE-2026-138780 is that product, not the Linux kernel. CVE-2026-143954 and CVE-2026-143953 name Posit Workbench. CVE-2026-152291 names Posit Workbench before 2026.12. CVE-2026-156903 names Qihoo 360 S5 Robot Vacuum up to 1.8.9.2976. No doctor check was added.

## Unverified leads

These 39 identifiers were in the window and have no NVD record. They are not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field. The `SZB-` row is not a CVE, GHSA, or OSV id.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| SZB-07F5519C41 |  | unknown | 2026-12-23T14:36:00.448Z | unverified-lead |
| CVE-2026-158766 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158536 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158813 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158817 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158815 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158820 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158818 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158821 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158819 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158816 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158823 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158826 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158824 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158827 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158825 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158829 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158822 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158832 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158830 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158831 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158833 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158838 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-141298 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158828 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158801 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158799 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158802 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158803 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158804 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158800 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158806 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158805 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158809 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158810 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158808 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158807 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-19180 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158811 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |
| CVE-2026-158812 |  | unknown | 2026-12-23T14:31:00.334Z | unverified-lead |

## Left unchanged

The CISA catalog, the Chrome index, OpenSSL, and the oss-security index are in `docs/threat-scan-2026-12-23.md`. None of the window identifiers is CVE-2026-138442 or CVE-2026-145459.

Vendor pages checked on this run did not move a floor. The details are in `docs/threat-scan-2026-12-23.md`.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This lead pass did not confirm a new breach of a service Vigil checks.
