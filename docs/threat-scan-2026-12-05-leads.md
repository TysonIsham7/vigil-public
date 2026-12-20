# Threat scan leads, 5 December 2026

This note is the cve.now lead pass for 5 December 2026. The CISA catalog, the Chrome desktop dev post, and the oss-security index are in `docs/threat-scan-2026-12-05.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 50 items. The newest item is `2026-12-05T14:51:13.378Z`. The cutoff is `2026-12-05T14:21:13.365Z`. Forty-seven items share that cutoff. Thirty-four of them are in the window. Thirteen at that timestamp were not copied. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. No GHSA id was in the window. No OSV id was in the window.

No identifier in the window was already recorded in `docs/threat-scan-*.md`, `docs/TODO.md`, an open scan pull request, or `packages/intel/advisories/`.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host as a product on the runtime list or in `packages/intel/advisories/`.

Whole-token matches were one `kernel`, one `python`, one `node`, three `php`, and thirty-one `wordpress`. CVE-2026-145567 matched `kernel`. CVE-2026-145571 matched `python`. CVE-2026-145575 matched `node`. CVE-2026-135997, CVE-2026-135956, and CVE-2026-144181 matched `php` and `wordpress`. None of those identifiers is in the NVD recent feed. That is not a kernel, CPython, Node.js, PHP, or WordPress core confirmation. The other `wordpress` matches are not in the NVD recent feed. No plugin list was added. No doctor check was added from a token.

## NVD records that name another product

No identifier in the window is in the NVD recent feed. There is no product row for this window.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz), timestamp `2026-12-05T08:00:01.8697358`.

## Unverified leads

These identifiers were in the window and were not in the NVD recent feed. They are not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-145563 |  | unknown | 2026-12-05T14:51:13.378Z | unverified-lead |
| CVE-2026-145564 |  | unknown | 2026-12-05T14:51:13.378Z | unverified-lead |
| CVE-2026-145565 |  | unknown | 2026-12-05T14:51:13.378Z | unverified-lead |
| CVE-2026-145568 |  | unknown | 2026-12-05T14:51:13.378Z | unverified-lead |
| CVE-2026-145570 |  | unknown | 2026-12-05T14:51:13.378Z | unverified-lead |
| CVE-2026-145566 |  | unknown | 2026-12-05T14:51:13.378Z | unverified-lead |
| CVE-2026-145567 |  | unknown | 2026-12-05T14:51:13.378Z | unverified-lead |
| CVE-2026-145571 |  | unknown | 2026-12-05T14:51:13.378Z | unverified-lead |
| CVE-2026-145569 |  | unknown | 2026-12-05T14:51:13.378Z | unverified-lead |
| CVE-2026-145572 |  | unknown | 2026-12-05T14:51:13.378Z | unverified-lead |
| CVE-2026-145574 |  | unknown | 2026-12-05T14:51:13.378Z | unverified-lead |
| CVE-2026-145575 |  | unknown | 2026-12-05T14:51:13.378Z | unverified-lead |
| CVE-2026-145576 |  | unknown | 2026-12-05T14:51:13.378Z | unverified-lead |
| CVE-2026-145577 |  | unknown | 2026-12-05T14:51:13.378Z | unverified-lead |
| CVE-2026-145573 |  | unknown | 2026-12-05T14:51:13.378Z | unverified-lead |
| CVE-2026-144939 |  | unknown | 2026-12-05T14:41:13.400Z | unverified-lead |
| CVE-2026-134721 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-135940 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-135997 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-135996 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-136002 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-136015 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-135956 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-135990 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-136026 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-136028 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-136071 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-136046 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-136049 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-136052 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-136021 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-136047 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-138057 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-136107 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-136075 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-138127 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-138449 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-137919 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-138320 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-138459 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-138472 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-138469 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-138482 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-138488 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-138504 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-141002 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-138512 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-144181 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-141019 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |
| CVE-2026-141066 |  | unknown | 2026-12-05T14:21:13.365Z | unverified-lead |

## Left unchanged

The CISA catalog additions for 4 December, the Chrome desktop dev post, and the oss-security notes are in `docs/threat-scan-2026-12-05.md`. None of the window identifiers is one of those three catalog entries.

Twenty-eight of the 29 unverified CVE identifiers from the 4 December leads note are now in the NVD recent feed. None has a CPE. CVE-2026-135653 is Rejected, as a duplicate of CVE-2026-124995, and CVE-2026-124995 is absent from this feed. CVE-2026-125742 stays absent. The details are in `docs/threat-scan-2026-12-05.md`.

Vendor pages checked on this run did not move a floor. The details are in `docs/threat-scan-2026-12-05.md`.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This scan did not find a new breach of a service Vigil checks.
