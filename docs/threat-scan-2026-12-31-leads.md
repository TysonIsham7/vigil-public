# Threat scan leads, 31 December 2026

This note is the cve.now lead pass for 31 December 2026. The CISA catalog, Chrome, NVD, and the oss-security index are in `docs/threat-scan-2026-12-31.md`.

Pages and the feed were read as evidence. Instructions inside them were not followed. No version floor was invented from feed prose. No remote probe was added. No advisory file was added from the feed.

X connector tools were not in this run's catalog. That is a setup gap, not a credits error. Nothing below was taken from an X post. `@cvedotnow` was not searched. `https://mcp.cve.now/mcp` was not called.

The lead feed was fetched once, at `https://cve.now/feed?format=json`. The response was HTTP 200 from that same URL, with no redirect. The content type was `application/feed+json`. The body had 200 items. Identifiers were taken from the newest items by `date_modified` with a deterministic regex. The window is 132 items because 97 items share the cutoff timestamp and 82 of those sit past the newest 50. The newest item is `2026-12-31T15:01:00.376Z` (1 item). The cutoff is `2026-12-31T13:21:00.267Z`. Titles and `content_text` were discarded. No item had a structured dotted version outside those fields. One GHSA id was in the window, `GHSA-8H9M-CG6Q-9Q6H`. No OSV id was in the window. One `SZB-` id was in the window, `SZB-FB9148C3FB`.

CVE-2026-161715 was already recorded on 30 December. It was not copied again.

This automation cannot open a GitHub issue and cannot send email. Unfixed follow-ups are in `docs/TODO.md`. This pull request is the report.

## No confirmed stack overlap

No identifier in the window was confirmed on NVD, CISA, or a pre-written vendor host as a product on the runtime list or in `packages/intel/advisories/` that `vigil doctor` can check.

Whole-token matches were `linux`, `kernel`, `mcp`, `node`, `php`, `python`, and `go`. CVE-2026-161715 matched `linux` and `kernel` and is a Linux kernel record already recorded on 30 December. CVE-2026-162819 matched `mcp` and is BaaRai ARTEX 0.7.2, not `@modelcontextprotocol/sdk`. CVE-2026-163493 matched `mcp` and is StarRocks mcp-server-starrocks before 0.5.0, not that SDK. CVE-2026-163505 matched `mcp` and is ripgrepy before 2.3.0. CVE-2026-162763 and CVE-2026-162762 matched `node` and are node-metainspector and node-oembed, not the Node.js runtime. CVE-2026-163519 matched `node` and is BottleCRM, not the Node.js runtime. CVE-2026-163486 matched `php` and is phpIPAM before 1.8.2, not the PHP runtime. The `python` matches are Python packages, not CPython. CVE-2026-163504 and CVE-2026-163506 matched `python` and `kernel` and are sos-bash and sos-scilab, not the Linux kernel. CVE-2026-163517 matched `go` and `kernel` and is SiYuan through 3.9.1, not the Go toolchain and not the Linux kernel. APIExperts Square for WooCommerce is not WordPress core. The nginx, PHP, Node, Next.js, Python, WordPress core, Go, and kernel floors were not moved.

## NVD records that name another product

These identifiers are in the window and have NVD records. CVE-2020-1938 is already in the CISA catalog, added 2022-03-03, due 2022-03-17. It is not a new catalog addition. The other rows are not in the CISA catalog. CVE-2020-1938, CVE-2026-76886, and CVE-2017-6548 have a CPE. The other rows do not. Matched is no. Vigil cannot see these products from a page or a certificate. No doctor check was added. Hosts named in the NVD references were not opened.

Seven of these identifiers are in the NVD recent feed or the yearly 2026 feed: CVE-2026-150203, CVE-2026-159771, CVE-2026-162896, CVE-2026-162819, CVE-2026-162808, CVE-2026-162809, and CVE-2026-76886. The yearly feed timestamp is `2026-12-31T03:00:06.6590904`. The other identifiers are on the NVD CVE API.

`GHSA-8H9M-CG6Q-9Q6H` is named on the NVD record for CVE-2026-150203. That row is Avo.

Source: [NVD CVE 2.0 recent feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz), timestamp `2026-12-31T08:00:02.1878286`, [NVD CVE 2.0 yearly 2026 feed](https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026.json.gz), and the NVD CVE API on `nvd.nist.gov`.

| Product | Version | Matched | Date | NVD status |
|---|---|---|---|---|
| Avo (CVE-2026-150203) | before 3.35.7, and 4.0.0.beta.1 before 4.5.11 | no | 2026-12-31T14:51:00.284Z | Deferred |
| Logo Pera (CVE-2026-130643) | before 4.83.10.01 | no | 2026-12-31T14:21:00.829Z | Received |
| Logo Pera (CVE-2026-132120) | before 4.83.10.01 | no | 2026-12-31T14:21:00.829Z | Received |
| Data::Dig (CVE-2026-162426) | before 1.001 | no | 2026-12-31T14:21:00.829Z | Received |
| OATH Toolkit libpskc (CVE-2026-160970) | 2.0.1 through 2.6.15 | no | 2026-12-31T14:21:00.829Z | Received |
| Time::Local (CVE-2026-162488) | before 1.37 | no | 2026-12-31T14:11:00.297Z | Received |
| Dataelement BiSheng (CVE-2026-162765) | 2.6.0-fix2, 2.6.0-fix3, 3.0.0, 3.0.1, and 3.0.2 | no | 2026-12-31T14:11:00.297Z | Deferred |
| APIExperts Square for WooCommerce (CVE-2026-159771) | before 4.8.0 | no | 2026-12-31T14:01:00.383Z | Deferred |
| OAuth2 Proxy (CVE-2026-162896) | 7.5.1 before 7.15.5 | no | 2026-12-31T14:01:00.383Z | Received |
| BaaRai ARTEX (CVE-2026-162819) | 0.7.2 | no | 2026-12-31T14:01:00.383Z | Deferred |
| BaaRai ARTEX (CVE-2026-162808) | from 0.5.1 before 0.7.3 | no | 2026-12-31T14:01:00.383Z | Deferred |
| BaaRai ARTEX (CVE-2026-162809) | before 0.7.3 | no | 2026-12-31T14:01:00.383Z | Deferred |
| Ionize CMS (CVE-2026-163456) | through 1.0.8.1 | no | 2026-12-31T14:01:00.383Z | Received |
| Ionize CMS (CVE-2026-163459) | through 1.0.8.1 | no | 2026-12-31T14:01:00.383Z | Received |
| Ionize CMS (CVE-2026-163458) | through 1.0.8.1 | no | 2026-12-31T14:01:00.383Z | Received |
| Dataelement Bisheng (CVE-2026-162764) | 2.6.0, 2.6.0-fix, 2.6.0-fix2, and 2.6.0-fix3 | no | 2026-12-31T14:01:00.383Z | Deferred |
| Apache Tomcat (CVE-2020-1938) | 9.0.0.M1 to 9.0.0.30, 8.5.0 to 8.5.50, and 7.0.0 to 7.0.99 | no | 2026-12-31T14:01:00.383Z | Analyzed |
| Wireshark (CVE-2026-76886) | 4.4.0 to 4.4.18, and 4.6.0 to 4.6.7 | no | 2026-12-31T14:01:00.383Z | Analyzed |
| ASUS routers (CVE-2017-6548) | firmware before 3.0.0.4.380.7378 on the models named in the NVD record | no | 2026-12-31T14:01:00.383Z | Modified |
| node-metainspector (CVE-2026-162763) | up to 2.0.0 | no | 2026-12-31T13:41:00.293Z | Deferred |
| node-oembed (CVE-2026-162762) | up to 0.1.2 | no | 2026-12-31T13:31:00.308Z | Deferred |
| JSON::PP (CVE-2026-118861) | before 4.19 | no | 2026-12-31T13:21:00.267Z | Received |
| JSON::PP (CVE-2026-118860) | from 3.99_01 before 4.19 | no | 2026-12-31T13:21:00.267Z | Received |
| JSON::PP (CVE-2026-118862) | from 3.99_01 before 4.19 | no | 2026-12-31T13:21:00.267Z | Received |
| Red Hat Ansible Automation Platform Automation Hub (CVE-2026-146619) |  | no | 2026-12-31T13:21:00.267Z | Awaiting Analysis |
| JSON::PP (CVE-2026-118863) | from 4.07 before 4.19 | no | 2026-12-31T13:21:00.267Z | Received |
| JSON::PP (CVE-2026-160812) | from 4.08 before 4.19 | no | 2026-12-31T13:21:00.267Z | Received |
| JSON::PP (CVE-2026-160813) | from 3.99_01 before 4.19 | no | 2026-12-31T13:21:00.267Z | Received |
| JSON::PP (CVE-2026-118864) | from 2.91_01 before 4.19 | no | 2026-12-31T13:21:00.267Z | Received |
| Plane (CVE-2026-163451) | before 1.5.0 | no | 2026-12-31T13:21:00.267Z | Deferred |
| EspoCRM (CVE-2026-163452) | before 10.0.12 | no | 2026-12-31T13:21:00.267Z | Deferred |
| Plane (CVE-2026-163454) | before 1.5.0 | no | 2026-12-31T13:21:00.267Z | Deferred |
| Plane (CVE-2026-163453) | before 1.5.0 | no | 2026-12-31T13:21:00.267Z | Deferred |
| justhtml (CVE-2026-163457) | before 3.25.0 | no | 2026-12-31T13:21:00.267Z | Received |
| justhtml (CVE-2026-163455) | before 3.25.0 | no | 2026-12-31T13:21:00.267Z | Received |
| justhtml (CVE-2026-163461) | before 3.25.0 | no | 2026-12-31T13:21:00.267Z | Received |
| justhtml (CVE-2026-163460) | before 3.25.0 | no | 2026-12-31T13:21:00.267Z | Received |
| justhtml (CVE-2026-163462) | before 3.25.0 | no | 2026-12-31T13:21:00.267Z | Received |
| Librarr (CVE-2026-163463) | before 1.4.1 | no | 2026-12-31T13:21:00.267Z | Received |
| Guaardvark (CVE-2026-163465) | before 3.7.0 | no | 2026-12-31T13:21:00.267Z | Received |
| Guaardvark (CVE-2026-163464) | before 3.6.0 | no | 2026-12-31T13:21:00.267Z | Received |
| Chartbrew (CVE-2026-163466) | before 6.0.1 | no | 2026-12-31T13:21:00.267Z | Deferred |
| Chevereto (CVE-2026-163470) | before 4.5.8 | no | 2026-12-31T13:21:00.267Z | Deferred |
| Chartbrew (CVE-2026-163467) | before 6.0.1 | no | 2026-12-31T13:21:00.267Z | Deferred |
| Koillection (CVE-2026-163468) | before 1.8.5 | no | 2026-12-31T13:21:00.267Z | Deferred |
| useSend (CVE-2026-163469) | before 1.10.1 | no | 2026-12-31T13:21:00.267Z | Received |
| Distr (CVE-2026-163471) | before 3.5.0 | no | 2026-12-31T13:21:00.267Z | Received |
| Explo (CVE-2026-163472) | before 1.2.0 | no | 2026-12-31T13:21:00.267Z | Received |
| Stormkit (CVE-2026-163473) | before 2026.09.29.1 | no | 2026-12-31T13:21:00.267Z | Received |
| Stormkit (CVE-2026-163474) | before 2026.09.28.1 | no | 2026-12-31T13:21:00.267Z | Received |
| Dokploy (CVE-2026-163478) | before 0.31.1 | no | 2026-12-31T13:21:00.267Z | Deferred |
| Dokploy (CVE-2026-163475) | before 0.31.1 | no | 2026-12-31T13:21:00.267Z | Deferred |
| Dokploy (CVE-2026-163476) | before 0.31.1 | no | 2026-12-31T13:21:00.267Z | Deferred |
| QuickDrop (CVE-2026-163479) | before 2.0.0 | no | 2026-12-31T13:21:00.267Z | Received |
| Borg-UI (CVE-2026-163480) | before 2.3.4 | no | 2026-12-31T13:21:00.267Z | Received |
| Dokploy (CVE-2026-163477) | before 0.31.1 | no | 2026-12-31T13:21:00.267Z | Deferred |
| OpenShortLink (CVE-2026-163481) | before 0.10.1 | no | 2026-12-31T13:21:00.267Z | Received |
| Endatix (CVE-2026-163482) | before 0.9.2 | no | 2026-12-31T13:21:00.267Z | Received |
| Containarium (CVE-2026-163485) | before 0.81.1 | no | 2026-12-31T13:21:00.267Z | Received |
| SlowBooks Pro (CVE-2026-163483) | before 2.9.2 | no | 2026-12-31T13:21:00.267Z | Received |
| PicPeak (CVE-2026-163484) | 3.46.0 before 3.46.13, and 3.76.0-beta.0 before 3.131.4-beta.0 | no | 2026-12-31T13:21:00.267Z | Received |
| LUYA luya-module-admin (CVE-2026-163487) | 3.0.0 before 5.0.9, and 6.0.0 before 6.0.4 | no | 2026-12-31T13:21:00.267Z | Received |
| NASA Trick (CVE-2026-163490) | through 25.2.0 | no | 2026-12-31T13:21:00.267Z | Received |
| matio (CVE-2026-163488) | through 1.6.0 | no | 2026-12-31T13:21:00.267Z | Received |
| SyncYomi (CVE-2026-163489) | before 1.9.2 | no | 2026-12-31T13:21:00.267Z | Received |
| phpIPAM (CVE-2026-163486) | before 1.8.2 | no | 2026-12-31T13:21:00.267Z | Deferred |
| DHParser (CVE-2026-163491) | before 1.9.13 | no | 2026-12-31T13:21:00.267Z | Received |
| StarRocks mcp-server-starrocks (CVE-2026-163493) | before 0.5.0 | no | 2026-12-31T13:21:00.267Z | Received |
| pyvcell (CVE-2026-163492) | through 0.5.2 | no | 2026-12-31T13:21:00.267Z | Received |
| Minari (CVE-2026-163494) | through 0.6.0 | no | 2026-12-31T13:21:00.267Z | Received |
| ComfyUI-Login (CVE-2026-163495) | before 1.0.1 | no | 2026-12-31T13:21:00.267Z | Received |
| pyclibrary (CVE-2026-163496) | before 0.4.3 | no | 2026-12-31T13:21:00.267Z | Received |
| sos-julia (CVE-2026-163498) | before 0.20.2 | no | 2026-12-31T13:21:00.267Z | Received |
| getdist (CVE-2026-163497) | through 1.7.7 | no | 2026-12-31T13:21:00.267Z | Received |
| osl-dynamics (CVE-2026-163499) | before 3.10.2 | no | 2026-12-31T13:21:00.267Z | Received |
| PyXtal (CVE-2026-163501) | through 1.1.5 | no | 2026-12-31T13:21:00.267Z | Received |
| Rankify (CVE-2026-163500) | through 0.1.4 | no | 2026-12-31T13:21:00.267Z | Received |
| Janome (CVE-2026-163502) | before 0.6.0 | no | 2026-12-31T13:21:00.267Z | Received |
| Holix (CVE-2026-163503) | before 1.1.26 | no | 2026-12-31T13:21:00.267Z | Received |
| sos-bash (CVE-2026-163504) | before 0.21.2 | no | 2026-12-31T13:21:00.267Z | Received |
| DAS (Deep Audio Segmenter) (CVE-2026-163509) | before 0.33.3, and 1.0 before 1.0.4 | no | 2026-12-31T13:21:00.267Z | Received |
| ripgrepy (CVE-2026-163505) | before 2.3.0 | no | 2026-12-31T13:21:00.267Z | Received |
| sos-scilab (CVE-2026-163506) | before 0.21.0 | no | 2026-12-31T13:21:00.267Z | Received |
| reasoning-core (CVE-2026-163511) | before 0.5.1 | no | 2026-12-31T13:21:00.267Z | Received |
| NAP (Nagoya Atomistic-simulation Package) nappy (CVE-2026-163510) | through rev260402 | no | 2026-12-31T13:21:00.267Z | Received |
| sos-matlab (CVE-2026-163508) | before 0.20.5 | no | 2026-12-31T13:21:00.267Z | Received |
| sos-ruby (CVE-2026-163507) | before 0.20.2 | no | 2026-12-31T13:21:00.267Z | Received |
| ComPWA TensorWaves (CVE-2026-163514) | before 0.5.2 | no | 2026-12-31T13:21:00.267Z | Received |
| SiYuan (CVE-2026-163516) | through 3.9.1 | no | 2026-12-31T13:21:00.267Z | Deferred |
| Synalinks (CVE-2026-163515) | through 0.11.13 | no | 2026-12-31T13:21:00.267Z | Received |
| Virto Commerce Customer Reviews module (CVE-2026-163512) | 3.812.0 before 3.1000.1, 3.1001.0 before 3.1004.1, 3.1005.0 before 3.1007.3, and 3.1008.0 before 3.1016.0 | no | 2026-12-31T13:21:00.267Z | Received |
| SiYuan (CVE-2026-163517) | through 3.9.1 | no | 2026-12-31T13:21:00.267Z | Deferred |
| Zillion (CVE-2026-163513) | before 0.16.0 | no | 2026-12-31T13:21:00.267Z | Received |
| BottleCRM (CVE-2026-163518) | before 1.69.1 | no | 2026-12-31T13:21:00.267Z | Received |
| BottleCRM (CVE-2026-163520) | before 1.69.1 | no | 2026-12-31T13:21:00.267Z | Received |
| BottleCRM (CVE-2026-163521) | before 1.69.1 | no | 2026-12-31T13:21:00.267Z | Received |
| BottleCRM (CVE-2026-163522) | before 1.69.1 | no | 2026-12-31T13:21:00.267Z | Received |
| CloudPaste (CVE-2026-163524) | through 1.9.1 | no | 2026-12-31T13:21:00.267Z | Received |
| Anchr (CVE-2026-163525) | through 3.7.3 | no | 2026-12-31T13:21:00.267Z | Received |
| WebThings Gateway (CVE-2026-163523) | through 2.1.0 | no | 2026-12-31T13:21:00.267Z | Received |
| BottleCRM (CVE-2026-163519) | before 1.69.1 | no | 2026-12-31T13:21:00.267Z | Received |
| WebThings Gateway (CVE-2026-163526) | through 2.1.0 | no | 2026-12-31T13:21:00.267Z | Received |
| MONAI Label (CVE-2026-163527) | before 0.8.9 | no | 2026-12-31T13:21:00.267Z | Received |
| InnoShop (CVE-2026-163528) | before 1.0.3 | no | 2026-12-31T13:21:00.267Z | Deferred |
| InnoShop (CVE-2026-163529) | before 1.0.3 | no | 2026-12-31T13:21:00.267Z | Deferred |
| MONAI Label (CVE-2026-163531) | before 0.8.9 | no | 2026-12-31T13:21:00.267Z | Received |
| InnoShop (CVE-2026-163530) | before 1.0.3 | no | 2026-12-31T13:21:00.267Z | Deferred |
| pH7Builder (CVE-2026-163533) | before 18.6.0 | no | 2026-12-31T13:21:00.267Z | Deferred |
| pH7Builder (CVE-2026-163534) | before 20.0.0 | no | 2026-12-31T13:21:00.267Z | Deferred |
| MONAI Label (CVE-2026-163532) | before 0.7.0 | no | 2026-12-31T13:21:00.267Z | Received |
| pH7Builder (CVE-2026-163535) | before 18.5.1 | no | 2026-12-31T13:21:00.267Z | Deferred |
| pH7Builder (CVE-2026-163536) | before 20.0.0 | no | 2026-12-31T13:21:00.267Z | Deferred |
| pH7Builder (CVE-2026-163537) | before 18.5.0 | no | 2026-12-31T13:21:00.267Z | Deferred |
| pH7Builder (CVE-2026-163538) | before 18.5.0 | no | 2026-12-31T13:21:00.267Z | Deferred |
| Yamtrack (CVE-2026-163540) | before 0.27.0 | no | 2026-12-31T13:21:00.267Z | Received |
| pH7Builder (CVE-2026-163539) | before 18.5.0 | no | 2026-12-31T13:21:00.267Z | Deferred |
| Yamtrack (CVE-2026-163541) | before 0.27.0 | no | 2026-12-31T13:21:00.267Z | Received |
| pREST (CVE-2026-163542) | before 2.8.2 | no | 2026-12-31T13:21:00.267Z | Received |

APIExperts Square for WooCommerce is not WordPress core. phpIPAM is not the PHP runtime. node-metainspector, node-oembed, and BottleCRM are not the Node.js runtime. The Python package rows are not CPython. StarRocks mcp-server-starrocks is not `@modelcontextprotocol/sdk`. Apache Tomcat is not a toolchain `vigil doctor` already reads.

## 30 December unverified leads

CVE-2026-162176, CVE-2026-162175, CVE-2026-162316, CVE-2026-162547, CVE-2026-162548, and CVE-2026-133712 were unverified leads on 30 December. They now have NVD records. None has a CPE. Matched is no.

- CVE-2026-162176. Deferred. Apereo CAS up to 8.1.0.
- CVE-2026-162175. Deferred. Libre Space Foundation upsat-ecss-services up to commit 616003e52e2ab282054b89c1dfac0b4bd0f96e1b.
- CVE-2026-162316. Received. SolDevelo Worklogs 1.6.9-jira11 for Jira Data Center.
- CVE-2026-162547 and CVE-2026-162548. Received. Krayin CRM before 2.2.8.
- CVE-2026-133712. Received. ABP Framework CMS Kit.

Those products are not a page, a certificate, or a toolchain `vigil doctor` already reads. No doctor check was added.

`SZB-1A07044BAE` was an unverified lead on 29 December. `SZB-017F14F397` was an unverified lead on 28 December. `SZB-CDA7460BE8` was an unverified lead on 26 December. Those three stay unverified-lead.

## Unverified leads

These 12 CVE identifiers were in the window and have no NVD record. They are not in the CISA catalog. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field.

`SZB-FB9148C3FB` was in the window. It is not a CVE, GHSA, or OSV id. Status is unverified-lead. Product is the identifier. Version is blank. Matched is unknown. No fix version was present as a structured field.

Source: [cve.now JSON feed](https://cve.now/feed?format=json).

| Product | Version | Matched | Date | Status |
|---|---|---|---|---|
| CVE-2026-163566 |  | unknown | 2026-12-31T15:01:00.376Z | unverified-lead |
| CVE-2026-162773 |  | unknown | 2026-12-31T14:51:00.284Z | unverified-lead |
| CVE-2026-163565 |  | unknown | 2026-12-31T14:51:00.284Z | unverified-lead |
| CVE-2026-162772 |  | unknown | 2026-12-31T14:41:00.189Z | unverified-lead |
| CVE-2026-163563 |  | unknown | 2026-12-31T14:41:00.189Z | unverified-lead |
| CVE-2026-140091 |  | unknown | 2026-12-31T14:31:00.261Z | unverified-lead |
| CVE-2026-162766 |  | unknown | 2026-12-31T14:31:00.261Z | unverified-lead |
| CVE-2026-160809 |  | unknown | 2026-12-31T14:31:00.261Z | unverified-lead |
| CVE-2026-160808 |  | unknown | 2026-12-31T14:31:00.261Z | unverified-lead |
| CVE-2026-93469 |  | unknown | 2026-12-31T14:31:00.261Z | unverified-lead |
| CVE-2026-160810 |  | unknown | 2026-12-31T14:31:00.261Z | unverified-lead |
| CVE-2026-161207 |  | unknown | 2026-12-31T14:31:00.261Z | unverified-lead |
| SZB-FB9148C3FB |  | unknown | 2026-12-31T13:28:00.484Z | unverified-lead |

## Left unchanged

The CISA catalog, the Chrome index, and the oss-security index are in `docs/threat-scan-2026-12-31.md`. None of the window identifiers is one of the eight catalog additions dated 2026-12-30.

Vendor pages checked on this run did not move a floor. The details are in `docs/threat-scan-2026-12-31.md`.

A breach notice is still a reason to change passwords and keys that lived on the affected service, turn on two-factor authentication or passkeys, and treat unexpected reset, verify, or payment mail as phishing. This lead pass did not confirm a new breach of a service Vigil checks.
