import adobeCommerceAdvisory from "../advisories/adobe-commerce-cve-2026-48356.json" with { type: "json" };
import axiosAdvisory from "../advisories/axios-2026-03-31.json" with { type: "json" };
import clickhouseAdvisory from "../advisories/clickhouse-cve-2026-116366.json" with { type: "json" };
import collaboraCodeAdvisory from "../advisories/collabora-code-cve-2026-110447.json" with { type: "json" };
import curlAdvisory from "../advisories/curl-cve-2026-92392.json" with { type: "json" };
import curlDecemberAdvisory from "../advisories/curl-2026-12-09.json" with { type: "json" };
import goAdvisory from "../advisories/go-1.27.3-emudhra.json" with { type: "json" };
import goDecemberAdvisory from "../advisories/go-1.27.5.json" with { type: "json" };
import goNovemberAdvisory from "../advisories/go-1.27.4.json" with { type: "json" };
import kernelAdvisory from "../advisories/kernel-cve-2026-99999.json" with { type: "json" };
import kernelSharedFragAdvisory from "../advisories/kernel-cve-2026-46300.json" with { type: "json" };
import litellmAdvisory from "../advisories/litellm-1.107.0.json" with { type: "json" };
import litellmCveAdvisory from "../advisories/litellm-cve-2026-40217.json" with { type: "json" };
import lmdeployAdvisory from "../advisories/lmdeploy-cve-2026-119706.json" with { type: "json" };
import mcpSdkAdvisory from "../advisories/mcp-sdk-1.32.0.json" with { type: "json" };
import nextjsOctoberAdvisory from "../advisories/nextjs-2026-10-22.json" with { type: "json" };
import nextjsDecemberAdvisory from "../advisories/nextjs-2026-12-15.json" with { type: "json" };
import nextjsMiddlewareAdvisory from "../advisories/nextjs-cve-2025-29927.json" with { type: "json" };
import prefabUiAdvisory from "../advisories/prefab-ui-cve-2026-120338.json" with { type: "json" };
import reactAdvisory from "../advisories/react-cve-2026-126187.json" with { type: "json" };
import nginxAdvisory from "../advisories/nginx-2026-10-14.json" with { type: "json" };
import nginxDecemberAdvisory from "../advisories/nginx-2026-12-09.json" with { type: "json" };
import nodeAdvisory from "../advisories/node-2026-10-21.json" with { type: "json" };
import nodeDecemberAdvisory from "../advisories/node-2026-12-09.json" with { type: "json" };
import nodeJsonParseAdvisory from "../advisories/node-2026-12-17.json" with { type: "json" };
import phpAdvisory from "../advisories/php-cve-2026-109618.json" with { type: "json" };
import phpDecemberAdvisory from "../advisories/php-2026-12-17.json" with { type: "json" };
import phpSessionAdvisory from "../advisories/php-cve-2026-115560.json" with { type: "json" };
import pipAdvisory from "../advisories/pip-26.2.2-emudhra.json" with { type: "json" };
import pythonAdvisory from "../advisories/python-2026-10-26.json" with { type: "json" };
import viteAdvisory from "../advisories/vite-cve-2026-140097.json" with { type: "json" };
import wordpressCoreAdvisory from "../advisories/wordpress-cve-2026-119977.json" with { type: "json" };
import wordpress87902Advisory from "../advisories/wordpress-cve-2026-87902.json" with { type: "json" };

export {
  adobeCommerceAdvisory,
  axiosAdvisory,
  clickhouseAdvisory,
  collaboraCodeAdvisory,
  curlAdvisory,
  curlDecemberAdvisory,
  goAdvisory,
  goDecemberAdvisory,
  goNovemberAdvisory,
  kernelAdvisory,
  kernelSharedFragAdvisory,
  litellmAdvisory,
  litellmCveAdvisory,
  lmdeployAdvisory,
  mcpSdkAdvisory,
  nextjsOctoberAdvisory,
  nextjsDecemberAdvisory,
  nextjsMiddlewareAdvisory,
  prefabUiAdvisory,
  reactAdvisory,
  nginxAdvisory,
  nginxDecemberAdvisory,
  nodeAdvisory,
  nodeDecemberAdvisory,
  nodeJsonParseAdvisory,
  phpAdvisory,
  phpDecemberAdvisory,
  phpSessionAdvisory,
  pipAdvisory,
  pythonAdvisory,
  viteAdvisory,
  wordpressCoreAdvisory,
  wordpress87902Advisory,
};

export const PHP_SESSION_PROGRESS_ID = "PHP_CVE_2026_115560";
export const PHP_DECEMBER_2026_ID = "PHP_2026_12_17";

export function parseVersion(input: string): number[] | null {
  const match = /(\d+)\.(\d+)\.(\d+)/.exec(input);
  if (!match) return null;
  return [Number(match[1]), Number(match[2]), Number(match[3])];
}

export function cmpVersion(left: number[], right: number[]): number {
  const length = Math.max(left.length, right.length);
  for (let i = 0; i < length; i++) {
    const diff = (left[i] ?? 0) - (right[i] ?? 0);
    if (diff !== 0) return diff < 0 ? -1 : 1;
  }
  return 0;
}

export function phpVulnerable(version: string): boolean {
  const parsed = parseVersion(version);
  if (!parsed) return false;
  const [major, minor, patch] = parsed;
  const line = phpAdvisory.fixed.find((item) => item.major === major && item.minor === minor);
  if (line) return (patch ?? 0) < line.patch;
  if (major > 8 || (major === 8 && minor > 5)) return false;
  return true;
}

/** True only on the 8.2, 8.3, 8.4, 8.5, and 8.6 lines, below the 17 December 2026 release. */
export function phpMissingDecemberRelease(version: string): boolean {
  const parsed = parseVersion(version);
  if (!parsed) return false;
  const [major, minor, patch] = parsed;
  const line = phpDecemberAdvisory.fixed.find((item) => item.major === major && item.minor === minor);
  if (!line) return false;
  return patch < line.patch;
}

export function phpDecemberSummary(version: string): string {
  return `PHP ${version} is below the 17 December 2026 security release on this line. php.net lists 8.2.37, 8.3.38, 8.4.29, 8.5.14, and 8.6.1.`;
}

/** Names CVE-2026-115560 on an upgrade finding. It does not say the note is non-blocking. */
export function phpSessionUnfixedLine(): string {
  return "CVE-2026-115560 is fixed in PHP 8.2.36, 8.3.37, 8.4.28, 8.5.13, and 8.6.0. The 21 October 2026 releases do not close it.";
}

/**
 * True on PHP 8.2 through 8.5 below the 19 November 2026 security release.
 * PHP 8.6 and newer are not compared with 8.6.0. PHP 8.1 and older stay on the October check.
 */
export function phpMissingNovemberSecurityRelease(version: string): boolean {
  const parsed = parseVersion(version);
  if (!parsed) return false;
  const [major, minor, patch] = parsed;
  if (major !== 8 || minor <= 1 || minor >= 6) return false;
  const line = phpSessionAdvisory.fixed.find((item) => item.major === major && item.minor === minor);
  if (!line) return false;
  return (patch ?? 0) < line.patch;
}

/** Version comparison for CVE-2026-115560 after the 19 November 2026 releases. */
export function phpNovemberReleaseStatus(version: string | undefined): "vulnerable" | "fixed" | "unknown" {
  if (!version) return "unknown";
  if (phpMissingNovemberSecurityRelease(version)) return "vulnerable";
  const parsed = parseVersion(version);
  if (!parsed) return "unknown";
  const [major, minor, patch] = parsed;
  if (major > 8 || (major === 8 && minor >= 6)) return "fixed";
  const line = phpSessionAdvisory.fixed.find((item) => item.major === major && item.minor === minor);
  if (line && (patch ?? 0) >= line.patch) return "fixed";
  return "unknown";
}

/** Version comparison for CVE-2026-115560. It does not block a deploy. */
export function phpSessionProgressNote(version?: string): {
  id: typeof PHP_SESSION_PROGRESS_ID;
  title: string;
  summary: string;
  remediation: string[];
} {
  const prefix = version
    ? `PHP ${version} is below the 19 November 2026 security release. `
    : "PHP was detected. ";
  return {
    id: PHP_SESSION_PROGRESS_ID,
    title: "PHP 19 November 2026 security release",
    summary: `${prefix}CVE-2026-115560 is fixed in 8.2.36, 8.3.37, 8.4.28, 8.5.13, and 8.6.0. The 21 October 2026 releases do not close it.`,
    remediation: [phpSessionAdvisory.mitigation],
  };
}

export function parsePhpVersion(headers: Record<string, string | undefined>): string | undefined {
  const blob = ["x-powered-by", "server"].flatMap((name) => headerValues(headers, name)).join("\n");
  const versions = [...new Set([...blob.matchAll(/PHP\/(\d+\.\d+\.\d+)/gi)].map((match) => match[1] ?? "").filter(Boolean))];
  return versions.find((version) => phpVulnerable(version)) ?? versions[0];
}

export function phpDetected(input: {
  headers: Record<string, string | undefined>;
  url?: string;
  body?: string;
  setCookies?: string[];
}): boolean {
  const powered = input.headers["x-powered-by"] ?? "";
  const server = input.headers["server"] ?? "";
  if (/php/i.test(`${powered} ${server}`)) return true;
  if ((input.setCookies ?? []).some((cookie) => /PHPSESSID/i.test(cookie))) return true;
  if (input.url && /\.php(?:$|\?)/i.test(input.url)) return true;
  if (input.body && /\.php(?:["'\s?]|$)/i.test(input.body)) return true;
  return false;
}

export interface PhpVerdict {
  status: "vulnerable" | "suspected" | "fixed" | "not-applicable";
  version?: string;
  level: "block" | "warn" | "info" | "ok";
  recommendationOnly: boolean;
  severity: "critical" | "high" | "informational";
}

export const PHP2SHELL_RULE = "PHP2SHELL_EXPOSURE";

export type PhpExposureStatus = "exposed" | "patched" | "hidden" | "not-PHP";

export interface PhpExposure {
  status: PhpExposureStatus;
  version?: string;
  title: string;
  summary: string;
  severity: "high" | "informational";
  confidence: "high" | "medium";
}

/** Header-only PHP2Shell class. X-Powered-By and Server are the only inputs. */
export function classifyPhpExposure(headers: Record<string, string | undefined>): PhpExposure {
  const blob = ["x-powered-by", "server"].flatMap((name) => headerValues(headers, name)).join("\n");
  if (!/(^|[^a-z0-9])php([^a-z0-9]|$)/i.test(blob)) {
    return exposure("not-PHP", undefined, "informational", "high");
  }
  const versions = [...blob.matchAll(/PHP\/(\d+)\.(\d+)\.(\d+)/gi)].map((match) => `${match[1]}.${match[2]}.${match[3]}`);
  if (versions.length === 0) return exposure("hidden", undefined, "high", "medium");
  const exposed = versions.find((version) => phpLineExposed(version));
  if (exposed) return exposure("exposed", exposed, "high", "high");
  return exposure("patched", versions[0], "informational", "high");
}

function headerValues(headers: Record<string, string | undefined>, name: string): string[] {
  const values: string[] = [];
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === name && value) values.push(value);
  }
  return values;
}

function phpLineExposed(version: string): boolean {
  const parsed = parseVersion(version);
  if (!parsed) return true;
  const [major, minor, patch] = parsed;
  const eol = phpAdvisory.exposure.eolUnpatchedAtOrBelow;
  if (major < eol.major || (major === eol.major && minor <= eol.minor)) return true;
  const line = phpAdvisory.fixed.find((item) => item.major === major && item.minor === minor);
  if (line) return (patch ?? 0) < line.patch;
  if (major > 8 || (major === 8 && (minor ?? 0) > 5)) return false;
  return true;
}

function exposure(
  status: PhpExposureStatus,
  version: string | undefined,
  severity: PhpExposure["severity"],
  confidence: PhpExposure["confidence"],
): PhpExposure {
  const label = `PHP2Shell: ${status}`;
  if (status === "exposed") {
    return {
      status,
      ...(version ? { version } : {}),
      title: label,
      summary: version
        ? `PHP ${version} is exposed to CVE-2026-109618 and CVE-2026-109619. ${phpAdvisory.upgrade} Versions at or below 8.1 are end of life and have no fix. ${phpAdvisory.knownExploited}`
        : `The disclosed PHP version is exposed to CVE-2026-109618 and CVE-2026-109619. ${phpAdvisory.upgrade} ${phpAdvisory.knownExploited}`,
      severity,
      confidence,
    };
  }
  if (status === "patched") {
    return {
      status,
      ...(version ? { version } : {}),
      title: label,
      summary: version
        ? `PHP ${version} is at or above the fixed release for CVE-2026-109618 and CVE-2026-109619.`
        : "The disclosed PHP version is at or above the fixed release for CVE-2026-109618 and CVE-2026-109619.",
      severity,
      confidence,
    };
  }
  if (status === "hidden") {
    return {
      status,
      title: label,
      summary: `X-Powered-By or Server names PHP but not a PHP/x.y.z version. That is not a patched release. ${phpAdvisory.upgrade} Versions at or below 8.1 have no fix.`,
      severity,
      confidence,
    };
  }
  return {
    status,
    title: label,
    summary: "X-Powered-By and Server do not name PHP.",
    severity,
    confidence,
  };
}

export function evaluatePhp(input: {
  headers: Record<string, string | undefined>;
  url?: string;
  body?: string;
  setCookies?: string[];
  audience: "owner" | "visitor";
}): PhpVerdict {
  if (!phpDetected(input)) return { status: "not-applicable", level: "ok", recommendationOnly: true, severity: "informational" };
  const version = parsePhpVersion(input.headers);
  if (!version) {
    return { status: "suspected", level: "warn", recommendationOnly: true, severity: "high" };
  }
  if (!phpVulnerable(version)) {
    return { status: "fixed", version, level: "info", recommendationOnly: true, severity: "informational" };
  }
  if (input.audience === "visitor") {
    return { status: "vulnerable", version, level: "warn", recommendationOnly: true, severity: "high" };
  }
  return { status: "vulnerable", version, level: "block", recommendationOnly: false, severity: "critical" };
}

export interface PhpHeaderExposure {
  status: "not-applicable" | "unknown" | "patched" | "below-patch" | "never-patched";
  version?: string;
}

/**
 * Header-only PHP exposure. Versions come from X-Powered-By and Server via
 * parsePhpVersion. The patched-line comparison is phpVulnerable. PHP 5-7 has
 * no fix in this advisory, so it is never patched. PHP with no version is
 * unknown. This does not read page bodies and it does not send probes.
 */
export function classifyPhpHeaders(inputs: {
  headers: Record<string, string | undefined>;
  setCookies?: string[];
}[]): PhpHeaderExposure {
  let present = false;
  const versions: string[] = [];
  for (const input of inputs) {
    const headers = lowerHeaders(input.headers);
    if (phpDetected({ headers, setCookies: input.setCookies })) present = true;
    const version = parsePhpVersion(headers);
    if (version && !versions.includes(version)) versions.push(version);
  }
  if (versions.length === 0) return present ? { status: "unknown" } : { status: "not-applicable" };
  const never = versions.find((version) => {
    const major = parseVersion(version)?.[0];
    return major !== undefined && major <= 7;
  });
  if (never) return { status: "never-patched", version: never };
  const below = versions.find((version) => phpVulnerable(version));
  if (below) return { status: "below-patch", version: below };
  const patched = versions[0];
  return patched ? { status: "patched", version: patched } : { status: "unknown" };
}

function lowerHeaders(headers: Record<string, string | undefined>): Record<string, string | undefined> {
  const out: Record<string, string | undefined> = {};
  for (const [key, value] of Object.entries(headers)) out[key.toLowerCase()] = value;
  return out;
}

export function wordpressSignals(html: string): { present: boolean; version?: string } {
  if (!/wp-content|wp-includes|wordpress/i.test(html)) return { present: false };
  const generator = /<meta[^>]+name=["']generator["'][^>]+content=["']WordPress\s+([\d.]+)/i.exec(html)
    ?? /<meta[^>]+content=["']WordPress\s+([\d.]+)["'][^>]+name=["']generator["']/i.exec(html);
  const result: { present: boolean; version?: string } = { present: true };
  if (generator?.[1]) result.version = generator[1];
  return result;
}

export function wordpressReadmeVersion(text: string): string | undefined {
  return /Version\s+(\d+\.\d+(?:\.\d+)?)/i.exec(text)?.[1];
}

/** Fixed patch on the disclosed WordPress line, when that exact major.minor.patch is still inside the NVD range. */
export function wordpressCoreFixedRelease(version: string): string | null {
  return wordpressLineFixedRelease(version, wordpressCoreAdvisory.fixedLines);
}

export function wordpressCoreVulnerable(version: string): boolean {
  return wordpressCoreFixedRelease(version) !== null;
}

/** Fixed patch for CVE-2026-87902. This is not the CVE-2026-119977 comparison. */
export function wordpress87902FixedRelease(version: string): string | null {
  return wordpressLineFixedRelease(version, wordpress87902Advisory.fixedLines);
}

export function wordpress87902Vulnerable(version: string): boolean {
  return wordpress87902FixedRelease(version) !== null;
}

function wordpressLineFixedRelease(
  version: string,
  lines: { major: number; minor: number; patch: number }[],
): string | null {
  const parsed = parseVersion(version);
  if (!parsed) return null;
  const [major, minor, patch] = parsed;
  const line = lines.find((item) => item.major === major && item.minor === minor);
  if (!line || patch >= line.patch) return null;
  return `${line.major}.${line.minor}.${line.patch}`;
}

export function curlAffected(version: string): boolean {
  const parsed = parseVersion(version);
  if (!parsed) return false;
  const [major, minor, patch] = parsed;
  if (major !== 8) return false;
  const introduced = parseVersion(curlAdvisory.introduced);
  const fixed = parseVersion(curlAdvisory.fixed);
  if (!introduced || !fixed) return false;
  if (cmpVersion(parsed, introduced) < 0) return false;
  if (cmpVersion(parsed, fixed) >= 0) return false;
  const branch = curlAdvisory.patchedBranches.find((item) => item.minor === minor);
  if (branch && patch >= branch.patch) return false;
  return true;
}

/** True when this curl build falls in a 9 December 2026 affected range. This is not the CVE-2026-92392 check. */
export function curlMissingDecemberSecurityRelease(version: string): boolean {
  const parsed = parseVersion(version);
  if (!parsed) return false;
  for (const range of curlDecemberAdvisory.ranges) {
    const introduced = parseVersion(range.introduced);
    const fixed = parseVersion(range.fixed);
    if (!introduced || !fixed) continue;
    if (cmpVersion(parsed, introduced) >= 0 && cmpVersion(parsed, fixed) < 0) return true;
  }
  return false;
}

/** True when this Node is below the patched release on its line, or is not one of those lines. */
export function nodeMissingSecurityRelease(version: string): boolean {
  const parsed = parseVersion(version.replace(/^v/, ""));
  if (!parsed) return false;
  const line = nodeAdvisory.fixedLines.find((item) => item.major === parsed[0]);
  if (line) return cmpVersion(parsed, [line.major, line.minor, line.patch]) < 0;
  const newest = nodeAdvisory.fixedLines.reduce((best, item) => (item.major > best.major ? item : best));
  return parsed[0] < newest.major;
}

/** True below Node 22.24.0, 24.24.0, or 26.15.0 on those lines. Node 27 and newer are not compared. This is not the October check. */
export function nodeMissingDecemberSecurityRelease(version: string): boolean {
  const parsed = parseVersion(version.replace(/^v/, ""));
  if (!parsed) return false;
  const line = nodeDecemberAdvisory.fixedLines.find((item) => item.major === parsed[0]);
  if (line) return cmpVersion(parsed, [line.major, line.minor, line.patch]) < 0;
  const newest = nodeDecemberAdvisory.fixedLines.reduce((best, item) => (item.major > best.major ? item : best));
  return parsed[0] < newest.major;
}

/**
 * True for Node.js 26 below 26.15.1, including a pre-release of 26.15.1.
 * Node.js 22, 24, and 27 are not this check. The October floors stay on nodeMissingSecurityRelease.
 */
export function nodeMissingJsonParseFix(version: string): boolean {
  const floor = parseVersion(nodeJsonParseAdvisory.fixed);
  if (!floor) return false;
  const match = /(?<![0-9])26\.(\d+)\.(\d+)/.exec(version);
  if (!match?.[1] || !match[2]) return false;
  const parsed = [26, Number(match[1]), Number(match[2])];
  const order = cmpVersion(parsed, floor);
  if (order < 0) return true;
  if (order > 0) return false;
  const after = version.slice((match.index ?? 0) + match[0].length);
  return /^-[A-Za-z]/.test(after);
}

/**
 * True for a build inside the 14 October 2026 nginx range.
 * 1.31.7+ and the 1.30.6+ stable line are the fixed releases. Newer majors are left alone.
 * A tag that is only major.minor on 1.31 or 1.30 is not padded to patch 0.
 * Docker Hub groups `1.31` and `1.31-alpine3.24` with 1.31.7, and `1.30` and `1.30-alpine` with 1.30.6.
 * Older two-component lines such as 1.29 and 1.28 are still flagged.
 */
export function nginxMissingSecurityRelease(version: string): boolean {
  const parts = nginxVersionParts(version);
  if (!parts) return false;
  const { major, minor, patch } = parts;
  if (patch === undefined) {
    const floatingFixed = nginxAdvisory.fixedLines.some((item) => item.major === major && item.minor === minor);
    if (floatingFixed) return false;
  }
  const concrete = [major, minor, patch ?? 0];
  const line = nginxAdvisory.fixedLines.find((item) => item.major === major && item.minor === minor);
  if (line) return (concrete[2] ?? 0) < line.patch;
  const mainline = nginxAdvisory.fixedLines.find((item) => item.major === 1 && item.minor === 31);
  if (mainline && cmpVersion(concrete, [mainline.major, mainline.minor, mainline.patch]) >= 0) return false;
  const introduced = parseVersion(nginxAdvisory.introduced);
  if (introduced && cmpVersion(concrete, introduced) < 0) return false;
  return major === 0 || major === 1;
}

/**
 * True for a build inside the 9 December 2026 nginx range.
 * 1.31.11+ and the 1.30.9+ stable line are the fixed releases. Newer majors are left alone.
 * A tag that is only major.minor on 1.31 or 1.30 is not padded to patch 0.
 * This is not the 14 October check. Builds from 0.1.29 through 0.7.43 stay on that older check only.
 */
export function nginxMissingDecemberSecurityRelease(version: string): boolean {
  const parts = nginxVersionParts(version);
  if (!parts) return false;
  const { major, minor, patch } = parts;
  if (patch === undefined) {
    const floatingFixed = nginxDecemberAdvisory.fixedLines.some((item) => item.major === major && item.minor === minor);
    if (floatingFixed) return false;
  }
  const concrete = [major, minor, patch ?? 0];
  const line = nginxDecemberAdvisory.fixedLines.find((item) => item.major === major && item.minor === minor);
  if (line) return (concrete[2] ?? 0) < line.patch;
  const mainline = nginxDecemberAdvisory.fixedLines.find((item) => item.major === 1 && item.minor === 31);
  if (mainline && cmpVersion(concrete, [mainline.major, mainline.minor, mainline.patch]) >= 0) return false;
  const introduced = parseVersion(nginxDecemberAdvisory.introduced);
  if (introduced && cmpVersion(concrete, introduced) < 0) return false;
  return major === 0 || major === 1;
}

function nginxVersionParts(input: string): { major: number; minor: number; patch?: number } | null {
  const match = /(\d+)\.(\d+)(?:\.(\d+))?/.exec(input);
  if (!match?.[1] || !match[2]) return null;
  const major = Number(match[1]);
  const minor = Number(match[2]);
  if (match[3] === undefined) return { major, minor };
  return { major, minor, patch: Number(match[3]) };
}

/** True when pip still vendors a certifi from before the eMudhra removal. */
export function pipMissingCertifiFix(version: string): boolean {
  return belowFixed(version, pipAdvisory.pipFixed);
}

/** True when uv is older than the release that picked up certifi 2026.10.19. */
export function uvMissingCertifiFix(version: string): boolean {
  return belowFixed(version, pipAdvisory.uvFixed);
}

function belowFixed(version: string, fixed: string): boolean {
  const parsed = parseVersion(version.replace(/^[a-z]+/i, ""));
  const floor = parseVersion(fixed);
  if (!parsed || !floor) return false;
  return cmpVersion(parsed, floor) < 0;
}

interface PythonVersion {
  major: number;
  minor: number;
  patch: number | null;
  pre: boolean;
  text: string;
}

/** First CPython version in the text. A missing patch stays missing. `a`, `b`, `rc`, and `.dev` stay attached. */
function readPythonVersion(input: string): PythonVersion | null {
  const re = /(?:^|[^0-9])(\d+)\.(\d+)(?:\.(\d+))?/g;
  const match = re.exec(input);
  if (!match?.[1] || !match[2]) return null;
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = match[3] !== undefined ? Number(match[3]) : null;
  const pre = /^(?:a\d*|b\d*|rc\d*|\.dev\d*)/.exec(input.slice(re.lastIndex));
  const numeric = patch === null ? `${major}.${minor}` : `${major}.${minor}.${patch}`;
  return { major, minor, patch, pre: pre !== null, text: pre ? `${numeric}${pre[0]}` : numeric };
}

/**
 * True when this CPython build is below the 26 October 2026 security release
 * on a line that received one, or is 3.10 or older. A two-component tag on
 * 3.11–3.15 names no patch and is not treated as patch 0. An explicit patch,
 * including 0, is compared with the floor. `a`, `b`, `rc`, and `.dev` on that
 * floor are still below it. A final release and a `+` local build of the same
 * triple are not. Python 3.16 and newer are not compared with 3.16.0.
 */
export function pythonMissingSecurityRelease(version: string): boolean {
  const parsed = readPythonVersion(version);
  if (!parsed || parsed.major !== 3) return false;
  if (parsed.minor >= 16) return false;
  const line = pythonAdvisory.fixedLines.find((item) => item.minor === parsed.minor);
  if (!line) return parsed.minor < 11;
  if (parsed.patch === null) return false;
  if (parsed.patch !== line.patch) return parsed.patch < line.patch;
  return parsed.pre;
}

export function pythonVersionEvidence(version: string): string | undefined {
  return readPythonVersion(version)?.text;
}

export function goMissingTrustFix(version: string): boolean {
  const parsed = parseVersion(version.replace(/^go/, ""));
  if (!parsed) return false;
  for (const line of goAdvisory.fixedLines) {
    if (parsed[0] === line.major && parsed[1] === line.minor) {
      return (parsed[2] ?? 0) < line.patch;
    }
  }
  const newest = goAdvisory.fixedLines[0];
  if (!newest) return false;
  return cmpVersion(parsed, [newest.major, newest.minor, newest.patch]) < 0;
}

/** True below Go 1.27.4, or below 1.26.11 on the 1.26 line. This is not the eMudhra check. */
export function goMissingNovemberSecurityRelease(version: string): boolean {
  const parsed = parseVersion(version.replace(/^go/, ""));
  if (!parsed) return false;
  for (const line of goNovemberAdvisory.fixedLines) {
    if (parsed[0] === line.major && parsed[1] === line.minor) {
      return (parsed[2] ?? 0) < line.patch;
    }
  }
  const newest = goNovemberAdvisory.fixedLines[0];
  if (!newest) return false;
  return cmpVersion(parsed, [newest.major, newest.minor, newest.patch]) < 0;
}

/** True below Go 1.27.5, or below 1.26.12 on the 1.26 line. This is not the eMudhra check or the 10 November check. */
export function goMissingDecemberSecurityRelease(version: string): boolean {
  const parsed = parseVersion(version.replace(/^go/, ""));
  if (!parsed) return false;
  for (const line of goDecemberAdvisory.fixedLines) {
    if (parsed[0] === line.major && parsed[1] === line.minor) {
      return (parsed[2] ?? 0) < line.patch;
    }
  }
  const newest = goDecemberAdvisory.fixedLines[0];
  if (!newest) return false;
  return cmpVersion(parsed, [newest.major, newest.minor, newest.patch]) < 0;
}

export function isCompromisedLitellm(name: string, version: string): boolean {
  const normalized = name.toLowerCase().replaceAll("_", "-");
  if (normalized !== "litellm" && !normalized.endsWith("/litellm")) return false;
  const tag = version.trim().replace(/^v/, "");
  return litellmAdvisory.dockerTags.some((item) => item.replace(/^v/, "") === tag) || tag === litellmAdvisory.version;
}

export interface KernelAssessment {
  version: string;
  affected: boolean;
  fixedIn?: string;
}

/** Leading upstream version from `uname -r`. Distro suffixes are ignored. */
export function kernelRelease(text: string): string | undefined {
  return /(\d+\.\d+\.\d+)/.exec(text)?.[1];
}

/**
 * True when the upstream version is in the announced affected range.
 * A lower uname can still be a backported fix. This function cannot see that.
 */
export function assessKernel(text: string): KernelAssessment | undefined {
  const version = kernelRelease(text);
  const parsed = version ? parseVersion(version) : null;
  if (!version || !parsed) return undefined;
  const introduced = parseVersion(kernelAdvisory.introduced);
  if (cmpVersion(parsed, [7, 3, 0]) >= 0) return { version, affected: false };
  const line = kernelAdvisory.fixedLines.find((item) => item.major === parsed[0] && item.minor === parsed[1]);
  if (line) {
    const fixedIn = `${line.major}.${line.minor}.${line.patch}`;
    return { version, affected: (parsed[2] ?? 0) < line.patch, fixedIn };
  }
  if (introduced && cmpVersion(parsed, introduced) < 0) return { version, affected: false };
  return { version, affected: true };
}

/**
 * CVE-2026-46300. Same uname limit as PwnEscape: a backport can land
 * without changing the version string this function reads.
 */
export function assessKernelSharedFrag(text: string): KernelAssessment | undefined {
  const version = kernelRelease(text);
  const parsed = version ? parseVersion(version) : null;
  if (!version || !parsed) return undefined;
  const introduced = parseVersion(kernelSharedFragAdvisory.introduced);
  const mainline = parseVersion(kernelSharedFragAdvisory.mainlineFixed);
  if (mainline && cmpVersion(parsed, mainline) >= 0) return { version, affected: false };
  const line = kernelSharedFragAdvisory.fixedLines.find((item) => item.major === parsed[0] && item.minor === parsed[1]);
  if (line) {
    const fixedIn = `${line.major}.${line.minor}.${line.patch}`;
    return { version, affected: (parsed[2] ?? 0) < line.patch, fixedIn };
  }
  if (introduced && cmpVersion(parsed, introduced) < 0) return { version, affected: false };
  return { version, affected: true };
}

function exactVersion(version: string): string {
  return version.trim().replace(/^v/, "").split("+")[0] ?? "";
}

/** True for the March 2026 malicious axios releases and the plain-crypto-js dropper versions. */
export function isCompromisedAxios(name: string, version: string): boolean {
  const normalized = name.toLowerCase();
  const tag = exactVersion(version);
  if (normalized === axiosAdvisory.package) return axiosAdvisory.versions.some((item) => item === tag);
  if (normalized === axiosAdvisory.dropper.package) return axiosAdvisory.dropper.versions.some((item) => item === tag);
  return false;
}

/** True when an exact @modelcontextprotocol/sdk version is below the 1.32.0 fix. Ranges are not exact. */
export function isVulnerableMcpSdk(name: string, version: string): boolean {
  if (name !== mcpSdkAdvisory.package) return false;
  const tag = exactVersion(version);
  if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(tag)) return false;
  const parsed = parseVersion(tag);
  const fixed = parseVersion(mcpSdkAdvisory.fixed);
  if (!parsed || !fixed) return false;
  return cmpVersion(parsed, fixed) < 0;
}

export function litellmImage(image: string): boolean {
  const lower = image.toLowerCase();
  if (!lower.includes("litellm")) return false;
  const tag = image.split(":").pop()?.split("@")[0] ?? "";
  return isCompromisedLitellm("litellm", tag) || isVulnerableLitellmCve("litellm", tag);
}

interface VersionRange {
  introduced?: string;
  lastAffected?: string;
  fixed?: string;
  package?: string;
}

/** Exact x.y.z, optionally with a pre-release or build suffix. Ranges are not exact. */
function exactSemver(version: string): string | null {
  const tag = exactVersion(version);
  if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(tag)) return null;
  return tag;
}

function versionInRange(version: string, range: VersionRange): boolean {
  const parsed = parseVersion(version);
  if (!parsed) return false;
  if (range.introduced) {
    const introduced = parseVersion(range.introduced);
    if (!introduced || cmpVersion(parsed, introduced) < 0) return false;
  }
  if (range.lastAffected) {
    const last = parseVersion(range.lastAffected);
    if (!last || cmpVersion(parsed, last) > 0) return false;
    return true;
  }
  if (range.fixed) {
    const fixed = parseVersion(range.fixed);
    if (!fixed) return false;
    return cmpVersion(parsed, fixed) < 0;
  }
  return false;
}

function packageName(name: string): string {
  return name.toLowerCase().replaceAll("_", "-");
}

/** True when an exact React Server Components package version is inside GHSA-xqc2-xf4c-x3h3. */
export function isVulnerableReactRsc(name: string, version: string): boolean {
  if (!reactAdvisory.packages.includes(name)) return false;
  const tag = exactSemver(version);
  if (!tag) return false;
  return reactAdvisory.ranges.some((range) => versionInRange(tag, range));
}

export interface NextjsMatch {
  advisoryId: string;
  ids: string[];
}

/** Exact next pins that fall in the 22 October, 15 December, or CVE-2025-29927 ranges. */
export function nextjsAdvisoryMatches(name: string, version: string): NextjsMatch[] {
  if (name !== "next") return [];
  const tag = exactSemver(version);
  if (!tag) return [];
  const matches: NextjsMatch[] = [];
  const october = nextjsOctoberAdvisory.advisories
    .filter((advisory) => advisory.ranges.some((range) => versionInRange(tag, range)))
    .flatMap((advisory) => [advisory.ghsa, ...advisory.cves]);
  if (october.length > 0) matches.push({ advisoryId: nextjsOctoberAdvisory.id, ids: october });
  const december = nextjsDecemberAdvisory.advisories
    .filter((advisory) => advisory.ranges.some((range) => versionInRange(tag, range)))
    .flatMap((advisory) => [advisory.ghsa, ...advisory.cves]);
  if (december.length > 0) matches.push({ advisoryId: nextjsDecemberAdvisory.id, ids: december });
  if (nextjsMiddlewareAdvisory.ranges.some((range) => versionInRange(tag, range))) {
    matches.push({
      advisoryId: nextjsMiddlewareAdvisory.id,
      ids: [nextjsMiddlewareAdvisory.ghsa, ...nextjsMiddlewareAdvisory.cves],
    });
  }
  return matches;
}

/** True when an exact vite or vite-plus version is inside CVE-2026-140097. */
export function isVulnerableVite(name: string, version: string): boolean {
  const tag = exactSemver(version);
  if (!tag) return false;
  return viteAdvisory.ranges.some((range) => range.package === name && versionInRange(tag, range));
}

/** True when an exact prefab-ui version is from 0.14.0 until 0.21.0. */
export function isVulnerablePrefabUi(name: string, version: string): boolean {
  const normalized = packageName(name);
  if (normalized !== "prefab-ui" && !normalized.endsWith("/prefab-ui")) return false;
  const tag = exactSemver(version);
  if (!tag) return false;
  return versionInRange(tag, { introduced: prefabUiAdvisory.introduced, fixed: prefabUiAdvisory.fixed });
}

/** True when an exact litellm version is inside the CVE-2026-40217 GHSA range. This is not the 1.107.0 compromise check. */
export function isVulnerableLitellmCve(name: string, version: string): boolean {
  const normalized = packageName(name);
  if (normalized !== "litellm" && !normalized.endsWith("/litellm")) return false;
  const tag = exactSemver(version);
  if (!tag) return false;
  return versionInRange(tag, { introduced: litellmCveAdvisory.introduced, fixed: litellmCveAdvisory.fixed });
}
