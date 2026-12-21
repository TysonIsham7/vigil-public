import { describe, expect, it } from "vitest";
import {
  adobeCommerceAdvisory,
  assessKernel,
  assessKernelSharedFrag,
  classifyPhpExposure,
  clickhouseAdvisory,
  collaboraCodeAdvisory,
  curlAffected,
  curlMissingDecemberSecurityRelease,
  evaluatePhp,
  goMissingDecemberSecurityRelease,
  goMissingNovemberSecurityRelease,
  goMissingTrustFix,
  isCompromisedAxios,
  isCompromisedLitellm,
  isVulnerableLitellmCve,
  isVulnerableMcpSdk,
  isVulnerablePrefabUi,
  isVulnerableReactRsc,
  isVulnerableVite,
  nextjsAdvisoryMatches,
  nginxMissingDecemberSecurityRelease,
  nginxMissingSecurityRelease,
  nodeAdvisory,
  nodeMissingDecemberSecurityRelease,
  nodeMissingJsonParseFix,
  nodeMissingSecurityRelease,
  pythonMissingSecurityRelease,
  litellmImage,
  lmdeployAdvisory,
  classifyPhpHeaders,
  phpAdvisory,
  phpMissingDecemberRelease,
  phpMissingNovemberSecurityRelease,
  phpNovemberReleaseStatus,
  phpSessionAdvisory,
  phpSessionProgressNote,
  phpSessionUnfixedLine,
  phpVulnerable,
  pipMissingCertifiFix,
  uvMissingCertifiFix,
  wordpress87902FixedRelease,
  wordpress87902Vulnerable,
  wordpressCoreFixedRelease,
  wordpressCoreVulnerable,
} from "../src/index.js";

describe("advisories", () => {
  it("matches the PHP fixed lines", () => {
    expect(phpVulnerable("8.2.34")).toBe(true);
    expect(phpVulnerable("8.2.35")).toBe(false);
    expect(phpVulnerable("8.3.35")).toBe(true);
    expect(phpVulnerable("8.3.36")).toBe(false);
    expect(phpVulnerable("8.4.26")).toBe(true);
    expect(phpVulnerable("8.4.27")).toBe(false);
    expect(phpVulnerable("8.5.11")).toBe(true);
    expect(phpVulnerable("8.5.12")).toBe(false);
    expect(phpVulnerable("8.1.33")).toBe(true);
    expect(phpVulnerable("7.4.33")).toBe(true);
    expect(phpVulnerable("8.6.0")).toBe(false);
    expect(phpVulnerable("9.0.0")).toBe(false);
  });

  it("classifies advertised PHP headers without reading a body", () => {
    expect(classifyPhpHeaders([{ headers: { "x-powered-by": "PHP/8.2.34" } }])).toMatchObject({ status: "below-patch", version: "8.2.34" });
    expect(classifyPhpHeaders([{ headers: { server: "PHP/8.2.35" } }])).toMatchObject({ status: "patched", version: "8.2.35" });
    expect(classifyPhpHeaders([{ headers: { "x-powered-by": "PHP/8.3.35" } }])).toMatchObject({ status: "below-patch", version: "8.3.35" });
    expect(classifyPhpHeaders([{ headers: { "x-powered-by": "PHP/8.3.36" } }])).toMatchObject({ status: "patched", version: "8.3.36" });
    expect(classifyPhpHeaders([{ headers: { "x-powered-by": "PHP/8.4.26" } }])).toMatchObject({ status: "below-patch", version: "8.4.26" });
    expect(classifyPhpHeaders([{ headers: { "x-powered-by": "PHP/8.4.27" } }])).toMatchObject({ status: "patched", version: "8.4.27" });
    expect(classifyPhpHeaders([{ headers: { "x-powered-by": "PHP/8.5.11" } }])).toMatchObject({ status: "below-patch", version: "8.5.11" });
    expect(classifyPhpHeaders([{ headers: { "x-powered-by": "PHP/8.5.12" } }])).toMatchObject({ status: "patched", version: "8.5.12" });
    expect(classifyPhpHeaders([{ headers: { "x-powered-by": "PHP/8.0.30" } }])).toMatchObject({ status: "below-patch", version: "8.0.30" });
    expect(classifyPhpHeaders([{ headers: { "x-powered-by": "PHP/8.6.0" } }])).toMatchObject({ status: "patched", version: "8.6.0" });
    expect(classifyPhpHeaders([{ headers: { "x-powered-by": "PHP/5.6.40" } }])).toMatchObject({ status: "never-patched", version: "5.6.40" });
    expect(classifyPhpHeaders([{ headers: { "x-powered-by": "PHP/6.0.0" } }])).toMatchObject({ status: "never-patched", version: "6.0.0" });
    expect(classifyPhpHeaders([{ headers: { "x-powered-by": "PHP/7.4.33" } }])).toMatchObject({ status: "never-patched", version: "7.4.33" });
    expect(classifyPhpHeaders([{ headers: { "x-powered-by": "PHP/8.2" }, setCookies: ["PHPSESSID=1"] }])).toEqual({ status: "unknown" });
    expect(classifyPhpHeaders([{ headers: { server: "Apache" }, setCookies: ["PHPSESSID=1"] }])).toEqual({ status: "unknown" });
    expect(classifyPhpHeaders([{ headers: { server: "nginx" } }])).toEqual({ status: "not-applicable" });
    expect(classifyPhpHeaders([
      { headers: { "x-powered-by": "PHP/8.5.12" } },
      { headers: { server: "PHP/7.4.33" } },
    ])).toMatchObject({ status: "never-patched", version: "7.4.33" });
    expect(classifyPhpHeaders([{ headers: { "x-powered-by": "PHP/8.2.35", server: "PHP/8.2.34" } }])).toMatchObject({
      status: "below-patch",
      version: "8.2.34",
    });
  });

  it("blocks a confirmed PHP version for the owner and warns a visitor", () => {
    const headers = { "x-powered-by": "PHP/8.2.34" };
    const owner = evaluatePhp({ headers, audience: "owner" });
    const visitor = evaluatePhp({ headers, audience: "visitor" });
    expect(owner).toMatchObject({ status: "vulnerable", recommendationOnly: false, severity: "critical", level: "block" });
    expect(visitor).toMatchObject({ status: "vulnerable", recommendationOnly: true, severity: "high", level: "warn" });
    expect(evaluatePhp({ headers: { server: "Apache" }, setCookies: ["PHPSESSID=1"], audience: "owner" }).status).toBe("suspected");
    expect(evaluatePhp({ headers: { "x-powered-by": "PHP/8.2.35" }, audience: "owner" }).status).toBe("fixed");
    expect(evaluatePhp({
      headers: { "x-powered-by": "PHP/8.2.35", server: "PHP/8.2.34" },
      audience: "visitor",
    })).toMatchObject({ status: "vulnerable", version: "8.2.34", severity: "high" });
  });

  it("compares CVE-2026-115560 with the 19 November 2026 releases", () => {
    expect(phpSessionAdvisory.fixed).toEqual([
      { major: 8, minor: 2, patch: 36 },
      { major: 8, minor: 3, patch: 37 },
      { major: 8, minor: 4, patch: 28 },
      { major: 8, minor: 5, patch: 13 },
    ]);
    expect(phpSessionAdvisory.cves).toEqual(["CVE-2026-115560"]);
    expect(phpMissingNovemberSecurityRelease("8.5.12")).toBe(true);
    expect(phpMissingNovemberSecurityRelease("8.5.13")).toBe(false);
    expect(phpMissingNovemberSecurityRelease("8.2.35")).toBe(true);
    expect(phpMissingNovemberSecurityRelease("8.2.36")).toBe(false);
    expect(phpMissingNovemberSecurityRelease("8.6.0")).toBe(false);
    expect(phpMissingNovemberSecurityRelease("8.1.33")).toBe(false);
    expect(phpNovemberReleaseStatus("8.5.12")).toBe("vulnerable");
    expect(phpNovemberReleaseStatus("8.5.13")).toBe("fixed");
    expect(phpNovemberReleaseStatus("8.6.0")).toBe("fixed");
    expect(phpNovemberReleaseStatus("7.4.33")).toBe("unknown");
    const note = phpSessionProgressNote("8.5.12");
    expect(note.id).toBe("PHP_CVE_2026_115560");
    expect(note.summary).toMatch(/8\.5\.12/);
    expect(note.summary).toMatch(/8\.5\.13/);
    expect(note.summary).not.toMatch(/has not published a fixed version/);
    expect(note.remediation[0]).toMatch(/session\.upload_progress\.enabled=0/);
    expect(note.remediation[0]).toMatch(/does not block a deploy or hold a page/);
    expect(phpSessionUnfixedLine()).toMatch(/CVE-2026-115560/);
    expect(phpSessionUnfixedLine()).toMatch(/8\.2\.36/);
    expect(phpSessionUnfixedLine()).not.toMatch(/does not block a deploy or hold a page/);
  });

  it("compares only the 17 December 2026 PHP lines", () => {
    expect(phpMissingDecemberRelease("8.2.36")).toBe(true);
    expect(phpMissingDecemberRelease("8.2.37")).toBe(false);
    expect(phpMissingDecemberRelease("8.3.37")).toBe(true);
    expect(phpMissingDecemberRelease("8.3.38")).toBe(false);
    expect(phpMissingDecemberRelease("8.4.28")).toBe(true);
    expect(phpMissingDecemberRelease("8.4.29")).toBe(false);
    expect(phpMissingDecemberRelease("8.5.13")).toBe(true);
    expect(phpMissingDecemberRelease("8.5.14")).toBe(false);
    expect(phpMissingDecemberRelease("8.6.0")).toBe(true);
    expect(phpMissingDecemberRelease("8.6.1")).toBe(false);
    expect(phpMissingDecemberRelease("8.1.33")).toBe(false);
    expect(phpMissingDecemberRelease("8.0.30")).toBe(false);
    expect(phpMissingDecemberRelease("7.4.33")).toBe(false);
    expect(phpMissingDecemberRelease("8.5")).toBe(false);
    expect(phpVulnerable("8.5.13")).toBe(false);
    expect(phpVulnerable("8.6.0")).toBe(false);
  });

  it("classifies PHP2Shell from X-Powered-By and Server only", () => {
    expect(phpAdvisory.fixed).toEqual([
      { major: 8, minor: 2, patch: 35 },
      { major: 8, minor: 3, patch: 36 },
      { major: 8, minor: 4, patch: 27 },
      { major: 8, minor: 5, patch: 12 },
    ]);
    expect(phpAdvisory.exposure.eolUnpatchedAtOrBelow).toEqual({ major: 8, minor: 1 });
    expect(phpAdvisory.knownExploited).toMatch(/26 October 2026/);
    expect(phpAdvisory.knownExploited).toMatch(/2026\.10\.26/);
    expect(phpAdvisory.kevAction).toMatch(/take the PHP system offline/);
    expect(classifyPhpExposure({ "X-Powered-By": "PHP/8.2.34" }).summary).toMatch(/Known Exploited Vulnerabilities/);
    expect(classifyPhpExposure({ "X-Powered-By": "PHP/8.5.12" }).summary).not.toMatch(/Known Exploited Vulnerabilities/);
    for (const line of phpAdvisory.fixed) {
      const below = `${line.major}.${line.minor}.${line.patch - 1}`;
      const at = `${line.major}.${line.minor}.${line.patch}`;
      expect(classifyPhpExposure({ "X-Powered-By": `PHP/${below}` }).status).toBe("exposed");
      expect(classifyPhpExposure({ Server: `Apache PHP/${at}` }).status).toBe("patched");
    }
    expect(classifyPhpExposure({ "x-powered-by": "PHP/8.1.33" }).status).toBe("exposed");
    expect(classifyPhpExposure({ server: "PHP/7.4.33" }).status).toBe("exposed");
    expect(classifyPhpExposure({ "x-powered-by": "PHP/8.6.1" }).status).toBe("patched");
    expect(classifyPhpExposure({ "x-powered-by": "PHP/9.0.0" }).status).toBe("patched");
    expect(classifyPhpExposure({ "x-powered-by": "PHP/8.2" }).status).toBe("hidden");
    expect(classifyPhpExposure({ "x-powered-by": "PHP" }).status).toBe("hidden");
    expect(classifyPhpExposure({ server: "nginx", "x-powered-by": "Express" }).status).toBe("not-PHP");
    expect(classifyPhpExposure({}).status).toBe("not-PHP");
    expect(classifyPhpExposure({ "x-powered-by": "PHP/8.3.36", server: "PHP/8.1.2" }).status).toBe("exposed");
    expect(classifyPhpExposure({ "set-cookie": "PHPSESSID=1" }).status).toBe("not-PHP");
  });

  it("uses the curl patched branches instead of every build before 8.23.0", () => {
    expect(curlAffected("8.5.0")).toBe(false);
    expect(curlAffected("8.11.1")).toBe(false);
    expect(curlAffected("8.12.0")).toBe(true);
    expect(curlAffected("8.14.2")).toBe(true);
    expect(curlAffected("8.14.3")).toBe(false);
    expect(curlAffected("8.16.1")).toBe(true);
    expect(curlAffected("8.16.2")).toBe(false);
    expect(curlAffected("8.20.1")).toBe(true);
    expect(curlAffected("8.20.2")).toBe(false);
    expect(curlAffected("8.22.0")).toBe(true);
    expect(curlAffected("8.23.0")).toBe(false);
    expect(curlMissingDecemberSecurityRelease("8.5.0")).toBe(true);
    expect(curlMissingDecemberSecurityRelease("7.16.0")).toBe(false);
    expect(curlMissingDecemberSecurityRelease("7.16.1")).toBe(true);
    expect(curlMissingDecemberSecurityRelease("8.14.3")).toBe(true);
    expect(curlMissingDecemberSecurityRelease("8.14.4")).toBe(false);
    expect(curlMissingDecemberSecurityRelease("8.16.2")).toBe(true);
    expect(curlMissingDecemberSecurityRelease("8.16.3")).toBe(false);
    expect(curlMissingDecemberSecurityRelease("8.20.2")).toBe(true);
    expect(curlMissingDecemberSecurityRelease("8.20.3")).toBe(false);
    expect(curlMissingDecemberSecurityRelease("8.23.0")).toBe(true);
    expect(curlMissingDecemberSecurityRelease("8.24.0")).toBe(false);
    expect(curlMissingDecemberSecurityRelease("9.0.0")).toBe(false);
  });

  it("flags Node builds below the October 2026 security release", () => {
    expect(nodeMissingSecurityRelease("v22.23.3")).toBe(true);
    expect(nodeMissingSecurityRelease("22.23.4")).toBe(false);
    expect(nodeMissingSecurityRelease("22.24.0")).toBe(false);
    expect(nodeMissingSecurityRelease("v24.22.0")).toBe(true);
    expect(nodeMissingSecurityRelease("24.22.1")).toBe(false);
    expect(nodeMissingSecurityRelease("v26.12.0")).toBe(true);
    expect(nodeMissingSecurityRelease("26.12.1")).toBe(false);
    expect(nodeMissingSecurityRelease("26.13.0")).toBe(false);
    expect(nodeMissingSecurityRelease("23.11.0")).toBe(true);
    expect(nodeMissingSecurityRelease("25.0.0")).toBe(true);
    expect(nodeMissingSecurityRelease("20.19.0")).toBe(true);
    expect(nodeMissingSecurityRelease("27.0.0")).toBe(false);
    expect(nodeMissingDecemberSecurityRelease("22.23.4")).toBe(true);
    expect(nodeMissingDecemberSecurityRelease("22.24.0")).toBe(false);
    expect(nodeMissingDecemberSecurityRelease("24.23.0")).toBe(true);
    expect(nodeMissingDecemberSecurityRelease("24.24.0")).toBe(false);
    expect(nodeMissingDecemberSecurityRelease("26.14.0")).toBe(true);
    expect(nodeMissingDecemberSecurityRelease("26.15.0")).toBe(false);
    expect(nodeMissingDecemberSecurityRelease("27.0.0")).toBe(false);
    expect(nodeMissingDecemberSecurityRelease("20.19.0")).toBe(true);
    expect(nodeAdvisory.knownExploited).toMatch(/27 October 2026/);
    expect(nodeAdvisory.knownExploited).toMatch(/2026\.10\.27/);
    expect(nodeAdvisory.knownExploited).toMatch(/CVE-2026-111497/);
    expect(nodeAdvisory.kevAction).toMatch(/21 October 2026/);
  });

  it("flags Node 26 below 26.15.1 and leaves 22, 24, and 27 alone", () => {
    expect(nodeMissingJsonParseFix("v26.15.0")).toBe(true);
    expect(nodeMissingJsonParseFix("26.12.1")).toBe(true);
    expect(nodeMissingJsonParseFix("v26.15.1")).toBe(false);
    expect(nodeMissingJsonParseFix("v26.15.1-rc.1")).toBe(true);
    expect(nodeMissingJsonParseFix("v26.15.1+build")).toBe(false);
    expect(nodeMissingJsonParseFix("v26.16.0")).toBe(false);
    expect(nodeMissingJsonParseFix("v22.23.4")).toBe(false);
    expect(nodeMissingJsonParseFix("v24.24.0")).toBe(false);
    expect(nodeMissingJsonParseFix("v27.0.0-alpha.0.3.0")).toBe(false);
    expect(nodeMissingJsonParseFix("26.15")).toBe(false);
  });

  it("flags nginx builds below the 14 October 2026 security release", () => {
    expect(nginxMissingSecurityRelease("1.31.6")).toBe(true);
    expect(nginxMissingSecurityRelease("nginx/1.31.7")).toBe(false);
    expect(nginxMissingSecurityRelease("1.31.8")).toBe(false);
    expect(nginxMissingSecurityRelease("1.31.0")).toBe(true);
    expect(nginxMissingSecurityRelease("1.31")).toBe(false);
    expect(nginxMissingSecurityRelease("1.31-alpine3.24")).toBe(false);
    expect(nginxMissingSecurityRelease("1.30.5")).toBe(true);
    expect(nginxMissingSecurityRelease("1.30.6")).toBe(false);
    expect(nginxMissingSecurityRelease("1.30")).toBe(false);
    expect(nginxMissingSecurityRelease("1.30-alpine")).toBe(false);
    expect(nginxMissingSecurityRelease("1.29")).toBe(true);
    expect(nginxMissingSecurityRelease("1.28")).toBe(true);
    expect(nginxMissingSecurityRelease("1.29.4")).toBe(true);
    expect(nginxMissingSecurityRelease("1.31.6-alpine3.21")).toBe(true);
    expect(nginxMissingSecurityRelease("1.32.0")).toBe(false);
    expect(nginxMissingSecurityRelease("0.1.28")).toBe(false);
    expect(nginxMissingSecurityRelease("0.1.29")).toBe(true);
  });

  it("flags nginx builds below the 9 December 2026 security release without moving the October floors", () => {
    expect(nginxMissingDecemberSecurityRelease("1.31.10")).toBe(true);
    expect(nginxMissingDecemberSecurityRelease("1.31.11")).toBe(false);
    expect(nginxMissingDecemberSecurityRelease("1.31.7")).toBe(true);
    expect(nginxMissingSecurityRelease("1.31.7")).toBe(false);
    expect(nginxMissingDecemberSecurityRelease("1.30.8")).toBe(true);
    expect(nginxMissingDecemberSecurityRelease("1.30.9")).toBe(false);
    expect(nginxMissingSecurityRelease("1.30.8")).toBe(false);
    expect(nginxMissingDecemberSecurityRelease("1.31")).toBe(false);
    expect(nginxMissingDecemberSecurityRelease("1.30-alpine")).toBe(false);
    expect(nginxMissingDecemberSecurityRelease("1.29.4")).toBe(true);
    expect(nginxMissingDecemberSecurityRelease("0.7.44")).toBe(true);
    expect(nginxMissingDecemberSecurityRelease("0.7.43")).toBe(false);
    expect(nginxMissingSecurityRelease("0.7.43")).toBe(true);
    expect(nginxMissingDecemberSecurityRelease("1.32.0")).toBe(false);
  });

  it("flags CPython below the 26 October 2026 floors without padding or swallowing a pre-release", () => {
    expect(pythonMissingSecurityRelease("Python 3.15.1")).toBe(true);
    expect(pythonMissingSecurityRelease("3.15.2")).toBe(false);
    expect(pythonMissingSecurityRelease("3.14.9")).toBe(true);
    expect(pythonMissingSecurityRelease("3.14.10")).toBe(false);
    expect(pythonMissingSecurityRelease("3.13.17")).toBe(true);
    expect(pythonMissingSecurityRelease("3.13.18")).toBe(false);
    expect(pythonMissingSecurityRelease("3.12.15")).toBe(true);
    expect(pythonMissingSecurityRelease("3.12.16")).toBe(false);
    expect(pythonMissingSecurityRelease("3.11.17")).toBe(true);
    expect(pythonMissingSecurityRelease("3.11.18")).toBe(false);
    expect(pythonMissingSecurityRelease("3.10.14")).toBe(true);
    expect(pythonMissingSecurityRelease("3.10")).toBe(true);
    expect(pythonMissingSecurityRelease("3.10-alpine")).toBe(true);
    expect(pythonMissingSecurityRelease("3.16.0")).toBe(false);
    expect(pythonMissingSecurityRelease("3.16")).toBe(false);
    expect(pythonMissingSecurityRelease("2.7.18")).toBe(false);
    expect(pythonMissingSecurityRelease("3.12")).toBe(false);
    expect(pythonMissingSecurityRelease("3.12-slim")).toBe(false);
    expect(pythonMissingSecurityRelease("3.11")).toBe(false);
    expect(pythonMissingSecurityRelease("3.13")).toBe(false);
    expect(pythonMissingSecurityRelease("3.14")).toBe(false);
    expect(pythonMissingSecurityRelease("3.15")).toBe(false);
    expect(pythonMissingSecurityRelease("3.12.0")).toBe(true);
    expect(pythonMissingSecurityRelease("Python 3.12.16rc1")).toBe(true);
    expect(pythonMissingSecurityRelease("3.15.2a1")).toBe(true);
    expect(pythonMissingSecurityRelease("3.12.16b1")).toBe(true);
    expect(pythonMissingSecurityRelease("3.12.16.dev1")).toBe(true);
    expect(pythonMissingSecurityRelease("3.12.16+")).toBe(false);
    expect(pythonMissingSecurityRelease("3.12.16+local")).toBe(false);
    expect(pythonMissingSecurityRelease("3.14.0a1")).toBe(true);
  });

  it("flags pip and uv from before the eMudhra certifi update", () => {
    expect(pipMissingCertifiFix("26.2.1")).toBe(true);
    expect(pipMissingCertifiFix("24.0.0")).toBe(true);
    expect(pipMissingCertifiFix("26.2.2")).toBe(false);
    expect(pipMissingCertifiFix("26.3.0")).toBe(false);
    expect(uvMissingCertifiFix("0.13.3")).toBe(true);
    expect(uvMissingCertifiFix("0.12.0")).toBe(true);
    expect(uvMissingCertifiFix("0.13.4")).toBe(false);
    expect(uvMissingCertifiFix("0.14.0")).toBe(false);
  });

  it("flags Go builds that are missing the eMudhra trust filter", () => {
    expect(goMissingTrustFix("go1.22.2")).toBe(true);
    expect(goMissingTrustFix("1.26.9")).toBe(true);
    expect(goMissingTrustFix("1.26.10")).toBe(false);
    expect(goMissingTrustFix("1.27.2")).toBe(true);
    expect(goMissingTrustFix("1.27.3")).toBe(false);
    expect(goMissingTrustFix("1.28.0")).toBe(false);
    expect(goMissingNovemberSecurityRelease("go1.27.3")).toBe(true);
    expect(goMissingNovemberSecurityRelease("1.27.4")).toBe(false);
    expect(goMissingNovemberSecurityRelease("1.26.10")).toBe(true);
    expect(goMissingNovemberSecurityRelease("1.26.11")).toBe(false);
    expect(goMissingNovemberSecurityRelease("1.22.2")).toBe(true);
    expect(goMissingNovemberSecurityRelease("1.28.0")).toBe(false);
    expect(goMissingDecemberSecurityRelease("1.27.4")).toBe(true);
    expect(goMissingDecemberSecurityRelease("1.27.5")).toBe(false);
    expect(goMissingDecemberSecurityRelease("1.26.11")).toBe(true);
    expect(goMissingDecemberSecurityRelease("1.26.12")).toBe(false);
    expect(goMissingDecemberSecurityRelease("1.25.14")).toBe(true);
    expect(goMissingDecemberSecurityRelease("1.28.0")).toBe(false);
    expect(goMissingTrustFix("1.27.3")).toBe(false);
  });

  it("compares a kernel release to the PwnEscape stable fixes", () => {
    expect(assessKernel("6.12.94+")?.affected).toBe(true);
    expect(assessKernel("6.12.112")?.fixedIn).toBe("6.12.113");
    expect(assessKernel("6.12.113")?.affected).toBe(false);
    expect(assessKernel("6.12.113-1-generic")?.affected).toBe(false);
    expect(assessKernel("5.10.271")?.affected).toBe(true);
    expect(assessKernel("5.10.272")?.affected).toBe(false);
    expect(assessKernel("5.15.222")?.affected).toBe(true);
    expect(assessKernel("5.15.223")?.affected).toBe(false);
    expect(assessKernel("6.1.189")?.affected).toBe(true);
    expect(assessKernel("6.1.190")?.affected).toBe(false);
    expect(assessKernel("6.6.158")?.affected).toBe(true);
    expect(assessKernel("6.6.159")?.affected).toBe(false);
    expect(assessKernel("6.18.56")?.affected).toBe(true);
    expect(assessKernel("6.18.57")?.affected).toBe(false);
    expect(assessKernel("7.2.10")?.affected).toBe(true);
    expect(assessKernel("7.2.11")?.affected).toBe(false);
    expect(assessKernel("7.3.0")?.affected).toBe(false);
    expect(assessKernel("7.4.1")?.affected).toBe(false);
    expect(assessKernel("6.8.0-45-generic")?.affected).toBe(true);
    expect(assessKernel("6.8.0-45-generic")?.fixedIn).toBeUndefined();
    expect(assessKernel("2.6.26")?.affected).toBe(false);
    expect(assessKernel("Linux secret-host 6.12.94+ #1")?.version).toBe("6.12.94");
  });

  it("compares a kernel release to the CVE-2026-46300 stable fixes", () => {
    expect(assessKernelSharedFrag("6.12.90")?.affected).toBe(true);
    expect(assessKernelSharedFrag("6.12.90")?.fixedIn).toBe("6.12.91");
    expect(assessKernelSharedFrag("6.12.91")?.affected).toBe(false);
    expect(assessKernelSharedFrag("6.12.94+")?.affected).toBe(false);
    expect(assessKernelSharedFrag("5.10.256")?.affected).toBe(true);
    expect(assessKernelSharedFrag("5.10.257")?.affected).toBe(false);
    expect(assessKernelSharedFrag("5.15.207")?.affected).toBe(true);
    expect(assessKernelSharedFrag("5.15.208")?.affected).toBe(false);
    expect(assessKernelSharedFrag("6.1.173")?.affected).toBe(true);
    expect(assessKernelSharedFrag("6.1.174")?.affected).toBe(false);
    expect(assessKernelSharedFrag("6.6.140")?.affected).toBe(true);
    expect(assessKernelSharedFrag("6.6.141")?.affected).toBe(false);
    expect(assessKernelSharedFrag("6.18.32")?.affected).toBe(true);
    expect(assessKernelSharedFrag("6.18.33")?.affected).toBe(false);
    expect(assessKernelSharedFrag("7.0.9")?.affected).toBe(true);
    expect(assessKernelSharedFrag("7.0.9")?.fixedIn).toBe("7.0.10");
    expect(assessKernelSharedFrag("7.0.10")?.affected).toBe(false);
    expect(assessKernelSharedFrag("7.1.0")?.affected).toBe(false);
    expect(assessKernelSharedFrag("7.2.0")?.affected).toBe(false);
    expect(assessKernelSharedFrag("6.8.0-45-generic")?.affected).toBe(true);
    expect(assessKernelSharedFrag("6.8.0-45-generic")?.fixedIn).toBeUndefined();
    expect(assessKernelSharedFrag("3.8.0")?.affected).toBe(false);
    expect(assessKernelSharedFrag("3.9.0")?.affected).toBe(true);
  });

  it("matches the malicious axios releases and MCP SDK versions below 1.32.0 exactly", () => {
    expect(isCompromisedAxios("axios", "1.14.1")).toBe(true);
    expect(isCompromisedAxios("axios", "0.30.4")).toBe(true);
    expect(isCompromisedAxios("axios", "1.14.0")).toBe(false);
    expect(isCompromisedAxios("axios", "0.30.3")).toBe(false);
    expect(isCompromisedAxios("plain-crypto-js", "4.2.1")).toBe(true);
    expect(isCompromisedAxios("plain-crypto-js", "4.2.0")).toBe(true);
    expect(isCompromisedAxios("plain-crypto-js", "4.2.2")).toBe(false);
    expect(isVulnerableMcpSdk("@modelcontextprotocol/sdk", "1.31.0")).toBe(true);
    expect(isVulnerableMcpSdk("@modelcontextprotocol/sdk", "1.3.0")).toBe(true);
    expect(isVulnerableMcpSdk("@modelcontextprotocol/sdk", "1.32.0")).toBe(false);
    expect(isVulnerableMcpSdk("@modelcontextprotocol/sdk", "1.32.2")).toBe(false);
    expect(isVulnerableMcpSdk("@modelcontextprotocol/sdk", "^1.0.0")).toBe(false);
    expect(isVulnerableMcpSdk("axios", "1.14.1")).toBe(false);
  });

  it("records ClickHouse, LMDeploy, Collabora CODE, and Adobe Commerce without a version probe", () => {
    expect(clickhouseAdvisory.cve).toBe("CVE-2026-116366");
    expect(clickhouseAdvisory.fixed).toEqual([
      "v26.3.62.3-lts",
      "v26.8.36.3-lts",
      "v26.9.27.3-stable",
      "v26.10.3.7-stable",
    ]);
    expect(lmdeployAdvisory.cve).toBe("CVE-2026-119706");
    expect(lmdeployAdvisory.fixed).toEqual([]);
    expect(lmdeployAdvisory.affected).toBe("0.9.0 through 0.18.0");
    expect(collaboraCodeAdvisory.cve).toBe("CVE-2026-110447");
    expect(collaboraCodeAdvisory.fixed).toBe("26.4.303");
    expect(collaboraCodeAdvisory.knownExploited).toMatch(/26 October 2026/);
    expect(collaboraCodeAdvisory.knownExploited).toMatch(/Forensic triage is required/);
    expect(adobeCommerceAdvisory.cve).toBe("CVE-2026-48356");
    expect(adobeCommerceAdvisory.fixed.magentoOpenSource).toEqual([
      "2.4.9-2026-jul",
      "2.4.8-2026-jul",
      "2.4.7-2026-jul",
      "2.4.6-2026-jul",
    ]);
    expect(adobeCommerceAdvisory.fixed.adobeCommerceEvents).toEqual(["1.21.0"]);
    expect(adobeCommerceAdvisory.knownExploited).toMatch(/10 November 2026/);
    expect(adobeCommerceAdvisory.knownExploited).toMatch(/not required/);
  });

  it("compares a disclosed WordPress core version with the CVE-2026-119977 lines", () => {
    expect(wordpressCoreVulnerable("6.7.10")).toBe(true);
    expect(wordpressCoreFixedRelease("6.7.10")).toBe("6.7.11");
    expect(wordpressCoreVulnerable("6.7.11")).toBe(false);
    expect(wordpressCoreVulnerable("7.1.3")).toBe(true);
    expect(wordpressCoreFixedRelease("7.1.3")).toBe("7.1.4");
    expect(wordpressCoreVulnerable("7.1.4")).toBe(false);
    expect(wordpressCoreVulnerable("4.7.38")).toBe(true);
    expect(wordpressCoreFixedRelease("4.7.38")).toBe("4.7.39");
    expect(wordpressCoreVulnerable("4.7.39")).toBe(false);
    expect(wordpressCoreVulnerable("4.6.5")).toBe(false);
    expect(wordpressCoreVulnerable("7.2.0")).toBe(false);
    expect(wordpressCoreVulnerable("6.7")).toBe(false);
    expect(wordpressCoreFixedRelease("6.7")).toBeNull();
  });

  it("matches LiteLLM 1.107.0 exactly", () => {
    expect(isCompromisedLitellm("litellm", "1.107.0")).toBe(true);
    expect(isCompromisedLitellm("litellm", "v1.107.0")).toBe(true);
    expect(isCompromisedLitellm("ghcr.io/berriai/litellm", "1.107.0")).toBe(true);
    expect(isCompromisedLitellm("litellm", "1.106.2")).toBe(false);
    expect(isCompromisedLitellm("litellm", "latest")).toBe(false);
    expect(litellmImage("ghcr.io/berriai/litellm:1.107.0")).toBe(true);
    expect(litellmImage("ghcr.io/berriai/litellm:latest")).toBe(false);
  });

  it("matches React Server Components pins inside CVE-2026-126187 and ignores the react package", () => {
    expect(isVulnerableReactRsc("react-server-dom-webpack", "19.0.8")).toBe(true);
    expect(isVulnerableReactRsc("react-server-dom-parcel", "19.1.9")).toBe(true);
    expect(isVulnerableReactRsc("react-server-dom-turbopack", "19.2.8")).toBe(true);
    expect(isVulnerableReactRsc("react-server-dom-webpack", "19.3.0")).toBe(true);
    expect(isVulnerableReactRsc("react-server-dom-webpack", "19.0.9")).toBe(false);
    expect(isVulnerableReactRsc("react-server-dom-webpack", "19.1.10")).toBe(false);
    expect(isVulnerableReactRsc("react-server-dom-webpack", "19.2.9")).toBe(false);
    expect(isVulnerableReactRsc("react-server-dom-webpack", "19.3.1")).toBe(false);
    expect(isVulnerableReactRsc("react-server-dom-webpack", "18.3.1")).toBe(false);
    expect(isVulnerableReactRsc("react", "19.0.8")).toBe(false);
    expect(isVulnerableReactRsc("react-server-dom-webpack", "^19.0.0")).toBe(false);
  });

  it("matches Next.js pins for the 22 October, 15 December, and CVE-2025-29927 ranges", () => {
    expect(nextjsAdvisoryMatches("next", "15.5.27").some((match) => match.advisoryId === "NEXTJS-2026-10-22")).toBe(true);
    expect(nextjsAdvisoryMatches("next", "16.4.0").some((match) => match.ids.includes("GHSA-673q-mjm6-r5xr"))).toBe(true);
    expect(nextjsAdvisoryMatches("next", "15.5.28").some((match) => match.advisoryId === "NEXTJS-2026-10-22")).toBe(false);
    expect(nextjsAdvisoryMatches("next", "16.4.1").some((match) => match.advisoryId === "NEXTJS-2026-10-22")).toBe(false);
    expect(nextjsAdvisoryMatches("next", "16.3.7").some((match) => match.ids.includes("CVE-2026-103004"))).toBe(true);
    expect(nextjsAdvisoryMatches("next", "16.3.8").some((match) => match.ids.includes("CVE-2026-103004"))).toBe(false);
    expect(nextjsAdvisoryMatches("next", "15.5.29").some((match) => match.advisoryId === "NEXTJS-2026-12-15")).toBe(true);
    expect(nextjsAdvisoryMatches("next", "16.5.1").some((match) => match.advisoryId === "NEXTJS-2026-12-15")).toBe(true);
    expect(nextjsAdvisoryMatches("next", "15.5.31").some((match) => match.advisoryId === "NEXTJS-2026-12-15")).toBe(false);
    expect(nextjsAdvisoryMatches("next", "16.5.2").some((match) => match.advisoryId === "NEXTJS-2026-12-15")).toBe(false);
    expect(nextjsAdvisoryMatches("next", "15.2.2").some((match) => match.ids.includes("CVE-2025-29927"))).toBe(true);
    expect(nextjsAdvisoryMatches("next", "15.2.3").some((match) => match.ids.includes("CVE-2025-29927"))).toBe(false);
    expect(nextjsAdvisoryMatches("next", "14.2.24").some((match) => match.ids.includes("CVE-2025-29927"))).toBe(true);
    expect(nextjsAdvisoryMatches("next", "12.3.4").some((match) => match.ids.includes("CVE-2025-29927"))).toBe(true);
    expect(nextjsAdvisoryMatches("next", "11.1.4").some((match) => match.ids.includes("CVE-2025-29927"))).toBe(true);
    expect(nextjsAdvisoryMatches("next", "11.1.3").some((match) => match.ids.includes("CVE-2025-29927"))).toBe(false);
    expect(nextjsAdvisoryMatches("next", "^15.5.0")).toEqual([]);
    expect(nextjsAdvisoryMatches("react", "15.5.27")).toEqual([]);
  });

  it("matches Vite and vite-plus pins inside CVE-2026-140097", () => {
    expect(isVulnerableVite("vite", "6.4.5")).toBe(true);
    expect(isVulnerableVite("vite", "6.4.6")).toBe(false);
    expect(isVulnerableVite("vite", "7.3.7")).toBe(true);
    expect(isVulnerableVite("vite", "7.3.8")).toBe(false);
    expect(isVulnerableVite("vite", "8.1.6")).toBe(true);
    expect(isVulnerableVite("vite", "8.1.7")).toBe(false);
    expect(isVulnerableVite("vite", "8.2.4")).toBe(true);
    expect(isVulnerableVite("vite", "8.2.5")).toBe(false);
    expect(isVulnerableVite("vite", "8.3.6")).toBe(true);
    expect(isVulnerableVite("vite", "8.3.7")).toBe(false);
    expect(isVulnerableVite("vite", "3.2.0")).toBe(false);
    expect(isVulnerableVite("vite-plus", "1.5.0")).toBe(true);
    expect(isVulnerableVite("vite-plus", "1.5.1")).toBe(false);
    expect(isVulnerableVite("vite", "^6.0.0")).toBe(false);
    expect(isVulnerableVite("next", "6.4.5")).toBe(false);
  });

  it("matches prefab-ui from 0.14.0 until 0.21.0", () => {
    expect(isVulnerablePrefabUi("prefab-ui", "0.14.0")).toBe(true);
    expect(isVulnerablePrefabUi("prefab-ui", "0.20.2")).toBe(true);
    expect(isVulnerablePrefabUi("prefab_ui", "0.20.2")).toBe(true);
    expect(isVulnerablePrefabUi("prefab-ui", "0.13.9")).toBe(false);
    expect(isVulnerablePrefabUi("prefab-ui", "0.21.0")).toBe(false);
    expect(isVulnerablePrefabUi("prefab-ui", "0.21.1")).toBe(false);
    expect(isVulnerablePrefabUi("prefab-ui", ">=0.14.0")).toBe(false);
    expect(isVulnerablePrefabUi("litellm", "0.20.2")).toBe(false);
  });

  it("matches LiteLLM CVE-2026-40217 on the GHSA range and leaves 1.107.0 on the compromise check", () => {
    expect(isVulnerableLitellmCve("litellm", "1.81.8")).toBe(true);
    expect(isVulnerableLitellmCve("litellm", "1.83.9")).toBe(true);
    expect(isVulnerableLitellmCve("litellm", "1.83.10")).toBe(false);
    expect(isVulnerableLitellmCve("litellm", "1.83.11")).toBe(false);
    expect(isVulnerableLitellmCve("litellm", "1.81.7")).toBe(false);
    expect(isVulnerableLitellmCve("litellm", "1.107.0")).toBe(false);
    expect(isCompromisedLitellm("litellm", "1.107.0")).toBe(true);
    expect(isVulnerableLitellmCve("litellm", "^1.82.0")).toBe(false);
    expect(litellmImage("ghcr.io/berriai/litellm:1.83.9")).toBe(true);
    expect(litellmImage("ghcr.io/berriai/litellm:1.83.10")).toBe(false);
  });

  it("compares a disclosed WordPress core version with the CVE-2026-87902 lines", () => {
    expect(wordpress87902Vulnerable("6.7.8")).toBe(true);
    expect(wordpress87902FixedRelease("6.7.8")).toBe("6.7.9");
    expect(wordpress87902Vulnerable("6.7.9")).toBe(false);
    expect(wordpress87902Vulnerable("6.7.10")).toBe(false);
    expect(wordpressCoreVulnerable("6.7.10")).toBe(true);
    expect(wordpress87902Vulnerable("7.1.1")).toBe(true);
    expect(wordpress87902FixedRelease("7.1.1")).toBe("7.1.2");
    expect(wordpress87902Vulnerable("7.1.2")).toBe(false);
    expect(wordpress87902Vulnerable("4.7.36")).toBe(true);
    expect(wordpress87902FixedRelease("4.7.36")).toBe("4.7.37");
    expect(wordpress87902Vulnerable("4.7.37")).toBe(false);
    expect(wordpress87902Vulnerable("4.6.5")).toBe(false);
    expect(wordpress87902Vulnerable("7.2.0")).toBe(false);
    expect(wordpress87902Vulnerable("6.7")).toBe(false);
    expect(wordpress87902FixedRelease("6.7")).toBeNull();
  });
});
