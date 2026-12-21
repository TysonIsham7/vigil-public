import { describe, expect, it } from "vitest";
import { UrlRejected } from "@vigil/core";
import { evaluateCertificateChain, scanUrl, type ParsedCert } from "../src/index.js";

const now = new Date("2026-10-21T00:00:00.000Z");

function leaf(): ParsedCert {
  return {
    subject: "CN=example.com",
    issuer: "CN=Root",
    sanDns: ["example.com"],
    sanIp: [],
    notBefore: new Date("2026-01-01T00:00:00.000Z"),
    notAfter: new Date("2027-01-01T00:00:00.000Z"),
    sha256: "11".repeat(32),
    spkiSha256: "22".repeat(32),
    signatureAlgorithm: "sha256WithRSAEncryption",
    publicKeyAlgorithm: "rsa",
    publicKeyBits: 2048,
    selfSigned: false,
    sct: { present: true, count: 2, wellFormed: true },
  };
}

describe("scanUrl", () => {
  const html = "<!doctype html><html><head><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'\"></head><body>ok</body></html>";
  const fetchImpl: typeof fetch = async () => new Response(html, {
    status: 200,
    headers: {
      "content-security-policy": "default-src 'self'",
      "x-powered-by": "PHP/8.2.34",
    },
  });

  async function run(audience: "owner" | "visitor") {
    return scanUrl("https://example.com/", {
      audience,
      lookup: async () => ["203.0.113.10"],
      fetchImpl,
      now,
      inspectChain: async () => evaluateCertificateChain(
        [leaf(), { ...leaf(), subject: "CN=Root", issuer: "CN=Root", selfSigned: true, sanDns: [], spkiSha256: "33".repeat(32) }],
        { host: "example.com", now, trustedSpki: new Set(["33".repeat(32)]) },
      ),
    });
  }

  it("blocks a confirmed PHP version for the owner and warns a visitor", async () => {
    const owner = await run("owner");
    const visitor = await run("visitor");
    expect(owner.ownedBuffers.every((buffer) => buffer.every((byte) => byte === 0))).toBe(true);
    expect(owner.report.blockDeploy).toBe(true);
    const php = owner.report.findings.find((finding) => finding.id === "PHP_CVE_2026_109618");
    expect(php && !php.recommendationOnly).toBe(true);
    expect(php?.title).toBe("Upgrade PHP");
    expect(php?.remediation[0] ?? "").toMatch(/^Upgrade PHP/);
    expect(php?.remediation[1] ?? "").toMatch(/partial mitigation/);
    expect(php?.remediation[0] ?? "").not.toMatch(/session\.upload_progress/);
    expect(php?.remediation[2] ?? "").toMatch(/CVE-2026-115560/);
    expect(php?.why).toMatch(/Known Exploited Vulnerabilities/);
    expect(php?.remediation.at(-1)).toMatch(/take the PHP system offline/);
    expect(php?.remediation.join(" ")).not.toMatch(/does not block a deploy or hold a page/);
    expect(owner.report.checks.vulns?.[0]?.mitigation ?? "").toMatch(/^Upgrade PHP/);
    expect(owner.report.checks.vulns?.[1]?.advisoryId).toBe("PHP-CVE-2026-115560");
    expect(owner.report.checks.vulns?.[1]?.mitigation ?? "").not.toMatch(/does not block a deploy or hold a page/);
    expect(owner.report.findings.some((finding) => finding.id === "PHP_CVE_2026_115560")).toBe(false);
    expect(owner.report.checks.vulns?.[0]?.audience).toBe("owner");
    expect(owner.report.summary.byDomain).toHaveLength(11);
    expect(visitor.report.blockDeploy).toBe(false);
    expect(visitor.report.verdict).toBe("warn");
    expect(visitor.report.findings.find((finding) => finding.id === "PHP_CVE_2026_109618")?.recommendationOnly).toBe(true);
    const exposure = visitor.report.findings.find((finding) => finding.id === "PHP2SHELL_EXPOSURE");
    expect(exposure?.title).toBe("PHP2Shell: exposed");
    expect(exposure?.recommendationOnly).toBe(true);
    expect(exposure?.evidence).toBe("exposed PHP/8.2.34");
    expect(visitor.report.checks.domain?.reputation.every((row) => row.status === "not-configured")).toBe(true);
    const note = owner.report.findings.find((finding) => finding.id === "KERNEL_SHARED_HOST");
    expect(note?.severity).toBe("informational");
    expect(note?.recommendationOnly).toBe(true);
    expect(note?.summary).toMatch(/cannot see the host kernel/);
  });

  it("notes CVE-2026-115560 on a PHP release that already has the 21 October fixes", async () => {
    const patched: typeof fetch = async () => new Response(html, {
      status: 200,
      headers: {
        "content-security-policy": "default-src 'self'",
        "x-powered-by": "PHP/8.5.12",
      },
    });
    const owner = await scanUrl("https://example.com/", {
      audience: "owner",
      lookup: async () => ["203.0.113.10"],
      fetchImpl: patched,
      now,
      inspectChain: async () => evaluateCertificateChain(
        [leaf(), { ...leaf(), subject: "CN=Root", issuer: "CN=Root", selfSigned: true, sanDns: [], spkiSha256: "33".repeat(32) }],
        { host: "example.com", now, trustedSpki: new Set(["33".repeat(32)]) },
      ),
    });
    expect(owner.report.blockDeploy).toBe(false);
    expect(owner.report.findings.some((finding) => finding.id === "PHP_CVE_2026_109618")).toBe(false);
    const december = owner.report.findings.find((finding) => finding.id === "PHP_2026_12_17");
    expect(december?.recommendationOnly).toBe(true);
    expect(december?.summary).toMatch(/8\.5\.12/);
    expect(owner.report.checks.vulns?.find((row) => row.advisoryId === "PHP-2026-12-17")?.status).toBe("vulnerable");
    const note = owner.report.findings.find((finding) => finding.id === "PHP_CVE_2026_115560");
    expect(note?.recommendationOnly).toBe(true);
    expect(note?.severity).toBe("high");
    expect(note?.summary).toMatch(/8\.5\.12/);
    expect(note?.summary).toMatch(/8\.5\.13/);
    expect(note?.summary).not.toMatch(/has not published a fixed version/);
    expect(note?.remediation.join(" ")).toMatch(/does not block a deploy or hold a page/);
    expect(owner.report.findings.find((finding) => finding.id === "PHP2SHELL_EXPOSURE")?.title).toBe("PHP2Shell: patched");
    expect(owner.report.checks.vulns?.find((row) => row.advisoryId === "PHP-CVE-2026-115560")?.status).toBe("vulnerable");
    expect(owner.report.checks.vulns?.find((row) => row.advisoryId === "PHP-CVE-2026-115560")?.mitigation).toMatch(/does not block a deploy or hold a page/);
  });

  it("blocks a disclosed WordPress core version below the CVE-2026-119977 line", async () => {
    const page = (body: string, audience: "owner" | "visitor") => {
      const fetchImpl: typeof fetch = async () => new Response(body, {
        status: 200,
        headers: { "content-security-policy": "default-src 'self'" },
      });
      return scanUrl("https://example.com/", {
        audience,
        lookup: async () => ["203.0.113.10"],
        fetchImpl,
        now,
        inspectChain: async () => evaluateCertificateChain(
          [leaf(), { ...leaf(), subject: "CN=Root", issuer: "CN=Root", selfSigned: true, sanDns: [], spkiSha256: "33".repeat(32) }],
          { host: "example.com", now, trustedSpki: new Set(["33".repeat(32)]) },
        ),
      });
    };
    const disclosed = (version: string) => `<!doctype html><html><head><meta name="generator" content="WordPress ${version}"><meta http-equiv="Content-Security-Policy" content="default-src 'self'"></head><body>ok</body></html>`;
    const owner = await page(disclosed("6.7.10"), "owner");
    const finding = owner.report.findings.find((item) => item.id === "WP_CVE_2026_119977");
    expect(owner.report.blockDeploy).toBe(true);
    expect(finding?.recommendationOnly).toBe(false);
    expect(finding?.severity).toBe("critical");
    expect(finding?.summary).toMatch(/6\.7\.11/);
    expect(finding?.why).toMatch(/Known Exploited Vulnerabilities/);
    expect(owner.report.checks.vulns?.find((row) => row.advisoryId === "WORDPRESS-CVE-2026-119977")?.status).toBe("vulnerable");
    const visitor = await page(disclosed("6.7.10"), "visitor");
    expect(visitor.report.blockDeploy).toBe(false);
    expect(visitor.report.findings.find((item) => item.id === "WP_CVE_2026_119977")?.recommendationOnly).toBe(true);
    const fixed = await page(disclosed("6.7.11"), "owner");
    expect(fixed.report.findings.some((item) => item.id === "WP_CVE_2026_119977")).toBe(false);
    expect(fixed.report.blockDeploy).toBe(false);
    expect(fixed.report.findings.some((item) => item.id === "WP_FINGERPRINT")).toBe(true);
    const hidden = await page("<!doctype html><html><head><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'\"></head><body>wp-content/themes</body></html>", "owner");
    expect(hidden.report.findings.some((item) => item.id === "WP_FINGERPRINT")).toBe(true);
    expect(hidden.report.findings.some((item) => item.id === "WP_CVE_2026_119977")).toBe(false);
    expect(hidden.report.blockDeploy).toBe(false);
  });

  it("blocks a disclosed WordPress core version below the CVE-2026-87902 line", async () => {
    const page = (body: string, audience: "owner" | "visitor") => {
      const fetchImpl: typeof fetch = async () => new Response(body, {
        status: 200,
        headers: { "content-security-policy": "default-src 'self'" },
      });
      return scanUrl("https://example.com/", {
        audience,
        lookup: async () => ["203.0.113.10"],
        fetchImpl,
        now,
        inspectChain: async () => evaluateCertificateChain(
          [leaf(), { ...leaf(), subject: "CN=Root", issuer: "CN=Root", selfSigned: true, sanDns: [], spkiSha256: "33".repeat(32) }],
          { host: "example.com", now, trustedSpki: new Set(["33".repeat(32)]) },
        ),
      });
    };
    const disclosed = (version: string) => `<!doctype html><html><head><meta name="generator" content="WordPress ${version}"><meta http-equiv="Content-Security-Policy" content="default-src 'self'"></head><body>ok</body></html>`;
    const owner = await page(disclosed("6.7.8"), "owner");
    const finding = owner.report.findings.find((item) => item.id === "WP_CVE_2026_87902");
    expect(owner.report.blockDeploy).toBe(true);
    expect(finding?.recommendationOnly).toBe(false);
    expect(finding?.severity).toBe("critical");
    expect(finding?.summary).toMatch(/6\.7\.9/);
    expect(finding?.why).toMatch(/Known Exploited Vulnerabilities/);
    expect(owner.report.checks.vulns?.find((row) => row.advisoryId === "WORDPRESS-CVE-2026-87902")?.status).toBe("vulnerable");
    expect(owner.report.findings.some((item) => item.id === "WP_CVE_2026_119977")).toBe(true);
    const visitor = await page(disclosed("6.7.8"), "visitor");
    expect(visitor.report.blockDeploy).toBe(false);
    expect(visitor.report.findings.find((item) => item.id === "WP_CVE_2026_87902")?.recommendationOnly).toBe(true);
    const patchedFor87902 = await page(disclosed("6.7.10"), "owner");
    expect(patchedFor87902.report.findings.some((item) => item.id === "WP_CVE_2026_87902")).toBe(false);
    expect(patchedFor87902.report.findings.some((item) => item.id === "WP_CVE_2026_119977")).toBe(true);
    const fixed = await page(disclosed("6.7.11"), "owner");
    expect(fixed.report.findings.some((item) => item.id === "WP_CVE_2026_87902")).toBe(false);
    expect(fixed.report.findings.some((item) => item.id === "WP_CVE_2026_119977")).toBe(false);
    const hidden = await page("<!doctype html><html><head><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'\"></head><body>wp-content/themes</body></html>", "owner");
    expect(hidden.report.findings.some((item) => item.id === "WP_CVE_2026_87902")).toBe(false);
  });

  it("reports an injected key-exchange observation and still refuses a blocked address", async () => {
    const fetchImpl: typeof fetch = async () => new Response(html, {
      status: 200,
      headers: { "content-security-policy": "default-src 'self'" },
    });
    const chain = async () => evaluateCertificateChain(
      [leaf(), { ...leaf(), subject: "CN=Root", issuer: "CN=Root", selfSigned: true, sanDns: [], spkiSha256: "33".repeat(32) }],
      { host: "example.com", now, trustedSpki: new Set(["33".repeat(32)]) },
    );
    const seen = await scanUrl("https://example.com/", {
      audience: "visitor",
      lookup: async () => ["203.0.113.10"],
      fetchImpl,
      now,
      inspectChain: chain,
      observeKeyExchange: async () => ({
        status: "hybrid",
        group: "X25519MLKEM768",
        source: "probe",
        note: "A handshake that offered only X25519MLKEM768 completed.",
      }),
    });
    const finding = seen.report.findings.find((item) => item.id === "TLS_PQC_KEY_EXCHANGE");
    expect(finding?.severity).toBe("informational");
    expect(finding?.recommendationOnly).toBe(true);
    expect(finding?.evidence).toContain("X25519MLKEM768");
    expect(seen.report.blockDeploy).toBe(false);
    expect(JSON.stringify(finding)).not.toMatch(/\bcompliant\b/i);
    expect(JSON.stringify(finding)).not.toMatch(/\bcertified\b/i);
    await expect(scanUrl("https://example.com/", {
      audience: "visitor",
      lookup: async () => ["203.0.113.10"],
      fetchImpl,
      now,
      inspectChain: chain,
      observeKeyExchange: async () => {
        throw new UrlRejected("Address is not allowed");
      },
    })).rejects.toThrow(/not allowed/);
  });
});
