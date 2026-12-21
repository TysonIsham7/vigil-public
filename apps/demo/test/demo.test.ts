import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";
import { UrlRejected } from "@vigil/core";
import { main } from "../../cli/src/main.js";
import { assertPublicHttpUrl } from "../src/guard.js";
import { clientKey, handle } from "../src/handle.js";
import { createLimiter } from "../src/limit.js";
import { formatReport, scanSample } from "../src/scan.js";
import { visitorSummary } from "../src/visitor.js";
import type { Report } from "@vigil/core";

const repoFixture = join(import.meta.dirname, "../../../fixtures/vulnerable");
const open = createLimiter(100, 100, 60_000);

const privateTargets = [
  "http://127.0.0.1/",
  "http://10.0.0.1/",
  "http://192.168.1.1/",
  "http://172.16.0.1/",
  "http://169.254.169.254/",
  "http://0.0.0.0/",
  "http://100.64.0.1/",
  "http://[::1]/",
  "http://[fe80::1]/",
  "http://[fc00::1]/",
  "http://[::ffff:127.0.0.1]/",
  "http://[::ffff:7f00:1]/",
  "http://2130706433/",
  "http://0177.0.0.1/",
  "http://localhost/",
  "http://foo.localhost/",
  "http://metadata/",
  "http://metadata.google.internal/",
  "http://foo.internal/",
  "http://user:pass@example.com/",
  "file:///tmp/x",
  "ftp://example.com/",
];

function post(body: unknown, deps: Parameters<typeof handle>[1] = {}): Promise<Response> {
  return handle(new Request("http://demo.local/api/scan", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  }), { limiter: open, fixtureDir: repoFixture, ...deps });
}

describe("sample scan", () => {
  it("matches vigil scan of the vulnerable fixture and blocks deploy", async () => {
    const now = new Date("2026-12-05T00:00:00.000Z");
    const demo = await scanSample(repoFixture, now);
    let out = "";
    const code = await main(["scan", repoFixture, "--json"], {
      stdout: (text) => { out += text; },
      stderr: () => undefined,
    }, { now });
    expect(code).toBe(2);
    const cli = JSON.parse(out) as typeof demo;
    demo.id = "same";
    cli.id = "same";
    expect(demo).toEqual(cli);
    expect(demo.verdict).toBe("block");
    expect(demo.blockDeploy).toBe(true);
    const text = formatReport(demo);
    expect(text).toContain("verdict: block");
    expect(text).toContain("block_deploy: true");
    expect(text).not.toContain("AKIAIOSFODNN7EXAMPLE");
  });

  it("returns the block verdict from the function", async () => {
    const response = await post({ action: "sample" });
    expect(response.status).toBe(200);
    const body = await response.json() as {
      ok: boolean;
      verdict: string;
      block_deploy: boolean;
      text: string;
      report: { blockDeploy: boolean; findings: unknown[] };
    };
    expect(body.ok).toBe(true);
    expect(body.verdict).toBe("block");
    expect(body.block_deploy).toBe(true);
    expect(body.report.blockDeploy).toBe(true);
    expect(body.report.findings.length).toBeGreaterThan(0);
    expect(body.text).toContain("verdict: block");
    expect(body.text).toContain("block_deploy: true");
    expect(JSON.stringify(body)).not.toContain("AKIAIOSFODNN7EXAMPLE");
  });
});

describe("SSRF guard", () => {
  it("rejects private, loopback, link-local, and metadata targets", async () => {
    for (const target of privateTargets) {
      await expect(assertPublicHttpUrl(target), target).rejects.toBeInstanceOf(UrlRejected);
    }
    await expect(assertPublicHttpUrl("https://example.com/", async () => ["10.1.1.1"])).rejects.toBeInstanceOf(UrlRejected);
    await expect(assertPublicHttpUrl("https://example.com/", async () => ["203.0.113.5", "169.254.169.254"])).rejects.toBeInstanceOf(UrlRejected);
    await expect(assertPublicHttpUrl("https://example.com/", async () => ["::1"])).rejects.toBeInstanceOf(UrlRejected);
    await expect(assertPublicHttpUrl("")).rejects.toBeInstanceOf(UrlRejected);
    await expect(assertPublicHttpUrl(`https://example.com/${"a".repeat(3000)}`)).rejects.toBeInstanceOf(UrlRejected);
    await expect(assertPublicHttpUrl("https://example.com/\n")).rejects.toBeInstanceOf(UrlRejected);
  });

  it("accepts a public address without dialing it", async () => {
    const url = await assertPublicHttpUrl("https://example.com/path", async () => ["203.0.113.10"]);
    expect(url.protocol).toBe("https:");
    expect(url.hostname).toBe("example.com");
  });

  it("adds https to a bare host and keeps an explicit http URL", async () => {
    const lookup = async () => ["203.0.113.10"];
    const host = await assertPublicHttpUrl("x.com", lookup);
    expect(host.protocol).toBe("https:");
    expect(host.hostname).toBe("x.com");
    const path = await assertPublicHttpUrl("example.com/path", lookup);
    expect(path.protocol).toBe("https:");
    expect(path.hostname).toBe("example.com");
    expect(path.pathname).toBe("/path");
    const http = await assertPublicHttpUrl("http://example.com/a", lookup);
    expect(http.protocol).toBe("http:");
    expect(http.hostname).toBe("example.com");
    expect(http.pathname).toBe("/a");
  });

  it("refuses other schemes and a bare private address after normalization", async () => {
    for (const target of ["ftp://example.com/", "javascript:alert(1)", "file:///tmp/x"]) {
      await expect(assertPublicHttpUrl(target), target).rejects.toBeInstanceOf(UrlRejected);
    }
    await expect(assertPublicHttpUrl("127.0.0.1")).rejects.toBeInstanceOf(UrlRejected);
    await expect(assertPublicHttpUrl("169.254.169.254")).rejects.toBeInstanceOf(UrlRejected);
    let fetched = false;
    const fetchImpl: typeof fetch = async () => {
      fetched = true;
      return new Response("no");
    };
    const looked: string[] = [];
    const lookup = async (host: string) => {
      looked.push(host);
      return ["10.1.1.1"];
    };
    const bareIp = await post({ action: "check-url", url: "127.0.0.1" }, { fetchImpl, lookup });
    const linkLocal = await post({ action: "check-url", url: "169.254.169.254" }, { fetchImpl, lookup });
    const ftp = await post({ action: "check-url", url: "ftp://example.com/" }, { fetchImpl, lookup });
    const bareHost = await post({ action: "check-url", url: "example.com/path" }, { fetchImpl, lookup });
    expect(bareIp.status).toBe(400);
    expect(linkLocal.status).toBe(400);
    expect(ftp.status).toBe(400);
    expect(bareHost.status).toBe(400);
    expect(fetched).toBe(false);
    expect(looked).toEqual(["example.com"]);
  });

  it("does not fetch a private target from the function", async () => {
    let fetched = false;
    const fetchImpl: typeof fetch = async () => {
      fetched = true;
      return new Response("no");
    };
    const lookup = async () => ["10.1.1.1"];
    const literal = await post({ action: "check-url", url: "http://127.0.0.1/" }, { fetchImpl, lookup });
    const resolved = await post({ action: "check-url", url: "https://example.com/" }, { fetchImpl, lookup });
    const metadata = await post({ action: "check-url", url: "http://metadata.google.internal/" }, { fetchImpl, lookup });
    expect(literal.status).toBe(400);
    expect(resolved.status).toBe(400);
    expect(metadata.status).toBe(400);
    expect(fetched).toBe(false);
    const message = await literal.json() as { error: string };
    expect(message.error).toMatch(/not allowed/i);
    expect(message.error).not.toMatch(/fixtures|\/tmp|\/home/);
  });
});

describe("function limits", () => {
  it("lists actions on GET and rejects other methods", async () => {
    const listed = await handle(new Request("http://demo.local/api/scan"));
    expect(listed.status).toBe(200);
    const body = await listed.json() as { actions: string[] };
    expect(body.actions).toEqual(["sample", "check-url"]);
    const posted = await handle(new Request("http://demo.local/api/scan", { method: "PUT" }));
    expect(posted.status).toBe(405);
  });

  it("stops a slow URL check at the deadline", async () => {
    const fetchImpl: typeof fetch = () => new Promise(() => undefined);
    const response = await post({ action: "check-url", url: "https://example.com/" }, {
      lookup: async () => ["203.0.113.10"],
      fetchImpl,
      checkTimeoutMs: 30,
      checkDeadlineMs: 40,
    });
    expect(response.status).toBe(504);
    const body = await response.json() as { error: string };
    expect(body.error).toMatch(/timed out/i);
  });

  it("rate limits a client and the instance", async () => {
    const clients = createLimiter(2, 5, 60_000);
    expect(clients.take("a", 0)).toBe(true);
    expect(clients.take("a", 1)).toBe(true);
    expect(clients.take("a", 2)).toBe(false);
    expect(clients.take("a", 60_001)).toBe(true);
    const instance = createLimiter(10, 2, 60_000);
    expect(instance.take("a", 0)).toBe(true);
    expect(instance.take("b", 0)).toBe(true);
    expect(instance.take("c", 0)).toBe(false);
    const response = await post({ action: "sample" }, { limiter: createLimiter(0, 1, 60_000) });
    expect(response.status).toBe(429);
  });

  it("hashes the forwarded client and does not keep the address in the key", () => {
    const left = clientKey(new Request("http://demo.local/api/scan", {
      headers: { "x-forwarded-for": "203.0.113.10, 198.51.100.2" },
    }));
    const right = clientKey(new Request("http://demo.local/api/scan", {
      headers: { "x-forwarded-for": "198.51.100.20" },
    }));
    expect(left).not.toContain("203.0.113");
    expect(left).not.toBe(right);
    expect(clientKey(new Request("http://demo.local/api/scan"))).toBe("anon");
  });
});

describe("visitor summary", () => {
  function report(overrides: {
    findings?: { id: string }[];
    distrusted?: { name: string; spkiSha256: string }[];
    issuer?: string;
    lookalike?: { brand: string; confidence: "high" | "medium"; reason: string };
    ageDays?: number | null;
    credentialForm?: boolean;
  }): Report {
    return {
      findings: overrides.findings ?? [],
      checks: {
        cert: {
          issuer: overrides.issuer,
          distrusted: overrides.distrusted ?? [],
        },
        domain: {
          lookalike: overrides.lookalike,
          ageDays: overrides.ageDays,
          credentialForm: overrides.credentialForm ?? false,
        },
      },
    } as Report;
  }

  it("shows the chain, blocked keys, lookalike, and a young sign-in", () => {
    const summary = visitorSummary(report({
      issuer: "CN=Root",
      distrusted: [{ name: "EM DV TLS CA - G3B", spkiSha256: "abc" }],
      lookalike: { brand: "Example", confidence: "high", reason: "one character off" },
      ageDays: 2,
      credentialForm: true,
    }), [{ subject: "CN=leaf", issuer: "CN=Root" }]);
    expect(summary.chain).toEqual([{ subject: "CN=leaf", issuer: "CN=Root" }]);
    expect(summary.issuer).toBe("CN=Root");
    expect(summary.blockedKeys).toEqual(["EM DV TLS CA - G3B"]);
    expect(summary.lookalike?.brand).toBe("Example");
    expect(summary.youngSignIn).toBe(true);
    expect(summary.credentialForm).toBe(true);
  });

  it("leaves an old public site unmarked", () => {
    const summary = visitorSummary(report({ ageDays: 4000, credentialForm: true }), []);
    expect(summary.blockedKeys).toEqual([]);
    expect(summary.lookalike).toBeNull();
    expect(summary.youngSignIn).toBe(false);
    expect(summary.ageDays).toBe(4000);
  });

  it("uses the young-login finding when age is missing", () => {
    const summary = visitorSummary(report({
      findings: [{ id: "DOMAIN_NEW_LOGIN" }],
      ageDays: null,
      credentialForm: false,
    }), []);
    expect(summary.youngSignIn).toBe(true);
  });
});

describe("vercel entry", () => {
  it("keeps a source function and leaves runtime to the project Node version", () => {
    const config = JSON.parse(readFileSync(join(import.meta.dirname, "../vercel.json"), "utf8")) as {
      buildCommand: string;
      outputDirectory: string;
      functions: { "api/scan.mjs": { maxDuration?: number; runtime?: string } };
    };
    expect(config.buildCommand).toBe("node scripts/build.mjs");
    expect(config.outputDirectory).toBe("public");
    expect(config.functions["api/scan.mjs"].maxDuration).toBe(20);
    expect(config.functions["api/scan.mjs"].runtime).toBeUndefined();
    const entry = readFileSync(join(import.meta.dirname, "../api/scan.mjs"), "utf8");
    expect(entry).toContain("./scan.bundle.mjs");
    const page = readFileSync(join(import.meta.dirname, "../public/index.html"), "utf8");
    expect(page).toContain("Certificate chain");
    expect(page).toContain("Blocked keys");
    expect(page).toContain("Lookalike domains");
    expect(page).toContain("Young sign-in domains");
    const hosted = JSON.parse(readFileSync(join(import.meta.dirname, "../../../vercel.json"), "utf8")) as {
      framework: string;
      outputDirectory?: string;
      functions: { "server.mjs": { maxDuration?: number; runtime?: string } };
    };
    expect(hosted.framework).toBe("node");
    expect(hosted.outputDirectory).toBeUndefined();
    expect(hosted.functions["server.mjs"].maxDuration).toBe(20);
    expect(hosted.functions["server.mjs"].runtime).toBeUndefined();
  });
});

describe("bundled function", () => {
  it("blocks the copied sample and rejects a private URL", () => {
    const built = spawnSync(process.execPath, ["apps/demo/scripts/build.mjs"], {
      cwd: join(import.meta.dirname, "../../.."),
      encoding: "utf8",
    });
    expect(built.status, built.stderr).toBe(0);
    const root = mkdtempSync(join(tmpdir(), "vigil-demo-"));
    try {
      spawnSync("cp", ["-R", join(import.meta.dirname, "../api"), join(root, "api")], { stdio: "inherit" });
      spawnSync("cp", ["-R", join(import.meta.dirname, "../fixtures"), join(root, "fixtures")], { stdio: "inherit" });
      spawnSync("cp", ["-R", join(import.meta.dirname, "../certs"), join(root, "certs")], { stdio: "inherit" });
      const href = pathToFileURL(join(root, "api/scan.mjs")).href;
      const script = `
        import server, { caBundleReady } from ${JSON.stringify(href)};
        const sample = await server.fetch(new Request("http://demo.local/api/scan", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ action: "sample" }),
        }));
        const sampleBody = await sample.json();
        const blocked = await server.fetch(new Request("http://demo.local/api/scan", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ action: "check-url", url: "http://127.0.0.1/" }),
        }));
        const blockedBody = await blocked.json();
        const encoded = JSON.stringify(sampleBody);
        process.stdout.write(JSON.stringify({
          sampleStatus: sample.status,
          verdict: sampleBody.verdict,
          block_deploy: sampleBody.block_deploy,
          hasVerdict: sampleBody.text.includes("verdict: block"),
          hasFlag: sampleBody.text.includes("block_deploy: true"),
          leaked: encoded.includes("AKIAIOSFODNN7EXAMPLE"),
          blockedStatus: blocked.status,
          blockedOk: blockedBody.ok,
          ca: caBundleReady(),
        }));
      `;
      const ran = spawnSync(process.execPath, ["--input-type=module", "-e", script], {
        cwd: root,
        encoding: "utf8",
      });
      expect(ran.status, ran.stderr).toBe(0);
      const body = JSON.parse(ran.stdout) as {
        sampleStatus: number;
        verdict: string;
        block_deploy: boolean;
        hasVerdict: boolean;
        hasFlag: boolean;
        leaked: boolean;
        blockedStatus: number;
        blockedOk: boolean;
        ca: boolean;
      };
      expect(body.sampleStatus).toBe(200);
      expect(body.verdict).toBe("block");
      expect(body.block_deploy).toBe(true);
      expect(body.hasVerdict).toBe(true);
      expect(body.hasFlag).toBe(true);
      expect(body.leaked).toBe(false);
      expect(body.blockedStatus).toBe(400);
      expect(body.blockedOk).toBe(false);
      expect(body.ca).toBe(true);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }, 60_000);
});
