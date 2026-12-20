import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import type { Report } from "@vigil/core";
import { scanSample } from "../src/scan.js";
import { materializeSampleFixture } from "../src/fixture.js";
import { sampleAppJs, sampleIndexHtml } from "../src/sample-fixture.js";

const repo = join(import.meta.dirname, "../../..");
const realFixture = join(repo, "fixtures/vulnerable");

function shape(report: Report) {
  return {
    verdict: report.verdict,
    block: report.blockDeploy,
    findings: report.findings.map((finding) => [
      finding.id,
      finding.file,
      finding.line,
      finding.severity,
      finding.recommendationOnly,
      finding.title,
    ]),
  };
}

describe("assembled sample", () => {
  it("matches the fixture bytes and the real scan", async () => {
    expect(sampleAppJs()).toBe(readFileSync(join(realFixture, "app.js"), "utf8"));
    expect(sampleIndexHtml()).toBe(readFileSync(join(realFixture, "index.html"), "utf8"));
    const now = new Date("2026-12-16T00:00:00.000Z");
    const real = await scanSample(realFixture, now);
    const previous = process.env.VIGIL_CA;
    process.env.VIGIL_CA = "node";
    try {
      const assembled = await scanSample(materializeSampleFixture(), now);
      expect(shape(assembled)).toEqual(shape(real));
      expect(assembled.verdict).toBe("block");
      expect(assembled.blockDeploy).toBe(true);
      expect(assembled.findings).toHaveLength(19);
    } finally {
      if (previous === undefined) delete process.env.VIGIL_CA;
      else process.env.VIGIL_CA = previous;
    }
  });
});

function walk(dir: string, files: string[] = []): string[] {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) walk(full, files);
    else if (entry.isFile()) files.push(full);
  }
  return files;
}

function startHost(): Promise<{ port: number; child: ChildProcess; stop: () => void }> {
  const child = spawn(process.execPath, ["server.mjs"], {
    cwd: join(repo, "host"),
    env: { PATH: process.env.PATH ?? "", HOST: "127.0.0.1", PORT: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let output = "";
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error("hosted server did not listen"));
    }, 30_000);
    let settled = false;
    child.stdout?.on("data", (chunk: Buffer) => {
      output += chunk.toString();
      const match = /vigil demo listening on port (\d+)/.exec(output);
      if (!match?.[1] || settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ port: Number(match[1]), child, stop: () => child.kill() });
    });
    child.on("exit", () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new Error("hosted server exited before listening"));
    });
  });
}

describe("published host bundle", () => {
  it("ships no tests, fixtures, docs, or secret-shaped text, and still blocks the sample", async () => {
    const built = spawnSync(process.execPath, ["apps/demo/scripts/build.mjs"], {
      cwd: repo,
      encoding: "utf8",
    });
    expect(built.status, built.stderr).toBe(0);
    const host = join(repo, "host");
    const names = walk(host).map((file) => file.slice(host.length + 1).replaceAll("\\", "/"));
    expect(names.some((name) => name.endsWith(".pem"))).toBe(false);
    expect(names.some((name) => name.includes("fixture"))).toBe(false);
    expect(names.some((name) => name.startsWith("docs/") || name.endsWith(".md"))).toBe(false);
    expect(names.some((name) => name.includes(".test."))).toBe(false);
    const banned = ["AKIAIOSFODNN7EXAMPLE", "-----BEGIN PRIVATE KEY-----", "sk-vigilTestKeyPlaceholder1234567890"];
    for (const file of walk(host)) {
      if (!statSync(file).isFile()) continue;
      const text = readFileSync(file, "utf8");
      for (const secret of banned) expect(text, file).not.toContain(secret);
    }
    const server = await startHost();
    try {
      const response = await fetch(`http://127.0.0.1:${server.port}/api/scan`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ action: "sample" }),
      });
      const body = await response.json() as { verdict?: string; block_deploy?: boolean; report?: { findings?: unknown[] } };
      expect(response.status).toBe(200);
      expect(body.verdict).toBe("block");
      expect(body.block_deploy).toBe(true);
      expect(body.report?.findings).toHaveLength(19);
      expect(JSON.stringify(body)).not.toContain("AKIAIOSFODNN7EXAMPLE");
    } finally {
      server.stop();
    }
  }, 60_000);
});
