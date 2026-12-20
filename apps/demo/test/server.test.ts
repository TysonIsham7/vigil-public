import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const repo = join(import.meta.dirname, "../../..");

const privateTargets = [
  "http://127.0.0.1/",
  "http://10.0.0.1/",
  "http://192.168.1.1/",
  "http://172.16.0.1/",
  "http://169.254.169.254/",
  "http://[::1]/",
  "http://localhost/",
  "http://metadata.google.internal/",
  "http://0.0.0.0/",
];

function startServer(): Promise<{ port: number; child: ChildProcess; stop: () => void }> {
  const child = spawn(process.execPath, ["server.mjs"], {
    cwd: repo,
    env: { PATH: process.env.PATH ?? "", HOST: "127.0.0.1", PORT: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let output = "";
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error("server did not listen"));
    }, 30_000);
    let settled = false;
    child.stdout?.on("data", (chunk: Buffer) => {
      output += chunk.toString();
      const match = /vigil demo listening on port (\d+)/.exec(output);
      if (!match?.[1] || settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({
        port: Number(match[1]),
        child,
        stop: () => child.kill(),
      });
    });
    child.on("exit", () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new Error("server exited before listening"));
    });
  });
}

async function post(port: number, body: unknown): Promise<{ status: number; payload: { error?: string; verdict?: string; block_deploy?: boolean; text?: string } }> {
  const response = await fetch(`http://127.0.0.1:${port}/api/scan`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  return { status: response.status, payload: await response.json() as { error?: string; verdict?: string; block_deploy?: boolean; text?: string } };
}

describe("hosted demo server", () => {
  it("serves the page, blocks the sample, refuses private targets, and rate limits", async () => {
    const built = spawnSync(process.execPath, ["apps/demo/scripts/build.mjs"], {
      cwd: repo,
      encoding: "utf8",
    });
    expect(built.status, built.stderr).toBe(0);
    const server = await startServer();
    try {
      const page = await fetch(`http://127.0.0.1:${server.port}/`);
      const html = await page.text();
      expect(page.status).toBe(200);
      expect(html).toContain("Scan the sample project");
      expect(html).not.toContain("AKIAIOSFODNN7EXAMPLE");
      const escaped = await fetch(`http://127.0.0.1:${server.port}/%2e%2e/package.json`);
      expect(escaped.status).toBe(404);
      const outside = await fetch(`http://127.0.0.1:${server.port}/../package.json`);
      expect(outside.status).toBe(404);
      const sample = await post(server.port, { action: "sample" });
      expect(sample.status).toBe(200);
      expect(sample.payload.verdict).toBe("block");
      expect(sample.payload.block_deploy).toBe(true);
      expect(sample.payload.text).toContain("verdict: block");
      expect(JSON.stringify(sample.payload)).not.toContain("AKIAIOSFODNN7EXAMPLE");
      for (const target of privateTargets) {
        const blocked = await post(server.port, { action: "check-url", url: target });
        expect(blocked.status, target).toBe(400);
        expect(blocked.payload.error).toMatch(/not allowed/i);
        expect(blocked.payload.error ?? "").not.toMatch(/fixtures|\/tmp|\/home/);
      }
      const limited = await post(server.port, { action: "check-url", url: "http://127.0.0.1/" });
      expect(limited.status).toBe(429);
      expect(limited.payload.error).toMatch(/too many/i);
    } finally {
      server.stop();
    }
  }, 60_000);
});
