import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { main } from "../src/main.js";

describe("pqc-inventory command", () => {
  it("prints a table and JSON and does not block", async () => {
    const dir = mkdtempSync(join(tmpdir(), "vigil-pqc-cli-"));
    writeFileSync(join(dir, "leaf.ts"), 'const curve = "prime256v1";\nconst group = "X25519Kyber768Draft00";\n');
    const output = io();
    expect(await main(["pqc-inventory", dir], output)).toBe(0);
    expect(output.text()).toContain("not a compliance claim");
    expect(output.text()).toContain("prime256v1");
    expect(output.text()).toContain("legacy-draft");
    expect(output.text()).not.toMatch(/\bcompliant\b/i);
    expect(output.text()).not.toMatch(/\bcertified\b/i);

    const json = io();
    expect(await main(["pqc-inventory", dir, "--json"], json)).toBe(0);
    const report = JSON.parse(json.text()) as {
      counts: { classical: number; "legacy-draft": number };
      entries: { algorithm: string; family: string }[];
    };
    expect(report.counts.classical).toBe(1);
    expect(report.counts["legacy-draft"]).toBe(1);
    expect(report.entries.map((entry) => entry.algorithm).sort()).toEqual(["P-256", "X25519Kyber768Draft00"]);

    const missing = io();
    expect(await main(["pqc-inventory", join(dir, "missing")], missing)).toBe(1);
    expect(missing.error()).toMatch(/not found/);
  });
});

function io() {
  let out = "";
  let err = "";
  return {
    stdout: (text: string) => {
      out += text;
    },
    stderr: (text: string) => {
      err += text;
    },
    text: () => out,
    error: () => err,
  };
}
