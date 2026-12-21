import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sampleAppJs, sampleIndexHtml } from "./sample-fixture.js";

/** Writes the sample project where the hosted server has no fixture files. */
export function materializeSampleFixture(): string {
  const dir = join(tmpdir(), "vigil-demo-sample");
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "index.html"), sampleIndexHtml());
  writeFileSync(join(dir, "app.js"), sampleAppJs());
  return dir;
}

/** Directory scanned by `vigil scan fixtures/vulnerable`. */
export function fixtureDir(): string {
  if (process.env.VIGIL_CA === "node") return materializeSampleFixture();
  const here = import.meta.dirname;
  const candidates = [
    join(here, "../../../fixtures/vulnerable"),
    join(here, "../../fixtures/vulnerable"),
    join(here, "../fixtures/vulnerable"),
    join(here, "fixtures/vulnerable"),
    join(process.cwd(), "fixtures/vulnerable"),
  ];
  for (const candidate of candidates) {
    if (existsSync(join(candidate, "index.html")) && existsSync(join(candidate, "app.js"))) return candidate;
  }
  throw new Error("Sample fixture was not found");
}
