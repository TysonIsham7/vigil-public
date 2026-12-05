import { existsSync } from "node:fs";
import { join } from "node:path";

/** Directory scanned by `vigil scan fixtures/vulnerable`. */
export function fixtureDir(): string {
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
