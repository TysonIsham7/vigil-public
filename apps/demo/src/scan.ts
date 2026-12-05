import { DEFAULT_LIMITS, scanFilesWithPrompt, type Report } from "@vigil/core";
import { INTEL_VERSION } from "@vigil/intel";
import { scanUrl, type AddressLookup } from "@vigil/netcheck";
import { collectFiles } from "../../cli/src/files.js";
import { formatHuman } from "../../cli/src/format.js";
import { fixtureDir } from "./fixture.js";
import { assertPublicHttpUrl } from "./guard.js";

/** Page-fetch budget passed into the real visitor scan. */
export const CHECK_URL_MS = 8_000;

/** Same file scan as `vigil scan fixtures/vulnerable`. */
export async function scanSample(dir = fixtureDir(), now = new Date()): Promise<Report> {
  const files = collectFiles(dir);
  const { report } = await scanFilesWithPrompt(files, {
    sourceType: "files",
    now,
    intelVersion: INTEL_VERSION,
  });
  return report;
}

export function formatReport(report: Report): string {
  return formatHuman(report);
}

/** Visitor check. Callers leave fetch unset so the dial uses the pinned address. */
export async function checkVisitorUrl(
  input: string,
  options: { lookup?: AddressLookup; fetchImpl?: typeof fetch; timeoutMs?: number } = {},
): Promise<Report> {
  const timeoutMs = options.timeoutMs ?? CHECK_URL_MS;
  await assertPublicHttpUrl(input, options.lookup);
  const { report } = await scanUrl(input, {
    audience: "visitor",
    limits: { ...DEFAULT_LIMITS, wallClockMs: timeoutMs },
    ...(options.lookup ? { lookup: options.lookup } : {}),
    ...(options.fetchImpl ? { fetchImpl: options.fetchImpl } : {}),
  });
  return report;
}
