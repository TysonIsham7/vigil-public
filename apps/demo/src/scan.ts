import tls from "node:tls";
import { DEFAULT_LIMITS, scanFilesWithPrompt, type Report } from "@vigil/core";
import { INTEL_VERSION } from "@vigil/intel";
import {
  anchorSpkiHashes,
  connectPeer,
  evaluateCertificateChain,
  observePqcKeyExchange,
  readMozillaPem,
  scanUrl,
  urlScanGroups,
  type AddressLookup,
} from "@vigil/netcheck";
import { collectPathFiles as collectFiles } from "../../cli/src/files-walk.js";
import { formatHuman } from "../../cli/src/format.js";
import { fixtureDir } from "./fixture.js";
import { assertPublicHttpUrl } from "./guard.js";
import type { ChainLink } from "./visitor.js";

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

/** Mozilla bundle, unless this process is the hosted build. */
export function visitorCaPem(override?: string): string {
  if (override) return override;
  if (process.env.VIGIL_CA === "node") return tls.rootCertificates.join("\n");
  return readMozillaPem();
}

/** Visitor check. Callers leave fetch unset so the dial uses the pinned address. */
export async function checkVisitorUrl(
  input: string,
  options: { lookup?: AddressLookup; fetchImpl?: typeof fetch; timeoutMs?: number; caPem?: string } = {},
): Promise<{ report: Report; chain: ChainLink[] }> {
  const timeoutMs = options.timeoutMs ?? CHECK_URL_MS;
  await assertPublicHttpUrl(input, options.lookup);
  const chain: ChainLink[] = [];
  let namedGroup: string | null = null;
  const { report } = await scanUrl(input, {
    audience: "visitor",
    limits: { ...DEFAULT_LIMITS, wallClockMs: timeoutMs },
    ...(options.lookup ? { lookup: options.lookup } : {}),
    ...(options.fetchImpl ? { fetchImpl: options.fetchImpl } : {}),
    inspectChain: async (host, port) => {
      const pem = visitorCaPem(options.caPem);
      const groups = urlScanGroups();
      const peer = await connectPeer(host, port, pem, 10_000, options.lookup, groups);
      namedGroup = peer.namedGroup;
      for (const cert of peer.certs) chain.push({ subject: cert.subject, issuer: cert.issuer });
      return evaluateCertificateChain(peer.certs, {
        host,
        now: new Date(),
        trustedSpki: anchorSpkiHashes(pem),
      });
    },
    observeKeyExchange: (host, port) => observePqcKeyExchange(host, port, {
      ...(options.lookup ? { lookup: options.lookup } : {}),
      primary: { namedGroup },
      timeoutMs: 5_000,
    }),
  });
  return { report, chain };
}
