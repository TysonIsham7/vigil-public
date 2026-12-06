import { execFile } from "node:child_process";
import tls from "node:tls";
import { promisify } from "node:util";
import { isIpLiteral, UrlRejected, type Finding } from "@vigil/core";
import { namedGroupFromSocket } from "./cert.js";
import { pinAddress, pinnedLookup, systemLookup, type AddressLookup, type PinnedAddress } from "./fetch.js";
import { netFinding } from "./finding.js";

const execFileAsync = promisify(execFile);

/** Final hybrid groups. Names match OpenSSL 3.5. */
export const HYBRID_GROUP_NAMES = ["X25519MLKEM768", "SecP256r1MLKEM768"] as const;

/** Pre-standard Kyber hybrid. Recognized when a stack still reports it. */
export const LEGACY_DRAFT_GROUP_NAMES = ["X25519Kyber768Draft00"] as const;

export const CLASSICAL_FALLBACK_GROUPS = ["X25519", "prime256v1", "secp384r1"] as const;

const HYBRID = new Set(["x25519mlkem768", "secp256r1mlkem768"]);
const LEGACY_DRAFT = new Set(["x25519kyber768draft00"]);
const CLASSICAL = new Set([
  "x25519",
  "x448",
  "prime256v1",
  "secp256r1",
  "p256",
  "secp384r1",
  "p384",
  "secp521r1",
  "p521",
  "secp224r1",
  "p224",
  "secp256k1",
  "ffdhe2048",
  "ffdhe3072",
  "ffdhe4096",
  "ffdhe6144",
  "ffdhe8192",
]);

export type PqcGroupClass = "hybrid" | "legacy-draft" | "classical" | "unknown";

export interface PqcKeyExchangeObservation {
  status: PqcGroupClass;
  group: string | null;
  source: "node" | "probe" | "openssl" | "none";
  note: string;
}

export interface GroupProbeResult {
  completed: boolean;
  namedGroup: string | null;
}

const supportCache = new Map<string, boolean>();

export function normalizeGroupName(name: string): string {
  return name.trim().toLowerCase().replace(/[_-]/g, "");
}

/** Classify a group name the TLS stack actually reported. Unknown names stay unknown. */
export function classifyGroup(name: string | null | undefined): PqcGroupClass {
  if (!name || !name.trim()) return "unknown";
  const normalized = normalizeGroupName(name);
  if (HYBRID.has(normalized)) return "hybrid";
  if (LEGACY_DRAFT.has(normalized)) return "legacy-draft";
  if (CLASSICAL.has(normalized)) return "classical";
  return "unknown";
}

export function runtimeSupportsGroup(name: string): boolean {
  const cached = supportCache.get(name);
  if (cached !== undefined) return cached;
  try {
    tls.createSecureContext({ ecdhCurve: name });
    supportCache.set(name, true);
    return true;
  } catch {
    supportCache.set(name, false);
    return false;
  }
}

/**
 * Colon-separated groups for a client or server offer.
 * Returns undefined when this runtime cannot offer a hybrid or draft group,
 * so callers keep the stack default instead of dropping groups.
 */
export function groupsForOffer(candidates: readonly string[]): string | undefined {
  const supported = candidates.filter((name) => runtimeSupportsGroup(name));
  const hybrid = supported.some((name) => {
    const kind = classifyGroup(name);
    return kind === "hybrid" || kind === "legacy-draft";
  });
  if (!hybrid) return undefined;
  return supported.join(":");
}

export function urlScanGroups(): string | undefined {
  return groupsForOffer([
    ...HYBRID_GROUP_NAMES,
    ...LEGACY_DRAFT_GROUP_NAMES,
    ...CLASSICAL_FALLBACK_GROUPS,
  ]);
}

export function supportedHybridGroups(): string[] {
  return [...HYBRID_GROUP_NAMES, ...LEGACY_DRAFT_GROUP_NAMES].filter((name) => runtimeSupportsGroup(name));
}

export function opensslSupportsHybridGroups(versionText: string): boolean {
  const match = /OpenSSL\s+(\d+)\.(\d+)(?:\.(\d+))?/.exec(versionText);
  if (!match) return false;
  const major = Number(match[1]);
  const minor = Number(match[2]);
  if (major > 3) return true;
  if (major < 3) return false;
  return minor >= 5;
}

export function groupFromOpenSslText(text: string): string | null {
  const negotiated = /Negotiated TLS1\.3 group:\s*([A-Za-z0-9_:-]+)/.exec(text);
  if (negotiated?.[1]) return negotiated[1];
  const temp = /(?:Server|Peer) Temp Key:\s*([A-Za-z0-9_:-]+)/.exec(text);
  if (temp?.[1]) return temp[1];
  return null;
}

export function keyExchangeFinding(observed: PqcKeyExchangeObservation): Finding {
  const group = observed.group;
  const evidence = group ? `${observed.status} ${group} via ${observed.source}` : `${observed.status} via ${observed.source}`;
  if (observed.status === "hybrid" && group) {
    return netFinding({
      id: "TLS_PQC_KEY_EXCHANGE",
      severity: "informational",
      confidence: "high",
      title: "TLS handshake negotiated a hybrid post-quantum group",
      summary: `This handshake negotiated ${group}, a hybrid post-quantum key exchange. ${observed.note}`,
      why: "CNSA 2.0 names ML-KEM for key establishment. The group is what this runtime observed. This is a readiness note, not a compliance claim.",
      remediation: ["Keep a classical group as a fallback until clients that do not offer a hybrid can still connect."],
      recommendationOnly: true,
      category: "tls",
      evidence,
    });
  }
  if (observed.status === "legacy-draft" && group) {
    return netFinding({
      id: "TLS_PQC_KEY_EXCHANGE",
      severity: "low",
      confidence: "high",
      title: "TLS handshake negotiated a draft hybrid group",
      summary: `This handshake negotiated ${group}, a pre-standard Kyber hybrid. The finalized name is X25519MLKEM768. ${observed.note}`,
      why: "CNSA 2.0 names ML-KEM for key establishment. A draft codepoint is not that algorithm's final name. This is a readiness note, not a compliance claim.",
      remediation: ["Prefer X25519MLKEM768 or SecP256r1MLKEM768 when the TLS stack supports the final hybrid names."],
      recommendationOnly: true,
      category: "tls",
      evidence,
    });
  }
  if (observed.status === "classical" && group) {
    return netFinding({
      id: "TLS_PQC_KEY_EXCHANGE",
      severity: "informational",
      confidence: "high",
      title: "TLS handshake negotiated a classical key exchange",
      summary: `This handshake negotiated ${group}. A hybrid post-quantum group was not observed. ${observed.note}`,
      why: "CNSA 2.0 names ML-KEM for key establishment. This is one handshake from this runtime. It is a readiness note, not a compliance claim.",
      remediation: ["Offer a hybrid group such as X25519MLKEM768, with a classical group still available."],
      recommendationOnly: true,
      category: "tls",
      evidence,
    });
  }
  return netFinding({
    id: "TLS_PQC_KEY_EXCHANGE",
    severity: "informational",
    confidence: "low",
    title: "TLS key exchange group was not exposed",
    summary: observed.note || "The TLS stack did not report a negotiated group. Vigil is not guessing.",
    why: "CNSA 2.0 names ML-KEM for key establishment. When the group name is missing, this check reports unknown. This is a readiness note, not a compliance claim.",
    remediation: ["Re-run the check on a TLS stack that can name the negotiated group, or that can offer one hybrid group at a time."],
    recommendationOnly: true,
    category: "tls",
    evidence,
  });
}

export async function concludeKeyExchange(input: {
  primaryNamedGroup: string | null;
  hybridGroups: readonly string[];
  probe: (group: string) => Promise<GroupProbeResult>;
  readOpenSsl?: () => Promise<string | null>;
}): Promise<PqcKeyExchangeObservation> {
  const primaryClass = classifyGroup(input.primaryNamedGroup);
  if (primaryClass === "hybrid" && input.primaryNamedGroup) {
    return {
      status: "hybrid",
      group: input.primaryNamedGroup,
      source: "node",
      note: "The TLS stack named this group on the handshake.",
    };
  }

  const negotiated: { group: string; kind: PqcGroupClass }[] = [];
  for (const group of input.hybridGroups) {
    let result: GroupProbeResult;
    try {
      result = await input.probe(group);
    } catch (error) {
      if (error instanceof UrlRejected) throw error;
      continue;
    }
    if (!result.completed) continue;
    const offered = classifyGroup(group);
    const reported = classifyGroup(result.namedGroup);
    if (result.namedGroup && reported !== "unknown" && normalizeGroupName(result.namedGroup) !== normalizeGroupName(group)) {
      if (reported === "hybrid" || reported === "legacy-draft") {
        negotiated.push({ group: result.namedGroup, kind: reported });
      }
      continue;
    }
    if (offered === "hybrid" || offered === "legacy-draft") {
      negotiated.push({ group, kind: offered });
    }
  }

  const hybrid = negotiated.find((item) => item.kind === "hybrid");
  if (hybrid) {
    const draftNote = primaryClass === "legacy-draft" && input.primaryNamedGroup
      ? ` The first handshake named ${input.primaryNamedGroup}, a pre-standard draft.`
      : "";
    return {
      status: "hybrid",
      group: hybrid.group,
      source: "probe",
      note: `A handshake that offered only ${hybrid.group} completed.${draftNote}`,
    };
  }

  const draft = negotiated.find((item) => item.kind === "legacy-draft");
  if (draft || (primaryClass === "legacy-draft" && input.primaryNamedGroup)) {
    const group = draft?.group ?? input.primaryNamedGroup;
    return {
      status: "legacy-draft",
      group,
      source: draft ? "probe" : "node",
      note: "The finalized hybrid names were not observed on this check.",
    };
  }

  if (primaryClass === "classical" && input.primaryNamedGroup) {
    const offered = input.hybridGroups.length > 0
      ? "Hybrid-only offers did not complete."
      : "This runtime did not offer a hybrid group.";
    return {
      status: "classical",
      group: input.primaryNamedGroup,
      source: "node",
      note: offered,
    };
  }

  if (input.readOpenSsl) {
    try {
      const named = await input.readOpenSsl();
      const kind = classifyGroup(named);
      if (named && (kind === "hybrid" || kind === "legacy-draft" || kind === "classical")) {
        return {
          status: kind,
          group: named,
          source: "openssl",
          note: "OpenSSL 3.5 or newer reported this group.",
        };
      }
      if (named) {
        return {
          status: "unknown",
          group: named,
          source: "openssl",
          note: `OpenSSL reported ${named}. Vigil does not classify that group name.`,
        };
      }
    } catch (error) {
      if (error instanceof UrlRejected) throw error;
    }
  }

  return {
    status: "unknown",
    group: input.primaryNamedGroup,
    source: "none",
    note: "The TLS stack did not report a negotiated group. Vigil is not guessing.",
  };
}

export interface ObserveKeyExchangeOptions {
  lookup?: AddressLookup;
  timeoutMs?: number;
  /** Set when a pinned handshake already ran. Omit to dial the primary offer here. */
  primary?: { namedGroup: string | null };
  connect?: (input: {
    address: string;
    family: 4 | 6;
    servername?: string;
    port: number;
    groups: string;
    timeoutMs: number;
  }) => Promise<GroupProbeResult>;
  opensslVersion?: () => Promise<string | null>;
  opensslText?: (input: { address: string; family: 4 | 6; servername?: string; port: number; groups: string }) => Promise<string | null>;
}

export async function observePqcKeyExchange(
  host: string,
  port: number,
  options: ObserveKeyExchangeOptions = {},
): Promise<PqcKeyExchangeObservation> {
  const lookup = options.lookup ?? systemLookup;
  const pinned = await pinAddress(host, lookup);
  const timeoutMs = options.timeoutMs ?? 5_000;
  const servername = isIpLiteral(host) ? undefined : host;
  const connect = options.connect ?? ((input) => dialGroup(pinned, input.servername ? host : pinned.address, input.port, input.groups, input.timeoutMs));
  let primaryNamedGroup = options.primary?.namedGroup ?? null;
  if (!options.primary) {
    const offer = urlScanGroups() ?? "";
    const primary = await connect({
      address: pinned.address,
      family: pinned.family,
      ...(servername ? { servername } : {}),
      port,
      groups: offer,
      timeoutMs,
    });
    primaryNamedGroup = primary.namedGroup;
  }
  const hybridGroups = supportedHybridGroups();
  return concludeKeyExchange({
    primaryNamedGroup,
    hybridGroups,
    probe: (group) => connect({
      address: pinned.address,
      family: pinned.family,
      ...(servername ? { servername } : {}),
      port,
      groups: group,
      timeoutMs,
    }),
    readOpenSsl: () => readOpenSslGroup(pinned, host, port, options),
  });
}

async function readOpenSslGroup(
  pinned: PinnedAddress,
  host: string,
  port: number,
  options: ObserveKeyExchangeOptions,
): Promise<string | null> {
  const version = await (options.opensslVersion ?? defaultOpenSslVersion)();
  if (!version || !opensslSupportsHybridGroups(version)) return null;
  const groups = urlScanGroups() ?? [...HYBRID_GROUP_NAMES, ...CLASSICAL_FALLBACK_GROUPS].join(":");
  const servername = isIpLiteral(host) ? undefined : host;
  if (options.opensslText) {
    const text = await options.opensslText({
      address: pinned.address,
      family: pinned.family,
      ...(servername ? { servername } : {}),
      port,
      groups,
    });
    return text ? groupFromOpenSslText(text) : null;
  }
  return openSslSClient(pinned, servername, port, groups);
}

async function defaultOpenSslVersion(): Promise<string | null> {
  try {
    const { stdout, stderr } = await execFileAsync("openssl", ["version"], { timeout: 4_000 });
    return `${stdout}\n${stderr}`;
  } catch {
    return null;
  }
}

async function openSslSClient(
  pinned: PinnedAddress,
  servername: string | undefined,
  port: number,
  groups: string,
): Promise<string | null> {
  const endpoint = pinned.family === 6 ? `[${pinned.address}]:${port}` : `${pinned.address}:${port}`;
  const args = ["s_client", "-connect", endpoint, "-groups", groups];
  if (servername && /^[A-Za-z0-9.-]+$/.test(servername)) args.push("-servername", servername);
  try {
    const { stdout, stderr } = await execFileAsync("openssl", args, { timeout: 8_000, maxBuffer: 200_000 });
    return groupFromOpenSslText(`${stdout}\n${stderr}`);
  } catch (error) {
    const stdout = typeof error === "object" && error && "stdout" in error ? String((error as { stdout?: unknown }).stdout ?? "") : "";
    const stderr = typeof error === "object" && error && "stderr" in error ? String((error as { stderr?: unknown }).stderr ?? "") : "";
    return groupFromOpenSslText(`${stdout}\n${stderr}`);
  }
}

function dialGroup(
  pinned: PinnedAddress,
  host: string,
  port: number,
  groups: string,
  timeoutMs: number,
): Promise<GroupProbeResult> {
  const servername = isIpLiteral(host) ? undefined : host;
  return new Promise((resolve) => {
    let settled = false;
    const finish = (result: GroupProbeResult) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(result);
    };
    const socket = tls.connect({
      host: pinned.address,
      port,
      ...(servername ? { servername } : {}),
      rejectUnauthorized: false,
      ALPNProtocols: ["http/1.1"],
      ...(groups ? { ecdhCurve: groups } : {}),
      lookup: pinnedLookup(pinned) as tls.ConnectionOptions["lookup"],
    }, () => {
      const namedGroup = namedGroupFromSocket(socket);
      finish({ completed: true, namedGroup });
    });
    socket.setTimeout(timeoutMs, () => finish({ completed: false, namedGroup: null }));
    socket.on("error", () => finish({ completed: false, namedGroup: null }));
  });
}
