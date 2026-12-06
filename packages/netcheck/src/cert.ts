import { createHash, X509Certificate, type KeyObject } from "node:crypto";
import tls from "node:tls";
import { matchDistrust } from "@vigil/intel";
import { isIpLiteral, UrlRejected, type CertCheck, type Finding } from "@vigil/core";
import { pinAddress, pinnedLookup, systemLookup, type AddressLookup, type PinnedAddress } from "./fetch.js";
import { netFinding } from "./finding.js";

export interface SctPresence {
  present: boolean;
  count: number;
  wellFormed: boolean;
}

export interface ParsedCert {
  subject: string;
  issuer: string;
  sanDns: string[];
  sanIp: string[];
  commonName?: string;
  notBefore: Date;
  notAfter: Date;
  sha256: string;
  spkiSha256: string;
  signatureAlgorithm: string;
  publicKeyAlgorithm: "rsa" | "ec" | "other";
  publicKeyBits: number;
  /** OpenSSL curve name when the key is EC. Empty when the stack did not report one. */
  namedCurve?: string;
  selfSigned: boolean;
  sct: SctPresence;
}

const SHA1_NAMES = new Set(["sha1WithRSAEncryption", "ecdsa-with-SHA1", "sha1"]);
const OID_NAMES: Record<string, string> = {
  "2a864886f70d010105": "sha1WithRSAEncryption",
  "2a864886f70d01010b": "sha256WithRSAEncryption",
  "2a864886f70d01010c": "sha384WithRSAEncryption",
  "2a864886f70d01010d": "sha512WithRSAEncryption",
  "2a8648ce3d0401": "ecdsa-with-SHA1",
  "2a8648ce3d040302": "ecdsa-with-SHA256",
  "2a8648ce3d040303": "ecdsa-with-SHA384",
  "2a8648ce3d040304": "ecdsa-with-SHA512",
};
const SCT_OID = Uint8Array.from([0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02]);

export function countEmbeddedScts(raw: Uint8Array): SctPresence {
  const at = indexOfBytes(raw, SCT_OID);
  if (at < 0) return { present: false, count: 0, wellFormed: true };
  const offset = at + SCT_OID.length;
  if (raw[offset] !== 0x04) return { present: true, count: 0, wellFormed: false };
  const outer = readLength(raw, offset + 1);
  if (!outer) return { present: true, count: 0, wellFormed: false };
  let inner = raw.slice(outer.next, outer.next + outer.length);
  if (inner[0] === 0x04) {
    const nested = readLength(inner, 1);
    if (!nested) return { present: true, count: 0, wellFormed: false };
    inner = inner.slice(nested.next, nested.next + nested.length);
  }
  let count = 0;
  let cursor = 0;
  while (cursor + 2 <= inner.length) {
    const length = ((inner[cursor] ?? 0) << 8) | (inner[cursor + 1] ?? 0);
    if (length <= 0 || cursor + 2 + length > inner.length) return { present: true, count, wellFormed: false };
    cursor += 2 + length;
    count += 1;
  }
  if (cursor !== inner.length || count === 0) return { present: true, count, wellFormed: false };
  return { present: true, count, wellFormed: true };
}

export function signatureAlgorithmName(raw: Uint8Array): string {
  if (raw[0] !== 0x30) return "unknown";
  const outer = readLength(raw, 1);
  if (!outer || raw[outer.next] !== 0x30) return "unknown";
  const tbs = readLength(raw, outer.next + 1);
  if (!tbs) return "unknown";
  const algAt = tbs.next + tbs.length;
  if (raw[algAt] !== 0x30) return "unknown";
  const alg = readLength(raw, algAt + 1);
  if (!alg || raw[alg.next] !== 0x06) return "unknown";
  const oid = readLength(raw, alg.next + 1);
  if (!oid) return "unknown";
  const hex = Buffer.from(raw.slice(oid.next, oid.next + oid.length)).toString("hex");
  return OID_NAMES[hex] ?? "unknown";
}

export function parseCertificate(material: string | Buffer | Uint8Array): ParsedCert {
  const cert = new X509Certificate(material);
  const spki = cert.publicKey.export({ type: "spki", format: "der" });
  const names = parseAltNames(cert.subjectAltName ?? "");
  const commonName = /(?:^|,\s*)CN=([^,\n]+)/.exec(cert.subject)?.[1]?.trim();
  const raw = new Uint8Array(cert.raw);
  const parsed: ParsedCert = {
    subject: cert.subject,
    issuer: cert.issuer,
    sanDns: names.dns,
    sanIp: names.ip,
    notBefore: new Date(cert.validFrom),
    notAfter: new Date(cert.validTo),
    sha256: cert.fingerprint256.replaceAll(":", "").toLowerCase(),
    spkiSha256: createHash("sha256").update(spki).digest("hex"),
    signatureAlgorithm: signatureAlgorithmName(raw),
    publicKeyAlgorithm: keyAlgorithm(cert.publicKey),
    publicKeyBits: keyBits(cert.publicKey),
    namedCurve: curveName(cert.publicKey),
    selfSigned: cert.subject === cert.issuer,
    sct: countEmbeddedScts(raw),
  };
  if (commonName) parsed.commonName = commonName;
  return parsed;
}

export interface ChainOptions {
  host: string;
  now: Date;
  trustedSpki: ReadonlySet<string>;
}

export interface ChainEvaluation {
  findings: Finding[];
  cert: CertCheck;
}

export function evaluateCertificateChain(chain: ParsedCert[], options: ChainOptions): ChainEvaluation {
  const leaf = chain[0];
  if (!leaf) throw new Error("Certificate chain is empty");
  const findings: Finding[] = [];
  const distrusted = chain.flatMap((cert) => {
    const hit = matchDistrust({ spkiSha256: cert.spkiSha256, sha256: cert.sha256 });
    return hit ? [{ name: hit.name, spkiSha256: hit.spkiSha256 }] : [];
  });
  const daysRemaining = Math.floor((leaf.notAfter.getTime() - options.now.getTime()) / 86_400_000);
  const hostnameMatches = nameMatches(options.host, leaf);
  const weak = chain.some((cert) => !options.trustedSpki.has(cert.spkiSha256) && isWeak(cert));
  const sha1 = chain.some(
    (cert) => SHA1_NAMES.has(cert.signatureAlgorithm) && !(cert.selfSigned && options.trustedSpki.has(cert.spkiSha256)),
  );
  const selfSignedLeaf = leaf.selfSigned && !options.trustedSpki.has(leaf.spkiSha256);
  const anchored = chain.some((cert) => options.trustedSpki.has(cert.spkiSha256));
  const expired = leaf.notAfter.getTime() < options.now.getTime();

  if (distrusted.length > 0) {
    findings.push(netFinding({
      id: "CERT_DISTRUSTED_CA",
      severity: "critical",
      title: "Certificate chain contains a distrusted key",
      summary: `The chain includes ${distrusted.map((hit) => hit.name).join(", ")}.`,
      why: "A chain that contains a leaked or removed CA key can be forged. Vigil blocks that chain even when the root is still in the pinned Mozilla bundle.",
      remediation: ["Do not send users through this host until it is reissued from a CA that is still trusted."],
      recommendationOnly: false,
      category: "certificate",
      evidence: distrusted.map((hit) => `${hit.name} ${hit.spkiSha256.slice(0, 16)}`).join("; "),
    }));
  }
  if (expired) {
    findings.push(netFinding({
      id: "CERT_EXPIRED",
      severity: "critical",
      title: "Certificate is expired",
      summary: `The leaf certificate expired on ${leaf.notAfter.toISOString()}.`,
      why: "An expired certificate is not a valid name binding.",
      remediation: ["Renew the certificate and deploy the new chain."],
      recommendationOnly: false,
      category: "certificate",
      evidence: leaf.notAfter.toISOString(),
    }));
  } else if (daysRemaining < 14) {
    findings.push(netFinding({
      id: "CERT_EXPIRING",
      severity: "high",
      title: "Certificate expires within 14 days",
      summary: `The leaf certificate has ${daysRemaining} days left.`,
      why: "A certificate that lapses during a deploy window takes the site offline or trains users to click through warnings.",
      remediation: ["Renew the certificate before it expires."],
      recommendationOnly: true,
      category: "certificate",
      evidence: `${daysRemaining} days`,
    }));
  }
  if (!hostnameMatches) {
    findings.push(netFinding({
      id: "CERT_HOSTNAME_MISMATCH",
      severity: "critical",
      title: "Certificate name does not match the host",
      summary: `The certificate presented for ${options.host} does not list that name.`,
      why: "A name mismatch means the key was issued for somewhere else.",
      remediation: ["Install a certificate whose SAN includes this hostname."],
      recommendationOnly: false,
      category: "certificate",
      evidence: options.host,
    }));
  }
  if (selfSignedLeaf) {
    findings.push(netFinding({
      id: "CERT_SELF_SIGNED",
      severity: "critical",
      title: "Leaf certificate is self-signed",
      summary: "The server certificate is signed by its own key and that key is not a pinned root.",
      why: "Anyone can mint a self-signed certificate for this name.",
      remediation: ["Replace the leaf with a certificate that chains to a pinned Mozilla root."],
      recommendationOnly: false,
      category: "certificate",
      evidence: leaf.subject,
    }));
  }
  if (weak) {
    findings.push(netFinding({
      id: "CERT_WEAK_KEY",
      severity: "high",
      title: "Certificate uses a short key",
      summary: "A certificate in the chain uses RSA shorter than 2048 bits or an elliptic curve shorter than 224 bits.",
      why: "Short keys are cheaper to attack than the rest of the TLS handshake.",
      remediation: ["Reissue the certificate with a 2048-bit or longer RSA key, or a P-256 or stronger curve."],
      recommendationOnly: true,
      category: "certificate",
      evidence: chain.filter((cert) => isWeak(cert)).map((cert) => `${cert.publicKeyAlgorithm}-${cert.publicKeyBits}`).join(", "),
    }));
  }
  if (sha1) {
    findings.push(netFinding({
      id: "CERT_SHA1",
      severity: "high",
      title: "Certificate is signed with SHA-1",
      summary: "A certificate that is not a trust-anchor self-signature uses SHA-1.",
      why: "SHA-1 signatures can be forged. Trust-anchor self-signatures are ignored because clients do not rely on them.",
      remediation: ["Reissue the certificate with SHA-256 or stronger."],
      recommendationOnly: true,
      category: "certificate",
      evidence: chain.filter((cert) => SHA1_NAMES.has(cert.signatureAlgorithm)).map((cert) => cert.signatureAlgorithm).join(", "),
    }));
  }
  const pqc = pqcReadinessFinding(chain, options.trustedSpki);
  if (pqc) findings.push(pqc);
  if (leaf.sct.count === 0) {
    findings.push(netFinding({
      id: "CERT_SCT_MISSING",
      severity: "medium",
      title: "No embedded signed certificate timestamp",
      summary: "The leaf certificate does not contain a parsed SCT list. Signatures were not checked.",
      why: "Embedded SCTs are how a client sees that a certificate was logged. This check only looks for the extension bytes.",
      remediation: ["Ask the CA for a certificate with embedded SCTs."],
      recommendationOnly: true,
      category: "certificate",
      evidence: "sct count 0",
    }));
  }

  const authorized = anchored && distrusted.length === 0 && hostnameMatches && !expired && !selfSignedLeaf;
  const level = findings.some((finding) => finding.severity === "critical" && !finding.recommendationOnly)
    ? "block"
    : findings.length > 0
      ? "warn"
      : authorized
        ? "ok"
        : "warn";
  const cert: CertCheck = {
    host: options.host,
    level: authorized ? level : findings.some((finding) => !finding.recommendationOnly) ? "block" : "warn",
    authorized,
    issuer: leaf.issuer,
    daysRemaining,
    hostnameMatches,
    distrusted,
    selfSigned: leaf.selfSigned,
    weakKey: weak,
    sha1,
    sct: {
      present: leaf.sct.present,
      count: leaf.sct.count,
      wellFormed: leaf.sct.wellFormed,
      signaturesVerified: false,
      note: "Embedded SCT bytes were parsed for presence only. Signatures were not verified.",
    },
  };
  if (!anchored && !findings.some((finding) => finding.id === "CERT_DISTRUSTED_CA" || finding.id === "CERT_SELF_SIGNED")) {
    cert.error = "Chain does not end at a pinned Mozilla root";
  }
  return { findings, cert };
}

export function unavailableCertificate(host: string, error: string): { findings: Finding[]; cert: CertCheck } {
  const findings = [
    netFinding({
      id: "CERT_UNAVAILABLE",
      severity: "high",
      title: "Certificate could not be inspected",
      summary: error,
      why: "Vigil failed open on the certificate check. The rest of the scan still runs.",
      remediation: ["Retry the scan. A network failure here is not a trusted certificate."],
      recommendationOnly: true,
      category: "certificate",
      evidence: error,
    }),
  ];
  return {
    findings,
    cert: {
      host,
      level: "unknown",
      authorized: null,
      distrusted: [],
      selfSigned: false,
      weakKey: false,
      sha1: false,
      sct: {
        present: false,
        count: 0,
        wellFormed: false,
        signaturesVerified: false,
        note: "Embedded SCT bytes were parsed for presence only. Signatures were not verified.",
      },
      error,
    },
  };
}

export function hostnameMatches(host: string, cert: Pick<ParsedCert, "sanDns" | "sanIp" | "commonName">): boolean {
  return nameMatches(host, cert);
}

export async function connectCertificateChain(
  host: string,
  port: number,
  caPem: string,
  timeoutMs = 10_000,
  lookup?: AddressLookup,
): Promise<ParsedCert[]> {
  const peer = await connectPeer(host, port, caPem, timeoutMs, lookup);
  return peer.certs;
}

export interface PeerObservation {
  certs: ParsedCert[];
  namedGroup: string | null;
  protocol: string;
}

/** One pinned handshake. `ecdhCurve` is omitted when the caller has no group list. */
export async function connectPeer(
  host: string,
  port: number,
  caPem: string,
  timeoutMs = 10_000,
  lookup?: AddressLookup,
  ecdhCurve?: string,
): Promise<PeerObservation> {
  const pinned = await pinAddress(host, lookup ?? systemLookup);
  const result = await openHandshake(pinned, host, port, timeoutMs, {
    ca: caPem,
    alpn: ["http/1.1"],
    ...(ecdhCurve ? { ecdhCurve } : {}),
  });
  return { certs: walkPeer(result.peer), namedGroup: result.namedGroup, protocol: result.protocol };
}

/** Group name from getEphemeralKeyInfo. Empty and missing names stay null. */
export function namedGroupFromSocket(socket: tls.TLSSocket): string | null {
  const info = socket.getEphemeralKeyInfo();
  if (!info || typeof info !== "object") return null;
  const record = info as { name?: unknown; group?: unknown };
  if (typeof record.name === "string" && record.name.trim()) return record.name.trim();
  if (typeof record.group === "string" && record.group.trim()) return record.group.trim();
  return null;
}

export interface TlsHandshakeObservation {
  protocol: string;
  cipher: string;
  certs: ParsedCert[];
}

/**
 * One ordinary TLS handshake. The minimum version is TLS 1.2, which is what a
 * current browser offers. The caller supplies the cipher list. This does not
 * send an HTTP request.
 */
export async function observeTlsHandshake(
  host: string,
  port: number,
  caPem: string,
  ciphers: string,
  timeoutMs = 10_000,
  lookup?: AddressLookup,
): Promise<TlsHandshakeObservation> {
  const pinned = await pinAddress(host, lookup ?? systemLookup);
  const result = await openHandshake(pinned, host, port, timeoutMs, {
    ca: caPem,
    minVersion: "TLSv1.2",
    maxVersion: "TLSv1.3",
    ciphers,
    alpn: ["h2", "http/1.1"],
  });
  return { protocol: result.protocol, cipher: result.cipher, certs: walkPeer(result.peer) };
}

/**
 * Ordinary AES-SHA suites that TLS 1.0 and TLS 1.1 can still negotiate.
 * `@SECLEVEL=0` is required because OpenSSL 3 hides those versions at its
 * default security level. The string has no export, null, RC4, or DES suites.
 * The browser-style handshake does not use this list.
 */
export const LEGACY_PROTOCOL_CIPHERS = [
  "ECDHE-ECDSA-AES128-SHA",
  "ECDHE-RSA-AES128-SHA",
  "ECDHE-ECDSA-AES256-SHA",
  "ECDHE-RSA-AES256-SHA",
  "AES128-SHA",
  "AES256-SHA",
].join(":") + "@SECLEVEL=0";

/**
 * One handshake capped at TLS 1.0 or TLS 1.1. The caller passes an address that
 * has already been checked. This sends no HTTP request.
 */
export async function completeLegacyHandshake(
  pinned: PinnedAddress,
  host: string,
  port: number,
  version: "TLSv1" | "TLSv1.1",
  timeoutMs = 5_000,
): Promise<{ protocol: string; certs: ParsedCert[] }> {
  const result = await openHandshake(pinned, host, port, timeoutMs, {
    minVersion: version,
    maxVersion: version,
    ciphers: LEGACY_PROTOCOL_CIPHERS,
    alpn: ["http/1.1"],
  });
  return { protocol: result.protocol, certs: walkPeer(result.peer) };
}

/** TLS 1.0 and TLS 1.1 support checks. A refused version is not a finding. A private address is refused before the socket. */
export async function probeLegacyProtocols(
  host: string,
  port: number,
  timeoutMs = 5_000,
  lookup?: AddressLookup,
): Promise<{ protocols: string[]; certs: ParsedCert[] }> {
  const pinned = await pinAddress(host, lookup ?? systemLookup);
  const protocols: string[] = [];
  let certs: ParsedCert[] = [];
  for (const version of ["TLSv1", "TLSv1.1"] as const) {
    try {
      const result = await completeLegacyHandshake(pinned, host, port, version, timeoutMs);
      if (result.protocol === version || result.protocol === "TLSv1.0") {
        protocols.push(result.protocol === "TLSv1.0" ? "TLSv1" : result.protocol);
      }
      if (certs.length === 0) certs = result.certs;
    } catch (error) {
      if (error instanceof UrlRejected) throw error;
    }
  }
  return { protocols, certs };
}

function openHandshake(
  pinned: PinnedAddress,
  host: string,
  port: number,
  timeoutMs: number,
  options: {
    ca?: string;
    minVersion?: tls.SecureVersion;
    maxVersion?: tls.SecureVersion;
    ciphers?: string;
    alpn?: string[];
    ecdhCurve?: string;
  },
): Promise<{ protocol: string; cipher: string; peer: tls.PeerCertificate; namedGroup: string | null }> {
  const servername = isIpLiteral(host) ? undefined : host;
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: pinned.address,
      port,
      servername,
      ...(options.ca ? { ca: options.ca } : {}),
      rejectUnauthorized: false,
      ...(options.alpn ? { ALPNProtocols: options.alpn } : {}),
      ...(options.minVersion ? { minVersion: options.minVersion } : {}),
      ...(options.maxVersion ? { maxVersion: options.maxVersion } : {}),
      ...(options.ciphers ? { ciphers: options.ciphers } : {}),
      ...(options.ecdhCurve ? { ecdhCurve: options.ecdhCurve } : {}),
      lookup: pinnedLookup(pinned) as tls.ConnectionOptions["lookup"],
    }, () => {
      try {
        const protocol = socket.getProtocol() ?? "";
        const selected = socket.getCipher();
        const namedGroup = namedGroupFromSocket(socket);
        const certificate = socket.getPeerCertificate(true);
        socket.end();
        const cipher = selected.standardName || selected.name;
        if (!protocol || !cipher) reject(new Error("TLS handshake did not complete"));
        else if (!certificate.raw) reject(new Error("TLS peer did not present a certificate"));
        else resolve({ protocol, cipher, peer: certificate, namedGroup });
      } catch (error) {
        socket.destroy();
        reject(error instanceof Error ? error : new Error("TLS inspection failed"));
      }
    });
    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      reject(new Error("TLS connection timed out"));
    });
    socket.on("error", (error) => reject(error));
  });
}

interface PeerNode {
  raw?: Buffer;
  fingerprint256?: string;
  issuerCertificate?: PeerNode;
}

function walkPeer(peer: tls.PeerCertificate): ParsedCert[] {
  const out: ParsedCert[] = [];
  const seen = new Set<string>();
  let current: PeerNode | undefined = peer;
  while (current?.raw) {
    const id = current.fingerprint256 || String(current.raw.length);
    if (seen.has(id)) break;
    seen.add(id);
    out.push(parseCertificate(current.raw));
    const next: PeerNode | undefined = current.issuerCertificate;
    if (!next || next === current || !next.raw) break;
    current = next;
  }
  return out;
}

function nameMatches(host: string, cert: Pick<ParsedCert, "sanDns" | "sanIp" | "commonName">): boolean {
  const name = host.toLowerCase().replace(/\.$/, "").replace(/^\[|\]$/g, "");
  const dns = cert.sanDns.length > 0 ? cert.sanDns : cert.commonName ? [cert.commonName] : [];
  if (cert.sanIp.some((ip) => ip.toLowerCase() === name)) return true;
  return dns.some((pattern) => dnsMatches(name, pattern.toLowerCase().replace(/\.$/, "")));
}

function dnsMatches(host: string, pattern: string): boolean {
  if (pattern.startsWith("*.")) {
    const rest = pattern.slice(1);
    return host.endsWith(rest) && host.length > rest.length && !host.slice(0, -rest.length).includes(".");
  }
  return host === pattern;
}

const CNSA_RSA_BITS = 3072;

function pqcReadinessFinding(chain: ParsedCert[], trusted: ReadonlySet<string>): Finding | null {
  const subjectCerts = chain.filter((cert) => !trusted.has(cert.spkiSha256));
  if (subjectCerts.length === 0) return null;
  const rows = subjectCerts.map(describePqcKey);
  const below = rows.some((row) => row.below);
  return netFinding({
    id: "CERT_PQC_READINESS",
    severity: below ? "low" : "informational",
    confidence: rows.every((row) => row.known) ? "high" : "medium",
    title: below
      ? "Certificate key is below the CNSA 2.0 classical size reference"
      : "Certificate uses a classical public key",
    summary: `${rows.map((row) => row.sentence).join(" ")} CNSA 2.0 names ML-DSA for signatures and ML-KEM for key establishment. This is a readiness note, not a compliance claim.`,
    why: "NSA CNSA 2.0 names RSA-3072 and ECC P-384 as classical size references during the transition, and ML-DSA and ML-KEM as the post-quantum algorithms. Vigil reports the key it could read.",
    remediation: [
      "Plan for ML-DSA certificates and ML-KEM key establishment. RSA-3072 and P-384 are classical size references in CNSA 2.0, not post-quantum algorithms.",
    ],
    recommendationOnly: true,
    category: "certificate",
    evidence: rows.map((row) => row.evidence).join(", "),
  });
}

function describePqcKey(cert: ParsedCert): { below: boolean; known: boolean; evidence: string; sentence: string } {
  const curve = (cert.namedCurve ?? "").trim();
  if (cert.publicKeyAlgorithm === "rsa") {
    if (cert.publicKeyBits <= 0) {
      return {
        below: false,
        known: false,
        evidence: "rsa-unknown",
        sentence: "An RSA key was observed and its size was not read.",
      };
    }
    const below = cert.publicKeyBits < CNSA_RSA_BITS;
    return {
      below,
      known: true,
      evidence: `rsa-${cert.publicKeyBits}`,
      sentence: below
        ? `RSA-${cert.publicKeyBits} is below the CNSA 2.0 classical size reference of RSA-3072.`
        : `RSA-${cert.publicKeyBits} is at or above the CNSA 2.0 classical size reference of RSA-3072.`,
    };
  }
  if (cert.publicKeyAlgorithm === "ec") {
    const klass = ecReference(curve, cert.publicKeyBits);
    const label = ecLabel(curve, cert.publicKeyBits);
    const evidence = curve ? `ec-${curve}` : cert.publicKeyBits > 0 ? `ec-${cert.publicKeyBits}` : "ec-unknown";
    if (klass === "unknown") {
      return {
        below: false,
        known: false,
        evidence,
        sentence: "An elliptic-curve key was observed and its curve was not read.",
      };
    }
    return {
      below: klass === "below",
      known: true,
      evidence,
      sentence: klass === "below"
        ? `${label} is below the CNSA 2.0 classical ECC reference of P-384.`
        : `${label} is at or above the CNSA 2.0 classical ECC reference of P-384.`,
    };
  }
  return {
    below: false,
    known: false,
    evidence: `${cert.publicKeyAlgorithm}-unknown`,
    sentence: "The key type was not RSA or a NIST elliptic curve this check recognizes. No ML-DSA key was identified.",
  };
}

function ecReference(curve: string, bits: number): "below" | "meets" | "unknown" {
  const name = curve.toLowerCase().replace(/[_-]/g, "");
  if (["secp384r1", "p384", "secp521r1", "p521"].includes(name)) return "meets";
  if (["prime256v1", "secp256r1", "p256", "secp256k1", "secp224r1", "p224", "secp192r1", "p192"].includes(name)) return "below";
  if (!name && bits >= 384) return "meets";
  if (!name && bits > 0) return "below";
  if (name && bits >= 384) return "meets";
  if (name && bits > 0 && bits < 384) return "below";
  return "unknown";
}

function ecLabel(curve: string, bits: number): string {
  const name = curve.toLowerCase().replace(/[_-]/g, "");
  if (name === "secp384r1" || name === "p384") return "P-384";
  if (name === "secp521r1" || name === "p521") return "P-521";
  if (name === "prime256v1" || name === "secp256r1" || name === "p256") return "P-256";
  if (curve && bits > 0) return `${curve} (${bits}-bit)`;
  if (bits > 0) return `a ${bits}-bit elliptic curve`;
  return "an elliptic curve";
}

function isWeak(cert: ParsedCert): boolean {
  if (cert.publicKeyBits <= 0) return false;
  if (cert.publicKeyAlgorithm === "rsa") return cert.publicKeyBits < 2048;
  if (cert.publicKeyAlgorithm === "ec") return cert.publicKeyBits < 224;
  return false;
}

function curveName(key: KeyObject): string {
  const details = key.asymmetricKeyDetails;
  if (details && "namedCurve" in details && details.namedCurve) return details.namedCurve;
  return "";
}

function keyAlgorithm(key: KeyObject): ParsedCert["publicKeyAlgorithm"] {
  if (key.asymmetricKeyType === "rsa") return "rsa";
  if (key.asymmetricKeyType === "ec") return "ec";
  return "other";
}

function keyBits(key: KeyObject): number {
  const details = key.asymmetricKeyDetails;
  if (details && "modulusLength" in details && details.modulusLength) return details.modulusLength;
  const curve = details && "namedCurve" in details ? (details.namedCurve ?? "") : "";
  if (/256|prime256v1|P-256/i.test(curve)) return 256;
  if (/384|P-384/i.test(curve)) return 384;
  if (/521|P-521/i.test(curve)) return 521;
  if (/224/.test(curve)) return 224;
  if (/192/.test(curve)) return 192;
  return 0;
}

function parseAltNames(text: string): { dns: string[]; ip: string[] } {
  const dns: string[] = [];
  const ip: string[] = [];
  for (const part of text.split(",")) {
    const dnsName = /DNS:([^,\s]+)/.exec(part)?.[1];
    const ipName = /IP Address:([^,\s]+)/.exec(part)?.[1];
    if (dnsName) dns.push(dnsName);
    if (ipName) ip.push(ipName);
  }
  return { dns, ip };
}

function readLength(raw: Uint8Array, offset: number): { length: number; next: number } | undefined {
  const first = raw[offset];
  if (first === undefined) return undefined;
  if (first < 0x80) return { length: first, next: offset + 1 };
  const bytes = first & 0x7f;
  if (bytes === 0 || offset + 1 + bytes > raw.length) return undefined;
  let length = 0;
  for (let i = 0; i < bytes; i++) length = (length << 8) | (raw[offset + 1 + i] ?? 0);
  return { length, next: offset + 1 + bytes };
}

function indexOfBytes(haystack: Uint8Array, needle: Uint8Array): number {
  if (needle.length === 0 || haystack.length < needle.length) return -1;
  for (let i = 0; i <= haystack.length - needle.length; i++) {
    let found = true;
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) {
        found = false;
        break;
      }
    }
    if (found) return i;
  }
  return -1;
}
