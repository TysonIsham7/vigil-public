import { readdirSync, readFileSync, statSync } from "node:fs";
import { extname, join, relative } from "node:path";

const MAX_FILE_BYTES = 1_000_000;
const MAX_FILES = 5_000;
const MAX_LINE_CHARS = 2_000;

const SKIP_DIR = new Set([
  "node_modules",
  ".git",
  "dist",
  "coverage",
  "build",
  ".next",
  "vendor",
  "target",
  "__pycache__",
  "Pods",
  "DerivedData",
]);

const LANGUAGES: Record<string, string> = {
  ".js": "javascript",
  ".jsx": "javascript",
  ".mjs": "javascript",
  ".cjs": "javascript",
  ".ts": "typescript",
  ".tsx": "typescript",
  ".swift": "swift",
  ".go": "go",
  ".py": "python",
  ".rs": "rust",
};

export type PqcInventoryFamily = "classical" | "hybrid" | "pq" | "legacy-draft";

export interface PqcInventoryEntry {
  file: string;
  line: number;
  language: string;
  family: PqcInventoryFamily;
  algorithm: string;
  kind: "key" | "kex" | "kem" | "signature";
  match: string;
}

export interface PqcInventory {
  note: string;
  root: string;
  filesScanned: number;
  truncated: boolean;
  counts: Record<PqcInventoryFamily, number>;
  entries: PqcInventoryEntry[];
}

interface Pattern {
  family: PqcInventoryFamily;
  algorithm: string;
  kind: PqcInventoryEntry["kind"];
  re: RegExp;
}

// Longer hybrid and draft names are matched in the same pass as shorter ones.
// Overlaps keep the longer token, so X25519MLKEM768 is not also counted as X25519.
const PATTERNS: Pattern[] = [
  { family: "legacy-draft", algorithm: "X25519Kyber768Draft00", kind: "kex", re: /(?<![A-Za-z0-9])X25519[_-]?Kyber768Draft00(?![A-Za-z0-9])/gi },
  { family: "hybrid", algorithm: "X25519MLKEM768", kind: "kex", re: /(?<![A-Za-z0-9])X25519[_-]?ML[_-]?KEM[_-]?768(?![A-Za-z0-9])/gi },
  { family: "hybrid", algorithm: "SecP256r1MLKEM768", kind: "kex", re: /(?<![A-Za-z0-9])SecP256r1[_-]?ML[_-]?KEM[_-]?768(?![A-Za-z0-9])/gi },
  { family: "hybrid", algorithm: "X-Wing", kind: "kem", re: /(?<![A-Za-z0-9])X-?Wing(?![A-Za-z0-9])/gi },
  { family: "pq", algorithm: "ML-KEM", kind: "kem", re: /(?<![A-Za-z0-9])ML[_-]?KEM(?:[_-]?\d+)?(?![A-Za-z0-9])/gi },
  { family: "pq", algorithm: "Kyber", kind: "kem", re: /(?<![A-Za-z0-9])Kyber\d*(?![A-Za-z0-9])/gi },
  { family: "pq", algorithm: "ML-DSA", kind: "signature", re: /(?<![A-Za-z0-9])ML[_-]?DSA(?:[_-]?\d+)?(?![A-Za-z0-9])/gi },
  { family: "pq", algorithm: "Dilithium", kind: "signature", re: /(?<![A-Za-z0-9])Dilithium\d*(?![A-Za-z0-9])/gi },
  { family: "pq", algorithm: "SLH-DSA", kind: "signature", re: /(?<![A-Za-z0-9])(?:SLH[_-]?DSA(?:[_-]?\d+)?|SPHINCS\+?)(?![A-Za-z0-9])/gi },
  { family: "classical", algorithm: "P-256", kind: "key", re: /(?<![A-Za-z0-9])(?:prime256v1|secp256r1|P-256|P256)(?![A-Za-z0-9])/gi },
  { family: "classical", algorithm: "secp256k1", kind: "key", re: /(?<![A-Za-z0-9])secp256k1(?![A-Za-z0-9])/gi },
  { family: "classical", algorithm: "P-384", kind: "key", re: /(?<![A-Za-z0-9])(?:secp384r1|P-384|P384)(?![A-Za-z0-9])/gi },
  { family: "classical", algorithm: "P-521", kind: "key", re: /(?<![A-Za-z0-9])(?:secp521r1|P-521|P521)(?![A-Za-z0-9])/gi },
  { family: "classical", algorithm: "X25519", kind: "kex", re: /(?<![A-Za-z0-9])X25519(?![A-Za-z0-9])/gi },
  { family: "classical", algorithm: "X448", kind: "kex", re: /(?<![A-Za-z0-9])X448(?![A-Za-z0-9])/gi },
  { family: "classical", algorithm: "Curve25519", kind: "key", re: /(?<![A-Za-z0-9])Curve25519(?![A-Za-z0-9])/gi },
  { family: "classical", algorithm: "Ed25519", kind: "signature", re: /(?<![A-Za-z0-9])Ed25519(?![A-Za-z0-9])/gi },
  { family: "classical", algorithm: "Ed448", kind: "signature", re: /(?<![A-Za-z0-9])Ed448(?![A-Za-z0-9])/gi },
  { family: "classical", algorithm: "ECDH", kind: "kex", re: /(?<![A-Za-z0-9])ECDHE?(?![A-Za-z0-9])/gi },
  { family: "classical", algorithm: "ECDSA", kind: "signature", re: /(?<![A-Za-z0-9])ECDSA(?![A-Za-z0-9])/gi },
  { family: "classical", algorithm: "RSA", kind: "key", re: /(?<![A-Za-z0-9])(?:RSA-PSS|RSASSA-PSS|RSASSA|rsaEncryption)(?![A-Za-z0-9])|(?<![A-Za-z0-9])RSA(?![A-Za-z0-9])|(?<=With)RSA(?![A-Za-z0-9])/gi },
  { family: "classical", algorithm: "DH", kind: "kex", re: /(?<![A-Za-z0-9])(?:Diffie[-_ ]Hellman|createDiffieHellman|FFDH)(?![A-Za-z0-9])/gi },
];

const NOTE = "Source text inventory. Matches are not executed. This is a readiness inventory, not a compliance claim.";

export function inventoryPqc(root: string): PqcInventory {
  const files: { name: string; content: string }[] = [];
  let truncated = false;
  const stat = statSync(root);
  if (stat.isFile()) {
    const one = readSource(root, extname(root));
    if (one) files.push({ name: one.name, content: one.content });
  } else if (stat.isDirectory()) {
    walk(root, root, files, () => {
      truncated = true;
    });
  } else {
    throw new Error("pqc-inventory path was not found");
  }
  const entries: PqcInventoryEntry[] = [];
  for (const file of files) {
    const language = LANGUAGES[extname(file.name).toLowerCase()] ?? "text";
    const lines = file.content.split(/\r?\n/);
    for (let index = 0; index < lines.length; index += 1) {
      const line = lines[index] ?? "";
      if (line.length > MAX_LINE_CHARS) {
        truncated = true;
        continue;
      }
      for (const hit of matchesInLine(line)) {
        entries.push({
          file: file.name,
          line: index + 1,
          language,
          family: hit.family,
          algorithm: hit.algorithm,
          kind: hit.kind,
          match: hit.match,
        });
      }
    }
  }
  entries.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.algorithm.localeCompare(b.algorithm));
  const counts: PqcInventory["counts"] = { classical: 0, hybrid: 0, pq: 0, "legacy-draft": 0 };
  for (const entry of entries) counts[entry.family] += 1;
  return {
    note: NOTE,
    root,
    filesScanned: files.length,
    truncated,
    counts,
    entries,
  };
}

function walk(
  root: string,
  dir: string,
  files: { name: string; content: string }[],
  onTruncate: () => void,
): void {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    if (entry.name.startsWith(".")) continue;
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (SKIP_DIR.has(entry.name)) continue;
      walk(root, full, files, onTruncate);
      continue;
    }
    if (!entry.isFile()) continue;
    if (entry.name.endsWith(".bundle.js") || entry.name.endsWith(".bundle.mjs")) continue;
    if (files.length >= MAX_FILES) {
      onTruncate();
      return;
    }
    const extension = extname(entry.name).toLowerCase();
    const language = LANGUAGES[extension];
    if (!language) continue;
    const read = readSource(full, extension, relative(root, full));
    if (!read) continue;
    if (read.truncated) onTruncate();
    files.push({ name: read.name, content: read.content });
  }
}

function readSource(
  path: string,
  extension: string,
  name = path,
): { name: string; content: string; truncated: boolean } | null {
  if (!LANGUAGES[extension.toLowerCase()]) return null;
  let stat;
  try {
    stat = statSync(path);
  } catch {
    return null;
  }
  if (!stat.isFile() || stat.size > MAX_FILE_BYTES) return stat.size > MAX_FILE_BYTES ? { name: display(name), content: "", truncated: true } : null;
  const buffer = readFileSync(path);
  if (buffer.subarray(0, 1024).includes(0)) return null;
  return { name: display(name), content: buffer.toString("utf8"), truncated: false };
}

function display(name: string): string {
  return name.replaceAll("\\", "/");
}

interface LineHit {
  start: number;
  end: number;
  family: PqcInventoryFamily;
  algorithm: string;
  kind: PqcInventoryEntry["kind"];
  match: string;
}

function matchesInLine(line: string): LineHit[] {
  const found: LineHit[] = [];
  for (const pattern of PATTERNS) {
    pattern.re.lastIndex = 0;
    for (const match of line.matchAll(pattern.re)) {
      const text = match[0];
      const start = match.index ?? 0;
      found.push({
        start,
        end: start + text.length,
        family: pattern.family,
        algorithm: pattern.algorithm,
        kind: pattern.kind,
        match: text,
      });
    }
  }
  found.sort((a, b) => a.start - b.start || (b.end - b.start) - (a.end - a.start));
  const accepted: LineHit[] = [];
  let cursor = 0;
  for (const hit of found) {
    if (hit.start < cursor) continue;
    accepted.push(hit);
    cursor = hit.end;
  }
  return accepted;
}
