import { readFileSync, statSync } from "node:fs";
import { unzipSync } from "fflate";
import { sanitizeRelativePath } from "@vigil/core";
import { collectPathFiles, isLockfile, type TextFile } from "./files-walk.js";

export type { TextFile };
export { isLockfile };

export function collectFiles(path: string): TextFile[] {
  const stat = statSync(path);
  if (stat.isFile() && path.toLowerCase().endsWith(".zip")) return unzipFile(path);
  return collectPathFiles(path);
}

export function collectLockfiles(path: string): TextFile[] {
  return collectFiles(path).filter((file) => isLockfile(file.name));
}

const ZIP_UNCOMPRESSED_CAP = 8 * 1024 * 1024;

function unzipFile(path: string): TextFile[] {
  const entries = unzipSync(new Uint8Array(readFileSync(path)));
  const files: TextFile[] = [];
  let total = 0;
  for (const [name, bytes] of Object.entries(entries)) {
    if (total + bytes.byteLength > ZIP_UNCOMPRESSED_CAP) break;
    total += bytes.byteLength;
    if (name.endsWith("/")) continue;
    if (bytes.subarray(0, 1024).includes(0)) continue;
    let safe: string;
    try {
      safe = sanitizeRelativePath(name);
    } catch {
      continue;
    }
    files.push({ name: safe, content: new TextDecoder().decode(bytes) });
  }
  return files;
}
