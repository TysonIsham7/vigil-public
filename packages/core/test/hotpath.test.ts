import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { scanFiles, scanSource, utf8ByteLength, utf8Encode, visibleLines } from "../src/index.js";

const vulnerable = join(import.meta.dirname, "../../../fixtures/vulnerable");

function legacyUtf8Encode(input: string): Uint8Array {
  const bytes: number[] = [];
  for (let i = 0; i < input.length; i++) {
    let code = input.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < input.length) {
      const next = input.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        code = 0x10000 + ((code - 0xd800) << 10) + (next - 0xdc00);
        i++;
      }
    }
    if (code <= 0x7f) bytes.push(code);
    else if (code <= 0x7ff) bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
    else if (code <= 0xffff) bytes.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
    else {
      bytes.push(
        0xf0 | (code >> 18),
        0x80 | ((code >> 12) & 0x3f),
        0x80 | ((code >> 6) & 0x3f),
        0x80 | (code & 0x3f),
      );
    }
  }
  return Uint8Array.from(bytes);
}

function legacyVisibleLines(content: string): { lineNo: number; code: string; raw: string }[] {
  const rows = content.split("\n");
  const out: { lineNo: number; code: string; raw: string }[] = [];
  let inBlock = false;
  for (let i = 0; i < rows.length; i++) {
    const raw = (rows[i] ?? "").replace(/\r$/, "");
    let idx = 0;
    let code = "";
    if (inBlock) {
      const end = raw.indexOf("*/");
      if (end === -1) continue;
      inBlock = false;
      idx = end + 2;
    }
    while (idx < raw.length) {
      if (raw.startsWith("<!--", idx)) {
        const end = raw.indexOf("-->", idx + 4);
        if (end === -1) break;
        idx = end + 3;
        continue;
      }
      if (raw.startsWith("//", idx)) break;
      if (raw.startsWith("/*", idx)) {
        const end = raw.indexOf("*/", idx + 2);
        if (end === -1) {
          inBlock = true;
          break;
        }
        idx = end + 2;
        continue;
      }
      code += raw[idx];
      idx++;
    }
    if (code.trim() === "") continue;
    out.push({ lineNo: i + 1, code, raw });
  }
  return out;
}

describe("scan hot path", () => {
  it("encodes the same UTF-8 bytes as the previous encoder, including unpaired surrogates", () => {
    const samples = [
      "",
      "ascii source",
      "café",
      "😀 pair",
      "\uD800",
      "\uDC00",
      "a\uD800b",
      "\uD800\uDC00",
      readFileSync(join(vulnerable, "index.html"), "utf8"),
      readFileSync(join(vulnerable, "app.js"), "utf8"),
    ];
    for (const sample of samples) {
      const encoded = utf8Encode(sample);
      expect([...encoded], JSON.stringify(sample)).toEqual([...legacyUtf8Encode(sample)]);
      expect(utf8ByteLength(sample)).toBe(encoded.byteLength);
    }
  });

  it("keeps the same visible lines as the previous walker", () => {
    const samples = [
      "plain\nline",
      "keep // drop\n",
      "/* hide\nstill hidden */ visible\n",
      "before <!-- html --> after\n",
      "unclosed <!-- comment\nnext\n",
      "crlf\r\nline\r\n",
      "  \n\t\ncode\n",
      readFileSync(join(vulnerable, "index.html"), "utf8"),
      readFileSync(join(vulnerable, "app.js"), "utf8"),
    ];
    for (const sample of samples) {
      expect(visibleLines(sample), JSON.stringify(sample)).toEqual(legacyVisibleLines(sample));
    }
  });

  it("still reports every finding on the vulnerable fixture", () => {
    const files = readdirSync(vulnerable).map((name) => ({
      name,
      content: readFileSync(join(vulnerable, name), "utf8"),
    }));
    const fromScan = scanFiles(files, { intelVersion: "test" }).report.findings.map((finding) => finding.occurrenceId).sort();
    const fromSource = files.flatMap((file) => scanSource(file.name, file.content).map((finding) => finding.occurrenceId)).sort();
    expect(fromScan).toEqual(fromSource);
    expect(fromScan.length).toBeGreaterThan(10);
    expect(fromScan.some((id) => id.startsWith("XSS_EVAL:"))).toBe(true);
    expect(fromScan.some((id) => id.startsWith("SECRET_AWS_ACCESS_KEY:"))).toBe(true);
  });
});
