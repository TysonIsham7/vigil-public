export interface VisibleLine {
  lineNo: number;
  code: string;
  raw: string;
}

/**
 * Line-oriented view of source. Blank lines and // or block-comment lines are
 * skipped. A trailing comment is removed before matching. HTML comments on a
 * single line are removed the same way.
 */
export function visibleLines(content: string): VisibleLine[] {
  const out: VisibleLine[] = [];
  let inBlock = false;
  let lineStart = 0;
  let lineNo = 1;
  const length = content.length;
  while (lineStart <= length) {
    let lineEnd = content.indexOf("\n", lineStart);
    if (lineEnd === -1) lineEnd = length;
    let rawEnd = lineEnd;
    if (rawEnd > lineStart && content.charCodeAt(rawEnd - 1) === 13) rawEnd -= 1;
    const raw = content.slice(lineStart, rawEnd);
    const code = visibleCode(raw, inBlock);
    inBlock = code.inBlock;
    if (code.text.trim() !== "") out.push({ lineNo, code: code.text, raw });
    if (lineEnd === length) break;
    lineStart = lineEnd + 1;
    lineNo += 1;
  }
  return out;
}

function visibleCode(raw: string, inBlock: boolean): { text: string; inBlock: boolean } {
  let idx = 0;
  let sliceStart = 0;
  let text = "";
  if (inBlock) {
    const end = raw.indexOf("*/");
    if (end === -1) return { text: "", inBlock: true };
    inBlock = false;
    idx = end + 2;
    sliceStart = idx;
  }
  while (idx < raw.length) {
    if (raw.startsWith("<!--", idx)) {
      text += raw.slice(sliceStart, idx);
      const end = raw.indexOf("-->", idx + 4);
      if (end === -1) return { text, inBlock };
      idx = end + 3;
      sliceStart = idx;
      continue;
    }
    if (raw.startsWith("//", idx)) {
      text += raw.slice(sliceStart, idx);
      return { text, inBlock };
    }
    if (raw.startsWith("/*", idx)) {
      text += raw.slice(sliceStart, idx);
      const end = raw.indexOf("*/", idx + 2);
      if (end === -1) return { text, inBlock: true };
      idx = end + 2;
      sliceStart = idx;
      continue;
    }
    idx += 1;
  }
  text += raw.slice(sliceStart);
  return { text, inBlock };
}
