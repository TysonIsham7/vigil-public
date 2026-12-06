import { existsSync } from "node:fs";
import { LimitError } from "@vigil/core";
import { inventoryPqc, type PqcInventory } from "@vigil/netcheck";

export function loadPqcInventory(path: string): PqcInventory {
  if (!existsSync(path)) throw new LimitError("pqc-inventory path was not found");
  return inventoryPqc(path);
}

export function formatPqcInventory(report: PqcInventory): string {
  const lines = [
    "pqc-inventory: source text only. This is a readiness inventory, not a compliance claim.",
    `files: ${report.filesScanned}`,
    `classical: ${report.counts.classical}`,
    `hybrid: ${report.counts.hybrid}`,
    `pq: ${report.counts.pq}`,
    `legacy-draft: ${report.counts["legacy-draft"]}`,
  ];
  if (report.truncated) lines.push("truncated: true");
  lines.push("file  line  language  family  algorithm  match");
  if (report.entries.length === 0) lines.push("(no algorithm names matched)");
  for (const entry of report.entries) {
    lines.push(`${entry.file}  ${entry.line}  ${entry.language}  ${entry.family}  ${entry.algorithm}  ${entry.match}`);
  }
  return lines.join("\n");
}
