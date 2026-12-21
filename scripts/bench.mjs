#!/usr/bin/env node
/**
 * Repeatable Vigil size and latency measurements.
 * Usage: node scripts/bench.mjs [--json]
 */
import { Buffer } from "node:buffer";
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { clearInterval, setInterval } from "node:timers";
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const jsonOut = process.argv.includes("--json");

function bytesOf(path) {
  return statSync(path).size;
}

function walkBytes(dir, skip = new Set()) {
  let total = 0;
  let files = 0;
  const stack = [dir];
  while (stack.length > 0) {
    const current = stack.pop();
    if (!current) continue;
    for (const name of readdirSync(current, { withFileTypes: true })) {
      if (skip.has(name.name)) continue;
      const full = join(current, name.name);
      if (name.isDirectory()) stack.push(full);
      else if (name.isFile()) {
        total += statSync(full).size;
        files += 1;
      }
    }
  }
  return { bytes: total, files };
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid];
}

function percentile(values, p) {
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.round((p / 100) * (sorted.length - 1))));
  return sorted[idx];
}

function peakHwmKb(pid) {
  try {
    const status = readFileSync(`/proc/${pid}/status`, "utf8");
    const match = /^VmHWM:\s+(\d+)/m.exec(status);
    return match ? Number(match[1]) : 0;
  } catch {
    return 0;
  }
}

async function timeCommand(command, args, repeats, warmup) {
  const times = [];
  const hwms = [];
  let lastCode = 0;
  let lastOut = Buffer.alloc(0);
  for (let i = 0; i < warmup + repeats; i++) {
    const start = process.hrtime.bigint();
    const child = spawn(command, args, { cwd: root, stdio: ["ignore", "pipe", "pipe"] });
    let hwm = 0;
    const timer = setInterval(() => {
      hwm = Math.max(hwm, peakHwmKb(child.pid));
    }, 2);
    const stdout = [];
    child.stdout.on("data", (chunk) => stdout.push(chunk));
    const code = await new Promise((resolve) => child.on("close", resolve));
    clearInterval(timer);
    hwm = Math.max(hwm, peakHwmKb(child.pid));
    const elapsed = Number(process.hrtime.bigint() - start) / 1e6;
    lastCode = code;
    lastOut = Buffer.concat(stdout);
    if (i >= warmup) {
      times.push(elapsed);
      hwms.push(hwm);
    }
  }
  return {
    command: [command, ...args].join(" "),
    exit: lastCode,
    repeats,
    medianMs: median(times),
    p95Ms: percentile(times, 95),
    minMs: Math.min(...times),
    maxMs: Math.max(...times),
    peakHwmKbMedian: median(hwms),
    peakHwmKbMax: Math.max(...hwms),
    stdoutBytes: lastOut.byteLength,
    stdoutSha256: createHash("sha256").update(lastOut).digest("hex"),
  };
}

function makeCorpus() {
  const dir = mkdtempSync(join(tmpdir(), "vigil-bench-"));
  const line = "const x = document.location.search; el.innerHTML = x;\n";
  const content = line.repeat(1200);
  for (let i = 0; i < 20; i++) writeFileSync(join(dir, `f${i}.js`), content);
  const big = "const x = 1;\n".repeat(80000);
  writeFileSync(join(dir, "big.js"), big);
  return dir;
}

const built = spawnSync(process.execPath, ["scripts/build.mjs"], { cwd: root, stdio: "inherit" });
if (built.status !== 0) process.exit(built.status ?? 1);
const demoBuilt = spawnSync(process.execPath, ["apps/demo/scripts/build.mjs"], { cwd: root, stdio: "inherit" });
if (demoBuilt.status !== 0) process.exit(demoBuilt.status ?? 1);

const repo = walkBytes(root, new Set([".git", "node_modules"]));
const modules = walkBytes(join(root, "node_modules"));
const pnpmDir = join(root, "node_modules", ".pnpm");
let packageDirs;
try {
  packageDirs = readdirSync(pnpmDir, { withFileTypes: true }).filter((entry) => entry.isDirectory() && entry.name !== "node_modules").length;
} catch {
  packageDirs = 0;
}

const sizes = {
  repoExcludingGitAndNodeModulesBytes: repo.bytes,
  repoFileCount: repo.files,
  nodeModulesBytes: modules.bytes,
  nodeModulesFileCount: modules.files,
  pnpmPackageDirs: packageDirs,
  hostBytes: walkBytes(join(root, "host")).bytes,
  hostBundleBytes: bytesOf(join(root, "host/api/scan.bundle.mjs")),
  hostBundleGzipBytes: gzipSync(readFileSync(join(root, "host/api/scan.bundle.mjs"))).byteLength,
  cliBundleBytes: bytesOf(join(root, "apps/cli/dist/vigil.js")),
  cliBundleGzipBytes: gzipSync(readFileSync(join(root, "apps/cli/dist/vigil.js"))).byteLength,
  cliCaBytes: bytesOf(join(root, "apps/cli/dist/mozilla-cacert.pem")),
  demoBundleBytes: bytesOf(join(root, "apps/demo/api/scan.bundle.mjs")),
  extensionDistBytes: walkBytes(join(root, "apps/extension/dist")).bytes,
  mozillaCacertBytes: bytesOf(join(root, "packages/netcheck/certs/mozilla-cacert.pem")),
};

const corpus = makeCorpus();
const timing = {};
try {
  timing.coldVersion = await timeCommand(process.execPath, ["apps/cli/dist/vigil.js", "--version"], 21, 3);
  timing.coldHelp = await timeCommand(process.execPath, ["apps/cli/dist/vigil.js", "--help"], 21, 3);
  timing.sampleScan = await timeCommand(process.execPath, ["apps/cli/dist/vigil.js", "scan", "fixtures/vulnerable", "--json"], 21, 3);
  timing.cleanScan = await timeCommand(process.execPath, ["apps/cli/dist/vigil.js", "scan", "fixtures/clean", "--json"], 15, 2);
  timing.fixturesDirScan = await timeCommand(process.execPath, ["apps/cli/dist/vigil.js", "scan", "fixtures", "--json"], 11, 2);
  timing.largeDirScan = await timeCommand(process.execPath, ["apps/cli/dist/vigil.js", "scan", corpus, "--json"], 9, 2);
  timing.bigFileScan = await timeCommand(process.execPath, ["apps/cli/dist/vigil.js", "scan", join(corpus, "big.js"), "--json"], 7, 2);
} finally {
  rmSync(corpus, { recursive: true, force: true });
}

const report = {
  measuredAt: new Date().toISOString(),
  node: process.version,
  sizes,
  timing,
};

if (jsonOut) {
  process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
} else {
  process.stdout.write("Vigil benchmark\n");
  process.stdout.write(`node ${process.version}\n\n`);
  process.stdout.write("sizes\n");
  for (const [key, value] of Object.entries(sizes)) process.stdout.write(`  ${key}: ${value}\n`);
  process.stdout.write("\ntiming\n");
  for (const [key, value] of Object.entries(timing)) {
    process.stdout.write(
      `  ${key}: median ${value.medianMs.toFixed(2)} ms  p95 ${value.p95Ms.toFixed(2)} ms  hwm ${value.peakHwmKbMedian} kB  exit ${value.exit}\n`,
    );
  }
}
