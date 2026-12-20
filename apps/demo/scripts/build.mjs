import { cpSync, mkdirSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const demoRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const repoRoot = join(demoRoot, "../..");
const outfile = join(demoRoot, "api/scan.bundle.mjs");

mkdirSync(dirname(outfile), { recursive: true });
await build({
  entryPoints: [join(demoRoot, "src/server.ts")],
  bundle: true,
  platform: "node",
  target: "node22",
  format: "esm",
  outfile,
  legalComments: "none",
  minify: true,
  logLevel: "info",
});

const fixtureOut = join(demoRoot, "fixtures/vulnerable");
rmSync(join(demoRoot, "fixtures"), { recursive: true, force: true });
mkdirSync(fixtureOut, { recursive: true });
cpSync(join(repoRoot, "fixtures/vulnerable"), fixtureOut, { recursive: true });

const certOut = join(demoRoot, "certs");
mkdirSync(certOut, { recursive: true });
cpSync(join(repoRoot, "packages/netcheck/certs/mozilla-cacert.pem"), join(certOut, "mozilla-cacert.pem"));

const hostRoot = join(repoRoot, "host");
mkdirSync(join(hostRoot, "api"), { recursive: true });
mkdirSync(join(hostRoot, "public"), { recursive: true });
cpSync(outfile, join(hostRoot, "api/scan.bundle.mjs"));
cpSync(join(demoRoot, "public/index.html"), join(hostRoot, "public/index.html"));
