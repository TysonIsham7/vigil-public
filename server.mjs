import { Buffer } from "node:buffer";
import { spawnSync } from "node:child_process";
import { createReadStream, existsSync, realpathSync, statSync } from "node:fs";
import { createServer } from "node:http";
import { dirname, join, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = dirname(fileURLToPath(import.meta.url));
const bundlePath = join(root, "apps/demo/api/scan.bundle.mjs");
const publicDir = join(root, "apps/demo/public");
const BODY_CAP = 8192;

function ensureBundle() {
  if (existsSync(bundlePath)) return;
  const built = spawnSync(process.execPath, [join(root, "apps/demo/scripts/build.mjs")], {
    cwd: root,
    stdio: "inherit",
  });
  if (built.status !== 0) process.exit(built.status ?? 1);
}

ensureBundle();
const api = (await import(pathToFileURL(bundlePath).href)).default;

function resolvePublic(pathname) {
  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return null;
  }
  if (decoded.includes("\0") || decoded.includes("\\")) return null;
  const parts = decoded.split("/").filter((part) => part !== "");
  if (parts.some((part) => part === "." || part === "..")) return null;
  const relative = parts.length === 0 ? "index.html" : parts.join(sep);
  const full = join(publicDir, relative);
  const base = publicDir.endsWith(sep) ? publicDir : publicDir + sep;
  if (full !== publicDir && !full.startsWith(base)) return null;
  if (!existsSync(full)) return null;
  let realFile;
  let realPublic;
  try {
    realFile = realpathSync(full);
    realPublic = realpathSync(publicDir);
  } catch {
    return null;
  }
  const realBase = realPublic.endsWith(sep) ? realPublic : realPublic + sep;
  if (realFile !== realPublic && !realFile.startsWith(realBase)) return null;
  if (!statSync(realFile).isFile()) return null;
  return realFile;
}

function contentType(file) {
  if (file.endsWith(".html")) return "text/html; charset=utf-8";
  if (file.endsWith(".txt")) return "text/plain; charset=utf-8";
  return "application/octet-stream";
}

const pageHeaders = {
  "content-security-policy": "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "cache-control": "no-store",
};

async function readBody(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > BODY_CAP) {
      request.destroy();
      return null;
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

async function toWebRequest(request) {
  const body = request.method === "GET" || request.method === "HEAD" ? undefined : await readBody(request);
  if (body === null) return null;
  const headers = new Headers();
  for (const [key, value] of Object.entries(request.headers)) {
    if (value === undefined) continue;
    const items = Array.isArray(value) ? value : [value];
    for (const item of items) {
      try {
        headers.append(key, item);
      } catch {
        // Fetch forbids hop-by-hop headers such as host.
      }
    }
  }
  const url = new URL(request.url ?? "/", "http://127.0.0.1");
  return new Request(url, {
    method: request.method ?? "GET",
    headers,
    body,
  });
}

async function handleRequest(request) {
  const url = new URL(request.url);
  if (url.pathname === "/api/scan") return api.fetch(request);
  if (request.method !== "GET" && request.method !== "HEAD") {
    return new Response("Method is not allowed", { status: 405, headers: pageHeaders });
  }
  const file = resolvePublic(url.pathname);
  if (!file) return new Response("Not found", { status: 404, headers: pageHeaders });
  const bytes = await new Promise((resolve, reject) => {
    const chunks = [];
    const stream = createReadStream(file);
    stream.on("data", (chunk) => chunks.push(chunk));
    stream.on("error", reject);
    stream.on("end", () => resolve(Buffer.concat(chunks)));
  });
  return new Response(request.method === "HEAD" ? null : bytes, {
    status: 200,
    headers: { ...pageHeaders, "content-type": contentType(file) },
  });
}

export default { fetch: handleRequest };

async function serveNode(request, response) {
  let webRequest;
  try {
    webRequest = await toWebRequest(request);
  } catch {
    response.writeHead(400, { "content-type": "text/plain; charset=utf-8" });
    response.end("Bad request");
    return;
  }
  if (!webRequest) {
    response.writeHead(413, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
    response.end(JSON.stringify({ ok: false, error: "Request is too large" }));
    return;
  }
  let result;
  try {
    result = await handleRequest(webRequest);
  } catch {
    response.writeHead(500, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
    response.end(JSON.stringify({ ok: false, error: "Scan failed" }));
    return;
  }
  const headers = {};
  result.headers.forEach((value, key) => {
    headers[key] = value;
  });
  response.writeHead(result.status, headers);
  if (request.method === "HEAD") {
    response.end();
    return;
  }
  response.end(Buffer.from(await result.arrayBuffer()));
}

const invoked = process.argv[1]
  ? realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))
  : false;
if (invoked) {
  const port = Number(process.env.PORT) || 3000;
  const host = process.env.HOST || "0.0.0.0";
  const nodeServer = createServer((request, response) => {
    void serveNode(request, response);
  });
  nodeServer.requestTimeout = 20_000;
  nodeServer.listen(port, host, () => {
    const address = nodeServer.address();
    const bound = address && typeof address === "object" ? address.port : port;
    console.log(`vigil demo listening on port ${bound}`);
  });
}
